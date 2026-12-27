// Proposes blocks in a private network, for validators whose own client is stopped.
//
// It keeps the states itself, from the genesis on, with blocks that it gets from another
// consensus client. It takes the votes from that client's pool and the payloads from an
// execution client of its own, and publishes its blocks through the other client.

use crate::network::{Beacon, Engine, Head, now};
use crate::remake::{Done, advance, slot_of, times};
use bls::SecretKey;
use engine::BuiltPayload;
use keystore::Path;
use kzg::Setup;
use pools::Pools;
use produce::{
    Errand, Next, Wish, column_sidecars, is_bundle_proved, make_block, payload_attributes,
};
use std::fs;
use std::thread::sleep;
use std::time::{Duration, Instant};
use transition::constants::{DOMAIN_BEACON_PROPOSER, DOMAIN_RANDAO};
use transition::{Shared, Step};
use types::*;

const USAGE: &str = "propose --config FILE --genesis STATE --beacon URL --engine URL --jwt FILE
    --seed HEX --validators FIRST-END --setup FILE --out FOLDER --name NAME
    [--blocks COUNT] [--others URL,...]";

/// How many states are kept: enough to know the last final one.
const STATES: usize = 128;

/// A block's state and what the rest needs to know of it.
struct Known {
    root: Root,
    s: Spec,
    state: BeaconState,
}

/// A block of ours, for the checks at the end.
struct Made {
    root: Root,
    slot: u64,
    line: String,
    columns: Vec<u8>,
}

/// What a block is made from, and the execution client's answer as it came.
type Ready = (Spec, BeaconState, SecretKey, BuiltPayload, Vec<u8>);

struct Proposer {
    base: Spec,
    beacon: Beacon,
    engine: Engine,
    keys: Vec<(u64, SecretKey)>,
    setup: Setup,
    out: String,
    name: String,
    known: Vec<Known>,
    shared: Shared,
    pools: Pools,
    made: Vec<Made>,
    verifying: Vec<f64>,
    choosing: Vec<f64>,
    making: Vec<f64>,
    cutting: Vec<f64>,
}

fn millis(start: Instant) -> f64 {
    start.elapsed().as_secs_f64() * 1000.0
}

fn read(path: &str) -> Done<Vec<u8>> {
    fs::read(path).map_err(|error| format!("{path}: {error}"))
}

fn say(text: &str) {
    println!("{} {text}", now() / 1000);
}

/// A list of sidecars in SSZ, as the Beacon API gives it.
fn encode_list<T: Ssz>(s: &Spec, items: &[T]) -> Vec<u8> {
    let parts: Vec<Vec<u8>> = items.iter().map(|item| encode(s, item)).collect();
    let mut out = Vec::new();
    let mut offset = 4 * parts.len();
    for part in &parts {
        out.extend_from_slice(&(offset as u32).to_le_bytes());
        offset += part.len();
    }
    for part in &parts {
        out.extend_from_slice(part);
    }
    out
}

impl Proposer {
    fn find(&self, root: &Root) -> Option<usize> {
        self.known.iter().position(|known| known.root == *root)
    }

    /// The payloads of a state: the last one, and the last final one.
    fn hashes(&self, place: usize) -> (Root, Root) {
        let state = &self.known[place].state;
        let finalized = state.finalized_checkpoint.root;
        let last = match self.find(&finalized) {
            Some(place) => {
                self.known[place]
                    .state
                    .latest_execution_payload_header
                    .block_hash
            }
            None => [0; 32],
        };
        (state.latest_execution_payload_header.block_hash, last)
    }

    /// Gets a block and all before it that are missing, and hands their payloads over.
    fn learn(&mut self, root: &Root) -> Done<()> {
        let mut missing: Vec<(Root, Spec, SignedBeaconBlock)> = Vec::new();
        let mut next = *root;
        while self.find(&next).is_none() {
            let bytes = self.beacon.block(&next)?;
            let slot = slot_of(&bytes).ok_or("a block is too short")?;
            let s = self
                .base
                .at(self.base.fork_at(slot / self.base.slots_per_epoch));
            let block = SignedBeaconBlock::read(&s, &bytes);
            let block = block.map_err(|fault| format!("a block: {}", fault.name()))?;
            if slot == 0 {
                return Err("the chain has another genesis".to_string());
            }
            let parent = block.message.parent_root;
            missing.push((next, s, block));
            next = parent;
        }
        while let Some((root, _, signed)) = missing.pop() {
            let parent = self
                .find(&signed.message.parent_root)
                .ok_or("a parent is missing")?;
            let mut state = self.known[parent].state.clone();
            let s = self.known[parent].s.clone();
            let mut step = Step::new(&s, &mut state, &mut self.shared);
            let done = step.apply(&signed);
            done.map_err(|e| format!("the block of slot {}: {}", signed.message.slot, e.0))?;
            let s = step.s.clone();
            if let Some(request) = step.payload_request.take() {
                let status = self.engine.new_payload(&s, &request)?;
                if status != "Valid" {
                    return Err(format!("slot {}'s payload is {status}", state.slot));
                }
            }
            if self.known.len() >= STATES {
                self.known.remove(1);
            }
            self.known.push(Known { root, s, state });
        }
        let place = self.find(root).ok_or("a block is missing")?;
        let (head, finalized) = self.hashes(place);
        let s = self.known[place].s.clone();
        self.engine.forkchoice(&s, &head, &finalized, None)?;
        Ok(())
    }

    fn key(&self, index: u64) -> Option<&SecretKey> {
        let found = self.keys.iter().find(|(known, _)| *known == index);
        found.map(|(_, key)| key)
    }

    /// The state after a block, moved on to a slot, and the key if it's our turn.
    fn turn(&mut self, head: &Root, slot: u64) -> Done<Option<(Spec, BeaconState, SecretKey)>> {
        let place = self.find(head).ok_or("the head is missing")?;
        let mut state = self.known[place].state.clone();
        let s = self.known[place].s.clone();
        let s = advance(&s, &mut state, &mut self.shared, slot)?;
        if s.has(Fork::Gloas) {
            // This program follows no payloads that come apart from their blocks.
            return Err("this only works until Fulu".to_string());
        }
        let proposer = Step::new(&s, &mut state, &mut self.shared).proposer();
        let proposer = proposer.map_err(|e| e.0.to_string())?;
        Ok(self.key(proposer).cloned().map(|key| (s, state, key)))
    }

    /// Asks for the payload, as `Errand` says. `None` if it's too late. If another block
    /// comes in the meantime, that is what counts.
    fn fetch(&mut self, head: &mut Root, slot: u64, start: u64) -> Done<Option<Ready>> {
        let mut errand: Option<Errand> = None;
        loop {
            let newest = self.beacon.head()?;
            if newest.root != *head && newest.slot < slot {
                self.learn(&newest.root)?;
                *head = newest.root;
            }
            let Some((s, mut state, key)) = self.turn(head, slot)? else {
                return Ok(None);
            };
            let step = Step::new(&s, &mut state, &mut self.shared);
            let attributes = payload_attributes(&step, &[0xec; 20], 0);
            let attributes = attributes.map_err(|e| e.0.to_string())?;
            let place = self.find(head).ok_or("the head is missing")?;
            let (parent, finalized) = self.hashes(place);
            let errand = match &mut errand {
                Some(errand) if errand.is_for(&parent, &attributes) => errand,
                other => other.insert(Errand::for_slot(&s, parent, attributes, start)),
            };
            match errand.next(now()) {
                // Often enough to see another head.
                Next::Wait(time) => sleep(Duration::from_millis(time.clamp(5, 200))),
                Next::Order => {
                    let attributes = Some(&errand.attributes);
                    let answer = self.engine.forkchoice(&s, &parent, &finalized, attributes);
                    match answer.map(|answer| answer.payload_id) {
                        Ok(Some(id)) => errand.ordered(now(), id),
                        Ok(None) => errand.failed(now(), true),
                        Err(reason) => {
                            say(&format!("no payload is built: {reason}"));
                            errand.failed(now(), false);
                        }
                    }
                }
                Next::Fetch(id) => match self.engine.payload(&s, &id) {
                    Ok((built, answer)) => return Ok(Some((s, state, key, built, answer))),
                    Err(reason) => {
                        say(&format!("no payload came: {reason}"));
                        errand.failed(now(), reason.contains("-38001"));
                    }
                },
                Next::GiveUp => {
                    say(&format!("there was no payload in time for slot {slot}"));
                    return Ok(None);
                }
            }
        }
    }

    /// Takes over what the other client has in its pools.
    fn fill(&mut self, s: &Spec, state: &mut BeaconState, head: &Root) -> Done<usize> {
        let slot = state.slot;
        let mut step = Step::new(s, state, &mut self.shared);
        let votes = self.beacon.attestations(s)?;
        let mut count = 0;
        for vote in &votes {
            if let Ok(true) = self.pools.attestations.add(&mut step, vote, None) {
                count += 1;
            }
        }
        for index in 0..4 {
            let contribution = self.beacon.contribution(s, slot - 1, head, index);
            if let Ok(Some(contribution)) = contribution {
                let _ = self.pools.sync.add_contribution(s, &contribution, None);
            }
        }
        self.pools.on_slot(s, slot);
        Ok(count)
    }

    fn propose(&mut self, head: Root, slot: u64, start: u64) -> Done<()> {
        let mut head = head;
        let Some((s, mut state, key, built, answer)) = self.fetch(&mut head, slot, start)? else {
            return Ok(());
        };
        let new_votes = self.fill(&s, &mut state, &head)?;
        let begin = Instant::now();
        let mut step = Step::new(&s, &mut state, &mut self.shared);
        let contents = self.pools.choose(&mut step).map_err(|e| e.0.to_string())?;
        self.choosing.push(millis(begin));
        let epoch = step.current_epoch();
        let message = step.message(&epoch, DOMAIN_RANDAO, epoch);
        let mut graffiti = [0; 32];
        for (place, byte) in graffiti.iter_mut().zip(self.name.bytes()) {
            *place = byte;
        }
        let wish = Wish {
            reveal: types::Reveal::Signature(key.sign(&message).to_bytes()),
            graffiti,
            eth1_data: None,
            deposits: Vec::new(),
            parent_requests: None,
        };
        let begin = Instant::now();
        let made = make_block(&s, &state, &mut self.shared, &wish, contents, Some(&built));
        let made = made.map_err(|e| format!("no block for slot {slot}: {}", e.0))?;
        self.making.push(millis(begin));
        let step = Step::new(&s, &mut state, &mut self.shared);
        let message = step.message(&made.block, DOMAIN_BEACON_PROPOSER, epoch);
        let signed = SignedBeaconBlock {
            message: made.block,
            signature: key.sign(&message).to_bytes(),
            pq_signature: types::Seq::new(Vec::new()),
        };
        let root = signed.message.root(&s);
        let sent = self.beacon.publish(&s, &signed, &built.blobs)?;
        let late = now() - start;

        // What isn't urgent.
        let begin = Instant::now();
        let is_proved = is_bundle_proved(&s, &self.setup, &built.blobs);
        self.verifying.push(millis(begin));
        let begin = Instant::now();
        let mut cells = Vec::new();
        for blob in &built.blobs.blobs {
            cells.push(
                self.setup
                    .compute_cells(blob)
                    .map_err(|e| format!("{e:?}"))?,
            );
        }
        let columns = column_sidecars(&s, &signed, &cells, &built.blobs.proofs);
        let columns = columns.ok_or("the blobs aren't the block's")?;
        self.cutting.push(millis(begin));
        let body = &signed.message.body;
        let mut votes = 0;
        for attestation in body.attestations.iter() {
            votes += attestation.aggregation_bits.count();
        }
        let line = format!(
            "slot {slot}: {} after {late} ms with {sent}, {:?}, {} transactions, {} blobs \
             (proved: {is_proved}), {votes} votes in {} attestations of {new_votes} new ones, \
             {} of the sync committee",
            json::to_hex(&root),
            made.kept,
            body.execution_payload.transactions.len(),
            built.blobs.blobs.len(),
            body.attestations.len(),
            body.sync_aggregate.sync_committee_bits.count(),
        );
        say(&line);
        let path = format!("{}/{slot:08}", self.out);
        let _ = fs::write(format!("{path}.ssz"), encode(&s, &signed));
        let _ = fs::write(format!("{path}.json"), &answer);
        self.made.push(Made {
            root,
            slot,
            line,
            columns: encode_list(&s, &columns),
        });
        Ok(())
    }

    /// Proposes until there are so many blocks, and then waits a little for the others.
    fn work(&mut self, count: usize) -> Done<()> {
        let genesis = self.known[0].state.genesis_time * 1000;
        let duration = self.base.slot_duration_ms;
        let mut done = 0;
        while self.made.len() < count {
            sleep(Duration::from_millis(250));
            let head = match self.beacon.head() {
                Ok(Head { root, .. }) if self.find(&root).is_some() => root,
                Ok(Head { root, slot }) => {
                    self.learn(&root)?;
                    if slot % 8 == 0 {
                        say(&format!("the head is at slot {slot}"));
                    }
                    root
                }
                Err(reason) => {
                    say(&reason);
                    continue;
                }
            };
            let next = now().saturating_sub(genesis) / duration + 1;
            let start = genesis + next * duration;
            // The block of this slot should be there before the next one is prepared.
            let next_spec = self
                .base
                .at(self.base.fork_at(next / self.base.slots_per_epoch));
            if next <= done || now() + Errand::lead_ms(&next_spec) < start {
                continue;
            }
            done = next;
            if self.turn(&head, next)?.is_some()
                && let Err(reason) = self.propose(head, next, start)
            {
                say(&format!("slot {next} failed: {reason}"));
            }
        }
        sleep(Duration::from_millis(2 * duration));
        Ok(())
    }

    /// Asks all clients whether our blocks are in their chains, and the first one for the
    /// columns that it made.
    fn compare(&self, others: &[Beacon]) -> Done<()> {
        let mut wrong = 0;
        for made in &self.made {
            let mut words = Vec::new();
            for other in others {
                let word = match other.is_canonical(&made.root) {
                    Ok(Some(true)) => "yes".to_string(),
                    Ok(Some(false)) => "lost".to_string(),
                    Ok(None) => "unknown".to_string(),
                    Err(reason) => reason,
                };
                wrong += (word != "yes") as u32;
                words.push(word);
            }
            let columns = match self.beacon.columns(&made.root) {
                Ok(Some(theirs)) if theirs == made.columns => "the same".to_string(),
                Ok(Some(theirs)) if theirs.is_empty() && made.columns.is_empty() => "none".into(),
                Ok(Some(theirs)) => format!("{} bytes, not {}", theirs.len(), made.columns.len()),
                Ok(None) => "not there".to_string(),
                Err(reason) => reason,
            };
            println!(
                "slot {}: columns {columns}, in the chains: {}",
                made.slot,
                words.join(" ")
            );
        }
        println!(
            "{} blocks, {wrong} answers that aren't yes",
            self.made.len()
        );
        println!("choosing from the pools: {}", times(self.choosing.clone()));
        println!("making the block: {}", times(self.making.clone()));
        println!("checking the blobs: {}", times(self.verifying.clone()));
        println!("making the columns: {}", times(self.cutting.clone()));
        Ok(())
    }
}

pub fn run(arguments: &[String]) -> Done<()> {
    let option = |name: &str| {
        for pair in arguments.chunks(2) {
            if pair.len() == 2 && pair[0] == name {
                return Ok(pair[1].clone());
            }
        }
        Err(format!("there is no {name}\n{USAGE}"))
    };
    let base = config::read(&read(&option("--config")?)?)?;
    let s = base.at(base.fork_at(0));
    let state = BeaconState::read(&s, &read(&option("--genesis")?)?);
    let state = state.map_err(|fault| fault.name().to_string())?;
    let jwt = String::from_utf8_lossy(&read(&option("--jwt")?)?)
        .trim()
        .to_string();
    let jwt = if jwt.starts_with("0x") {
        jwt
    } else {
        format!("0x{jwt}")
    };
    let secret = json::hex(&jwt).and_then(|bytes| <[u8; 32]>::try_from(bytes.as_slice()).ok());
    let secret = secret.ok_or("the secret isn't 32 bytes")?;
    let seed = json::hex(&option("--seed")?).ok_or("the seed isn't hexadecimal")?;
    let range = option("--validators")?;
    let (first, end) = range.split_once('-').ok_or(USAGE)?;
    let number = |text: &str| text.parse::<u32>().map_err(|_| USAGE.to_string());
    let mut keys = Vec::new();
    for account in number(first)?..number(end)? {
        let key = keystore::key_at(&seed, &Path::signing(account));
        let key = key
            .and_then(|key| SecretKey::from_bytes(&key))
            .ok_or("there is no key")?;
        let pubkey = key.public_key().to_bytes();
        let mut validators = state.validators.pages().iter().flat_map(|page| page.iter());
        let index = validators.position(|v| v.pubkey == pubkey);
        keys.push((index.ok_or("a key has no validator")? as u64, key));
    }
    let setup = String::from_utf8_lossy(&read(&option("--setup")?)?).to_string();
    let setup = Setup::from_json_text(&setup, true).map_err(|e| format!("{e:?}"))?;
    let out = option("--out")?;
    fs::create_dir_all(&out).map_err(|error| format!("{out}: {error}"))?;
    let mut others = Vec::new();
    for url in option("--others").unwrap_or_default().split(',') {
        if !url.is_empty() {
            others.push(Beacon::new(url)?);
        }
    }
    let mut header = state.latest_block_header;
    header.state_root = state.root(&s);
    let mut proposer = Proposer {
        base,
        beacon: Beacon::new(&option("--beacon")?)?,
        engine: Engine::new(&option("--engine")?, secret)?,
        keys,
        setup,
        out,
        name: option("--name")?,
        known: vec![Known {
            root: header.root(&s),
            s,
            state,
        }],
        shared: Shared::new(),
        pools: Pools::new(),
        made: Vec::new(),
        verifying: Vec::new(),
        choosing: Vec::new(),
        making: Vec::new(),
        cutting: Vec::new(),
    };
    let count = option("--blocks").unwrap_or("5".to_string());
    proposer.work(number(&count)? as usize)?;
    for made in &proposer.made {
        println!("{}", made.line);
    }
    proposer.compare(&others)
}
