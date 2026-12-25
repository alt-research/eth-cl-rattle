// Takes blocks that others made apart, and makes them again. From its parts, each has to
// come out as it was, with the same roots, and those that are wrong must not come out.

use engine::{BlobsBundle, BuiltPayload};
use json::Json;
use pools::{Attestations, Contents};
use produce::{Kept, Wish, make_block};
use std::fs;
use std::time::Instant;
use transition::constants::FLAG_WEIGHTS;
use transition::{Shared, Step};
use types::*;

pub type Done<T> = Result<T, String>;

pub fn read(path: &str) -> Done<Vec<u8>> {
    let bytes = fs::read(path).map_err(|error| format!("{path}: {error}"))?;
    if !path.ends_with("_snappy") {
        return Ok(bytes);
    }
    snappy::decompress(&bytes, 1 << 31).map_err(|error| format!("{path}: {error:?}"))
}

fn value<T: Ssz>(s: &Spec, path: &str) -> Done<T> {
    T::read(s, &read(path)?).map_err(|fault| format!("{path}: {}", fault.name()))
}

fn yaml(path: &str) -> Done<Json> {
    yaml::parse(&read(path)?).map_err(|error| format!("{path} isn't YAML at {}", error.0))
}

fn names(folder: &str) -> Vec<String> {
    let mut names = Vec::new();
    if let Ok(entries) = fs::read_dir(folder) {
        for entry in entries.flatten() {
            names.push(entry.file_name().to_string_lossy().to_string());
        }
    }
    names.sort();
    names
}

/// A block's parts, as the validator, the pools and an execution client would give them.
fn parts(body: &BeaconBlockBody) -> (Wish, Contents, BuiltPayload) {
    let wish = Wish {
        reveal: types::Reveal::Signature(body.randao_reveal),
        graffiti: body.graffiti,
        eth1_data: Some(body.eth1_data),
        deposits: body.deposits.to_vec(),
        parent_requests: None,
    };
    let contents = Contents {
        proposer_slashings: body.proposer_slashings.to_vec(),
        attester_slashings: body.attester_slashings.to_vec(),
        attestations: body.attestations.to_vec(),
        voluntary_exits: body.voluntary_exits.to_vec(),
        sync_aggregate: body.sync_aggregate.clone(),
        bls_to_execution_changes: body.bls_to_execution_changes.to_vec(),
        payload_attestations: Vec::new(),
    };
    let built = BuiltPayload {
        payload: body.execution_payload.clone(),
        value: [0; 32],
        blobs: BlobsBundle {
            commitments: body.blob_kzg_commitments.to_vec(),
            ..BlobsBundle::default()
        },
        requests: body.execution_requests.clone(),
        should_override_builder: false,
    };
    (wish, contents, built)
}

/// Moves the state on to the slot of a block, and gives the rules there.
pub fn advance(s: &Spec, state: &mut BeaconState, shared: &mut Shared, slot: u64) -> Done<Spec> {
    let mut step = Step::new(s, state, shared);
    if step.state.slot < slot {
        step.process_slots(slot).map_err(|e| e.0.to_string())?;
    }
    Ok(step.s.clone())
}

/// Makes a block again. Says whether it is the same, up to the state root.
fn remake(
    s: &Spec,
    state: &BeaconState,
    shared: &mut Shared,
    block: &BeaconBlock,
) -> Done<(bool, BeaconState)> {
    let (wish, contents, built) = parts(&block.body);
    let made = make_block(s, state, shared, &wish, contents, Some(&built));
    let made = made.map_err(|e| e.0.to_string())?;
    let is_same = made.kept == Kept::All && encode(s, &made.block) == encode(s, block);
    if is_same && made.block.root(s) != block.root(s) {
        return Err("the same block has another root".to_string());
    }
    Ok((is_same, made.state))
}

#[derive(Default)]
struct Count {
    cases: u64,
    blocks: u64,
    refused: u64,
    /// Why, and how often.
    reasons: Vec<(String, u64)>,
}

fn case(preset: &str, fork: Fork, folder: &str, count: &mut Count) -> Done<()> {
    let mut s = if preset == "mainnet" {
        Spec::mainnet(fork)
    } else {
        Spec::minimal(fork)
    };
    let has = |name: &str| fs::metadata(format!("{folder}/{name}")).is_ok();
    if has("config.yaml") {
        config::configure(&mut s, &yaml(&format!("{folder}/config.yaml"))?)?;
    } else {
        for other in FORKS {
            if other <= fork {
                s.epochs[other.index()] = 0;
            }
        }
    }
    let meta = yaml(&format!("{folder}/meta.yaml"))?;
    if let Some(setting) = meta.get("bls_setting") {
        s.checks_signatures = config::number(setting)? != 2;
    }
    let blocks = config::number(config::member(&meta, "blocks_count")?)?;
    let is_valid = has("post.ssz_snappy");
    let mut state: BeaconState = value(&s, &format!("{folder}/pre.ssz_snappy"))?;
    let mut shared = Shared::new();
    count.cases += 1;
    for i in 0..blocks {
        let signed: SignedBeaconBlock = value(&s, &format!("{folder}/blocks_{i}.ssz_snappy"))?;
        let block = &signed.message;
        let made = match advance(&s, &mut state, &mut shared, block.slot) {
            Ok(_) if state.slot != block.slot => Err("the block is too old".to_string()),
            Ok(s) => remake(&s, &state, &mut shared, block),
            Err(reason) => Err(reason),
        };
        match made {
            Ok((true, after)) => {
                count.blocks += 1;
                state = after;
            }
            // The last block of a case that has to fail is the wrong one. A wrong
            // signature of the block itself isn't seen here, which another case has.
            _ if !is_valid && i + 1 == blocks => {
                count.refused += 1;
                let reason = match made {
                    Ok(_) => "without the wrong part, or with another root".to_string(),
                    Err(reason) => reason,
                };
                match count.reasons.iter_mut().find(|known| known.0 == reason) {
                    Some(known) => known.1 += 1,
                    None => count.reasons.push((reason, 1)),
                }
                return Ok(());
            }
            Ok((false, _)) => return Err(format!("block {i} is another one")),
            Err(reason) => return Err(format!("block {i}: {reason}")),
        }
    }
    if is_valid {
        let post: BeaconState = value(&s, &format!("{folder}/post.ssz_snappy"))?;
        if encode(&s, &post) != encode(&s, &state) {
            return Err("the state after it differs".to_string());
        }
        return Ok(());
    }
    Err("a wrong block came out as it was".to_string())
}

/// The official tests' blocks up to Fulu.
pub fn vectors(tests: &str, filters: &[String]) -> Done<()> {
    let mut failures = 0;
    for preset in ["minimal", "mainnet"] {
        for fork in FORKS {
            let part = format!("{preset}/{}", fork.name());
            if fork > Fork::Fulu || !(filters.is_empty() || filters.contains(&part)) {
                continue;
            }
            let start = Instant::now();
            let mut count = Count::default();
            for runner in ["sanity/blocks", "finality/finality", "random/random"] {
                for suite in names(&format!("{tests}/{part}/{runner}")) {
                    for name in names(&format!("{tests}/{part}/{runner}/{suite}")) {
                        let folder = format!("{tests}/{part}/{runner}/{suite}/{name}");
                        if let Err(reason) = case(preset, fork, &folder, &mut count) {
                            println!("{part}/{runner}/{name}: {reason}");
                            failures += 1;
                        }
                    }
                }
            }
            println!(
                "{part}: {} cases, {} blocks are the same, {} wrong ones were refused, {:.1} s",
                count.cases,
                count.blocks,
                count.refused,
                start.elapsed().as_secs_f64()
            );
            for (reason, times) in &count.reasons {
                println!("    {times} {reason}");
            }
        }
    }
    if failures == 0 {
        Ok(())
    } else {
        Err(format!("{failures} cases failed"))
    }
}

/// An attestation as its committees sent it. A sum of signatures can't be taken apart, so
/// each part gets the whole one, and no signature is checked where this is used.
fn split(step: &mut Step, attestation: &Attestation) -> Done<Vec<Attestation>> {
    if !step.s.has(Fork::Electra) {
        return Ok(vec![attestation.clone()]);
    }
    let mut parts = Vec::new();
    let mut start = 0;
    for index in 0..attestation.committee_bits.len() {
        if !attestation.committee_bits.get(index) {
            continue;
        }
        let members = step.committee(attestation.data.slot, index as u64);
        let length = members.map_err(|e| e.0.to_string())?.len();
        let mut part = attestation.clone();
        part.committee_bits = Bits::zeros(attestation.committee_bits.len());
        part.committee_bits.set(index, true);
        part.aggregation_bits = Bits::zeros(length);
        for place in 0..length {
            let bit = attestation.aggregation_bits.get(start + place);
            part.aggregation_bits.set(place, bit);
        }
        start += length;
        parts.push(part);
    }
    Ok(parts)
}

/// What attestations add to the flags in a state, weighted as rewards are, in ETH.
fn gain(step: &mut Step, attestations: &[Attestation], parent_slot: u64) -> Done<u64> {
    let flags = |state: &BeaconState| {
        [
            state.previous_epoch_participation.to_vec(),
            state.current_epoch_participation.to_vec(),
        ]
    };
    let before = flags(step.state);
    for attestation in attestations {
        let done = step.process_attestation(attestation, parent_slot);
        done.map_err(|e| format!("an attestation is wrong: {}", e.0))?;
    }
    let mut gain = 0;
    for (old, new) in before.iter().zip(flags(step.state).iter()) {
        for (i, (old, new)) in old.iter().zip(new).enumerate() {
            for (flag, weight) in FLAG_WEIGHTS.iter().enumerate() {
                if (new & !old) >> flag & 1 == 1 {
                    let validator = step.state.validators.get(i);
                    let balance = validator.ok_or("a validator is missing")?.effective_balance;
                    gain += weight * (balance / step.s.effective_balance_increment);
                }
            }
        }
    }
    Ok(gain)
}

/// The middle and the largest of some times, in milliseconds.
pub fn times(mut list: Vec<f64>) -> String {
    list.sort_by(f64::total_cmp);
    match (list.get(list.len() / 2), list.last()) {
        (Some(middle), Some(last)) => format!("{middle:.1} ms, at most {last:.1} ms"),
        _ => "none".to_string(),
    }
}

/// The slot of a signed block, which starts with the block's place, after the signature.
pub fn slot_of(block: &[u8]) -> Option<u64> {
    let place = u32::from_le_bytes(*block.first_chunk()?) as usize;
    Some(u64::from_le_bytes(*block.get(place..)?.first_chunk()?))
}

/// The blocks of a network, whose folder has them by their slots. It also gives the votes
/// of the blocks to a pool, and compares what the pool chooses for each block with what its
/// proposer had. That works from Gloas on, too.
pub fn network(config: &str, state: &str, folder: &str) -> Done<()> {
    let base = config::read(&read(config)?)?;
    let number =
        |bytes: &[u8], at: usize| u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
    let at = |slot: u64| base.at(base.fork_at(slot / base.slots_per_epoch));
    let bytes = read(state)?;
    let mut s = at(number(&bytes, 40));
    let mut state = BeaconState::read(&s, &bytes).map_err(|fault| fault.name().to_string())?;
    let mut blocks: Vec<SignedBeaconBlock> = Vec::new();
    for name in names(folder) {
        let bytes = read(&format!("{folder}/{name}"))?;
        let s = at(slot_of(&bytes).ok_or("a block is too short")?);
        let block = SignedBeaconBlock::read(&s, &bytes);
        blocks.push(block.map_err(|fault| format!("{name}: {}", fault.name()))?);
    }
    println!(
        "{} blocks, {} validators",
        blocks.len(),
        state.validators.len()
    );

    let mut shared = Shared::new();
    let validators = state.validators.pages().iter().flat_map(|page| page.iter());
    let keys: Vec<Pubkey> = validators.map(|v| v.pubkey).collect();
    shared.learn_keys(&keys);
    let mut pool = Attestations::new();
    // How far the pool has seen the blocks.
    let mut seen = 0;
    let (mut same, mut forks, mut ours, mut theirs, mut worse) = (0, 0, 0, 0, 0);
    let (mut making, mut choosing, mut copying) = (Vec::new(), Vec::new(), Vec::new());
    let mut most = 0;
    for i in 0..blocks.len() {
        let signed = &blocks[i];
        let block = &signed.message;
        let parent = state.latest_block_header.slot;
        s = advance(&s, &mut state, &mut shared, block.slot)?;
        if block.parent_root != state.latest_block_header.root(&s) {
            forks += 1;
            continue;
        }
        if !s.has(Fork::Gloas) {
            let start = Instant::now();
            let (is_same, _) = remake(&s, &state, &mut shared, block)?;
            making.push(start.elapsed().as_secs_f64() * 1000.0);
            if !is_same {
                return Err(format!("the block of slot {} is another one", block.slot));
            }
            same += 1;
        }

        // The pool gets the votes that this block and the next eight have.
        let mut free = s.clone();
        free.checks_signatures = false;
        let mut step = Step::new(&free, &mut state, &mut shared);
        while seen < blocks.len() && seen <= i + 8 {
            for attestation in blocks[seen].message.body.attestations.iter() {
                // Those of an epoch that this state can't know yet come later.
                for part in split(&mut step, attestation).unwrap_or_default() {
                    pool.add(&mut step, &part, None)
                        .map_err(|e| e.0.to_string())?;
                }
            }
            seen += 1;
        }
        pool.prune(block.slot, s.slots_per_epoch);
        most = most.max(pool.len());
        let start = Instant::now();
        let chosen = pool.choose(&mut step).map_err(|e| e.0.to_string())?;
        choosing.push(start.elapsed().as_secs_f64() * 1000.0);
        let start = Instant::now();
        let mut copy = state.clone();
        copying.push(start.elapsed().as_secs_f64() * 1000.0);
        let chosen = gain(
            &mut Step::new(&free, &mut copy, &mut shared),
            &chosen,
            parent,
        )?;
        let mut copy = state.clone();
        let had = block.body.attestations.to_vec();
        let had = gain(&mut Step::new(&free, &mut copy, &mut shared), &had, parent)?;
        ours += chosen;
        theirs += had;
        worse += (chosen < had) as u64;

        let mut step = Step::new(&s, &mut state, &mut shared);
        let done = step.apply(signed);
        done.map_err(|e| format!("the block of slot {}: {}", block.slot, e.0))?;
    }
    println!("{same} blocks came out the same, and {forks} were on another branch");
    println!("making one with all checks: {}", times(making));
    println!("choosing the attestations: {}", times(choosing));
    println!("copying the state: {}", times(copying));
    println!("the pool had up to {most} different votes");
    println!(
        "its choice is worth {:.2} % of what the proposers had, and less in {worse} blocks",
        100.0 * ours as f64 / theirs as f64
    );
    Ok(())
}
