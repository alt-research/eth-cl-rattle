// Finds out in each slot how the nodes are and what there is to do, and tells the nodes what
// they have to know about our validators.

use crate::board::{Board, NEWEST, log};
use crate::clock::{now, pause};
use crate::keys::Job;
use crate::nodes::{JSON, Nodes};
use types::builder::{
    BuilderRequestAuth, SignedBuilderRequestAuth, SignedValidatorRegistration,
    ValidatorRegistration,
};
use types::network::{ProposerPreferences, SignedProposerPreferences};
use types::{Fork, Pubkey, Signature, key_in};
use validator_core::answers::{
    VoteDuty, read_block_duties, read_genesis, read_liveness, read_payload_duties,
    read_sync_duties, read_syncing, read_validators, read_vote_duties,
};
use validator_core::bodies;
use validator_core::builders::{Builder, auth, preferences_entry};
use validator_core::doppelganger::Verdict;
use validator_core::duties::Vote;
use validator_core::health::{Health, health};
use validator_core::selections::aggregates;
use validator_core::signing::{Harmless, Seal};

/// How long to wait before the next look at the clock.
const LOOK_MS: u64 = 10;
/// How long a node has to say how it is.
const SHORT_MS: u64 = 1000;
/// How long each node has to take what it's told.
const LONG_MS: u64 = 2000;
/// How many epochs before a sync committee's first the nodes look for its subnets.
const EPOCHS_AHEAD: u64 = 2;
/// The part of a slot's epoch, in quarters, after which other programs are looked out for.
const LATE_QUARTER: u64 = 3;

pub struct Planner<'a> {
    board: &'a Board,
    nodes: Nodes<'a>,
    /// The epoch in which all this was last done.
    epoch: Option<u64>,
    /// Which epoch's lookout has been done.
    looked: Option<u64>,
    /// The slot of the newest head that a node told of.
    newest: u64,
    /// A node may have just started, or doesn't know of some committees yet.
    has_news: bool,
    /// What our validators have told builders. Each is signed once, so that builders see the
    /// same registration again.
    registrations: Vec<SignedValidatorRegistration>,
    /// The epoch in which the nodes last took them.
    registered: Option<u64>,
    /// The slots, with the roots that their proposers depend on, whose preferences the nodes
    /// took, from Gloas on.
    preferred: Vec<(u64, types::Root)>,
}

pub fn run(board: &Board) {
    let mut planner = Planner {
        board,
        nodes: Nodes::new(board),
        epoch: None,
        looked: None,
        newest: 0,
        has_news: false,
        registrations: Vec::new(),
        registered: None,
        preferred: Vec::new(),
    };
    let mut done = None;
    let mut next = 0;
    while !board.is_over() {
        let slot = board.slot();
        // Before the genesis, once in the length of a slot.
        let is_due = match slot {
            Some(slot) => done != Some(slot),
            None => now() >= next,
        };
        if is_due || board.facts.lock().is_stale {
            done = slot;
            next = now().saturating_add(board.clock.slot_length);
            planner.plan(slot.unwrap_or(0), slot.is_none());
        }
        pause(LOOK_MS);
    }
}

/// Says that something couldn't be found out.
fn told<T>(slot: u64, what: &str, result: Result<T, String>) -> Option<T> {
    match result {
        Ok(value) => Some(value),
        Err(reason) => {
            log(&format!("slot {slot}: {what}: {reason}"));
            None
        }
    }
}

impl Planner<'_> {
    fn plan(&mut self, slot: u64, is_before: bool) {
        let board = self.board;
        let epoch = board.chain.epoch_of(slot);
        let fork = board.chain.spec_at(slot).fork;
        if fork > NEWEST {
            let name = fork.name();
            board.stop(format!("this program doesn't know the rules of {name}"));
            return;
        }
        let has_new_keys = {
            let mut facts = board.facts.lock();
            facts.is_stale = false;
            std::mem::replace(&mut facts.has_new_keys, false)
        };
        self.look_at_nodes(slot);
        let is_new = is_before || self.epoch != Some(epoch);
        if fork >= Fork::Izar {
            // From now on, the chain knows validators by their other keys.
            let mut facts = board.facts.lock();
            facts.indices.retain(|(pubkey, _)| key_in(pubkey).is_some());
        }
        if is_new || has_new_keys {
            self.find_indices(slot);
            self.has_news |= has_new_keys;
            if has_new_keys {
                // Builders have to hear of it, too.
                self.registered = None;
            }
        }
        {
            // Keys are looked out for from the epoch in which they are first known here.
            let facts = &mut *board.facts.lock();
            let epoch = if is_before { None } else { Some(epoch) };
            for (pubkey, index) in &facts.indices {
                facts.lookout.watch(pubkey, *index, epoch);
            }
        }
        let indices = self.indices();
        if indices.is_empty() {
            return;
        }
        // First what is due soonest. But a node that has just started makes no block before it
        // knows who gets the fees, and one can be due at once.
        let is_told = self.has_news;
        if is_told {
            self.tell_fees(slot);
        }
        self.find_blocks(slot, epoch);
        for epoch in [epoch, epoch.saturating_add(1)] {
            if let Err(reason) = self.find_votes(slot, epoch, &indices) {
                log(&format!(
                    "slot {slot}: no duties to vote in epoch {epoch}: {reason}"
                ));
            }
        }
        if fork >= Fork::Gloas {
            for epoch in [epoch, epoch.saturating_add(1)] {
                if let Err(reason) = self.find_payloads(epoch, &indices) {
                    log(&format!(
                        "slot {slot}: no duties to judge payloads in epoch {epoch}: {reason}"
                    ));
                }
            }
        }
        if fork < Fork::Izar {
            self.find_sync_duties(slot, is_new, &indices);
        }
        if !is_told {
            self.tell_fees(slot);
        }
        if fork >= Fork::Bellatrix && fork < Fork::Gloas && self.registered != Some(epoch) {
            self.register(slot, epoch);
        }
        let next = board.chain.spec.fork_at(epoch.saturating_add(1));
        if board.builders.is_some() && next >= Fork::Gloas {
            self.prefer(slot, epoch);
        }
        if is_new || self.has_news {
            self.has_news = !self.subscribe(slot, epoch);
        }
        self.look_out(slot, epoch, &indices);
        self.epoch = Some(epoch);
        let period = self.period(epoch);
        board.facts.lock().duties.forget_before(epoch, period);
        for pubkey in board.keys.prepare() {
            let name = json::to_hex(&pubkey);
            log(&format!(
                "slot {slot}: all leaves of the key {name} are used, so it signs nothing more"
            ));
        }
    }

    /// Whether what is known of the duties in an epoch can still change with each block. So it
    /// is in the epoch before Izar, which draws all of its first epoch's again from the state
    /// at its start, and it is asked for once more then.
    fn is_open(&self, epoch: u64) -> bool {
        let fork_at = |epoch| self.board.chain.spec.fork_at(epoch);
        match self.epoch {
            Some(last) => fork_at(epoch) >= Fork::Izar && fork_at(last) < Fork::Izar,
            None => false,
        }
    }

    /// Tells the nodes who gets the fees.
    fn tell_fees(&mut self, slot: u64) {
        let known = self.board.facts.lock().indices.clone();
        let mut recipients = Vec::with_capacity(known.len());
        for (pubkey, index) in &known {
            recipients.push((*index, self.board.fee_recipient_of(pubkey)));
        }
        let preparations = bodies::preparations(&recipients);
        let sent = self
            .nodes
            .tell_all(bodies::PREPARATIONS, &preparations, LONG_MS);
        told(slot, "a node doesn't know who gets the fees", sent);
    }

    /// Tells the nodes, once in each epoch and whenever the user chooses anew, what our
    /// validators want of builders.
    fn register(&mut self, slot: u64, epoch: u64) {
        let board = self.board;
        if board.builders.is_none() {
            return;
        }
        let pubkeys: Vec<_> = board
            .facts
            .lock()
            .indices
            .iter()
            .map(|(pubkey, _)| *pubkey)
            .collect();
        self.registrations
            .retain(|known| board.keys.has(&known.message.pubkey));
        let mut signed = Vec::new();
        let mut new = Vec::new();
        for pubkey in pubkeys {
            let (fee_recipient, gas_limit) = {
                let per_key = board.per_key.lock();
                (per_key.fee_recipient(&pubkey), per_key.gas_limit(&pubkey))
            };
            let known = self.registrations.iter().find(|known| {
                known.message.pubkey == pubkey
                    && known.message.fee_recipient == fee_recipient
                    && known.message.gas_limit == gas_limit
            });
            if let Some(known) = known {
                signed.push(*known);
                continue;
            }
            new.push(ValidatorRegistration {
                fee_recipient,
                gas_limit,
                // Relays refuse a registration from before the genesis.
                timestamp: (now() / 1000).max(board.clock.genesis / 1000),
                pubkey,
            });
        }
        if !new.is_empty() {
            let mut harmless = Vec::with_capacity(new.len());
            for message in &new {
                harmless.push(board.chain.registration(message));
            }
            let mut jobs = Vec::with_capacity(new.len());
            for (message, harmless) in new.iter().zip(&harmless) {
                jobs.push(Job::harmless(&message.pubkey, harmless));
            }
            let signatures = board.keys.sign_all(&board.chain, &jobs, self.end());
            for (message, seal) in new.iter().zip(signatures) {
                let Some(seal) = seal else {
                    log(&format!(
                        "slot {slot}: a validator isn't registered with builders, since its key didn't sign"
                    ));
                    continue;
                };
                let registration = SignedValidatorRegistration {
                    message: *message,
                    signature: seal.signature,
                };
                self.registrations
                    .retain(|known| known.message.pubkey != message.pubkey);
                self.registrations.push(registration);
                signed.push(registration);
            }
        }
        if signed.is_empty() {
            return;
        }
        let body = bodies::registrations(&board.chain.spec, signed);
        let sent = self.nodes.tell_all(bodies::REGISTRATIONS, &body, LONG_MS);
        if told(
            slot,
            "a node didn't take the registrations for builders",
            sent,
        )
        .is_some()
        {
            self.registered = Some(epoch);
        }
    }

    /// Tells the nodes, from the epoch before Gloas on, what our validators want of the bids
    /// for their next blocks: who gets the fees, and the gas limit. Builders bid only then.
    fn prefer(&mut self, slot: u64, epoch: u64) {
        let board = self.board;
        self.preferred.retain(|(wanted, _)| *wanted > slot);
        {
            let mut facts = board.facts.lock();
            facts.promised.retain(|(wanted, _, _)| *wanted >= slot);
            facts.auths.retain(|(wanted, _, _)| *wanted >= slot);
        }
        let mut wanted = Vec::new();
        for epoch in [epoch, epoch.saturating_add(1)] {
            // Who proposes in Izar's first epoch is only known when it starts.
            if epoch == board.chain.spec.start_of(Fork::Izar) {
                continue;
            }
            let path = bodies::late_block_duties(epoch);
            let end = self.end();
            let answer = self
                .nodes
                .get_json(&path, read_block_duties, "the list of blocks", end);
            let Some((root, duties)) = told(slot, "no proposers to tell builders of", answer)
            else {
                continue;
            };
            for duty in duties {
                let key = (duty.slot, root);
                let is_late = board.chain.spec_at(duty.slot).fork >= Fork::Gloas;
                if duty.slot <= slot
                    || !is_late
                    || !board.keys.has(&duty.pubkey)
                    || self.preferred.contains(&key)
                {
                    continue;
                }
                let per_key = board.per_key.lock();
                let message = ProposerPreferences {
                    dependent_root: root,
                    proposal_slot: duty.slot,
                    validator_index: duty.validator_index,
                    fee_recipient: per_key.fee_recipient(&duty.pubkey),
                    target_gas_limit: per_key.gas_limit(&duty.pubkey),
                };
                drop(per_key);
                wanted.push((duty.pubkey, board.chain.preferences(&message), message));
            }
        }
        // Each builder that a proposer asks itself gets a request that it signs for the slot.
        // There is none yet that a post-quantum key could sign.
        let mut asked: Vec<(Pubkey, Builder, BuilderRequestAuth, Harmless)> = Vec::new();
        if let Some(builders) = &board.builders {
            for (pubkey, _, message) in &wanted {
                if key_in(pubkey).is_some() {
                    continue;
                }
                for builder in builders.of(pubkey).builders {
                    let auth = auth(&builder, message.proposal_slot);
                    let harmless = board.chain.request_auth(&auth);
                    asked.push((*pubkey, builder, auth, harmless));
                }
            }
        }
        let mut jobs = Vec::with_capacity(wanted.len().saturating_add(asked.len()));
        for (pubkey, harmless, _) in &wanted {
            jobs.push(Job::harmless(pubkey, harmless));
        }
        for (pubkey, _, _, harmless) in &asked {
            jobs.push(Job::harmless(pubkey, harmless));
        }
        let mut signatures = board.keys.sign_all(&board.chain, &jobs, self.end());
        let auth_signatures = signatures.split_off(wanted.len().min(signatures.len()));
        let mut signed = Vec::new();
        let mut noted = Vec::new();
        for ((pubkey, _, message), seal) in wanted.iter().zip(signatures) {
            let Some(seal) = seal else {
                continue;
            };
            let (slot, message) = (message.proposal_slot, message.clone());
            noted.push((slot, message.dependent_root));
            let promise = (slot, *pubkey, message.fee_recipient);
            board.facts.lock().promised.push(promise);
            signed.push(SignedProposerPreferences {
                message,
                signature: seal.signature,
                pq_signature: seal.pq_signature,
            });
        }
        // In the epoch before Gloas, they are of that fork already.
        let s = board
            .chain
            .spec
            .at(board.chain.spec_at(slot).fork.max(Fork::Gloas));
        self.tell_builders(slot, &s, asked, auth_signatures);
        if signed.is_empty() {
            return;
        }
        let body = bodies::preferences(&s, signed);
        let end = self.end();
        let sent = self
            .nodes
            .publish(bodies::PREFERENCES, JSON, s.fork.name(), &body, end);
        if told(
            slot,
            "no node took what our proposers want of builders",
            sent,
        )
        .is_some()
        {
            self.preferred.extend(noted);
        }
    }

    /// Notes what our proposers have signed for the builders that they ask themselves, for
    /// their blocks, and has the node hand each builder their preferences.
    fn tell_builders(
        &mut self,
        slot: u64,
        s: &types::Spec,
        asked: Vec<(Pubkey, Builder, BuilderRequestAuth, Harmless)>,
        signatures: Vec<Option<Seal>>,
    ) {
        let board = self.board;
        let mut entries = Vec::new();
        for ((pubkey, builder, message, _), seal) in asked.into_iter().zip(signatures) {
            let Some(Seal { signature, .. }) = seal else {
                continue;
            };
            let wanted = message.slot;
            {
                let mut facts = board.facts.lock();
                let place = facts
                    .auths
                    .iter()
                    .position(|(known, key, _)| *known == wanted && *key == pubkey);
                let url = builder.url.clone();
                match place.and_then(|place| facts.auths.get_mut(place)) {
                    Some((_, _, signed)) => {
                        signed.retain(|(known, _)| *known != url);
                        signed.push((url, signature));
                    }
                    None => facts.auths.push((wanted, pubkey, vec![(url, signature)])),
                }
            }
            let auth = SignedBuilderRequestAuth { message, signature };
            entries.push(preferences_entry(&pubkey, &builder, auth));
        }
        if entries.is_empty() {
            return;
        }
        let count = entries.len();
        let body = bodies::builder_preferences(s, entries);
        // The node waits for the builders, each of which has two seconds.
        let end = now().saturating_add(board.clock.slot_length / 2);
        let sent = self
            .nodes
            .publish(bodies::BUILDER_PREFERENCES, JSON, s.fork.name(), &body, end);
        told(
            slot,
            &format!("builders didn't take all {count} preferences of our proposers"),
            sent,
        );
    }

    /// How long to wait for an answer that begins now. If there is none by then, the next slot
    /// asks again, and until then whatever comes after it still gets its turn.
    fn end(&self) -> u64 {
        now().saturating_add(self.board.clock.slot_length / 4)
    }

    fn period(&self, epoch: u64) -> u64 {
        epoch
            .checked_div(self.board.chain.spec.epochs_per_sync_committee_period)
            .unwrap_or(0)
    }

    fn indices(&self) -> Vec<u64> {
        let facts = self.board.facts.lock();
        let mut indices = Vec::with_capacity(facts.indices.len());
        for (_, index) in &facts.indices {
            indices.push(*index);
        }
        indices
    }

    /// Asks each node how it is. One that hasn't answered before has to be of our network.
    fn look_at_nodes(&mut self, slot: u64) {
        let board = self.board;
        for place in 0..board.nodes.len() {
            let Some(address) = board.nodes.get(place) else {
                continue;
            };
            let host = &address.host;
            let (before, is_ours) = {
                let facts = board.facts.lock();
                (
                    facts.health.get(place).copied(),
                    facts.is_ours.get(place).copied() == Some(true),
                )
            };
            if !is_ours {
                let genesis = self
                    .nodes
                    .get_from(place, bodies::GENESIS, read_genesis, SHORT_MS);
                let Ok(genesis) = genesis else {
                    board.is_gone(place);
                    continue;
                };
                if genesis.validators_root != board.chain.genesis_validators_root {
                    board.stop(format!("{host} is of another network"));
                    return;
                }
                if let Some(is_ours) = board.facts.lock().is_ours.get_mut(place) {
                    *is_ours = true;
                }
            }
            let answer = self
                .nodes
                .get_from(place, bodies::SYNCING, read_syncing, SHORT_MS);
            let (health, note) = match &answer {
                Ok(syncing) => {
                    // No block is of a later slot, whatever a node says.
                    self.newest = self.newest.max(syncing.head_slot.min(slot));
                    (health(syncing, self.newest), String::new())
                }
                Err(reason) => (Health::Gone, format!(": {reason}")),
            };
            if let Some(known) = board.facts.lock().health.get_mut(place) {
                *known = health;
            }
            if before != Some(health) {
                log(&format!("{host} is {health:?}{note}"));
                // It may have started again, and then it knows nothing of us.
                if before == Some(Health::Gone) {
                    self.has_news = true;
                }
            }
        }
    }

    /// Asks which of our validators the chain knows, if some are missing.
    fn find_indices(&mut self, slot: u64) {
        let board = self.board;
        let count = board.facts.lock().indices.len();
        // Until Izar, no node knows a validator by its post-quantum key, and then only by that.
        let is_izar = board.chain.spec_at(slot).fork >= Fork::Izar;
        let pubkeys = board.keys.pubkeys_of(is_izar);
        // An empty list would ask for all validators.
        if count == pubkeys.len() || pubkeys.is_empty() {
            return;
        }
        let body = bodies::who(&pubkeys);
        let end = self.end();
        let answer = self.nodes.post_json(
            bodies::VALIDATORS,
            &body,
            read_validators,
            "the list of validators",
            end,
        );
        let Some(known) = told(slot, "our validators can't be found", answer) else {
            return;
        };
        let mut indices = Vec::with_capacity(known.len());
        for one in &known {
            if board.keys.has(&one.pubkey) {
                indices.push((one.pubkey, one.index));
            }
        }
        if indices.len() != count || count == 0 {
            log(&format!(
                "the chain knows {} of our {} validators",
                indices.len(),
                pubkeys.len()
            ));
        }
        board.facts.lock().indices = indices;
    }

    /// Asks who makes the blocks of this epoch, and of the next as soon as that is fixed.
    fn find_blocks(&mut self, slot: u64, epoch: u64) {
        let mut epochs = vec![epoch];
        if self.board.chain.spec_at(slot).fork >= Fork::Fulu {
            epochs.push(epoch.saturating_add(1));
        }
        for epoch in epochs {
            let path = bodies::block_duties(epoch);
            let end = self.end();
            let answer = self
                .nodes
                .get_json(&path, read_block_duties, "the list of blocks", end);
            if let Some((_, duties)) = told(slot, "no duties to make blocks", answer) {
                self.board.facts.lock().duties.set_blocks(epoch, duties);
            }
        }
    }

    fn ask_votes(
        &mut self,
        epoch: u64,
        indices: &[u64],
    ) -> Result<(types::Root, Vec<VoteDuty>), String> {
        let body = bodies::indices(indices);
        let path = bodies::vote_duties(epoch);
        let end = self.end();
        let what = "the list of votes";
        self.nodes
            .post_json(&path, &body, read_vote_duties, what, end)
    }

    /// Asks in which slot and committee our validators vote. If that is known, then only one
    /// is asked for, to see whether the chain has changed since.
    fn find_votes(&mut self, slot: u64, epoch: u64, indices: &[u64]) -> Result<(), String> {
        let board = self.board;
        let count = indices.len();
        let is_open = self.is_open(epoch);
        if !is_open && !board.facts.lock().duties.needs_votes(epoch, count, None) {
            let first = indices.get(..1).unwrap_or(&[]);
            let (root, _) = self.ask_votes(epoch, first)?;
            if !board
                .facts
                .lock()
                .duties
                .needs_votes(epoch, count, Some(&root))
            {
                return Ok(());
            }
            log(&format!(
                "slot {slot}: the committees of epoch {epoch} have changed"
            ));
        }
        let (root, duties) = self.ask_votes(epoch, indices)?;
        let mut ours = Vec::with_capacity(duties.len());
        for duty in duties {
            if board.chain.epoch_of(duty.slot) != epoch {
                return Err("it has a slot of another epoch".to_string());
            }
            if board.keys.has(&duty.pubkey) {
                ours.push(duty);
            }
        }
        if board.chain.spec.fork_at(epoch) >= Fork::Izar {
            // Nobody aggregates any more.
            let mut votes = Vec::with_capacity(ours.len());
            for duty in ours {
                votes.push(Vote {
                    duty,
                    aggregates: None,
                });
            }
            let mut facts = board.facts.lock();
            facts.duties.set_votes(epoch, root, count, votes);
            self.has_news = true;
            return Ok(());
        }
        let mut selections = Vec::with_capacity(ours.len());
        for duty in &ours {
            selections.push(board.chain.selection(duty.slot));
        }
        let mut jobs = Vec::with_capacity(ours.len());
        for (duty, harmless) in ours.iter().zip(&selections) {
            jobs.push(Job::harmless(&duty.pubkey, harmless));
        }
        // The duties are known as soon as the local keys have signed. A remote signer can only
        // add the proofs of its own keys, which may aggregate then.
        let mut proofs = vec![None; ours.len()];
        // With `--distributed`, the proofs are partial, and only the combined ones decide.
        let set = |proofs: &[Option<Signature>]| {
            let mut facts = board.facts.lock();
            let mut votes = Vec::with_capacity(ours.len());
            for (duty, proof) in ours.iter().zip(proofs) {
                let aggregates = match proof {
                    Some(proof) => {
                        aggregates(&mut facts.selections, board.distributed, duty, proof)
                    }
                    None => None,
                };
                votes.push(Vote {
                    duty: *duty,
                    aggregates,
                });
            }
            facts.duties.set_votes(epoch, root, count, votes);
        };
        let end = self.end();
        let failed = sign_in_turns!(
            &board.keys,
            &board.chain,
            &jobs,
            end,
            |signed: crate::keys::Turn| {
                for (place, proof) in signed {
                    if let Some(known) = proofs.get_mut(place) {
                        *known = Some(proof.signature);
                    }
                }
                set(&proofs);
            }
        );
        set(&proofs);
        if let Some((_, reason)) = failed.first() {
            log(&format!(
                "slot {slot}: {} of our validators may not aggregate in epoch {epoch}: {reason}",
                failed.len()
            ));
        }
        self.has_news = true;
        Ok(())
    }

    /// Asks who says whether a payload has come, with the same first question as in
    /// `find_votes`. From Gloas on, a new chain can change that, too.
    fn find_payloads(&mut self, epoch: u64, indices: &[u64]) -> Result<(), String> {
        let board = self.board;
        let count = indices.len();
        let path = bodies::payload_duties(epoch);
        let what = "the list of payload committees";
        if !self.is_open(epoch) && !board.facts.lock().duties.needs_payloads(epoch, count, None) {
            let first = bodies::indices(indices.get(..1).unwrap_or(&[]));
            let end = self.end();
            let (root, _) = self
                .nodes
                .post_json(&path, &first, read_payload_duties, what, end)?;
            let facts = board.facts.lock();
            if !facts.duties.needs_payloads(epoch, count, Some(&root)) {
                return Ok(());
            }
        }
        let end = self.end();
        let body = bodies::indices(indices);
        let (root, duties) = self
            .nodes
            .post_json(&path, &body, read_payload_duties, what, end)?;
        let mut ours = Vec::with_capacity(duties.len());
        for duty in duties {
            if board.chain.epoch_of(duty.slot) != epoch {
                return Err("it has a slot of another epoch".to_string());
            }
            if board.keys.has(&duty.pubkey) {
                ours.push(duty);
            }
        }
        let mut facts = board.facts.lock();
        facts.duties.set_payloads(epoch, root, count, ours);
        Ok(())
    }

    /// Asks who is in the sync committees of this period and the next, once in an epoch.
    fn find_sync_duties(&mut self, slot: u64, is_new: bool, indices: &[u64]) {
        let board = self.board;
        let count = indices.len();
        let length = board.chain.spec.epochs_per_sync_committee_period;
        // What is signed in the last slot of an epoch belongs to the next one.
        let epoch = board.chain.epoch_of(slot.saturating_add(1));
        let this = self.period(epoch);
        let next = this.saturating_add(1);
        for (period, epoch) in [(this, epoch), (next, next.saturating_mul(length))] {
            if board.chain.spec.fork_at(epoch) >= Fork::Izar {
                continue;
            }
            if !is_new && !board.facts.lock().duties.needs_period(period, count) {
                continue;
            }
            // In the last slot of a period, nobody knows the one after the next yet.
            if period > self.period(board.chain.epoch_of(slot)).saturating_add(1) {
                continue;
            }
            let path = bodies::sync_duties(epoch);
            let body = bodies::indices(indices);
            let what = "the list of the sync committee";
            let end = self.end();
            let answer = self
                .nodes
                .post_json(&path, &body, read_sync_duties, what, end);
            if let Some(duties) = told(slot, "no duties of sync committees", answer) {
                let mut ours = Vec::with_capacity(duties.len());
                for duty in duties {
                    if board.keys.has(&duty.pubkey) {
                        ours.push(duty);
                    }
                }
                let mut facts = board.facts.lock();
                if facts.duties.needs_period(period, count) {
                    self.has_news = true;
                    log(&format!(
                        "{} of our validators are in the sync committee of period {period}",
                        ours.len()
                    ));
                }
                facts.duties.set_period(period, count, ours);
            }
        }
    }

    /// Tells all nodes in which committees we are, so that they are there in time to hear and
    /// to pass on their votes. Gives whether all know.
    fn subscribe(&mut self, slot: u64, epoch: u64) -> bool {
        let board = self.board;
        let mut is_done = true;
        let mut bodies_of = Vec::new();
        {
            let facts = board.facts.lock();
            let mut duties = facts.duties.subscriptions(epoch, slot);
            duties.extend(facts.duties.subscriptions(epoch.saturating_add(1), slot));
            if !duties.is_empty() {
                bodies_of.push((bodies::SUBSCRIPTIONS, bodies::subscriptions(&duties)));
            }
            let length = board.chain.spec.epochs_per_sync_committee_period;
            let next = board.chain.epoch_of(slot.saturating_add(1));
            let this = self.period(next);
            for period in [this, this.saturating_add(1)] {
                if board.chain.spec.fork_at(next) >= Fork::Izar {
                    break;
                }
                let start = period.saturating_mul(length);
                let until = start.saturating_add(length);
                let duties = facts.duties.sync_duties(period);
                if !duties.is_empty() && start <= epoch.saturating_add(EPOCHS_AHEAD) {
                    let body = bodies::sync_subscriptions(duties, until);
                    bodies_of.push((bodies::SYNC_SUBSCRIPTIONS, body));
                }
            }
        }
        for (path, body) in &bodies_of {
            let sent = self.nodes.tell_all(path, body, LONG_MS);
            is_done &= told(slot, "a node doesn't know our committees", sent).is_some();
        }
        is_done
    }

    /// Near the end of an epoch, asks whether anyone else signs with our keys, until it's
    /// clear that nobody does.
    fn look_out(&mut self, slot: u64, epoch: u64, indices: &[u64]) {
        let board = self.board;
        let is_waiting = matches!(board.facts.lock().lookout.verdict(), Verdict::Wait(_));
        let length = board.clock.slots_per_epoch;
        let part = slot.saturating_sub(board.clock.first_slot(epoch));
        let is_late = part.saturating_mul(4) >= length.saturating_mul(LATE_QUARTER);
        if !is_waiting || !is_late || self.looked == Some(epoch) {
            return;
        }
        let body = bodies::indices(indices);
        let mut is_complete = true;
        for asked in [epoch, epoch.saturating_sub(1)] {
            let path = bodies::liveness(asked);
            let what = "who was live";
            let end = self.end();
            let answer = self.nodes.post_json(&path, &body, read_liveness, what, end);
            let Some(seen) = told(slot, "can't look out for others", answer) else {
                // Silence about this epoch says nothing, so the one before can't end the
                // wait either.
                is_complete = false;
                break;
            };
            let verdict = {
                let mut facts = board.facts.lock();
                facts.lookout.take(epoch, asked, &seen);
                facts.lookout.verdict()
            };
            match verdict {
                Verdict::Seen(index) => {
                    board.stop(format!(
                        "someone else signs for validator {index}. Never run two programs with \
                         the same keys"
                    ));
                    return;
                }
                Verdict::Free => log("nobody else signs with our keys, so now we do"),
                Verdict::Wait(until) if asked == epoch => log(&format!(
                    "looking out for others with our keys until near the end of epoch {until}"
                )),
                Verdict::Wait(_) => {}
            }
        }
        if is_complete {
            self.looked = Some(epoch);
        }
    }
}
