// A state on its way to the next one.

use crate::constants::INFINITY_SIGNATURE;
use crate::draws::Duties;
use crate::edit::Edit;
use crate::math::{Invalid, Outcome, add, divide, ensure, remainder, square_root};
use crate::post_quantum::PqCheck;
use crate::shared::Shared;
use crate::signing;
use crate::totals::Targets;
use crate::votes::VoteCheck;
use bls::{KeySum, SignatureSet};
use hashes::{Hasher, sha256};
use table::Table;
use types::{
    BeaconState, Fork, NewPayloadRequest, PqPubkey, PqSignature, Pubkey, Root, Signature, Spec,
    Ssz, Validator, Validators,
};

pub const WRONG_SIGNATURE: &str = "a signature is wrong";

/// The balance and number of the active validators. From Izar on, only those count here who
/// attest in the epoch, except for the root.
#[derive(Clone, Copy, PartialEq)]
pub(crate) struct Active {
    pub balance: u64,
    /// The square root of all active balance, by which rewards get smaller.
    pub root: u64,
    pub count: u64,
}

/// What `Step::apply_unchecked` leaves to be checked of a block.
pub struct Unchecked {
    /// The signatures, but for those of the attestations. `take_sets` gives all.
    signatures: Vec<SignatureSet>,
    /// Those of the attestations, whose signers' keys aren't added up yet.
    votes: Vec<VoteCheck>,
    /// The signatures from Izar on.
    pub pq_checks: Vec<PqCheck>,
    /// The root that the state has to have.
    pub state_root: Root,
    /// The attesters of each of the block's attestations, in order, for the fork choice.
    pub voters: Vec<Vec<u64>>,
}

impl Unchecked {
    pub fn new(
        signatures: Vec<SignatureSet>,
        votes: Vec<VoteCheck>,
        pq_checks: Vec<PqCheck>,
        state_root: Root,
    ) -> Unchecked {
        Unchecked {
            signatures,
            votes,
            pq_checks,
            state_root,
            voters: Vec::new(),
        }
    }

    /// How many signatures there are before Izar.
    pub fn signature_count(&self) -> usize {
        self.signatures.len().saturating_add(self.votes.len())
    }

    /// The validators whose keys have to be added up for the votes, group by group.
    pub fn groups(&self) -> Vec<&[u64]> {
        let mut groups = Vec::new();
        for vote in &self.votes {
            groups.extend_from_slice(&vote.groups());
        }
        groups
    }

    /// Takes all signatures from before Izar, each of which has to be right. `sums` are those of
    /// all `groups` as `Shared::sums_of` gives them. There is no other way to the signatures, so
    /// nobody can forget the votes.
    pub fn take_sets(
        &mut self,
        s: &Spec,
        shared: &mut Shared,
        validators: &Validators,
        sums: &[Option<KeySum>],
    ) -> Outcome<Vec<SignatureSet>> {
        let mut sets = std::mem::take(&mut self.signatures);
        let mut start = 0usize;
        for vote in std::mem::take(&mut self.votes) {
            let end = start.saturating_add(vote.groups.counts.len());
            let own = sums.get(start..end).unwrap_or(&[]);
            sets.push(vote.finish(s, shared, validators, own)?);
            start = end;
        }
        Ok(sets)
    }

    /// Checks all signatures on this thread. `validators` are those of the state.
    pub fn check_signatures(
        &mut self,
        s: &Spec,
        shared: &mut Shared,
        validators: &Validators,
    ) -> Outcome {
        let sums = shared.sums_of(validators, &self.groups());
        let sets = self.take_sets(s, shared, validators, &sums)?;
        ensure(sets.is_empty() || bls::verify_batch(&sets), WRONG_SIGNATURE)?;
        for check in &self.pq_checks {
            ensure(check.is_right(), WRONG_SIGNATURE)?;
        }
        Ok(())
    }

    /// `s` has the rules of the state's fork.
    pub fn check_root(&self, s: &Spec, state: &mut BeaconState) -> Outcome {
        state.refresh(s);
        ensure(
            state.root(s) == self.state_root,
            "a block has the wrong state root",
        )
    }
}

/// Changes a state. If a method gives an error, the state is worthless.
///
/// Signatures are only collected, since it's much faster to check many at once.
/// `settle` checks them.
pub struct Step<'a> {
    pub s: Spec,
    pub state: &'a mut BeaconState,
    pub shared: &'a mut Shared,
    /// Both hold until the epoch ends.
    pub(crate) active: Option<Active>,
    pub(crate) targets: Option<Targets>,
    pub(crate) proposer: Option<u64>,
    /// Public keys that no validator had, with how many validators there were. Later ones may
    /// have them.
    pub(crate) absent: Table<Pubkey, usize>,
    /// The same from Izar on.
    pq_absent: Table<PqPubkey, usize>,
    /// The last epoch in which validators leave, and how many do, before
    /// Electra.
    pub(crate) exit_queue: Option<(u64, u64)>,
    /// The root of an epoch's last block, while the epoch ends. It decides the duties of the
    /// one after the next.
    pub(crate) last_block: Option<Root>,
    /// What it draws then, if someone did that already.
    pub(crate) duties: Option<Duties>,
    signatures: Vec<SignatureSet>,
    /// The same from Izar on.
    pq_checks: Vec<PqCheck>,
    /// Whether the signatures of attestations go into `votes`, for someone else to add up the
    /// signers' keys.
    pub(crate) leaves_votes: bool,
    pub(crate) votes: Vec<VoteCheck>,
    /// The attesters of each attestation so far.
    pub(crate) voters: Vec<Vec<u64>>,
    /// The payload that the execution layer still has to check, before Gloas.
    pub payload_request: Option<NewPayloadRequest>,
}

impl<'a> Step<'a> {
    /// `s` has the rules of the state's fork.
    pub fn new(s: &Spec, state: &'a mut BeaconState, shared: &'a mut Shared) -> Step<'a> {
        Step {
            s: s.clone(),
            state,
            shared,
            active: None,
            targets: None,
            proposer: None,
            absent: Table::new(),
            pq_absent: Table::new(),
            exit_queue: None,
            last_block: None,
            duties: None,
            signatures: Vec::new(),
            pq_checks: Vec::new(),
            leaves_votes: false,
            votes: Vec::new(),
            voters: Vec::new(),
            payload_request: None,
        }
    }

    /// Forgets what was true in the last slot.
    pub(crate) fn forget_slot(&mut self) {
        self.proposer = None;
        self.exit_queue = None;
    }

    /// Forgets what was true in the last epoch, too.
    pub(crate) fn forget(&mut self) {
        self.forget_slot();
        self.active = None;
        self.targets = None;
        self.last_block = None;
        self.duties = None;
    }

    /// Checks all signatures since the last time.
    pub fn settle(&mut self) -> Outcome {
        let is_valid = self.signatures.is_empty() || bls::verify_batch(&self.signatures);
        self.signatures.clear();
        ensure(is_valid, WRONG_SIGNATURE)?;
        for check in self.take_pq_checks() {
            ensure(check.is_right(), WRONG_SIGNATURE)?;
        }
        Ok(())
    }

    /// Gives all signatures since the last time instead, for a caller that checks them together
    /// with others.
    pub fn take_signatures(&mut self) -> Vec<SignatureSet> {
        std::mem::take(&mut self.signatures)
    }

    /// The same for those from Izar on.
    pub fn take_pq_checks(&mut self) -> Vec<PqCheck> {
        std::mem::take(&mut self.pq_checks)
    }

    /// Notes that a message has to be signed with a key, from Izar on.
    pub fn expect_pq_signature(&mut self, key: &PqPubkey, message: &Root, signature: &PqSignature) {
        if self.s.checks_signatures {
            self.pq_checks.push(PqCheck::new(key, message, signature));
        }
    }

    /// Notes that a validator has to have signed a message. Which of the signatures counts
    /// depends on the fork.
    pub fn expect_signed_by(
        &mut self,
        index: u64,
        message: &Root,
        signature: &Signature,
        pq_signature: &PqSignature,
    ) -> Outcome {
        let validator = self.validator(index)?;
        if self.s.has(Fork::Izar) {
            let key = validator.pq_pubkey();
            self.expect_pq_signature(&key, message, pq_signature);
            return Ok(());
        }
        let pubkey = validator.pubkey;
        self.expect_signature(&[pubkey], message, signature)
    }

    /// Notes that a message has to be signed by all of these validators.
    pub fn expect_signature(
        &mut self,
        pubkeys: &[Pubkey],
        message: &Root,
        signature: &Signature,
    ) -> Outcome {
        if self.s.checks_signatures {
            let set = self.shared.signature_set(pubkeys, message, signature)?;
            self.signatures.push(set);
        }
        Ok(())
    }

    /// Notes a signature whose keys are added up already.
    pub(crate) fn expect_set(&mut self, set: SignatureSet) {
        self.signatures.push(set);
    }

    /// The same, but nobody has to sign if the signature says so.
    pub fn expect_signature_of_any(
        &mut self,
        pubkeys: &[Pubkey],
        message: &Root,
        signature: &Signature,
    ) -> Outcome {
        if pubkeys.is_empty() {
            return ensure(
                !self.s.checks_signatures || *signature == INFINITY_SIGNATURE,
                "a signature without signers isn't empty",
            );
        }
        self.expect_signature(pubkeys, message, signature)
    }

    pub fn epoch_of(&self, slot: u64) -> u64 {
        divide(slot, self.s.slots_per_epoch)
    }

    /// The first slot of an epoch.
    pub fn start_of(&self, epoch: u64) -> Outcome<u64> {
        crate::math::multiply(epoch, self.s.slots_per_epoch)
    }

    pub fn current_epoch(&self) -> u64 {
        self.epoch_of(self.state.slot)
    }

    pub fn previous_epoch(&self) -> u64 {
        self.current_epoch().saturating_sub(1)
    }

    /// When what happens in an epoch takes effect.
    pub(crate) fn effective_epoch(&self, epoch: u64) -> Outcome<u64> {
        add(epoch, self.s.max_seed_lookahead.saturating_add(1))
    }

    /// The root of the block at a recent slot, or of the one before.
    pub fn block_root_at(&self, slot: u64) -> Outcome<Root> {
        let length = self.s.slots_per_historical_root;
        ensure(
            slot < self.state.slot && self.state.slot <= add(slot, length)?,
            "a slot's block root isn't known",
        )?;
        Ok(*self
            .state
            .block_roots
            .at(remainder(slot, length) as usize)?)
    }

    /// The root of the block at the start of an epoch.
    pub fn block_root(&self, epoch: u64) -> Outcome<Root> {
        self.block_root_at(self.start_of(epoch)?)
    }

    pub fn randao_mix(&self, epoch: u64) -> Outcome<Root> {
        let place = remainder(epoch, self.s.epochs_per_historical_vector);
        Ok(*self.state.randao_mixes.at(place as usize)?)
    }

    /// What decides about the duties of an epoch.
    pub fn seed(&self, epoch: u64, purpose: [u8; 4]) -> Outcome<Root> {
        // The mix of an earlier epoch, which is found in the same place as one later on.
        let earlier = self.s.min_seed_lookahead.saturating_add(1);
        let distance = self.s.epochs_per_historical_vector.saturating_sub(earlier);
        let mix = self.randao_mix(add(epoch, distance)?)?;
        let mut hasher = Hasher::new();
        hasher.update(&purpose);
        hasher.update(&epoch.to_le_bytes());
        hasher.update(&mix);
        Ok(hasher.finish())
    }

    /// The seed of a slot, from that of its epoch.
    pub(crate) fn slot_seed(&self, seed: &Root, slot: u64) -> Root {
        let mut message = [0; 40];
        message[..32].copy_from_slice(seed);
        message[32..].copy_from_slice(&slot.to_le_bytes());
        sha256(&message)
    }

    pub fn domain(&self, purpose: [u8; 4], epoch: u64) -> Root {
        let version = if epoch < self.state.fork.epoch {
            self.state.fork.previous_version
        } else {
            self.state.fork.current_version
        };
        self.domain_of(purpose, version)
    }

    pub(crate) fn domain_of(&self, purpose: [u8; 4], version: [u8; 4]) -> Root {
        signing::domain(
            &self.s,
            purpose,
            version,
            self.state.genesis_validators_root,
        )
    }

    /// The message that is signed for an object in some epoch.
    pub fn message<T: Ssz>(&self, object: &T, purpose: [u8; 4], epoch: u64) -> Root {
        signing::signing_root(&self.s, object, &self.domain(purpose, epoch))
    }

    /// The place of a validator in the registry.
    pub(crate) fn place(&self, index: u64) -> Outcome<usize> {
        ensure(
            index < self.state.validators.len() as u64,
            "there is no such validator",
        )?;
        Ok(index as usize)
    }

    pub fn validator(&self, index: u64) -> Outcome<&Validator> {
        let place = self.place(index)?;
        self.state.validators.at(place)
    }

    pub fn pubkeys(&self, indices: &[u64]) -> Outcome<Vec<Pubkey>> {
        let mut pubkeys = Vec::with_capacity(indices.len());
        for index in indices {
            pubkeys.push(self.validator(*index)?.pubkey);
        }
        Ok(pubkeys)
    }

    /// The place of the validator with a public key.
    pub fn find(&mut self, pubkey: &Pubkey) -> Option<usize> {
        let first = self.absent.get(pubkey).copied().unwrap_or(0);
        let validators = &self.state.validators;
        let place = self.shared.place(validators, pubkey, first);
        if place.is_none() {
            self.absent.insert(*pubkey, validators.len());
        }
        place
    }

    /// Looks for the validators with some public keys at once. After it, `find` needn't go
    /// through all validators for each of them.
    pub fn look_for(&mut self, pubkeys: &[Pubkey]) {
        let mut new = Vec::new();
        for pubkey in pubkeys {
            if !self.absent.contains(pubkey) {
                new.push(*pubkey);
            }
        }
        let validators = &self.state.validators;
        for pubkey in self.shared.look_for(validators, &new) {
            self.absent.insert(pubkey, validators.len());
        }
    }

    /// The same from Izar on.
    pub fn find_pq(&mut self, key: &PqPubkey) -> Option<usize> {
        let first = self.pq_absent.get(key).copied().unwrap_or(0);
        let validators = &self.state.validators;
        let place = self.shared.pq_place(validators, key, first);
        if place.is_none() {
            self.pq_absent.insert(*key, validators.len());
        }
        place
    }

    pub(crate) fn increase_balance(&mut self, place: usize, amount: u64) -> Outcome {
        let balance = add(*self.state.balances.at(place)?, amount)?;
        self.state.balances.set(place, balance)
    }

    /// A balance can't get negative.
    pub(crate) fn decrease_balance(&mut self, place: usize, amount: u64) -> Outcome {
        let balance = self.state.balances.at(place)?.saturating_sub(amount);
        self.state.balances.set(place, balance)
    }

    /// The active validators of the current epoch. Their balance counts as one
    /// increment at least.
    pub(crate) fn active(&mut self) -> Active {
        if let Some(active) = self.active {
            return active;
        }
        let epoch = self.current_epoch();
        let mut balance: u64 = 0;
        let mut count: u64 = 0;
        for page in self.state.validators.pages() {
            for validator in page.iter() {
                if crate::validators::is_active(validator, epoch) {
                    balance = balance.saturating_add(validator.effective_balance);
                    count = count.saturating_add(1);
                }
            }
        }
        let balance = self.at_least_one_increment(balance);
        let mut active = Active {
            balance,
            root: square_root(balance),
            count,
        };
        if self.s.has(Fork::Izar) {
            // A state without the epoch's set is refused where its members matter.
            let members = self.attesters_in(epoch).unwrap_or_default();
            active.balance = match self.balance_of_indices(&members) {
                Ok(balance) => balance,
                Err(_) => self.at_least_one_increment(0),
            };
            active.count = members.len() as u64;
        }
        self.active = Some(active);
        active
    }

    pub fn total_active_balance(&mut self) -> u64 {
        self.active().balance
    }

    /// The balance of validators, which counts as one increment at least.
    pub(crate) fn at_least_one_increment(&self, balance: u64) -> u64 {
        balance.max(self.s.effective_balance_increment)
    }

    /// Which validators are active in an epoch.
    pub fn active_indices(&self, epoch: u64) -> Vec<u64> {
        let mut indices = Vec::new();
        let mut i = 0u64;
        for page in self.state.validators.pages() {
            for validator in page.iter() {
                if crate::validators::is_active(validator, epoch) {
                    indices.push(i);
                }
                i = i.saturating_add(1);
            }
        }
        indices
    }

    /// The proposer of the state's slot.
    pub fn proposer(&mut self) -> Outcome<u64> {
        if let Some(proposer) = self.proposer {
            return Ok(proposer);
        }
        let proposer = self.find_proposer()?;
        self.place(proposer)?;
        self.proposer = Some(proposer);
        Ok(proposer)
    }

    pub(crate) fn no_builder() -> Invalid {
        Invalid("there is no such builder")
    }
}
