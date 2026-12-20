// What a light client knows, and how it gets to know more.

use crate::places::{
    CURRENT_COMMITTEE, NEXT_COMMITTEE, epoch_of, finalized_index, fork_of, header_to,
    index_of_field, is_proved, is_valid_header, update_to,
};
use transition::constants::DOMAIN_SYNC_COMMITTEE;
use transition::math::divide;
use transition::{Invalid, Outcome, Shared, ensure, signing};
use types::light::{LightClientBootstrap, LightClientHeader, LightClientUpdate};
use types::{Fork, Root, Spec, Ssz, SyncCommittee};

pub struct Client {
    /// Has the fork whose rules all data in here follows.
    s: Spec,
    genesis_validators_root: Root,
    pub finalized_header: LightClientHeader,
    /// The newest header that enough of the committee has signed.
    pub optimistic_header: LightClientHeader,
    /// Those who sign in the period of the final header, and in the next one.
    current_committee: SyncCommittee,
    next_committee: Option<SyncCommittee>,
    /// What to go on with if nothing gets final for long.
    best_update: Option<LightClientUpdate>,
    previous_most_signers: usize,
    current_most_signers: usize,
    shared: Shared,
}

/// The number of a committee.
pub(crate) fn period_of(s: &Spec, slot: u64) -> u64 {
    divide(epoch_of(s, slot), s.epochs_per_sync_committee_period)
}

fn is_zero(branch: &[Root]) -> bool {
    for root in branch {
        if *root != [0; 32] {
            return false;
        }
    }
    true
}

fn has_committee(update: &LightClientUpdate) -> bool {
    !is_zero(&update.next_sync_committee_branch)
}

fn has_finality(update: &LightClientUpdate) -> bool {
    !is_zero(&update.finality_branch)
}

fn signers(update: &LightClientUpdate) -> usize {
    update.sync_aggregate.sync_committee_bits.count()
}

fn is_most(signers: usize, all: usize) -> bool {
    signers.saturating_mul(3) >= all.saturating_mul(2)
}

/// Whether one update tells more than another.
pub fn is_better(s: &Spec, new: &LightClientUpdate, old: &LightClientUpdate) -> bool {
    let all = new.sync_aggregate.sync_committee_bits.len();
    let (new_signers, old_signers) = (signers(new), signers(old));
    let is_new_signed = is_most(new_signers, all);
    if is_new_signed != is_most(old_signers, all) {
        return is_new_signed;
    }
    if !is_new_signed && new_signers != old_signers {
        return new_signers > old_signers;
    }
    // The next committee helps if the current one has signed for it.
    let period = |slot: u64| period_of(s, slot);
    let helps = |update: &LightClientUpdate| {
        has_committee(update)
            && period(update.attested_header.beacon.slot) == period(update.signature_slot)
    };
    if helps(new) != helps(old) {
        return helps(new);
    }
    if has_finality(new) != has_finality(old) {
        return has_finality(new);
    }
    let is_committee_final = |update: &LightClientUpdate| {
        period(update.finalized_header.beacon.slot) == period(update.attested_header.beacon.slot)
    };
    if has_finality(new) && is_committee_final(new) != is_committee_final(old) {
        return is_committee_final(new);
    }
    if new_signers != old_signers {
        return new_signers > old_signers;
    }
    let (new_slot, old_slot) = (
        new.attested_header.beacon.slot,
        old.attested_header.beacon.slot,
    );
    if new_slot != old_slot {
        return new_slot < old_slot;
    }
    new.signature_slot < old.signature_slot
}

impl Client {
    /// Starts from a block that is known to be in the chain. `s` has the fork
    /// whose rules the bootstrap follows.
    pub fn new(
        s: &Spec,
        genesis_validators_root: Root,
        trusted: &Root,
        bootstrap: LightClientBootstrap,
    ) -> Outcome<Client> {
        let header = &bootstrap.header;
        ensure(
            is_valid_header(s, header),
            "a header has another payload than its block",
        )?;
        ensure(
            header.beacon.root(s) == *trusted,
            "a bootstrap is for another block",
        )?;
        ensure(
            is_proved(
                &bootstrap.current_sync_committee.root(s),
                &bootstrap.current_sync_committee_branch,
                index_of_field(s, header.beacon.slot, CURRENT_COMMITTEE),
                &header.beacon.state_root,
            ),
            "a bootstrap has the wrong committee",
        )?;
        Ok(Client {
            s: s.clone(),
            genesis_validators_root,
            optimistic_header: header.clone(),
            finalized_header: bootstrap.header,
            current_committee: bootstrap.current_sync_committee,
            next_committee: None,
            best_update: None,
            previous_most_signers: 0,
            current_most_signers: 0,
            shared: Shared::new(),
        })
    }

    /// The rules that this client's data follows.
    pub fn spec(&self) -> &Spec {
        &self.s
    }

    /// Goes over to the rules of a later fork. Has to happen before updates
    /// that follow them can be taken.
    pub fn upgrade(&mut self, fork: Fork) {
        let to = self.s.at(fork);
        self.finalized_header = header_to(&self.s, &to, &self.finalized_header);
        self.optimistic_header = header_to(&self.s, &to, &self.optimistic_header);
        if let Some(best) = &self.best_update {
            self.best_update = Some(update_to(&self.s, &to, best));
        }
        self.s = to;
    }

    fn period(&self) -> u64 {
        period_of(&self.s, self.finalized_header.beacon.slot)
    }

    fn check(&mut self, update: &LightClientUpdate, current_slot: u64) -> Outcome {
        let s = &self.s;
        ensure(signers(update) > 0, "nobody signed an update")?;
        ensure(
            is_valid_header(s, &update.attested_header),
            "a header has another payload than its block",
        )?;
        let attested = &update.attested_header.beacon;
        let finalized = &update.finalized_header.beacon;
        ensure(
            current_slot >= update.signature_slot
                && update.signature_slot > attested.slot
                && attested.slot >= finalized.slot,
            "an update's slots are in the wrong order",
        )?;
        let period = self.period();
        let signed_in = period_of(s, update.signature_slot);
        ensure(
            signed_in == period
                || period.checked_add(1) == Some(signed_in) && self.next_committee.is_some(),
            "an update is signed by an unknown committee",
        )?;
        let attested_in = period_of(s, attested.slot);
        ensure(
            attested.slot > self.finalized_header.beacon.slot
                || self.next_committee.is_none() && has_committee(update) && attested_in == period,
            "an update tells nothing new",
        )?;

        // What the signed block's state says is final.
        let nothing = LightClientHeader::zero(s);
        if has_finality(update) {
            let mut root = [0; 32];
            if update.finalized_header != nothing {
                ensure(
                    is_valid_header(s, &update.finalized_header),
                    "a header has another payload than its block",
                )?;
                root = finalized.root(s);
            }
            ensure(
                is_proved(
                    &root,
                    &update.finality_branch,
                    finalized_index(s, attested.slot),
                    &attested.state_root,
                ),
                "an update's last block isn't final",
            )?;
        } else {
            ensure(
                update.finalized_header == nothing,
                "an update has no proof of what is final",
            )?;
        }

        // The committee that comes next.
        if has_committee(update) {
            if attested_in == period
                && let Some(known) = &self.next_committee
            {
                ensure(
                    update.next_sync_committee == *known,
                    "an update has another next committee",
                )?;
            }
            ensure(
                is_proved(
                    &update.next_sync_committee.root(s),
                    &update.next_sync_committee_branch,
                    index_of_field(s, attested.slot, NEXT_COMMITTEE),
                    &attested.state_root,
                ),
                "an update has the wrong next committee",
            )?;
        } else {
            ensure(
                update.next_sync_committee == SyncCommittee::zero(s),
                "an update has no proof of the next committee",
            )?;
        }
        self.check_signature(update, signed_in == period)
    }

    fn check_signature(&mut self, update: &LightClientUpdate, is_current: bool) -> Outcome {
        if !self.s.checks_signatures {
            return Ok(());
        }
        let committee = match &self.next_committee {
            Some(next) if !is_current => next,
            _ => &self.current_committee,
        };
        let bits = &update.sync_aggregate.sync_committee_bits;
        let mut signed_by = Vec::new();
        let pubkeys = &committee.pubkeys[..];
        let mut i = 0;
        while i < pubkeys.len() {
            if bits.get(i) {
                signed_by.push(pubkeys[i]);
            }
            i += 1;
        }
        // A committee signs the block of the slot before.
        let fork = fork_of(&self.s, update.signature_slot.saturating_sub(1));
        let domain = signing::domain(
            &self.s,
            DOMAIN_SYNC_COMMITTEE,
            self.s.version_of(fork),
            self.genesis_validators_root,
        );
        let message = signing::signing_root(&self.s, &update.attested_header.beacon, &domain);
        let signature = &update.sync_aggregate.sync_committee_signature;
        let set = self.shared.signature_set(&signed_by, &message, signature)?;
        ensure(bls::verify_batch(&[set]), "an update has a wrong signature")
    }

    /// Takes over the final header of an update that has been checked.
    fn take(&mut self, update: &LightClientUpdate) -> Outcome {
        let period = self.period();
        let final_in = period_of(&self.s, update.finalized_header.beacon.slot);
        let next = if update.next_sync_committee == SyncCommittee::zero(&self.s) {
            None
        } else {
            Some(update.next_sync_committee.clone())
        };
        match self.next_committee.take() {
            None => {
                ensure(final_in == period, "an update skips a committee")?;
                self.next_committee = next;
            }
            Some(known) if period.checked_add(1) == Some(final_in) => {
                self.current_committee = known;
                self.next_committee = next;
                self.previous_most_signers = self.current_most_signers;
                self.current_most_signers = 0;
            }
            known => self.next_committee = known,
        }
        if update.finalized_header.beacon.slot > self.finalized_header.beacon.slot {
            self.finalized_header = update.finalized_header.clone();
            if self.finalized_header.beacon.slot > self.optimistic_header.beacon.slot {
                self.optimistic_header = self.finalized_header.clone();
            }
        }
        Ok(())
    }

    /// Learns from an update, if it is valid. It has to follow the same rules
    /// as this client's data.
    pub fn on_update(&mut self, update: &LightClientUpdate, current_slot: u64) -> Outcome {
        self.check(update, current_slot)?;
        let is_best = match &self.best_update {
            Some(best) => is_better(&self.s, update, best),
            None => true,
        };
        if is_best {
            self.best_update = Some(update.clone());
        }
        let count = signers(update);
        self.current_most_signers = self.current_most_signers.max(count);
        let threshold = self.previous_most_signers.max(self.current_most_signers) / 2;
        let attested = &update.attested_header.beacon;
        if count > threshold && attested.slot > self.optimistic_header.beacon.slot {
            self.optimistic_header = update.attested_header.clone();
        }
        let finalized = &update.finalized_header.beacon;
        let shows_next_committee = self.next_committee.is_none()
            && has_committee(update)
            && has_finality(update)
            && period_of(&self.s, finalized.slot) == period_of(&self.s, attested.slot);
        if is_most(count, update.sync_aggregate.sync_committee_bits.len())
            && (finalized.slot > self.finalized_header.beacon.slot || shows_next_committee)
        {
            self.take(update)?;
            self.best_update = None;
        }
        Ok(())
    }

    /// Goes on with the best update if nothing got final for a whole period.
    pub fn on_timeout(&mut self, current_slot: u64) -> Outcome {
        let patience = self
            .s
            .slots_per_epoch
            .saturating_mul(self.s.epochs_per_sync_committee_period);
        let slot = self.finalized_header.beacon.slot;
        if current_slot <= slot.saturating_add(patience) {
            return Ok(());
        }
        let Some(mut best) = self.best_update.take() else {
            return Ok(());
        };
        if best.finalized_header.beacon.slot <= slot {
            best.finalized_header = best.attested_header.clone();
        }
        let outcome = self.take(&best);
        if outcome.is_err() {
            self.best_update = Some(best);
            return Err(Invalid("the best update skips a committee"));
        }
        Ok(())
    }
}
