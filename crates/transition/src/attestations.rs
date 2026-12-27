// Attestations: votes of committees for blocks and checkpoints.

use crate::committees::Committees;
use crate::constants::{
    DOMAIN_BEACON_ATTESTER, DOMAIN_PTC_ATTESTER, PROPOSER_WEIGHT, TIMELY_HEAD, TIMELY_SOURCE,
    TIMELY_TARGET, WEIGHT_DENOMINATOR,
};
use crate::edit::Edit;
use crate::math::{Invalid, Outcome, add, divide, ensure, multiply, remainder, scale, square_root};
use crate::orbit::has;
use crate::step::Step;
use crate::votes::{Groups, Part, VoteCheck};
use types::network::PayloadAttestationMessage;
use types::{
    Attestation, AttestationData, Bits, Fork, IndexedAttestation, PayloadAttestation,
    PayloadAttestationData, PendingAttestation, PqSignature, Ptc, Seq, Signature, Spec, shape,
};

/// Puts the numbers of validators in order, one bit for each. That is much faster than sorting
/// the ten thousands of an attestation.
pub(crate) struct Ordered {
    words: Vec<u64>,
    count: usize,
}

impl Ordered {
    /// All numbers have to be less than `limit`.
    pub fn new(limit: usize) -> Ordered {
        Ordered {
            words: vec![0; (limit / 64).saturating_add(1)],
            count: 0,
        }
    }

    /// Adds a number that isn't there yet.
    pub fn add(&mut self, number: u64) -> Outcome {
        match self.words.get_mut((number / 64) as usize) {
            Some(word) => *word |= 1 << (number % 64),
            None => return Err(Invalid::SHORT),
        }
        self.count = self.count.saturating_add(1);
        Ok(())
    }

    pub fn list(&self) -> Vec<u64> {
        let mut list = Vec::with_capacity(self.count);
        let mut first = 0u64;
        for word in &self.words {
            let mut rest = *word;
            for _ in 0..rest.count_ones() {
                list.push(first.saturating_add(rest.trailing_zeros() as u64));
                // Takes the lowest bit off.
                rest &= rest.wrapping_sub(1);
            }
            first = first.saturating_add(64);
        }
        list
    }
}

/// An attestation with its attesters' names.
pub fn with_attesters(attestation: &Attestation, attesters: Vec<u64>) -> IndexedAttestation {
    IndexedAttestation {
        attesting_indices: Seq::new(attesters),
        data: attestation.data,
        signature: attestation.signature,
        pq_signatures: attestation.pq_signatures.clone(),
    }
}

/// Plans how to add up the keys of one committee's signers, and gives the offset of the next
/// committee's bits.
fn plan_committee(
    committees: &Committees,
    s: &Spec,
    (slot, index): (u64, u64),
    bits: &Bits<shape::AggregationBits>,
    offset: usize,
    groups: &mut Groups,
    parts: &mut Vec<Part>,
) -> usize {
    let members = committees.get(s, slot, index);
    let mut signed = 0usize;
    let mut i = 0usize;
    while i < members.len() {
        if bits.get(offset.saturating_add(i)) {
            signed = signed.saturating_add(1);
        }
        i += 1;
    }
    let mut part = Part {
        index,
        whole: None,
        signed: None,
        others: None,
    };
    if signed.saturating_mul(2) > members.len() {
        let first = groups.members.len();
        groups.push(members, bits, offset, false);
        part.others = Some(groups.close(first));
        part.whole = committees.key_sum(s, slot, index);
    }
    if part.whole.is_none() {
        let first = groups.members.len();
        groups.push(members, bits, offset, true);
        part.signed = Some(groups.close(first));
    }
    parts.push(part);
    offset.saturating_add(members.len())
}

impl<'a> Step<'a> {
    /// A committee of a slot in the current epoch or the one before.
    pub fn committee(&mut self, slot: u64, index: u64) -> Outcome<Vec<u64>> {
        let s = self.s.clone();
        let committees = self.committees(divide(slot, s.slots_per_epoch))?;
        ensure(index < committees.per_slot, "there is no such committee")?;
        Ok(committees.members(&s, slot, index))
    }

    /// Everyone who attests in a slot.
    pub fn slot_committee(&mut self, slot: u64) -> Outcome<Vec<u64>> {
        let s = self.s.clone();
        let epoch = divide(slot, s.slots_per_epoch);
        // The duties of other chains and epochs are found, but not kept.
        let found;
        let committees = if self.knows_committees(epoch) {
            self.committees(epoch)?
        } else {
            found = self.shuffle_committees(epoch, [0; 32])?;
            &found
        };
        let mut members = Vec::new();
        let mut index = 0;
        while index < committees.per_slot {
            committees.add_members(&s, slot, index, &mut members);
            index += 1;
        }
        Ok(members)
    }

    /// The validators who signed an attestation, in order. Checks that it has
    /// one bit for every member of its committees.
    pub fn attesters(&mut self, attestation: &Attestation) -> Outcome<Vec<u64>> {
        let data = &attestation.data;
        let bits = &attestation.aggregation_bits;
        let mut attesters = Ordered::new(self.state.validators.len());
        let mut offset = 0usize;
        let s = self.s.clone();
        let committees = self.committees(divide(data.slot, s.slots_per_epoch))?;
        if s.has(Fork::Electra) {
            // EIP-7549 puts the votes of several committees together.
            let limit = if s.has(Fork::Gloas) { 2 } else { 1 };
            ensure(data.index < limit, "an attestation's index is too large")?;
            let count = attestation.committee_bits.len();
            let mut index = 0;
            while index < count {
                if attestation.committee_bits.get(index) {
                    let index = index as u64;
                    ensure(index < committees.per_slot, "there is no such committee")?;
                    let before = attesters.count;
                    for member in committees.get(&s, data.slot, index) {
                        if bits.get(offset) {
                            attesters.add(*member as u64)?;
                        }
                        offset = offset.saturating_add(1);
                    }
                    ensure(attesters.count > before, "nobody in a committee attested")?;
                }
                index += 1;
            }
        } else {
            ensure(
                data.index < committees.per_slot,
                "there is no such committee",
            )?;
            for member in committees.get(&s, data.slot, data.index) {
                if bits.get(offset) {
                    attesters.add(*member as u64)?;
                }
                offset = offset.saturating_add(1);
            }
        }
        ensure(
            bits.len() == offset,
            "an attestation's bits don't fit its committees",
        )?;
        Ok(attesters.list())
    }

    /// Notes that everyone with a bit in an attestation has to have signed it.
    /// They are the `attesters`, and finding them has checked the bits.
    ///
    /// The sum of a committee's keys is kept the first time that most of it
    /// signed. From then on, the keys of those who didn't sign are taken off
    /// that sum, which is less work than adding up the keys of those who did.
    pub(crate) fn expect_attestation(
        &mut self,
        attestation: &Attestation,
        attesters: &[u64],
    ) -> Outcome {
        if self.s.has(Fork::Izar) {
            let signatures = &attestation.pq_signatures;
            return self.expect_pq_attesters(attesters, &attestation.data, signatures);
        }
        if !self.s.checks_signatures {
            return Ok(());
        }
        let data = &attestation.data;
        let bits = &attestation.aggregation_bits;
        let mut groups = Groups {
            members: Vec::new(),
            counts: Vec::new(),
        };
        let mut parts = Vec::new();
        let s = self.s.clone();
        let committees = self.committees(divide(data.slot, s.slots_per_epoch))?;
        if s.has(Fork::Electra) {
            let count = attestation.committee_bits.len();
            let mut offset = 0usize;
            let mut index = 0;
            while index < count {
                if attestation.committee_bits.get(index) {
                    let place = (data.slot, index as u64);
                    offset = plan_committee(
                        committees,
                        &s,
                        place,
                        bits,
                        offset,
                        &mut groups,
                        &mut parts,
                    );
                }
                index += 1;
            }
        } else {
            let place = (data.slot, data.index);
            plan_committee(committees, &s, place, bits, 0, &mut groups, &mut parts);
        }
        let vote = VoteCheck {
            groups,
            parts,
            slot: data.slot,
            decision: self.decision_root(divide(data.slot, self.s.slots_per_epoch)),
            attesters: attesters.to_vec(),
            message: self.message(data, DOMAIN_BEACON_ATTESTER, data.target.epoch),
            signature: attestation.signature,
        };
        if self.leaves_votes {
            self.votes.push(vote);
            return Ok(());
        }
        let validators = &self.state.validators;
        let sums = self.shared.sums_of(validators, &vote.groups());
        let set = vote.finish(&self.s, self.shared, validators, &sums)?;
        self.expect_set(set);
        Ok(())
    }

    /// The same from Izar on, when each attester's own signature is there.
    pub fn expect_pq_attesters(
        &mut self,
        indices: &[u64],
        data: &AttestationData,
        signatures: &[PqSignature],
    ) -> Outcome {
        ensure(
            signatures.len() == indices.len(),
            "an attestation doesn't have a signature of each attester",
        )?;
        let message = self.message(data, DOMAIN_BEACON_ATTESTER, data.target.epoch);
        for (index, signature) in indices.iter().zip(signatures) {
            let key = self.validator(*index)?.pq_pubkey();
            self.expect_pq_signature(&key, &message, signature);
        }
        Ok(())
    }

    /// Notes that some validators have to have signed attestation data.
    pub(crate) fn expect_attesters(
        &mut self,
        indices: &[u64],
        data: &AttestationData,
        signature: &Signature,
    ) -> Outcome {
        let pubkeys = self.pubkeys(indices)?;
        let message = self.message(data, DOMAIN_BEACON_ATTESTER, data.target.epoch);
        self.expect_signature(&pubkeys, &message, signature)
    }

    /// Checks an attestation that names its attesters.
    pub fn check_indexed_attestation(&mut self, attestation: &IndexedAttestation) -> Outcome {
        let indices = &attestation.attesting_indices[..];
        let mut i = 1;
        while i < indices.len() {
            ensure(
                indices[i - 1] < indices[i],
                "an attestation's indices aren't in order",
            )?;
            i += 1;
        }
        ensure(!indices.is_empty(), "an attestation has no attesters")?;
        if self.s.has(Fork::Izar) {
            let signatures = &attestation.pq_signatures;
            return self.expect_pq_attesters(indices, &attestation.data, signatures);
        }
        self.expect_attesters(indices, &attestation.data, &attestation.signature)
    }

    /// Whether the attestation votes for a block in the block's own slot.
    fn is_for_same_slot(&self, data: &AttestationData) -> Outcome<bool> {
        if data.slot == 0 {
            return Ok(true);
        }
        let root = data.beacon_block_root;
        Ok(root == self.block_root_at(data.slot)? && root != self.block_root_at(data.slot - 1)?)
    }

    /// Which of the three flags an attestation earns. `parent_slot` is that of
    /// the last block, for Gloas.
    pub fn earned_flags(
        &self,
        data: &AttestationData,
        delay: u64,
        parent_slot: u64,
    ) -> Outcome<[bool; 3]> {
        let justified = if data.target.epoch == self.current_epoch() {
            &self.state.current_justified_checkpoint
        } else {
            &self.state.previous_justified_checkpoint
        };
        ensure(
            data.source == *justified,
            "an attestation's source isn't the justified checkpoint",
        )?;
        let has_target = data.target.root == self.block_root(data.target.epoch)?;
        let mut has_head = has_target && data.beacon_block_root == self.block_root_at(data.slot)?;
        if self.s.has(Fork::Gloas) {
            // It also has to be right about the block's payload (EIP-7732).
            if self.is_for_same_slot(data)? {
                ensure(
                    data.index == 0,
                    "an attestation to a new block can't know its payload",
                )?;
            } else {
                let place = remainder(parent_slot, self.s.slots_per_historical_root) as usize;
                let was_there = self.state.execution_payload_availability.get(place);
                has_head = has_head && (data.index == 1) == was_there;
            }
        }
        let mut flags = [false; 3];
        flags[TIMELY_SOURCE] = delay <= square_root(self.s.slots_per_epoch);
        // EIP-7045 accepts late votes for the target.
        flags[TIMELY_TARGET] =
            has_target && (self.s.has(Fork::Deneb) || delay <= self.s.slots_per_epoch);
        flags[TIMELY_HEAD] = has_head && delay == self.s.min_attestation_inclusion_delay;
        Ok(flags)
    }

    pub fn process_attestation(&mut self, attestation: &Attestation, parent_slot: u64) -> Outcome {
        let data = attestation.data;
        let is_current = data.target.epoch == self.current_epoch();
        ensure(
            is_current || data.target.epoch == self.previous_epoch(),
            "an attestation is for another epoch",
        )?;
        ensure(
            data.target.epoch == self.epoch_of(data.slot),
            "an attestation's slot isn't in its epoch",
        )?;
        ensure(
            add(data.slot, self.s.min_attestation_inclusion_delay)? <= self.state.slot,
            "an attestation is included too soon",
        )?;
        let delay = self.state.slot.saturating_sub(data.slot);
        ensure(
            self.s.has(Fork::Deneb) || delay <= self.s.slots_per_epoch,
            "an attestation is included too late",
        )?;
        let attesters = self.attesters(attestation)?;
        ensure(!attesters.is_empty(), "an attestation has no attesters")?;
        if self.s.has(Fork::Altair) {
            let flags = self.earned_flags(&data, delay, parent_slot)?;
            self.expect_attestation(attestation, &attesters)?;
            self.count_attestation(&data, &attesters, &flags, is_current)?;
            self.voters.push(attesters);
            return Ok(());
        }
        self.expect_attestation(attestation, &attesters)?;
        self.voters.push(attesters);
        let pending = PendingAttestation {
            aggregation_bits: attestation.aggregation_bits.clone(),
            data,
            inclusion_delay: delay,
            proposer_index: self.proposer()?,
        };
        const WRONG_SOURCE: &str = "an attestation's source isn't the justified checkpoint";
        // A list that is full takes no more, so the block is invalid.
        let most = self
            .s
            .max_attestations
            .saturating_mul(self.s.slots_per_epoch);
        const FULL: &str = "an epoch has as many attestations as a state can hold";
        if is_current {
            ensure(
                data.source == self.state.current_justified_checkpoint,
                WRONG_SOURCE,
            )?;
            let count = self.state.current_epoch_attestations.len() as u64;
            ensure(count < most, FULL)?;
            self.state.current_epoch_attestations.push(pending);
        } else {
            ensure(
                data.source == self.state.previous_justified_checkpoint,
                WRONG_SOURCE,
            )?;
            let count = self.state.previous_epoch_attestations.len() as u64;
            ensure(count < most, FULL)?;
            self.state.previous_epoch_attestations.push(pending);
        }
        Ok(())
    }

    /// Sets the flags of the attesters, and rewards the proposer for new ones.
    pub(crate) fn count_attestation(
        &mut self,
        data: &AttestationData,
        attesters: &[u64],
        flags: &[bool; 3],
        is_current: bool,
    ) -> Outcome {
        let slots = self.s.slots_per_epoch;
        // Votes for a block in its own slot decide whether its builder pays.
        let mut payment_place = remainder(data.slot, slots);
        if is_current {
            payment_place = payment_place.saturating_add(slots);
        }
        let payment_place = payment_place as usize;
        let counts_for_builder = self.s.has(Fork::Gloas)
            && self
                .state
                .builder_pending_payments
                .at(payment_place)?
                .withdrawal
                .amount
                > 0
            && self.is_for_same_slot(data)?;
        let mut builder_weight = 0u64;
        let mut target_balance = 0u64;
        let mut numerator = 0;
        // The flags that count here, and for each set of them that someone can gain, what it
        // brings and how many increments of balance gain it.
        let weights = self.flag_weights();
        let mut earned = 0u8;
        let mut parts = [0u64; 8];
        let mut gained = [0u64; 8];
        let mut flag = 0;
        while flag < 3 {
            if flags[flag] {
                earned |= 1 << flag;
                let mut set = 0;
                while set < 8 {
                    if set >> flag & 1 == 1 {
                        parts[set] = parts[set].saturating_add(weights[flag]);
                    }
                    set += 1;
                }
            }
            flag += 1;
        }
        // From Izar on, votes of the orbit bring more, since it is seldom a validator's turn.
        let (orbit, candidates) = if self.s.has(Fork::Izar) {
            let set = self.attesting_set(data.target.epoch)?;
            (set.orbit.to_vec(), set.orbit_candidate_count)
        } else {
            (Vec::new(), 0)
        };
        let increment = self.s.effective_balance_increment;
        let unit = self.base_reward_per_increment()?;
        let known = self.weights().unwrap_or_default();
        let list = if is_current {
            &self.state.current_epoch_participation
        } else {
            &self.state.previous_epoch_participation
        };
        // Each attester is there once, so the new flags can wait until the end.
        let mut places = Vec::with_capacity(attesters.len());
        let mut together = Vec::with_capacity(attesters.len());
        for attester in attesters {
            let place = *attester as usize;
            let old = *list.at(place)?;
            let gain = earned & !old;
            if gain == 0 {
                continue;
            }
            places.push(place);
            together.push(old | gain);
            let (increments, balance, is_slashed) = match known.get(place) {
                Some(weight) => {
                    let increments = weight.increments();
                    let balance = increments.saturating_mul(increment);
                    (increments, balance, weight.is_slashed())
                }
                None => {
                    let validator = self.state.validators.at(place)?;
                    let balance = validator.effective_balance;
                    (divide(balance, increment), balance, validator.slashed())
                }
            };
            if gain >> TIMELY_TARGET & 1 == 1 && !is_slashed {
                target_balance = target_balance.saturating_add(balance);
            }
            if old == 0 {
                builder_weight = add(builder_weight, balance)?;
            }
            let set = (gain & 7) as usize;
            if has(&orbit, *attester) {
                let base = multiply(increments, unit)?;
                let base = scale(base, candidates, orbit.len() as u64)?;
                numerator = add(numerator, multiply(base, parts[set])?)?;
            } else {
                gained[set] = add(gained[set], increments)?;
            }
        }
        let list = if is_current {
            &mut self.state.current_epoch_participation
        } else {
            &mut self.state.previous_epoch_participation
        };
        list.put(&places, &together);
        self.add_target(is_current, target_balance);
        let mut set = 0;
        while set < 8 {
            let reward = multiply(multiply(gained[set], unit)?, parts[set])?;
            numerator = add(numerator, reward)?;
            set += 1;
        }
        let denominator =
            (WEIGHT_DENOMINATOR - PROPOSER_WEIGHT) * WEIGHT_DENOMINATOR / PROPOSER_WEIGHT;
        let proposer = self.proposer()? as usize;
        self.increase_balance(proposer, numerator / denominator)?;
        if counts_for_builder && builder_weight > 0 {
            let payment = self.state.builder_pending_payments.edit(payment_place)?;
            payment.weight = add(payment.weight, builder_weight)?;
        }
        Ok(())
    }

    /// The payload timeliness committee of a slot in the previous, current or
    /// next epoch.
    pub fn ptc(&self, slot: u64) -> Outcome<&Ptc> {
        let epoch = self.epoch_of(slot);
        let current = self.current_epoch();
        ensure(
            self.s.has(Fork::Gloas)
                && epoch >= self.s.start_of(Fork::Gloas)
                && epoch.saturating_add(1) >= current
                && epoch <= current.saturating_add(self.s.min_seed_lookahead),
            "the payload committee isn't known",
        )?;
        let slots = self.s.slots_per_epoch;
        let first = multiply(epoch.saturating_add(1).saturating_sub(current), slots)?;
        let place = add(first, remainder(slot, slots))?;
        self.state.ptc_window.at(place as usize)
    }

    /// Notes that members of a payload committee have to have signed. Someone
    /// can be in it more than once.
    pub fn expect_payload_attesters(
        &mut self,
        indices: &[u64],
        data: &PayloadAttestationData,
        signature: &Signature,
    ) -> Outcome {
        ensure(
            !indices.is_empty(),
            "a payload attestation has no attesters",
        )?;
        let pubkeys = self.pubkeys(indices)?;
        let message = self.message(data, DOMAIN_PTC_ATTESTER, self.epoch_of(data.slot));
        self.expect_signature(&pubkeys, &message, signature)
    }

    /// The same for the message of one member, which is all there is from Izar on.
    pub fn expect_payload_vote(&mut self, message: &PayloadAttestationMessage) -> Outcome {
        let data = &message.data;
        let signed = self.message(data, DOMAIN_PTC_ATTESTER, self.epoch_of(data.slot));
        self.expect_signed_by(
            message.validator_index,
            &signed,
            &message.signature,
            &message.pq_signature,
        )
    }

    pub fn process_payload_attestation(&mut self, attestation: &PayloadAttestation) -> Outcome {
        let data = &attestation.data;
        ensure(
            data.beacon_block_root == self.state.latest_block_header.parent_root,
            "a payload attestation isn't for the parent block",
        )?;
        ensure(
            add(data.slot, 1)? == self.state.slot,
            "a payload attestation isn't for the last slot",
        )?;
        let indices = self.payload_attesters(attestation)?;
        self.expect_payload_attesters(&indices, data, &attestation.signature)
    }

    /// The members of the payload committee who signed, in order.
    pub fn payload_attesters(&self, attestation: &PayloadAttestation) -> Outcome<Vec<u64>> {
        let ptc = &self.ptc(attestation.data.slot)?[..];
        let mut indices = Vec::new();
        let mut i = 0;
        while i < ptc.len() {
            if attestation.aggregation_bits.get(i) {
                indices.push(ptc[i]);
            }
            i += 1;
        }
        indices.sort();
        Ok(indices)
    }

    /// The attestation with its attesters' names.
    pub fn index_attestation(&mut self, attestation: &Attestation) -> Outcome<IndexedAttestation> {
        let attesters = self.attesters(attestation)?;
        if attesters.is_empty() {
            return Err(Invalid("an attestation has no attesters"));
        }
        Ok(with_attesters(attestation, attesters))
    }
}
