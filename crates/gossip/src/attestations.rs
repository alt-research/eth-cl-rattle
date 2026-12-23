// Votes of validators for blocks, alone and put together.

use crate::gate::{Claim, Gate, Refusal, Verdict, must, or_ignore, or_reject, should};
use crate::seen::{Votes, chosen};
use crate::signed::{Note, Signatures, Unsettled};
use hashes::{low_word, sha256};
use transition::Step;
use transition::constants::{
    DOMAIN_AGGREGATE_AND_PROOF, DOMAIN_BEACON_ATTESTER, DOMAIN_SELECTION_PROOF,
    TARGET_AGGREGATORS_PER_COMMITTEE,
};
use transition::math::{divide, remainder};
use types::network::{SignedAggregateAndProof, SingleAttestation};
use types::{
    Attestation, AttestationData, Fork, IndexedAttestation, PqSignature, Pubkey, Root, Seq,
    Signature, Spec, Ssz,
};

/// A vote as a slasher takes it.
fn indexed(
    mut attesters: Vec<u64>,
    data: &AttestationData,
    signature: &Signature,
    pq_signatures: Vec<PqSignature>,
) -> IndexedAttestation {
    attesters.sort_unstable();
    IndexedAttestation {
        attesting_indices: Seq::new(attesters),
        data: *data,
        signature: *signature,
        pq_signatures: Seq::new(pq_signatures),
    }
}

/// Whether a signature, which nobody can predict, picks a validator as one of
/// those who put votes together.
pub(crate) fn is_picked(proof: &Signature, candidates: u64, target: u64) -> bool {
    remainder(low_word(&sha256(proof)), divide(candidates, target).max(1)) == 0
}

/// The committee with a number in a slot, and how many there are.
fn committee(step: &mut Step, slot: u64, index: u64) -> Verdict<(Vec<u64>, u64)> {
    let s = step.s.clone();
    let committees = should(step.committees(divide(slot, s.slots_per_epoch)))?;
    or_reject(index < committees.per_slot, "there is no such committee")?;
    Ok((
        committees.get(&s, slot, index).to_vec(),
        committees.per_slot,
    ))
}

impl<'a> Gate<'a> {
    fn rules_at(&self, slot: u64) -> Spec {
        let s = &self.store.s;
        s.at(s.fork_at(self.store.epoch_of(slot)))
    }

    /// Checks what a vote is for.
    fn check_vote(&mut self, s: &Spec, data: &AttestationData) -> Verdict {
        or_reject(
            !s.has(Fork::Electra) || data.index <= s.has(Fork::Gloas) as u64,
            "an attestation's index is too large",
        )?;
        or_ignore(
            self.is_time_for_attestation(s, data.slot),
            "an attestation comes at the wrong time",
        )?;
        or_ignore(
            self.is_izar(data.target.epoch) == self.is_izar_now(),
            "an attestation is from the other side of Izar's start",
        )?;
        or_reject(
            data.target.epoch == self.store.epoch_of(data.slot),
            "an attestation's slot isn't in its epoch",
        )?;
        if s.has(Fork::Izar) {
            // A state has the attesters of three epochs, the one before its own first.
            let head = self.head()?.place;
            let newest = self.store.epoch_of(self.entry(head)?.state().slot);
            or_ignore(
                data.target.epoch.saturating_add(1) >= newest,
                "an epoch's attesters aren't known any more",
            )?;
        }
        let place = self.known(&data.beacon_block_root)?;
        or_reject(
            self.store.has_checkpoint(place, &data.target),
            "an attestation's target isn't in its chain",
        )?;
        or_ignore(
            self.is_after_finalized(place),
            "an attestation is for another chain than the final one",
        )?;
        if s.has(Fork::Gloas) {
            or_reject(
                data.index == 0 || self.entry(place)?.slot != data.slot,
                "an attestation to a new block can't know its payload",
            )?;
            if data.index == 1 {
                return match self.store.payload_verdict(place) {
                    Some(fork_choice::Verdict::Valid) => Ok(()),
                    Some(fork_choice::Verdict::Invalid(_)) => {
                        Err(Refusal::Reject("an attestation is for an invalid payload"))
                    }
                    _ => Err(Refusal::Ignore("an attestation's payload isn't known")),
                };
            }
        }
        Ok(())
    }

    /// Checks the subnet of a vote. Gives the committee.
    fn check_subnet(
        &mut self,
        data: &AttestationData,
        index: u64,
        subnet: u64,
    ) -> Verdict<Vec<u64>> {
        let slots = self.store.s.slots_per_epoch;
        let subnets = self.rules_at(data.slot).attestation_subnets();
        self.at_duties(data.target.epoch, |step| {
            let (members, per_slot) = committee(step, data.slot, index)?;
            let before = per_slot.saturating_mul(remainder(data.slot, slots));
            or_reject(
                remainder(before.saturating_add(index), subnets) == subnet,
                "an attestation is on the wrong subnet",
            )?;
            Ok(members)
        })
    }

    /// The vote of one validator, all but whether it's signed.
    fn vote_unsettled(
        &mut self,
        data: &AttestationData,
        attester: u64,
        signature: &Signature,
        pq_signature: &PqSignature,
    ) -> Verdict<Unsettled> {
        let note = Note::Vote((data.target.epoch, attester));
        // A second vote of a validator for a target is refused, but a slasher wants it if
        // it is signed.
        if let Err(refusal) = self.expect_new(&note)
            && !self.seen.may_check_known()
        {
            return Err(refusal);
        }
        let epoch = data.target.epoch;
        let claim = Claim {
            message: self.message(data, DOMAIN_BEACON_ATTESTER, epoch),
            signature,
            pq_signature,
        };
        let signatures = self.signature_of(attester, epoch, &claim)?;
        let mut vote = None;
        if self.seen.is_watched() {
            let pq_signatures = if self.is_izar(epoch) {
                vec![pq_signature.clone()]
            } else {
                Vec::new()
            };
            vote = Some(indexed(vec![attester], data, signature, pq_signatures));
        }
        Ok(Unsettled {
            signatures,
            note,
            vote,
        })
    }

    /// `beacon_attestation_{subnet}` until Deneb
    pub fn attestation(&mut self, attestation: &Attestation, subnet: u64) -> Verdict {
        let message = self.attestation_unsettled(attestation, subnet)?;
        self.settle_alone(message)
    }

    /// The first part of `attestation`: all but whether it's signed.
    pub fn attestation_unsettled(
        &mut self,
        attestation: &Attestation,
        subnet: u64,
    ) -> Verdict<Unsettled> {
        let data = &attestation.data;
        let s = self.rules_at(data.slot);
        self.check_vote(&s, data)?;
        let members = self.check_subnet(data, data.index, subnet)?;
        let bits = &attestation.aggregation_bits;
        or_reject(
            bits.len() == members.len(),
            "an attestation's bits don't fit its committee",
        )?;
        match chosen(&members, bits).as_slice() {
            [attester] => {
                let none = PqSignature::zero(&s);
                self.vote_unsettled(data, *attester, &attestation.signature, &none)
            }
            _ => Err(Refusal::Reject("an attestation isn't from one validator")),
        }
    }

    /// `beacon_attestation_{subnet}` from Electra on
    pub fn single_attestation(&mut self, attestation: &SingleAttestation, subnet: u64) -> Verdict {
        let message = self.single_attestation_unsettled(attestation, subnet)?;
        self.settle_alone(message)
    }

    /// The first part of `single_attestation`: all but whether it's signed.
    pub fn single_attestation_unsettled(
        &mut self,
        attestation: &SingleAttestation,
        subnet: u64,
    ) -> Verdict<Unsettled> {
        let data = &attestation.data;
        let s = self.rules_at(data.slot);
        self.check_vote(&s, data)?;
        let members = self.check_subnet(data, attestation.committee_index, subnet)?;
        or_reject(
            members.contains(&attestation.attester_index),
            "an attester isn't in the committee",
        )?;
        self.vote_unsettled(
            data,
            attestation.attester_index,
            &attestation.signature,
            &attestation.pq_signature,
        )
    }

    /// `beacon_aggregate_and_proof`
    pub fn aggregate(&mut self, signed: &SignedAggregateAndProof) -> Verdict {
        let message = self.aggregate_unsettled(signed)?;
        self.settle_alone(message)
    }

    /// The first part of `aggregate`: all but whether it's signed.
    pub fn aggregate_unsettled(&mut self, signed: &SignedAggregateAndProof) -> Verdict<Unsettled> {
        let proof = &signed.message;
        let aggregate = &proof.aggregate;
        let data = &aggregate.data;
        let s = self.rules_at(data.slot);
        or_ignore(
            !self.is_izar(data.target.epoch) && !self.is_izar_now(),
            "votes aren't put together from Izar on",
        )?;
        or_ignore(
            self.is_time_for_attestation(&s, data.slot),
            "an aggregate comes at the wrong time",
        )?;
        let mut index = data.index;
        if s.has(Fork::Electra) {
            let bits = &aggregate.committee_bits;
            or_reject(bits.count() == 1, "an aggregate isn't from one committee")?;
            let count = bits.len();
            let mut i = 0;
            while i < count && !bits.get(i) {
                i += 1;
            }
            index = i as u64;
        }
        let bits = &aggregate.aggregation_bits;
        let votes = Votes {
            bits: bits.as_bytes().to_vec(),
            length: bits.len(),
        };
        let key = (data.slot, data.root(&s), index);
        let aggregator = (data.target.epoch, proof.aggregator_index);
        let note = Note::Aggregate(aggregator, key, votes);
        self.expect_new(&note)?;
        self.check_vote(&s, data)?;

        let epoch = data.target.epoch;
        let messages: [Root; 3] = [
            self.message(&data.slot, DOMAIN_SELECTION_PROOF, epoch),
            self.message(proof, DOMAIN_AGGREGATE_AND_PROOF, epoch),
            self.message(data, DOMAIN_BEACON_ATTESTER, epoch),
        ];
        let (signatures, attesters) = self.at_duties(epoch, |step| {
            let (members, _) = committee(step, data.slot, index)?;
            or_reject(
                bits.len() == members.len(),
                "an aggregate's bits don't fit its committee",
            )?;
            or_reject(
                members.contains(&proof.aggregator_index),
                "an aggregator isn't in the committee",
            )?;
            let length = members.len() as u64;
            or_reject(
                is_picked(
                    &proof.selection_proof,
                    length,
                    TARGET_AGGREGATORS_PER_COMMITTEE,
                ),
                "a validator isn't an aggregator",
            )?;
            let attesters = chosen(&members, bits);
            or_reject(!attesters.is_empty(), "an aggregate has no votes")?;
            let key: [Pubkey; 1] = [must(step.validator(proof.aggregator_index))?.pubkey];
            let pubkeys = must(step.pubkeys(&attesters))?;
            must(step.expect_signature(&key, &messages[0], &proof.selection_proof))?;
            must(step.expect_signature(&key, &messages[1], &signed.signature))?;
            must(step.expect_signature(&pubkeys, &messages[2], &aggregate.signature))?;
            Ok((Signatures::take(step), attesters))
        })?;
        let mut vote = None;
        if self.seen.is_watched() {
            vote = Some(indexed(attesters, data, &aggregate.signature, Vec::new()));
        }
        Ok(Unsettled {
            signatures,
            note,
            vote,
        })
    }
}
