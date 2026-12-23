// Signatures of the sync committee, alone and put together.

use crate::attestations::is_picked;
use crate::gate::{Claim, Gate, Verdict, must, or_ignore, or_reject};
use crate::seen::{Votes, chosen};
use crate::signed::{Note, Signatures, Unsettled};
use transition::constants::{
    DOMAIN_CONTRIBUTION_AND_PROOF, DOMAIN_SYNC_COMMITTEE, DOMAIN_SYNC_COMMITTEE_SELECTION_PROOF,
    SYNC_COMMITTEE_SUBNET_COUNT, TARGET_AGGREGATORS_PER_SYNC_SUBCOMMITTEE,
};
use types::network::{
    SignedContributionAndProof, SyncAggregatorSelectionData, SyncCommitteeMessage,
};
use types::{PqSignature, Pubkey, Root, Ssz};

impl<'a> Gate<'a> {
    /// The part of the sync committee that belongs to a subnet.
    fn subcommittee(&mut self, slot: u64, subnet: u64) -> Verdict<Vec<Pubkey>> {
        or_reject(
            subnet < SYNC_COMMITTEE_SUBNET_COUNT,
            "there is no such subcommittee",
        )?;
        or_ignore(
            !self.is_izar_now() && !self.is_izar(self.store.epoch_of(slot)),
            "there are no sync committees from Izar on",
        )?;
        self.at_head(|step| {
            let pubkeys = &step.sync_committee_of(slot).pubkeys;
            let size = pubkeys.len() / SYNC_COMMITTEE_SUBNET_COUNT as usize;
            let start = size.saturating_mul(subnet as usize);
            let part = pubkeys.get(start..start.saturating_add(size));
            Ok(part.unwrap_or(&[]).to_vec())
        })
    }

    /// `sync_committee_{subnet}`
    pub fn sync_message(&mut self, signed: &SyncCommitteeMessage, subnet: u64) -> Verdict {
        let message = self.sync_message_unsettled(signed, subnet)?;
        self.settle_alone(message)
    }

    /// The first part of `sync_message`: all but whether it's signed.
    pub fn sync_message_unsettled(
        &mut self,
        signed: &SyncCommitteeMessage,
        subnet: u64,
    ) -> Verdict<Unsettled> {
        let index = signed.validator_index;
        let note = Note::SyncMessage((signed.slot, index, subnet));
        self.expect_new(&note)?;
        or_ignore(
            self.is_now(signed.slot),
            "a sync message isn't for this slot",
        )?;
        let members = self.subcommittee(signed.slot, subnet)?;
        let pubkey = self.at_head(|step| Ok(must(step.validator(index))?.pubkey))?;
        or_reject(
            members.contains(&pubkey),
            "a validator isn't in the subcommittee",
        )?;
        let epoch = self.store.epoch_of(signed.slot);
        let claim = Claim {
            message: self.message(&signed.beacon_block_root, DOMAIN_SYNC_COMMITTEE, epoch),
            signature: &signed.signature,
            pq_signature: &PqSignature::zero(&self.store.s),
        };
        let signatures = self.signature_of(index, epoch, &claim)?;
        Ok(Unsettled {
            signatures,
            note,
            vote: None,
        })
    }

    /// `sync_committee_contribution_and_proof`
    pub fn contribution(&mut self, signed: &SignedContributionAndProof) -> Verdict {
        let message = self.contribution_unsettled(signed)?;
        self.settle_alone(message)
    }

    /// The first part of `contribution`: all but whether it's signed.
    pub fn contribution_unsettled(
        &mut self,
        signed: &SignedContributionAndProof,
    ) -> Verdict<Unsettled> {
        let proof = &signed.message;
        let contribution = &proof.contribution;
        let (slot, subnet) = (contribution.slot, contribution.subcommittee_index);
        let bits = &contribution.aggregation_bits;
        let votes = Votes {
            bits: bits.as_bytes().to_vec(),
            length: bits.len(),
        };
        let key = (slot, contribution.beacon_block_root, subnet);
        let contributor = (slot, proof.aggregator_index, subnet);
        let note = Note::Contribution(contributor, key, votes);
        self.expect_new(&note)?;
        or_ignore(self.is_now(slot), "a contribution isn't for this slot")?;
        or_reject(bits.count() > 0, "a contribution has no signers")?;
        let members = self.subcommittee(slot, subnet)?;
        or_reject(
            is_picked(
                &proof.selection_proof,
                members.len() as u64,
                TARGET_AGGREGATORS_PER_SYNC_SUBCOMMITTEE,
            ),
            "a validator isn't an aggregator",
        )?;

        let epoch = self.store.epoch_of(slot);
        let selection = SyncAggregatorSelectionData {
            slot,
            subcommittee_index: subnet,
        };
        let messages: [Root; 3] = [
            self.message(&selection, DOMAIN_SYNC_COMMITTEE_SELECTION_PROOF, epoch),
            self.message(proof, DOMAIN_CONTRIBUTION_AND_PROOF, epoch),
            self.message(
                &contribution.beacon_block_root,
                DOMAIN_SYNC_COMMITTEE,
                epoch,
            ),
        ];
        let signatures = self.at_head(|step| {
            let key = [must(step.validator(proof.aggregator_index))?.pubkey];
            or_reject(
                members.contains(&key[0]),
                "an aggregator isn't in the subcommittee",
            )?;
            let signers = chosen(&members, bits);
            must(step.expect_signature(&key, &messages[0], &proof.selection_proof))?;
            must(step.expect_signature(&key, &messages[1], &signed.signature))?;
            must(step.expect_signature(&signers, &messages[2], &contribution.signature))?;
            Ok(Signatures::take(step))
        })?;
        Ok(Unsettled {
            signatures,
            note,
            vote: None,
        })
    }
}
