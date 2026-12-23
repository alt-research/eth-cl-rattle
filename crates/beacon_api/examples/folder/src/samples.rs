// One event of each topic, to see that they have the right shape. What the blocks have
// is real. The rest is made up.

use beacon_api::{Event, HeadChange, Reorg, Topic};
use types::light::{LightClientFinalityUpdate, LightClientOptimisticUpdate};
use types::lists::{Bits, Seq};
use types::network::{
    ContributionAndProof, PayloadAttestationMessage, ProposerPreferences,
    SignedContributionAndProof, SignedProposerPreferences, SingleAttestation,
    SyncCommitteeContribution,
};
use types::{
    Attestation, AttesterSlashing, BeaconBlock, BeaconBlockHeader, BlsToExecutionChange,
    Checkpoint, IndexedAttestation, PayloadAttestationData, ProposerSlashing, Root,
    SignedBeaconBlockHeader, SignedBlsToExecutionChange, SignedVoluntaryExit, Spec, VoluntaryExit,
};

/// What the samples are made from.
pub struct Samples<'a> {
    pub s: &'a Spec,
    pub root: Root,
    pub block: &'a BeaconBlock,
    pub attestation: &'a Attestation,
    pub finality: Option<&'a LightClientFinalityUpdate>,
    pub optimistic: Option<&'a LightClientOptimisticUpdate>,
}

const SIGNATURE: [u8; 96] = [0xab; 96];

fn signed_header(block: &BeaconBlock) -> SignedBeaconBlockHeader {
    SignedBeaconBlockHeader {
        message: BeaconBlockHeader {
            slot: block.slot,
            proposer_index: block.proposer_index,
            parent_root: block.parent_root,
            state_root: block.state_root,
            body_root: [0xcd; 32],
        },
        signature: SIGNATURE,
        pq_signature: types::Seq::new(Vec::new()),
    }
}

impl Samples<'_> {
    pub fn events(&self) -> Vec<Event> {
        let mut found = self.about_the_chain();
        found.extend(self.about_gossip());
        if let Some(update) = self.finality {
            found.push(Event::light_client_finality_update(self.s, update));
        }
        if let Some(update) = self.optimistic {
            found.push(Event::light_client_optimistic_update(self.s, update));
        }
        found
    }

    fn about_the_chain(&self) -> Vec<Event> {
        let (slot, root) = (self.block.slot, self.root);
        let state = self.block.state_root;
        let mut head = HeadChange {
            slot,
            block: root,
            state,
            is_epoch_transition: false,
            previous_dependent_root: [1; 32],
            current_dependent_root: [2; 32],
            is_optimistic: false,
            is_full: false,
        };
        let mut found = vec![Event::head(&head), Event::head_v2(self.s.fork, &head)];
        head.is_full = true;
        found.push(Event::head_v2(self.s.fork, &head));
        let checkpoint = Checkpoint { epoch: 1, root };
        found.push(Event::finalized_checkpoint(&checkpoint, &state, false));
        found.push(Event::chain_reorg(&Reorg {
            slot,
            depth: 1,
            old_block: self.block.parent_root,
            new_block: root,
            old_state: [3; 32],
            new_state: state,
            epoch: 1,
            is_optimistic: false,
        }));
        found.push(Event::data_column_sidecar(slot, &root, 127));
        found.push(Event::fast_confirmation(slot, &root, slot));
        // The caller makes the JSON of this one.
        found.push(Event::new(Topic::PayloadAttributes, b"{}"));
        found
    }

    fn about_gossip(&self) -> Vec<Event> {
        let (s, slot) = (self.s, self.block.slot);
        let data = &self.attestation.data;
        let indexed = IndexedAttestation {
            attesting_indices: Seq::new(vec![3, 5]),
            data: *data,
            signature: SIGNATURE,
            pq_signatures: types::Seq::new(Vec::new()),
        };
        let mut found = vec![
            Event::attestation(s, self.attestation),
            Event::single_attestation(
                s,
                &SingleAttestation {
                    committee_index: 0,
                    attester_index: 5,
                    data: *data,
                    signature: SIGNATURE,
                    pq_signature: types::Seq::new(Vec::new()),
                },
            ),
            Event::voluntary_exit(
                s,
                &SignedVoluntaryExit {
                    message: VoluntaryExit {
                        epoch: 1,
                        validator_index: 5,
                    },
                    signature: SIGNATURE,
                },
            ),
            Event::bls_to_execution_change(
                s,
                &SignedBlsToExecutionChange {
                    message: BlsToExecutionChange {
                        validator_index: 5,
                        from_bls_pubkey: [0xef; 48],
                        to_execution_address: [0x12; 20],
                    },
                    signature: SIGNATURE,
                },
            ),
            Event::proposer_slashing(
                s,
                &ProposerSlashing {
                    signed_header_1: signed_header(self.block),
                    signed_header_2: signed_header(self.block),
                },
            ),
            Event::attester_slashing(
                s,
                &AttesterSlashing {
                    attestation_1: indexed.clone(),
                    attestation_2: indexed,
                },
            ),
            Event::contribution_and_proof(
                s,
                &SignedContributionAndProof {
                    message: ContributionAndProof {
                        aggregator_index: 5,
                        contribution: SyncCommitteeContribution {
                            slot,
                            beacon_block_root: self.root,
                            subcommittee_index: 3,
                            aggregation_bits: Bits::zeros(128),
                            signature: SIGNATURE,
                        },
                        selection_proof: SIGNATURE,
                    },
                    signature: SIGNATURE,
                },
            ),
        ];
        if s.has(types::Fork::Gloas) {
            let bid = &self.block.body.signed_execution_payload_bid;
            found.push(Event::execution_payload_bid(s, bid));
            found.push(Event::payload_attestation_message(
                s,
                &PayloadAttestationMessage {
                    validator_index: 5,
                    data: PayloadAttestationData {
                        beacon_block_root: self.root,
                        slot,
                        payload_present: true,
                        blob_data_available: true,
                    },
                    signature: SIGNATURE,
                    pq_signature: types::Seq::new(Vec::new()),
                },
            ));
            found.push(Event::proposer_preferences(
                s,
                &SignedProposerPreferences {
                    message: ProposerPreferences {
                        dependent_root: self.root,
                        proposal_slot: slot,
                        validator_index: 5,
                        fee_recipient: [0x12; 20],
                        target_gas_limit: 60_000_000,
                    },
                    signature: SIGNATURE,
                    pq_signature: types::Seq::new(Vec::new()),
                },
            ));
        }
        found
    }
}
