// What validators and the gossip network exchange besides blocks.

use crate::beacon::{
    Attestation, AttestationData, PayloadAttestationData, SignedBeaconBlockHeader,
};
use crate::container;
use crate::lists::{Bits, Seq};
use crate::{Address, PqSignature, Pubkey, Root, Signature, shape};

container! {
    Eth1Block {
        timestamp: u64;
        deposit_root: Root;
        deposit_count: u64;
    }
}

container! {
    PowBlock {
        block_hash: Root;
        parent_hash: Root;
        /// Little-endian.
        total_difficulty: [u8; 32];
    }
}

container! {
    AggregateAndProof {
        aggregator_index: u64;
        aggregate: Attestation;
        selection_proof: Signature;
    }
}

container! {
    SignedAggregateAndProof {
        message: AggregateAndProof;
        signature: Signature;
    }
}

container! {
    /// The vote of one validator, from Electra on.
    SingleAttestation {
        committee_index: u64;
        attester_index: u64;
        data: AttestationData;
        signature: Signature [replaced in Izar];
        pq_signature: PqSignature [from Izar];
    }
}

container! {
    SyncCommitteeMessage {
        slot: u64;
        beacon_block_root: Root;
        validator_index: u64;
        signature: Signature;
    }
}

container! {
    SyncCommitteeContribution {
        slot: u64;
        beacon_block_root: Root;
        subcommittee_index: u64;
        aggregation_bits: Bits<shape::SyncSubcommittee>;
        signature: Signature;
    }
}

container! {
    ContributionAndProof {
        aggregator_index: u64;
        contribution: SyncCommitteeContribution;
        selection_proof: Signature;
    }
}

container! {
    SignedContributionAndProof {
        message: ContributionAndProof;
        signature: Signature;
    }
}

container! {
    SyncAggregatorSelectionData {
        slot: u64;
        subcommittee_index: u64;
    }
}

container! {
    BlobIdentifier {
        block_root: Root;
        index: u64;
    }
}

container! {
    BlobSidecar {
        index: u64;
        blob: Seq<u8, shape::Blob>;
        kzg_commitment: Pubkey;
        kzg_proof: Pubkey;
        signed_block_header: SignedBeaconBlockHeader;
        kzg_commitment_inclusion_proof: Seq<Root, shape::BlobInclusionProof>;
    }
}

/// One of the 128 pieces of an extended blob.
pub type Cell = Seq<u8, shape::Cell>;

container! {
    DataColumnSidecar {
        index: u64;
        column: Seq<Cell, shape::Column>;
        kzg_commitments: Seq<Pubkey, shape::BlobCommitments> [until Gloas];
        kzg_proofs: Seq<Pubkey, shape::Column>;
        signed_block_header: SignedBeaconBlockHeader [until Gloas];
        kzg_commitments_inclusion_proof: Seq<Root, shape::BlobsInclusionProof> [until Gloas];
        slot: u64 [from Gloas];
        beacon_block_root: Root [from Gloas];
    }
}

container! {
    DataColumnsByRootIdentifier {
        block_root: Root;
        columns: Seq<u64, shape::Columns>;
    }
}

container! {
    MatrixEntry {
        cell: Cell;
        kzg_proof: Pubkey;
        column_index: u64;
        row_index: u64;
    }
}

container! {
    PartialDataColumnHeader {
        kzg_commitments: Seq<Pubkey, shape::BlobCommitments>;
        signed_block_header: SignedBeaconBlockHeader;
        kzg_commitments_inclusion_proof: Seq<Root, shape::BlobsInclusionProof>;
    }
}

container! {
    PartialDataColumnSidecar {
        cells_present_bitmap: Bits<shape::Column>;
        partial_column: Seq<Cell, shape::Column>;
        kzg_proofs: Seq<Pubkey, shape::Column>;
        header: Seq<PartialDataColumnHeader, shape::One> [until Gloas];
    }
}

container! {
    PartialDataColumnPartsMetadata {
        available: Bits<shape::Column>;
        requests: Bits<shape::Column>;
    }
}

container! {
    PartialDataColumnGroupId {
        beacon_block_root: Root;
        slot: u64 [from Gloas];
    }
}

container! {
    PayloadAttestationMessage {
        validator_index: u64;
        data: PayloadAttestationData;
        signature: Signature [replaced in Izar];
        pq_signature: PqSignature [from Izar];
    }
}

container! {
    ProposerPreferences {
        dependent_root: Root;
        proposal_slot: u64;
        validator_index: u64;
        fee_recipient: Address;
        target_gas_limit: u64;
    }
}

container! {
    SignedProposerPreferences {
        message: ProposerPreferences;
        signature: Signature [replaced in Izar];
        pq_signature: PqSignature [from Izar];
    }
}
