// What a validator and a builder exchange up to Fulu, through the builder API of
// `ethereum/builder-specs`, and the blinded blocks that come of it. A blinded block has
// the header of its payload instead of the payload, and the same root.

use crate::beacon::{
    Attestation, AttesterSlashing, Deposit, Eth1Data, ExecutionPayload, ExecutionPayloadHeader,
    ExecutionRequests, ProposerSlashing, SignedBlsToExecutionChange, SignedVoluntaryExit,
    SyncAggregate,
};
use crate::container;
use crate::lists::Seq;
use crate::spec::Fork;
use crate::{Address, Pubkey, Root, Signature, shape, shapes};

shapes! {
    /// One proof for each blob, and from Fulu on one for each cell.
    BundleProofs(s) = crate::Shape::List(if s.has(Fork::Fulu) {
        s.cells_per_ext_blob.saturating_mul(s.max_blob_commitments_per_block)
    } else {
        s.max_blob_commitments_per_block
    });
    BundleBlobs(s) = crate::Shape::List(s.max_blob_commitments_per_block);
}

container! {
    /// Who gets the fees of a validator's blocks, and the gas limit that it wants. Builders
    /// only bid for validators that told them so.
    #[derive(Copy)]
    ValidatorRegistration {
        fee_recipient: Address;
        gas_limit: u64;
        /// In seconds since 1970. A newer one takes the place of an older one.
        timestamp: u64;
        pubkey: Pubkey;
    }
}

container! {
    #[derive(Copy)]
    SignedValidatorRegistration {
        message: ValidatorRegistration;
        signature: Signature;
    }
}

container! {
    /// What a builder offers for a block: the header of its payload, and what the
    /// proposer gets.
    BuilderBid {
        header: ExecutionPayloadHeader;
        blob_kzg_commitments: Seq<Pubkey, shape::BlobCommitments> [from Deneb];
        execution_requests: ExecutionRequests [from Electra];
        /// In wei, little-endian.
        value: [u8; 32];
        /// The builder's key, which signs the bid.
        pubkey: Pubkey;
    }
}

container! {
    SignedBuilderBid {
        message: BuilderBid;
        signature: Signature;
    }
}

container! {
    BlindedBeaconBlockBody {
        randao_reveal: Signature;
        eth1_data: Eth1Data;
        graffiti: Root;
        proposer_slashings: Seq<ProposerSlashing, shape::ProposerSlashings>;
        attester_slashings: Seq<AttesterSlashing, shape::AttesterSlashings>;
        attestations: Seq<Attestation, shape::Attestations>;
        deposits: Seq<Deposit, shape::Deposits>;
        voluntary_exits: Seq<SignedVoluntaryExit, shape::VoluntaryExits>;
        sync_aggregate: SyncAggregate [from Altair];
        execution_payload_header: ExecutionPayloadHeader [from Bellatrix];
        bls_to_execution_changes:
            Seq<SignedBlsToExecutionChange, shape::BlsToExecutionChanges> [from Capella];
        blob_kzg_commitments: Seq<Pubkey, shape::BlobCommitments> [from Deneb];
        execution_requests: ExecutionRequests [from Electra];
    }
}

container! {
    BlindedBeaconBlock {
        slot: u64;
        proposer_index: u64;
        parent_root: Root;
        state_root: Root;
        body: BlindedBeaconBlockBody;
    }
}

container! {
    SignedBlindedBeaconBlock {
        message: BlindedBeaconBlock;
        signature: Signature;
    }
}

container! {
    /// The blobs of a payload, with their commitments and proofs.
    BlobsBundle {
        commitments: Seq<Pubkey, shape::BlobCommitments>;
        proofs: Seq<Pubkey, BundleProofs>;
        blobs: Seq<Seq<u8, shape::Blob>, BundleBlobs>;
    }
}

container! {
    /// What a builder gives for a signed blinded block, from Deneb on. Before, it is only
    /// the payload.
    ExecutionPayloadAndBlobsBundle {
        execution_payload: ExecutionPayload;
        blobs_bundle: BlobsBundle;
    }
}
