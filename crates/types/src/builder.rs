// What a validator and a builder exchange up to Fulu, through the builder API of
// `ethereum/builder-specs`, and the blinded blocks that come of it. A blinded block has
// the header of its payload instead of the payload, and the same root.

use crate::beacon::{
    Attestation, AttesterSlashing, BeaconBlock, Deposit, Eth1Data, ExecutionPayload,
    ExecutionPayloadHeader, ExecutionRequests, ProposerSlashing, SignedBeaconBlock,
    SignedBlsToExecutionChange, SignedVoluntaryExit, SyncAggregate,
};
use crate::codec::Ssz;
use crate::container;
use crate::lists::Seq;
use crate::spec::{Fork, Spec};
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

/// The header of a payload.
pub fn header_of(s: &Spec, payload: &ExecutionPayload) -> ExecutionPayloadHeader {
    ExecutionPayloadHeader {
        parent_hash: payload.parent_hash,
        fee_recipient: payload.fee_recipient,
        state_root: payload.state_root,
        receipts_root: payload.receipts_root,
        logs_bloom: payload.logs_bloom,
        prev_randao: payload.prev_randao,
        block_number: payload.block_number,
        gas_limit: payload.gas_limit,
        gas_used: payload.gas_used,
        timestamp: payload.timestamp,
        extra_data: payload.extra_data.clone(),
        base_fee_per_gas: payload.base_fee_per_gas,
        block_hash: payload.block_hash,
        transactions_root: payload.transactions.root(s),
        withdrawals_root: if s.has(Fork::Capella) {
            payload.withdrawals.root(s)
        } else {
            [0; 32]
        },
        blob_gas_used: payload.blob_gas_used,
        excess_blob_gas: payload.excess_blob_gas,
    }
}

/// A block with the header of its payload instead of the payload.
pub fn blind(s: &Spec, block: &BeaconBlock, header: &ExecutionPayloadHeader) -> BlindedBeaconBlock {
    let body = &block.body;
    BlindedBeaconBlock {
        slot: block.slot,
        proposer_index: block.proposer_index,
        parent_root: block.parent_root,
        state_root: block.state_root,
        body: BlindedBeaconBlockBody {
            randao_reveal: body.randao_reveal,
            eth1_data: body.eth1_data,
            graffiti: body.graffiti,
            proposer_slashings: body.proposer_slashings.clone(),
            attester_slashings: body.attester_slashings.clone(),
            attestations: body.attestations.clone(),
            deposits: body.deposits.clone(),
            voluntary_exits: body.voluntary_exits.clone(),
            sync_aggregate: body.sync_aggregate.clone(),
            execution_payload_header: if s.has(Fork::Bellatrix) {
                header.clone()
            } else {
                ExecutionPayloadHeader::zero(s)
            },
            bls_to_execution_changes: body.bls_to_execution_changes.clone(),
            blob_kzg_commitments: body.blob_kzg_commitments.clone(),
            execution_requests: body.execution_requests.clone(),
        },
    }
}

/// A signed block with the header of its payload instead of the payload. The signature is good
/// for both, since both have the same root.
pub fn blind_signed(s: &Spec, signed: &SignedBeaconBlock) -> SignedBlindedBeaconBlock {
    let block = &signed.message;
    let header = if s.has(Fork::Bellatrix) {
        header_of(s, &block.body.execution_payload)
    } else {
        ExecutionPayloadHeader::zero(s)
    };
    SignedBlindedBeaconBlock {
        message: blind(s, block, &header),
        signature: signed.signature,
    }
}
