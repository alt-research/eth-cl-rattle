// What a validator and a builder exchange through the builder API of
// `ethereum/builder-specs`: up to Fulu registrations, bids for headers and the blinded blocks
// that come of them, where a blinded block has the header of its payload instead of the payload,
// and the same root. From Gloas on, a proposer signs a request to a builder and the builder
// answers with a bid of the chain's own kind.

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
    /// What a proposer and a builder agreed on, that the builder checks.
    AuthData(_s) = crate::Shape::List(MOST_AUTH_DATA);
    /// The address of a builder, as text.
    UrlBytes(_s) = crate::Shape::List(MOST_URL);
    /// The builders whose bids a proposer takes from one address.
    BuilderPubkeys(_s) = crate::Shape::List(MOST_BUILDER_KEYS);
    /// The builders that a proposer asks for bids.
    BuilderEntries(_s) = crate::Shape::List(MOST_BUILDERS);
    /// The preferences that a validator client hands in at once: one for each builder, for
    /// each slot of the epochs whose proposers are known.
    PreferencesEntries(s) = crate::Shape::List(MOST_BUILDERS.saturating_mul(
        s.slots_per_epoch.saturating_mul(s.min_seed_lookahead.saturating_add(1)),
    ));
}

/// The most bytes of what a proposer and a builder agreed on (`MAX_BUILDER_AUTH_DATA_SIZE`).
pub const MOST_AUTH_DATA: u64 = 4096;
/// The most bytes of a builder's address (`MAX_BUILDER_URL_SIZE` of the Beacon API).
pub const MOST_URL: u64 = 2048;
/// The most builders' keys that one address may sign for (`MAX_BUILDER_PUBKEYS`).
pub const MOST_BUILDER_KEYS: u64 = 64;
/// The most builders that a proposer asks at once (`MAX_BUILDER_ENTRIES`).
pub const MOST_BUILDERS: u64 = 64;
/// Counts all of a builder's payment to the proposer outside the chain
/// (`MAX_EXECUTION_PAYMENT`).
pub const ALL_PAYMENT: u64 = u64::MAX;
/// What a proposer's requests to builders are signed under (`DOMAIN_BUILDER_REQUEST_AUTH`).
pub const DOMAIN_BUILDER_REQUEST_AUTH: [u8; 4] = [0x0B, 0x00, 0x00, 0x01];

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

container! {
    /// A proposer's request to a builder, from Gloas on: for a bid or with its preferences.
    /// The builder checks the data, and that it is for its slot.
    BuilderRequestAuth {
        data: Seq<u8, AuthData>;
        /// The slot of the proposal, not when the request is signed.
        slot: u64;
    }
}

container! {
    SignedBuilderRequestAuth {
        message: BuilderRequestAuth;
        signature: Signature;
    }
}

container! {
    /// How a proposer counts what one builder offers.
    #[derive(Copy)]
    BuilderPreferences {
        /// In gwei, the most of a payment outside the chain that counts.
        max_execution_payment: u64;
    }
}

container! {
    /// What a builder gets at `submitBuilderPreferences`.
    BuilderPreferencesRequest {
        preferences: BuilderPreferences;
        auth: SignedBuilderRequestAuth;
    }
}

container! {
    /// One builder that a validator client asks its node to ask for a bid. The node sends the
    /// request as it is, and takes only bids from the keys listed, or from any if none are.
    BuilderEntry {
        /// Text.
        url: Seq<u8, UrlBytes>;
        auth: SignedBuilderRequestAuth;
        builder_pubkeys: Seq<Pubkey, BuilderPubkeys>;
        /// In gwei, as in `BuilderPreferences`.
        max_execution_payment: u64;
        /// In gwei, the least that a bid of this builder may pay.
        min_bid: u64;
        /// A percentage of the bid's value that is set against the node's own payload's.
        builder_boost_factor: u64;
    }
}

container! {
    /// What a validator client asks of builders when it wants a block. The first two are for
    /// bids from gossip.
    BuilderConfig {
        min_bid: u64;
        builder_boost_factor: u64;
        builders: Seq<BuilderEntry, BuilderEntries>;
    }
}

container! {
    /// One builder's preferences that a validator client asks its node to submit.
    BuilderPreferencesEntry {
        proposer_pubkey: Pubkey;
        /// Text.
        url: Seq<u8, UrlBytes>;
        auth: SignedBuilderRequestAuth;
        /// In gwei.
        max_execution_payment: u64;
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
