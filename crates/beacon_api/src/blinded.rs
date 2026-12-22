// How the containers of the builder API look in JSON: registrations, bids, blinded blocks
// and what a builder gives for one. Validators sign the first and the third, and nodes
// hand them on.

use crate::reading::{FromJson, Misread};
use crate::text::Object;
use crate::values::ToJson;
use json::Json;
use types::Spec;
use types::builder::*;

members! {
    ValidatorRegistration {
        fee_recipient;
        gas_limit;
        timestamp;
        pubkey;
    }
    SignedValidatorRegistration {
        message;
        signature;
    }
    BuilderBid {
        header;
        blob_kzg_commitments [from Deneb];
        execution_requests [from Electra];
        value as wide_number;
        pubkey;
    }
    SignedBuilderBid {
        message;
        signature;
    }
    BlindedBeaconBlockBody {
        randao_reveal;
        eth1_data;
        graffiti;
        proposer_slashings;
        attester_slashings;
        attestations;
        deposits;
        voluntary_exits;
        sync_aggregate [from Altair];
        execution_payload_header [from Bellatrix];
        bls_to_execution_changes [from Capella];
        blob_kzg_commitments [from Deneb];
        execution_requests [from Electra];
    }
    BlindedBeaconBlock {
        slot;
        proposer_index;
        parent_root;
        state_root;
        body;
    }
    SignedBlindedBeaconBlock {
        message;
        signature;
    }
    BlobsBundle {
        commitments;
        proofs;
        blobs;
    }
    ExecutionPayloadAndBlobsBundle {
        execution_payload;
        blobs_bundle;
    }
}
