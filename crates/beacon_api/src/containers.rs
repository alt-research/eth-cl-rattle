// The members of all containers that the API shows, in the order of the specs.

use crate::contents::{BlockContents, EnvelopeContents, LateBlockContents, SignedBlockContents};
use crate::reading::{FromJson, Misread};
use crate::text::Object;
use crate::values::ToJson;
use json::Json;
use types::beacon::*;
use types::light::*;
use types::network::*;
use types::{EarlyValidator, Fork, PqValidator, Spec, Validator};

impl ToJson for Validator {
    fn put_json(&self, s: &Spec, out: &mut Vec<u8>) {
        if s.has(Fork::Izar) {
            self.post_quantum().put_json(s, out);
        } else {
            self.early().put_json(s, out);
        }
    }
}

impl FromJson for Validator {
    fn from_json(s: &Spec, value: &Json) -> Result<Validator, Misread> {
        if s.has(Fork::Izar) {
            Ok(Validator::from(PqValidator::from_json(s, value)?))
        } else {
            Ok(Validator::from(EarlyValidator::from_json(s, value)?))
        }
    }
}

members! {
    ForkRecord {
        previous_version;
        current_version;
        epoch;
    }
    Checkpoint {
        epoch;
        root;
    }
    EarlyValidator {
        pubkey;
        withdrawal_credentials;
        effective_balance;
        slashed;
        activation_eligibility_epoch;
        activation_epoch;
        exit_epoch;
        withdrawable_epoch;
    }
    PqValidator {
        version;
        pq_pubkey named pubkey;
        vrf_root;
        execution_address;
        max_effective_balance;
        effective_balance;
        slashed;
        activation_eligibility_epoch;
        activation_epoch;
        exit_epoch;
        withdrawable_epoch;
    }
    DataColumnSidecar {
        index;
        column;
        kzg_commitments [until Gloas];
        kzg_proofs;
        signed_block_header [until Gloas];
        kzg_commitments_inclusion_proof [until Gloas];
        slot [from Gloas];
        beacon_block_root [from Gloas];
    }
    AttestationData {
        slot;
        index;
        beacon_block_root;
        source;
        target;
    }
    IndexedAttestation {
        attesting_indices;
        data;
        signature [replaced in Izar];
        pq_signatures named signature [from Izar];
    }
    PendingAttestation {
        aggregation_bits;
        data;
        inclusion_delay;
        proposer_index;
    }
    Attestation {
        aggregation_bits;
        data;
        signature [replaced in Izar];
        pq_signatures named signature [from Izar];
        committee_bits [from Electra];
    }
    Eth1Data {
        deposit_root;
        deposit_count;
        block_hash;
    }
    HistoricalBatch {
        block_roots;
        state_roots;
    }
    HistoricalSummary {
        block_summary_root;
        state_summary_root;
    }
    DepositData {
        pubkey;
        withdrawal_credentials;
        amount;
        signature;
    }
    Deposit {
        proof;
        data;
    }
    BeaconBlockHeader {
        slot;
        proposer_index;
        parent_root;
        state_root;
        body_root;
    }
    SignedBeaconBlockHeader {
        message;
        signature [replaced in Izar];
        pq_signature named signature [from Izar];
    }
    ProposerSlashing {
        signed_header_1;
        signed_header_2;
    }
    AttesterSlashing {
        attestation_1;
        attestation_2;
    }
    VoluntaryExit {
        epoch;
        validator_index;
    }
    SignedVoluntaryExit {
        message;
        signature;
    }
    SyncAggregate {
        sync_committee_bits;
        sync_committee_signature;
    }
    SyncCommittee {
        pubkeys;
        aggregate_pubkey;
    }
    Withdrawal {
        index;
        validator_index;
        address;
        amount;
    }
    BlsToExecutionChange {
        validator_index;
        from_bls_pubkey;
        to_execution_address;
    }
    SignedBlsToExecutionChange {
        message;
        signature;
    }
    ExecutionPayload {
        parent_hash;
        fee_recipient;
        state_root;
        receipts_root;
        logs_bloom;
        prev_randao;
        block_number;
        gas_limit;
        gas_used;
        timestamp;
        extra_data;
        base_fee_per_gas as wide_number;
        block_hash;
        transactions;
        withdrawals [from Capella];
        blob_gas_used [from Deneb];
        excess_blob_gas [from Deneb];
        block_access_list [from Gloas];
        slot_number [from Gloas];
    }
    ExecutionPayloadHeader {
        parent_hash;
        fee_recipient;
        state_root;
        receipts_root;
        logs_bloom;
        prev_randao;
        block_number;
        gas_limit;
        gas_used;
        timestamp;
        extra_data;
        base_fee_per_gas as wide_number;
        block_hash;
        transactions_root;
        withdrawals_root [from Capella];
        blob_gas_used [from Deneb];
        excess_blob_gas [from Deneb];
    }
    DepositRequest {
        pubkey;
        withdrawal_credentials;
        amount;
        signature;
        index;
    }
    WithdrawalRequest {
        source_address;
        validator_pubkey;
        amount;
    }
    ConsolidationRequest {
        source_address;
        source_pubkey;
        target_pubkey;
    }
    BuilderDepositRequest {
        pubkey;
        withdrawal_credentials;
        amount;
        signature;
    }
    BuilderExitRequest {
        source_address;
        pubkey;
    }
    ValidatorPqRegistrationRequest {
        source_address;
        validator_pubkey;
        pq_data;
        sweep_threshold;
    }
    BuilderPqRegistrationRequest {
        source_address;
        builder_pubkey;
        pq_data;
    }
    VoluntaryExitRequest {
        pubkey;
    }
    SetSweepThresholdRequest {
        source_address;
        validator_pubkey;
        threshold;
    }
    AttestingSet {
        epoch;
        core;
        orbit;
        orbit_candidate_count;
    }
    ExecutionRequests {
        deposits;
        withdrawals;
        consolidations;
        builder_deposits [from Gloas];
        builder_exits [from Gloas];
        validator_pq_registrations [from Heze];
        builder_pq_registrations [from Heze];
        voluntary_exits [from Izar];
        sweep_thresholds [from Izar];
    }
    ExecutionPayloadBid {
        parent_block_hash;
        parent_block_root;
        block_hash;
        prev_randao;
        fee_recipient;
        gas_limit;
        builder_index;
        slot;
        value;
        execution_payment;
        blob_kzg_commitments;
        execution_requests_root;
    }
    SignedExecutionPayloadBid {
        message;
        signature [replaced in Izar];
        pq_signature named signature [from Izar];
    }
    ExecutionPayloadEnvelope {
        payload;
        execution_requests;
        builder_index;
        beacon_block_root;
        parent_beacon_block_root;
    }
    SignedExecutionPayloadEnvelope {
        message;
        signature [replaced in Izar];
        pq_signature named signature [from Izar];
    }
    PayloadAttestationData {
        beacon_block_root;
        slot;
        payload_present;
        blob_data_available;
    }
    PayloadAttestation {
        aggregation_bits;
        data;
        signature;
    }
    IndexedPayloadAttestation {
        attesting_indices;
        data;
        signature;
    }
    BeaconBlockBody {
        randao_reveal [replaced in Izar];
        vrf_reveal named randao_reveal [from Izar];
        eth1_data [until Heze];
        graffiti;
        proposer_slashings;
        attester_slashings;
        attestations;
        deposits [until Heze];
        voluntary_exits [until Izar];
        sync_aggregate [from Altair until Izar];
        execution_payload [from Bellatrix until Gloas];
        bls_to_execution_changes [from Capella until Izar];
        blob_kzg_commitments [from Deneb until Gloas];
        execution_requests [from Electra until Gloas];
        signed_execution_payload_bid [from Gloas];
        payload_attestations [from Gloas until Izar];
        parent_execution_requests [from Gloas];
    }
    BeaconBlock {
        slot;
        proposer_index;
        parent_root;
        state_root;
        body;
    }
    SignedBeaconBlock {
        message;
        signature [replaced in Izar];
        pq_signature named signature [from Izar];
    }
    PendingDeposit {
        pubkey;
        withdrawal_credentials;
        amount;
        signature;
        slot;
    }
    PendingPartialWithdrawal {
        validator_index;
        amount;
        withdrawable_epoch;
    }
    PendingConsolidation {
        source_index;
        target_index;
    }
    Builder {
        pubkey [replaced in Izar];
        pq_pubkey named pubkey [from Izar];
        version;
        execution_address;
        balance;
        deposit_epoch;
        withdrawable_epoch;
    }
    BuilderPendingWithdrawal {
        fee_recipient;
        amount;
        builder_index;
    }
    BuilderPendingPayment {
        weight;
        withdrawal;
        proposer_index;
    }
    ValidatorPqRegistration {
        validator_index;
        pq_data;
        target_index;
        sweep_threshold;
        slot;
    }
    BuilderPqRegistration {
        builder_pubkey;
        pq_data;
        slot;
    }
    BeaconState {
        genesis_time;
        genesis_validators_root;
        slot;
        fork;
        latest_block_header;
        block_roots;
        state_roots;
        historical_roots;
        eth1_data [until Heze];
        eth1_data_votes [until Heze];
        eth1_deposit_index [until Heze];
        validators;
        balances;
        randao_mixes;
        slashings;
        previous_epoch_attestations [until Altair];
        current_epoch_attestations [until Altair];
        previous_epoch_participation [from Altair];
        current_epoch_participation [from Altair];
        justification_bits;
        previous_justified_checkpoint;
        current_justified_checkpoint;
        finalized_checkpoint;
        inactivity_scores [from Altair];
        current_sync_committee [from Altair until Izar];
        next_sync_committee [from Altair until Izar];
        latest_execution_payload_header [from Bellatrix until Gloas];
        latest_block_hash [from Gloas];
        next_withdrawal_index [from Capella];
        next_withdrawal_validator_index [from Capella];
        historical_summaries [from Capella];
        deposit_requests_start_index [from Electra until Heze];
        deposit_balance_to_consume [from Electra];
        exit_balance_to_consume [from Electra];
        earliest_exit_epoch [from Electra];
        consolidation_balance_to_consume [from Electra];
        earliest_consolidation_epoch [from Electra];
        pending_deposits [from Electra];
        pending_partial_withdrawals [from Electra];
        pending_consolidations [from Electra];
        proposer_lookahead [from Fulu];
        builders [from Gloas];
        next_withdrawal_builder_index [from Gloas];
        execution_payload_availability [from Gloas];
        builder_pending_payments [from Gloas];
        builder_pending_withdrawals [from Gloas];
        latest_execution_payload_bid [from Gloas];
        payload_expected_withdrawals [from Gloas];
        ptc_window [from Gloas];
        validator_pq_registrations [from Heze until Izar];
        builder_pq_registrations [from Heze until Izar];
        attesting_sets [from Izar];
        core_entry_balance [from Izar];
    }
    SingleAttestation {
        committee_index;
        attester_index;
        data;
        signature [replaced in Izar];
        pq_signature named signature [from Izar];
    }
    SyncCommitteeContribution {
        slot;
        beacon_block_root;
        subcommittee_index;
        aggregation_bits;
        signature;
    }
    AggregateAndProof {
        aggregator_index;
        aggregate;
        selection_proof;
    }
    SignedAggregateAndProof {
        message;
        signature;
    }
    SyncCommitteeMessage {
        slot;
        beacon_block_root;
        validator_index;
        signature;
    }
    ContributionAndProof {
        aggregator_index;
        contribution;
        selection_proof;
    }
    SignedContributionAndProof {
        message;
        signature;
    }
    PayloadAttestationMessage {
        validator_index;
        data;
        signature [replaced in Izar];
        pq_signature named signature [from Izar];
    }
    ProposerPreferences {
        dependent_root;
        proposal_slot;
        validator_index;
        fee_recipient;
        target_gas_limit;
    }
    SignedProposerPreferences {
        message;
        signature [replaced in Izar];
        pq_signature named signature [from Izar];
    }
    LightClientHeader {
        beacon;
        execution [from Capella until Gloas];
        execution_block_hash [from Gloas];
        execution_branch [from Capella];
    }
    LightClientBootstrap {
        header;
        current_sync_committee;
        current_sync_committee_branch;
    }
    LightClientUpdate {
        attested_header;
        next_sync_committee;
        next_sync_committee_branch;
        finalized_header;
        finality_branch;
        sync_aggregate;
        signature_slot;
    }
    LightClientFinalityUpdate {
        attested_header;
        finalized_header;
        finality_branch;
        sync_aggregate;
        signature_slot;
    }
    LightClientOptimisticUpdate {
        attested_header;
        sync_aggregate;
        signature_slot;
    }
    BlockContents {
        block;
        kzg_proofs;
        blobs;
    }
    LateBlockContents {
        block;
        execution_payload_envelope;
        kzg_proofs;
        blobs;
    }
    EnvelopeContents {
        signed_execution_payload_envelope;
        kzg_proofs;
        blobs;
    }
    SignedBlockContents {
        signed_block;
        kzg_proofs;
        blobs;
    }
}
