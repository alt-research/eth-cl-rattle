// The lengths and limits of all sequences.
//
// Lists that EIP-7688 made progressive in Gloas keep their old limits before.

use crate::lists::Shape::{self, List, Progressive, Vector};
use crate::shapes;
use crate::spec::{Fork, Spec};

/// The length of a vector that came with a fork. Before, it's empty.
fn since(s: &Spec, fork: Fork, length: u64) -> Shape {
    Vector(if s.has(fork) { length } else { 0 })
}

/// A list whose limit doesn't show in its tree from Gloas on.
fn list(s: &Spec, limit: u64) -> Shape {
    if s.has(Fork::Gloas) {
        Progressive(Some(limit))
    } else {
        List(limit)
    }
}

/// A list that has no limit at all from Gloas on.
fn open_list(s: &Spec, limit: u64) -> Shape {
    if s.has(Fork::Gloas) {
        Progressive(None)
    } else {
        List(limit)
    }
}

/// The most validators that can sign one attestation.
fn signers(s: &Spec) -> u64 {
    if s.has(Fork::Electra) {
        s.max_validators_per_committee
            .saturating_mul(s.max_committees_per_slot)
    } else {
        s.max_validators_per_committee
    }
}

/// The members of a payload timeliness committee.
fn ptc_size(s: &Spec) -> u64 {
    if s.has(Fork::Izar) {
        s.ptc_size_izar
    } else {
        s.ptc_size
    }
}

/// The slots in a number of epochs.
fn epochs(s: &Spec, count: u64) -> u64 {
    s.slots_per_epoch.saturating_mul(count)
}

shapes! {
    // Blocks
    AggregationBits(s) = list(s, signers(s));
    AttestingIndices(s) = list(s, signers(s));
    CommitteeBits(s) = since(s, Fork::Electra, s.max_committees_per_slot);
    ProposerSlashings(s) = list(s, s.max_proposer_slashings);
    AttesterSlashings(s) = list(
        s,
        if s.has(Fork::Izar) {
            s.max_attester_slashings_izar
        } else if s.has(Fork::Electra) {
            s.max_attester_slashings_electra
        } else {
            s.max_attester_slashings
        },
    );
    Attestations(s) = list(
        s,
        if s.has(Fork::Izar) {
            s.max_attestations_izar
        } else if s.has(Fork::Electra) {
            s.max_attestations_electra
        } else {
            s.max_attestations
        },
    );
    Deposits(s) = list(s, if s.has(Fork::Gloas) { 0 } else { s.max_deposits });
    DepositProof(_s) = Vector(33);
    VoluntaryExits(s) = list(s, s.max_voluntary_exits);
    SyncCommitteeSize(s) = since(s, Fork::Altair, s.sync_committee_size);
    BlsToExecutionChanges(s) = list(s, s.max_bls_to_execution_changes);
    BlobCommitments(s) = list(s, s.max_blob_commitments_per_block);
    VersionedHashes(s) = List(s.max_blob_commitments_per_block);
    PayloadAttestations(s) = list(s, s.max_payload_attestations);
    PtcSize(s) = since(s, Fork::Gloas, ptc_size(s));
    PtcIndices(s) = List(ptc_size(s));
    PqSignatureSize(s) = since(s, Fork::Izar, 2264);
    PqSignatures(s) = Progressive(Some(signers(s)));
    VrfProofLength(s) = since(s, Fork::Izar, 33);

    // Execution
    ExtraData(s) = List(s.max_extra_data_bytes);
    Transaction(s) = open_list(s, s.max_bytes_per_transaction);
    Transactions(s) = list(s, s.max_transactions_per_payload);
    Withdrawals(s) = list(s, s.max_withdrawals_per_payload);
    BlockAccessList(_s) = Progressive(None);
    DepositRequests(s) = open_list(s, s.max_deposit_requests_per_payload);
    WithdrawalRequests(s) = list(s, s.max_withdrawal_requests_per_payload);
    ConsolidationRequests(s) = list(s, s.max_consolidation_requests_per_payload);
    BuilderDepositRequests(s) = Progressive(Some(s.max_builder_deposit_requests_per_payload));
    BuilderExitRequests(s) = Progressive(Some(s.max_builder_exit_requests_per_payload));
    ValidatorPqRequests(s) =
        Progressive(Some(s.max_validator_pq_registration_requests_per_payload));
    BuilderPqRequests(s) =
        Progressive(Some(s.max_builder_pq_registration_requests_per_payload));
    VoluntaryExitRequests(s) = Progressive(Some(s.max_voluntary_exit_requests_per_payload));
    SweepThresholdRequests(s) =
        Progressive(Some(s.max_set_sweep_threshold_requests_per_payload));

    // State
    HistoricalRootCount(s) = Vector(s.slots_per_historical_root);
    HistoricalRoots(s) = List(s.historical_roots_limit);
    Eth1DataVotes(s) = List(s.epochs_per_eth1_voting_period.saturating_mul(s.slots_per_epoch));
    Registry(s) = open_list(s, s.validator_registry_limit);
    RandaoMixes(s) = Vector(s.epochs_per_historical_vector);
    Slashings(s) = Vector(s.epochs_per_slashings_vector);
    PendingAttestations(s) = List(s.max_attestations.saturating_mul(s.slots_per_epoch));
    JustificationBits(_s) = Vector(4);
    PendingDeposits(s) = open_list(s, s.pending_deposits_limit);
    PendingPartialWithdrawals(s) = open_list(s, s.pending_partial_withdrawals_limit);
    PendingConsolidations(s) = open_list(s, s.pending_consolidations_limit);
    ProposerLookahead(s) =
        since(s, Fork::Fulu, epochs(s, s.min_seed_lookahead.saturating_add(1)));
    Unlimited(_s) = Progressive(None);
    PayloadAvailability(s) = since(s, Fork::Gloas, s.slots_per_historical_root);
    BuilderPayments(s) = since(s, Fork::Gloas, epochs(s, 2));
    AttestingSetIndices(s) = Progressive(Some(s.attesting_set_limit));
    AttestingSets(s) = since(s, Fork::Izar, s.attesting_set_epochs);
    PtcWindow(s) = since(s, Fork::Gloas, epochs(s, s.min_seed_lookahead.saturating_add(2)));

    // Network
    SyncSubcommittee(s) = Vector(s.sync_committee_size / 4);
    Blob(s) = Vector(s.field_elements_per_blob.saturating_mul(32));
    Cell(s) = Vector(s.field_elements_per_cell.saturating_mul(32));
    Column(s) = list(s, s.max_blob_commitments_per_block);
    BlobInclusionProof(s) = Vector(s.kzg_commitment_inclusion_proof_depth);
    BlobsInclusionProof(s) = Vector(s.kzg_commitments_inclusion_proof_depth);
    Columns(s) = List(s.number_of_columns);
    One(_s) = List(1);

    // Light client
    CurrentSyncCommitteeBranch(s) = Vector(sync_committee_depth(s));
    NextSyncCommitteeBranch(s) = Vector(sync_committee_depth(s));
    FinalityBranch(s) = Vector(if s.has(Fork::Gloas) {
        9
    } else if s.has(Fork::Electra) {
        7
    } else {
        6
    });
    ExecutionBranch(s) = if s.has(Fork::Gloas) {
        Vector(11)
    } else {
        since(s, Fork::Capella, 4)
    };
}

fn sync_committee_depth(s: &Spec) -> u64 {
    if s.has(Fork::Gloas) {
        11
    } else if s.has(Fork::Electra) {
        6
    } else {
        5
    }
}
