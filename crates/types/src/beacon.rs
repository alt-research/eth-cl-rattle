// The state, blocks, and all that is in them.

use crate::container;
use crate::lists::{Bits, Memo, Seq, Tracked};
use crate::{Address, PqPubkey, PqSignature, Pubkey, Root, Signature, VrfProof, shape};

container! {
    #[derive(Copy)]
    ForkRecord {
        previous_version: [u8; 4];
        current_version: [u8; 4];
        epoch: u64;
    }
}

container! {
    ForkData {
        current_version: [u8; 4];
        genesis_validators_root: Root;
    }
}

container! {
    SigningData {
        object_root: Root;
        domain: Root;
    }
}

container! {
    #[derive(Copy, Eq, Hash, Debug)]
    Checkpoint {
        epoch: u64;
        root: Root;
    }
}

container! {
    Validator progressive from Izar {
        pubkey: Pubkey [replaced in Izar];
        withdrawal_credentials: Root [replaced in Izar];
        version: u8 [from Izar];
        pq_pubkey: PqPubkey [from Izar];
        /// The root of a tree of secrets, one for each slot.
        vrf_root: PqPubkey [from Izar];
        /// Zero if withdrawals had no address before Izar.
        execution_address: Address [from Izar];
        max_effective_balance: u64 [from Izar];
        effective_balance: u64;
        slashed: bool;
        activation_eligibility_epoch: u64;
        activation_epoch: u64;
        exit_epoch: u64;
        withdrawable_epoch: u64;
    }
}

container! {
    #[derive(Copy, Eq, Hash)]
    AttestationData {
        slot: u64;
        /// The committee before Electra. From Gloas on, whether the payload
        /// was there.
        index: u64;
        beacon_block_root: Root;
        source: Checkpoint;
        target: Checkpoint;
    }
}

container! {
    IndexedAttestation progressive from Gloas {
        attesting_indices: Seq<u64, shape::AttestingIndices>;
        data: AttestationData;
        signature: Signature [replaced in Izar];
        /// One for each validator, in their order.
        pq_signatures: Seq<PqSignature, shape::PqSignatures> [from Izar];
    }
}

container! {
    PendingAttestation {
        aggregation_bits: Bits<shape::AggregationBits>;
        data: AttestationData;
        inclusion_delay: u64;
        proposer_index: u64;
    }
}

container! {
    Attestation progressive from Gloas {
        aggregation_bits: Bits<shape::AggregationBits>;
        data: AttestationData;
        signature: Signature [replaced in Izar];
        /// One for each validator that votes, in the order of their indices.
        pq_signatures: Seq<PqSignature, shape::PqSignatures> [from Izar];
        committee_bits: Bits<shape::CommitteeBits> [from Electra];
    }
}

container! {
    #[derive(Copy)]
    Eth1Data {
        deposit_root: Root;
        deposit_count: u64;
        block_hash: Root;
    }
}

container! {
    HistoricalBatch {
        block_roots: Seq<Root, shape::HistoricalRootCount>;
        state_roots: Seq<Root, shape::HistoricalRootCount>;
    }
}

container! {
    HistoricalSummary {
        block_summary_root: Root;
        state_summary_root: Root;
    }
}

container! {
    DepositMessage {
        pubkey: Pubkey;
        withdrawal_credentials: Root;
        amount: u64;
    }
}

container! {
    DepositData {
        pubkey: Pubkey;
        withdrawal_credentials: Root;
        amount: u64;
        signature: Signature;
    }
}

container! {
    Deposit {
        proof: Seq<Root, shape::DepositProof>;
        data: DepositData;
    }
}

container! {
    #[derive(Copy)]
    BeaconBlockHeader {
        slot: u64;
        proposer_index: u64;
        parent_root: Root;
        state_root: Root;
        body_root: Root;
    }
}

container! {
    SignedBeaconBlockHeader {
        message: BeaconBlockHeader;
        signature: Signature [replaced in Izar];
        pq_signature: PqSignature [from Izar];
    }
}

container! {
    ProposerSlashing {
        signed_header_1: SignedBeaconBlockHeader;
        signed_header_2: SignedBeaconBlockHeader;
    }
}

container! {
    AttesterSlashing {
        attestation_1: IndexedAttestation;
        attestation_2: IndexedAttestation;
    }
}

container! {
    VoluntaryExit {
        epoch: u64;
        validator_index: u64;
    }
}

container! {
    SignedVoluntaryExit {
        message: VoluntaryExit;
        signature: Signature;
    }
}

container! {
    SyncAggregate {
        sync_committee_bits: Bits<shape::SyncCommitteeSize>;
        sync_committee_signature: Signature;
    }
}

container! {
    SyncCommittee {
        pubkeys: Seq<Pubkey, shape::SyncCommitteeSize>;
        aggregate_pubkey: Pubkey;
    }
}

container! {
    Withdrawal {
        index: u64;
        validator_index: u64;
        address: Address;
        amount: u64;
    }
}

container! {
    BlsToExecutionChange {
        validator_index: u64;
        from_bls_pubkey: Pubkey;
        to_execution_address: Address;
    }
}

container! {
    SignedBlsToExecutionChange {
        message: BlsToExecutionChange;
        signature: Signature;
    }
}

pub type Transaction = Seq<u8, shape::Transaction>;

container! {
    ExecutionPayload progressive from Gloas {
        parent_hash: Root;
        fee_recipient: Address;
        state_root: Root;
        receipts_root: Root;
        logs_bloom: [u8; 256];
        prev_randao: Root;
        block_number: u64;
        gas_limit: u64;
        gas_used: u64;
        timestamp: u64;
        extra_data: Seq<u8, shape::ExtraData>;
        /// Little-endian.
        base_fee_per_gas: [u8; 32];
        block_hash: Root;
        transactions: Seq<Transaction, shape::Transactions>;
        withdrawals: Seq<Withdrawal, shape::Withdrawals> [from Capella];
        blob_gas_used: u64 [from Deneb];
        excess_blob_gas: u64 [from Deneb];
        block_access_list: Seq<u8, shape::BlockAccessList> [from Gloas];
        slot_number: u64 [from Gloas];
    }
}

container! {
    ExecutionPayloadHeader {
        parent_hash: Root;
        fee_recipient: Address;
        state_root: Root;
        receipts_root: Root;
        logs_bloom: [u8; 256];
        prev_randao: Root;
        block_number: u64;
        gas_limit: u64;
        gas_used: u64;
        timestamp: u64;
        extra_data: Seq<u8, shape::ExtraData>;
        /// Little-endian.
        base_fee_per_gas: [u8; 32];
        block_hash: Root;
        transactions_root: Root;
        withdrawals_root: Root [from Capella];
        blob_gas_used: u64 [from Deneb];
        excess_blob_gas: u64 [from Deneb];
    }
}

container! {
    DepositRequest {
        pubkey: Pubkey;
        withdrawal_credentials: Root;
        amount: u64;
        signature: Signature;
        index: u64;
    }
}

container! {
    WithdrawalRequest {
        source_address: Address;
        validator_pubkey: Pubkey;
        amount: u64;
    }
}

container! {
    ConsolidationRequest {
        source_address: Address;
        source_pubkey: Pubkey;
        target_pubkey: Pubkey;
    }
}

container! {
    BuilderDepositRequest {
        pubkey: Pubkey;
        withdrawal_credentials: Root;
        amount: u64;
        signature: Signature;
    }
}

container! {
    BuilderExitRequest {
        source_address: Address;
        pubkey: Pubkey;
    }
}

container! {
    ValidatorPqRegistrationRequest {
        source_address: Address;
        validator_pubkey: Pubkey;
        pq_data: [u8; 80];
        sweep_threshold: u16;
    }
}

container! {
    BuilderPqRegistrationRequest {
        source_address: Address;
        builder_pubkey: Pubkey;
        pq_data: [u8; 40];
    }
}

container! {
    VoluntaryExitRequest {
        pubkey: PqPubkey;
    }
}

container! {
    SetSweepThresholdRequest {
        source_address: Address;
        validator_pubkey: PqPubkey;
        threshold: u64;
    }
}

container! {
    ExecutionRequests progressive from Gloas {
        deposits: Seq<DepositRequest, shape::DepositRequests>;
        withdrawals: Seq<WithdrawalRequest, shape::WithdrawalRequests>;
        consolidations: Seq<ConsolidationRequest, shape::ConsolidationRequests>;
        builder_deposits:
            Seq<BuilderDepositRequest, shape::BuilderDepositRequests> [from Gloas];
        builder_exits: Seq<BuilderExitRequest, shape::BuilderExitRequests> [from Gloas];
        validator_pq_registrations:
            Seq<ValidatorPqRegistrationRequest, shape::ValidatorPqRequests> [from Heze];
        builder_pq_registrations:
            Seq<BuilderPqRegistrationRequest, shape::BuilderPqRequests> [from Heze];
        voluntary_exits: Seq<VoluntaryExitRequest, shape::VoluntaryExitRequests> [from Izar];
        sweep_thresholds:
            Seq<SetSweepThresholdRequest, shape::SweepThresholdRequests> [from Izar];
    }
}

container! {
    /// What the execution layer has to check for a block.
    NewPayloadRequest progressive from Gloas {
        execution_payload: ExecutionPayload;
        versioned_hashes: Seq<Root, shape::VersionedHashes> [from Deneb];
        parent_beacon_block_root: Root [from Deneb];
        execution_requests: ExecutionRequests [from Electra];
    }
}

container! {
    ExecutionPayloadBid progressive from Gloas {
        parent_block_hash: Root;
        parent_block_root: Root;
        block_hash: Root;
        prev_randao: Root;
        fee_recipient: Address;
        gas_limit: u64;
        builder_index: u64;
        slot: u64;
        value: u64;
        execution_payment: u64;
        blob_kzg_commitments: Seq<Pubkey, shape::BlobCommitments>;
        execution_requests_root: Root;
    }
}

container! {
    SignedExecutionPayloadBid {
        message: ExecutionPayloadBid;
        signature: Signature [replaced in Izar];
        pq_signature: PqSignature [from Izar];
    }
}

container! {
    ExecutionPayloadEnvelope progressive from Gloas {
        payload: ExecutionPayload;
        execution_requests: ExecutionRequests;
        builder_index: u64;
        beacon_block_root: Root;
        parent_beacon_block_root: Root;
    }
}

container! {
    SignedExecutionPayloadEnvelope {
        message: ExecutionPayloadEnvelope;
        signature: Signature [replaced in Izar];
        pq_signature: PqSignature [from Izar];
    }
}

container! {
    #[derive(Copy)]
    PayloadAttestationData {
        beacon_block_root: Root;
        slot: u64;
        payload_present: bool;
        blob_data_available: bool;
    }
}

container! {
    PayloadAttestation progressive from Gloas {
        aggregation_bits: Bits<shape::PtcSize>;
        data: PayloadAttestationData;
        signature: Signature;
    }
}

container! {
    IndexedPayloadAttestation progressive from Gloas {
        attesting_indices: Seq<u64, shape::PtcIndices>;
        data: PayloadAttestationData;
        signature: Signature;
    }
}

container! {
    BeaconBlockBody progressive from Gloas {
        randao_reveal: Signature [replaced in Izar];
        vrf_reveal: VrfProof [from Izar];
        eth1_data: Eth1Data [until Heze];
        graffiti: Root;
        proposer_slashings: Seq<ProposerSlashing, shape::ProposerSlashings>;
        attester_slashings: Seq<AttesterSlashing, shape::AttesterSlashings>;
        attestations: Seq<Attestation, shape::Attestations>;
        deposits: Seq<Deposit, shape::Deposits> [until Heze];
        voluntary_exits: Seq<SignedVoluntaryExit, shape::VoluntaryExits> [until Izar];
        sync_aggregate: SyncAggregate [from Altair until Izar];
        execution_payload: ExecutionPayload [from Bellatrix until Gloas];
        bls_to_execution_changes:
            Seq<SignedBlsToExecutionChange, shape::BlsToExecutionChanges>
                [from Capella until Izar];
        blob_kzg_commitments: Seq<Pubkey, shape::BlobCommitments> [from Deneb until Gloas];
        execution_requests: ExecutionRequests [from Electra until Gloas];
        signed_execution_payload_bid: SignedExecutionPayloadBid [from Gloas];
        payload_attestations:
            Seq<PayloadAttestation, shape::PayloadAttestations> [from Gloas until Izar];
        parent_execution_requests: ExecutionRequests [from Gloas];
    }
}

container! {
    BeaconBlock {
        slot: u64;
        proposer_index: u64;
        parent_root: Root;
        state_root: Root;
        body: BeaconBlockBody;
    }
}

container! {
    SignedBeaconBlock {
        message: BeaconBlock;
        signature: Signature [replaced in Izar];
        pq_signature: PqSignature [from Izar];
    }
}

container! {
    PendingDeposit {
        pubkey: Pubkey;
        withdrawal_credentials: Root;
        amount: u64;
        signature: Signature;
        slot: u64;
    }
}

container! {
    PendingPartialWithdrawal {
        validator_index: u64;
        amount: u64;
        withdrawable_epoch: u64;
    }
}

container! {
    PendingConsolidation {
        source_index: u64;
        target_index: u64;
    }
}

container! {
    Builder {
        pubkey: Pubkey [replaced in Izar];
        pq_pubkey: PqPubkey [from Izar];
        version: u8;
        execution_address: Address;
        balance: u64;
        deposit_epoch: u64;
        withdrawable_epoch: u64;
    }
}

container! {
    #[derive(Copy)]
    BuilderPendingWithdrawal {
        fee_recipient: Address;
        amount: u64;
        builder_index: u64;
    }
}

container! {
    #[derive(Copy)]
    BuilderPendingPayment {
        weight: u64;
        withdrawal: BuilderPendingWithdrawal;
        proposer_index: u64;
    }
}

container! {
    ValidatorPqRegistration {
        validator_index: u64;
        pq_data: [u8; 80];
        target_index: u64;
        sweep_threshold: u16;
        slot: u64;
    }
}

container! {
    BuilderPqRegistration {
        builder_pubkey: Pubkey;
        pq_data: [u8; 40];
        slot: u64;
    }
}

container! {
    /// The validators that vote in an epoch (EIP-8558).
    AttestingSet {
        epoch: u64;
        /// Those with the most stake, which decide what is final, the first ones first.
        core: Seq<u64, shape::AttestingSetIndices>;
        /// Some of the others, by their index.
        orbit: Seq<u64, shape::AttestingSetIndices>;
        /// How many the orbit was drawn from.
        orbit_candidate_count: u64;
    }
}

/// All validators, by their index.
pub type Validators = Tracked<Validator, shape::Registry>;

/// The members of a payload timeliness committee.
pub type Ptc = Seq<u64, shape::PtcSize>;

container! {
    BeaconState progressive from Gloas {
        genesis_time: u64;
        genesis_validators_root: Root;
        slot: u64;
        fork: ForkRecord;
        latest_block_header: BeaconBlockHeader;
        block_roots: Tracked<Root, shape::HistoricalRootCount>;
        state_roots: Tracked<Root, shape::HistoricalRootCount>;
        historical_roots: Tracked<Root, shape::HistoricalRoots>;
        eth1_data: Eth1Data [until Heze];
        eth1_data_votes: Tracked<Eth1Data, shape::Eth1DataVotes> [until Heze];
        eth1_deposit_index: u64 [until Heze];
        validators: Validators;
        balances: Tracked<u64, shape::Registry>;
        randao_mixes: Tracked<Root, shape::RandaoMixes>;
        slashings: Tracked<u64, shape::Slashings>;
        previous_epoch_attestations:
            Tracked<PendingAttestation, shape::PendingAttestations> [until Altair];
        current_epoch_attestations:
            Tracked<PendingAttestation, shape::PendingAttestations> [until Altair];
        previous_epoch_participation: Tracked<u8, shape::Registry> [from Altair];
        current_epoch_participation: Tracked<u8, shape::Registry> [from Altair];
        justification_bits: Bits<shape::JustificationBits>;
        previous_justified_checkpoint: Checkpoint;
        current_justified_checkpoint: Checkpoint;
        finalized_checkpoint: Checkpoint;
        inactivity_scores: Tracked<u64, shape::Registry> [from Altair];
        current_sync_committee: Memo<SyncCommittee> [from Altair until Izar];
        next_sync_committee: Memo<SyncCommittee> [from Altair until Izar];
        latest_execution_payload_header: ExecutionPayloadHeader [from Bellatrix until Gloas];
        latest_block_hash: Root [from Gloas];
        next_withdrawal_index: u64 [from Capella];
        next_withdrawal_validator_index: u64 [from Capella];
        historical_summaries: Tracked<HistoricalSummary, shape::HistoricalRoots> [from Capella];
        deposit_requests_start_index: u64 [from Electra until Heze];
        deposit_balance_to_consume: u64 [from Electra];
        exit_balance_to_consume: u64 [from Electra];
        earliest_exit_epoch: u64 [from Electra];
        consolidation_balance_to_consume: u64 [from Electra];
        earliest_consolidation_epoch: u64 [from Electra];
        pending_deposits: Tracked<PendingDeposit, shape::PendingDeposits> [from Electra];
        pending_partial_withdrawals:
            Tracked<PendingPartialWithdrawal, shape::PendingPartialWithdrawals> [from Electra];
        pending_consolidations:
            Tracked<PendingConsolidation, shape::PendingConsolidations> [from Electra];
        proposer_lookahead: Seq<u64, shape::ProposerLookahead> [from Fulu];
        builders: Tracked<Builder, shape::Unlimited> [from Gloas];
        next_withdrawal_builder_index: u64 [from Gloas];
        execution_payload_availability: Bits<shape::PayloadAvailability> [from Gloas];
        builder_pending_payments:
            Tracked<BuilderPendingPayment, shape::BuilderPayments> [from Gloas];
        builder_pending_withdrawals:
            Tracked<BuilderPendingWithdrawal, shape::Unlimited> [from Gloas];
        latest_execution_payload_bid: ExecutionPayloadBid [from Gloas];
        payload_expected_withdrawals: Seq<Withdrawal, shape::Withdrawals> [from Gloas];
        ptc_window: Tracked<Ptc, shape::PtcWindow> [from Gloas];
        validator_pq_registrations:
            Tracked<ValidatorPqRegistration, shape::Unlimited> [from Heze until Izar];
        builder_pq_registrations:
            Tracked<BuilderPqRegistration, shape::Unlimited> [from Heze until Izar];
        /// Those of the last epoch, this one and the next, by the epoch modulo their number.
        attesting_sets: Seq<AttestingSet, shape::AttestingSets> [from Izar];
        core_entry_balance: u64 [from Izar];
    }
}

/// What a proposer reveals for the chain's randomness.
#[derive(Clone, PartialEq)]
pub enum Reveal {
    /// Its signature of the epoch, until Izar.
    Signature(Signature),
    /// The secret that it chose for the slot long ago, with the proof of that. From Izar on.
    Secret(VrfProof),
}

/// A key of the new kind where one of the old kind fits: after eight zeros, with which no old
/// one starts. Deposits have it like this.
pub fn as_pubkey(key: &PqPubkey) -> Pubkey {
    let mut pubkey = [0; 48];
    pubkey[8..].copy_from_slice(key);
    pubkey
}

/// The other way around, if it is a new one.
pub fn key_in(pubkey: &Pubkey) -> Option<PqPubkey> {
    if pubkey[..8] != [0; 8] {
        return None;
    }
    let mut key = [0; 40];
    key.copy_from_slice(&pubkey[8..]);
    Some(key)
}

impl Validator {
    /// Its key of either kind.
    pub fn any_key(&self, s: &crate::Spec) -> Pubkey {
        if s.has(crate::Fork::Izar) {
            as_pubkey(&self.pq_pubkey)
        } else {
            self.pubkey
        }
    }
}

impl Builder {
    /// Its key of either kind.
    pub fn any_key(&self, s: &crate::Spec) -> Pubkey {
        if s.has(crate::Fork::Izar) {
            as_pubkey(&self.pq_pubkey)
        } else {
            self.pubkey
        }
    }
}
