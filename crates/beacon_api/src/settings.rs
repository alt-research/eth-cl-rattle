// The settings that `config/spec` lists: those of the network, and the constants
// of the specs.

use crate::text::{Object, put_hex, put_number, put_text, put_wide_number};
use json::Json;
use types::{FORKS, Fork, Spec};

/// Names the settings that are whole numbers. A test compares them with the
/// fields of `Spec`.
macro_rules! numbers {
    ($($name:ident,)*) => {
        fn numbers(s: &Spec) -> Vec<(&'static str, u64)> {
            vec![$((stringify!($name), s.$name),)*]
        }

        #[cfg(test)]
        pub(crate) fn number_names() -> Vec<&'static str> {
            vec![$(stringify!($name),)*]
        }
    };
}

numbers! {
    max_committees_per_slot, target_committee_size, max_validators_per_committee,
    shuffle_round_count, hysteresis_quotient, hysteresis_downward_multiplier,
    hysteresis_upward_multiplier, min_deposit_amount, max_effective_balance,
    effective_balance_increment, min_attestation_inclusion_delay, slots_per_epoch,
    min_seed_lookahead, max_seed_lookahead, epochs_per_eth1_voting_period,
    slots_per_historical_root, min_epochs_to_inactivity_penalty, epochs_per_historical_vector,
    epochs_per_slashings_vector, historical_roots_limit, validator_registry_limit,
    base_reward_factor, whistleblower_reward_quotient, proposer_reward_quotient,
    inactivity_penalty_quotient, min_slashing_penalty_quotient,
    proportional_slashing_multiplier, max_proposer_slashings, max_attester_slashings,
    max_attestations, max_deposits, max_voluntary_exits, inactivity_penalty_quotient_altair,
    min_slashing_penalty_quotient_altair, proportional_slashing_multiplier_altair,
    sync_committee_size, epochs_per_sync_committee_period, min_sync_committee_participants,
    update_timeout, inactivity_penalty_quotient_bellatrix,
    min_slashing_penalty_quotient_bellatrix, proportional_slashing_multiplier_bellatrix,
    max_bytes_per_transaction, max_transactions_per_payload, bytes_per_logs_bloom,
    max_extra_data_bytes, max_bls_to_execution_changes, max_withdrawals_per_payload,
    max_validators_per_withdrawals_sweep, max_blob_commitments_per_block,
    kzg_commitment_inclusion_proof_depth, field_elements_per_blob, min_activation_balance,
    max_effective_balance_electra, min_slashing_penalty_quotient_electra,
    whistleblower_reward_quotient_electra, pending_deposits_limit,
    pending_partial_withdrawals_limit, pending_consolidations_limit,
    max_attester_slashings_electra, max_attestations_electra, max_deposit_requests_per_payload,
    max_withdrawal_requests_per_payload, max_consolidation_requests_per_payload,
    max_pending_partials_per_withdrawals_sweep, max_pending_deposits_per_epoch,
    kzg_commitments_inclusion_proof_depth, field_elements_per_cell, field_elements_per_ext_blob,
    cells_per_ext_blob, number_of_columns, ptc_size, max_payload_attestations,
    max_builder_deposit_requests_per_payload, max_builder_exit_requests_per_payload,
    max_builders_per_withdrawals_sweep, max_validator_pq_registration_requests_per_payload,
    max_builder_pq_registration_requests_per_payload, ptc_size_izar, attesting_set_epochs,
    attesting_set_limit, max_effective_balance_izar, max_attestations_izar,
    max_attestation_signatures_per_block, max_attester_slashing_signatures_per_block,
    max_orbit_attestation_signatures_per_block, max_attester_slashings_izar,
    terminal_block_hash_activation_epoch,
    min_genesis_active_validator_count, min_genesis_time, genesis_delay, slot_duration_ms,
    seconds_per_eth1_block, min_validator_withdrawability_delay, shard_committee_period,
    eth1_follow_distance, proposer_reorg_cutoff_bps, attestation_due_bps, aggregate_due_bps,
    sync_message_due_bps, contribution_due_bps, min_builder_withdrawability_delay,
    attestation_due_bps_gloas, aggregate_due_bps_gloas, sync_message_due_bps_gloas,
    contribution_due_bps_gloas, payload_due_bps, payload_attestation_due_bps,
    inactivity_score_bias, inactivity_score_recovery_rate, ejection_balance,
    min_per_epoch_churn_limit, churn_limit_quotient, max_per_epoch_activation_churn_limit,
    min_per_epoch_churn_limit_electra, max_per_epoch_activation_exit_churn_limit,
    churn_limit_quotient_gloas, consolidation_churn_limit_quotient,
    max_per_epoch_activation_churn_limit_gloas, proposer_score_boost,
    reorg_head_weight_threshold, reorg_parent_weight_threshold,
    reorg_max_epochs_since_finalization, attester_slashings_disabled_epoch, deposit_chain_id, deposit_network_id, max_payload_size,
    max_request_blocks, epochs_per_subnet_subscription, attestation_propagation_slot_range,
    maximum_gossip_clock_disparity, subnets_per_node, attestation_subnet_count,
    attestation_subnet_extra_bits, max_request_blocks_deneb,
    min_epochs_for_blob_sidecars_requests, blob_sidecar_subnet_count, max_blobs_per_block,
    blob_sidecar_subnet_count_electra, max_blobs_per_block_electra, number_of_custody_groups,
    data_column_sidecar_subnet_count, samples_per_slot, custody_requirement,
    validator_custody_requirement, balance_per_additional_custody_group,
    min_epochs_for_data_column_sidecars_requests, max_request_payloads, min_transaction_gas,
    unregistered_validator_withdrawability_delay, core_size, orbit_size,
    attestation_subnet_count_izar, subnets_per_node_izar,
}

/// Constants of the specs, which are the same on all networks.
const CONSTANTS: [(&str, &str); 62] = [
    ("ATTESTATION_SUBNET_PREFIX_BITS", "6"),
    ("BASE_REWARDS_PER_EPOCH", "4"),
    ("BASIS_POINTS", "10000"),
    ("BLS_WITHDRAWAL_PREFIX", "0x00"),
    ("BUILDER_DEPOSIT_REQUEST_TYPE", "0x03"),
    ("BUILDER_EXIT_REQUEST_TYPE", "0x04"),
    ("BUILDER_PQ_REGISTRATION_REQUEST_TYPE", "0x06"),
    ("BYTES_PER_FIELD_ELEMENT", "32"),
    ("CONFIRMATION_BYZANTINE_THRESHOLD", "25"),
    ("CONSOLIDATION_REQUEST_TYPE", "0x02"),
    ("DEPOSIT_REQUEST_TYPE", "0x00"),
    ("ENDIANNESS", "little"),
    ("FAR_FUTURE_EPOCH", "18446744073709551615"),
    ("GENESIS_EPOCH", "0"),
    ("GENESIS_SLOT", "0"),
    ("JUSTIFICATION_BITS_LENGTH", "4"),
    ("MAX_CONCURRENT_REQUESTS", "2"),
    ("MAX_REQUEST_LIGHT_CLIENT_UPDATES", "128"),
    ("NODE_ID_BITS", "256"),
    ("PAYLOAD_BUILDER_VERSION", "0"),
    ("SAFETY_DECAY", "10"),
    ("TIMELY_HEAD_FLAG_INDEX", "2"),
    ("TIMELY_SOURCE_FLAG_INDEX", "0"),
    ("TIMELY_TARGET_FLAG_INDEX", "1"),
    ("VALIDATOR_PQ_REGISTRATION_REQUEST_TYPE", "0x05"),
    ("WITHDRAWAL_REQUEST_TYPE", "0x01"),
    ("BUILDER_INDEX_FLAG", "1099511627776"),
    ("BUILDER_INDEX_SELF_BUILD", "18446744073709551615"),
    ("BUILDER_PAYMENT_THRESHOLD_DENOMINATOR", "10"),
    ("BUILDER_PAYMENT_THRESHOLD_NUMERATOR", "6"),
    ("BUILDER_WITHDRAWAL_PREFIX", "0xb0"),
    ("COMPOUNDING_WITHDRAWAL_PREFIX", "0x02"),
    ("DOMAIN_AGGREGATE_AND_PROOF", "0x06000000"),
    ("DOMAIN_APPLICATION_MASK", "0x00000001"),
    ("DOMAIN_BEACON_ATTESTER", "0x01000000"),
    ("DOMAIN_BEACON_BUILDER", "0x0b000000"),
    ("DOMAIN_BEACON_PROPOSER", "0x00000000"),
    ("DOMAIN_BLS_TO_EXECUTION_CHANGE", "0x0a000000"),
    ("DOMAIN_BUILDER_DEPOSIT", "0x0e000000"),
    ("DOMAIN_CONTRIBUTION_AND_PROOF", "0x09000000"),
    ("DOMAIN_DEPOSIT", "0x03000000"),
    ("DOMAIN_PROPOSER_PREFERENCES", "0x0d000000"),
    ("DOMAIN_PTC_ATTESTER", "0x0c000000"),
    ("DOMAIN_RANDAO", "0x02000000"),
    ("DOMAIN_SELECTION_PROOF", "0x05000000"),
    ("DOMAIN_SYNC_COMMITTEE", "0x07000000"),
    ("DOMAIN_SYNC_COMMITTEE_SELECTION_PROOF", "0x08000000"),
    ("DOMAIN_VOLUNTARY_EXIT", "0x04000000"),
    ("ETH1_ADDRESS_WITHDRAWAL_PREFIX", "0x01"),
    ("FULL_EXIT_REQUEST_AMOUNT", "0"),
    ("PROPOSER_WEIGHT", "8"),
    ("SYNC_COMMITTEE_SUBNET_COUNT", "4"),
    ("SYNC_REWARD_WEIGHT", "2"),
    ("TARGET_AGGREGATORS_PER_COMMITTEE", "16"),
    ("TARGET_AGGREGATORS_PER_SYNC_SUBCOMMITTEE", "16"),
    ("TIMELY_HEAD_WEIGHT", "14"),
    ("TIMELY_SOURCE_WEIGHT", "14"),
    ("TIMELY_TARGET_WEIGHT", "26"),
    ("UNSET_DEPOSIT_REQUESTS_START_INDEX", "18446744073709551615"),
    // One byte, which other clients show as a number.
    ("VERSIONED_HASH_VERSION_KZG", "1"),
    ("WEIGHT_DENOMINATOR", "64"),
    ("DEPOSIT_CONTRACT_TREE_DEPTH", "32"),
];

/// Writes the settings, each name once.
struct Settings {
    object: Object,
    names: Vec<String>,
}

impl Settings {
    /// Starts a setting, unless it is there already.
    fn is_new(&mut self, out: &mut Vec<u8>, name: &str) -> bool {
        for known in &self.names {
            if known == name {
                return false;
            }
        }
        self.names.push(name.to_string());
        self.object.name(out, name);
        true
    }

    fn number(&mut self, out: &mut Vec<u8>, name: &str, value: u64) {
        if self.is_new(out, name) {
            put_number(out, value);
        }
    }

    fn hex(&mut self, out: &mut Vec<u8>, name: &str, value: &[u8]) {
        if self.is_new(out, name) {
            put_hex(out, value);
        }
    }

    /// A list of what changes at some epochs.
    fn schedule(&mut self, out: &mut Vec<u8>, name: &str, member: &str, list: &[(u64, u64)]) {
        if !self.is_new(out, name) {
            return;
        }
        out.push(b'[');
        let mut is_first = true;
        for (epoch, value) in list {
            if !is_first {
                out.push(b',');
            }
            is_first = false;
            let mut object = Object::open(out);
            object.number(out, "EPOCH", *epoch);
            object.number(out, member, *value);
            object.close(out);
        }
        out.push(b']');
    }
}

/// Adds all settings, as an object. What only the network's configuration file
/// has is taken over as it is there.
pub(crate) fn put_settings(s: &Spec, config: &Json, out: &mut Vec<u8>) {
    let mut settings = Settings {
        object: Object::open(out),
        names: Vec::new(),
    };
    for (name, value) in numbers(s) {
        settings.number(out, &name.to_ascii_uppercase(), value);
    }
    settings.number(out, "SECONDS_PER_SLOT", s.slot_duration_ms / 1000);
    for fork in FORKS {
        if fork == Fork::Phase0 {
            settings.hex(out, "GENESIS_FORK_VERSION", &s.version_of(fork));
        } else {
            let name = fork.name().to_ascii_uppercase();
            settings.hex(out, &format!("{name}_FORK_VERSION"), &s.version_of(fork));
            settings.number(out, &format!("{name}_FORK_EPOCH"), s.start_of(fork));
        }
    }
    let (blobs, gas_limits) = (&s.blob_schedule, &s.gas_limit_schedule);
    settings.schedule(out, "BLOB_SCHEDULE", "MAX_BLOBS_PER_BLOCK", blobs);
    settings.schedule(out, "GAS_LIMIT_SCHEDULE", "GAS_LIMIT", gas_limits);
    if settings.is_new(out, "TERMINAL_TOTAL_DIFFICULTY") {
        put_wide_number(out, &s.terminal_total_difficulty);
    }
    settings.hex(out, "TERMINAL_BLOCK_HASH", &s.terminal_block_hash);
    settings.hex(out, "DEPOSIT_CONTRACT_ADDRESS", &s.deposit_contract_address);
    for (name, value) in CONSTANTS {
        if settings.is_new(out, name) {
            put_text(out, value);
        }
    }
    for (name, value) in config.members() {
        if let Json::Text(text) | Json::Number(text) = value {
            if settings.is_new(out, name) {
                put_text(out, text);
            }
        }
    }
    settings.object.close(out);
}
