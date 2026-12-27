// The numbers that a network is made of, and the forks.

/// The rule sets, in the order in which they take effect.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Fork {
    Phase0,
    Altair,
    Bellatrix,
    Capella,
    Deneb,
    Electra,
    Fulu,
    Gloas,
    Heze,
    Eip8288,
    Izar,
}

/// The regular schedule, without the optional proof fork.
pub const FORKS: [Fork; 10] = [
    Fork::Phase0,
    Fork::Altair,
    Fork::Bellatrix,
    Fork::Capella,
    Fork::Deneb,
    Fork::Electra,
    Fork::Fulu,
    Fork::Gloas,
    Fork::Heze,
    Fork::Izar,
];

const PROOF_FORKS: [Fork; 11] = [
    Fork::Phase0,
    Fork::Altair,
    Fork::Bellatrix,
    Fork::Capella,
    Fork::Deneb,
    Fork::Electra,
    Fork::Fulu,
    Fork::Gloas,
    Fork::Heze,
    Fork::Eip8288,
    Fork::Izar,
];

impl Fork {
    pub fn name(&self) -> &'static str {
        match self {
            Fork::Phase0 => "phase0",
            Fork::Altair => "altair",
            Fork::Bellatrix => "bellatrix",
            Fork::Capella => "capella",
            Fork::Deneb => "deneb",
            Fork::Electra => "electra",
            Fork::Fulu => "fulu",
            Fork::Gloas => "gloas",
            Fork::Heze => "heze",
            Fork::Eip8288 => "eip8288",
            Fork::Izar => "izar",
        }
    }

    pub fn from_name(name: &str) -> Option<Fork> {
        if name == "eip8288" {
            return Some(Fork::Eip8288);
        }
        let mut i = 0;
        while i < FORKS.len() {
            if FORKS[i].name() == name {
                return Some(FORKS[i]);
            }
            i += 1;
        }
        None
    }

    /// Stable storage index. Optional forks follow the regular schedule.
    pub fn index(&self) -> usize {
        match self {
            Fork::Izar => 9,
            Fork::Eip8288 => 10,
            _ => *self as usize,
        }
    }

    /// The fork after this one.
    pub fn next(&self) -> Option<Fork> {
        if *self == Fork::Eip8288 {
            return Some(Fork::Izar);
        }
        FORKS.get(self.index().saturating_add(1)).copied()
    }
}

/// Whether a container has a field.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Presence {
    /// Not yet, or not any more, and nothing is left of it.
    Never,
    Here,
    /// Not any more, but its place in a progressive container stays empty.
    Gone,
}

/// Declares the settings that are whole numbers, with their values on mainnet
/// and in the small preset for tests.
macro_rules! settings {
    ($($name:ident: $mainnet:expr, $minimal:expr;)*) => {
        /// Everything that depends on the network, and the fork whose rules
        /// apply.
        #[derive(Clone, PartialEq, Debug)]
        pub struct Spec {
            pub fork: Fork,
            $(pub $name: u64,)*
            /// The version of each fork, in the order of `FORKS`.
            pub versions: [[u8; 4]; 10],
            /// The first epoch of each fork.
            pub epochs: [u64; 10],
            /// Epochs from which other numbers of blobs are allowed.
            pub blob_schedule: Vec<(u64, u64)>,
            /// Epochs from which other gas limits are the target.
            pub gas_limit_schedule: Vec<(u64, u64)>,
            /// Little-endian.
            pub terminal_total_difficulty: [u8; 32],
            pub terminal_block_hash: [u8; 32],
            pub deposit_contract_address: [u8; 20],
            /// Opt in to EIP-8288 on experimental Heze networks.
            pub eip8288: bool,
            /// A separate upgrade after Heze, independent of the combined test fork.
            pub proof_epoch: u64,
            pub proof_version: [u8;4],
            /// Whether signatures are checked. Some official vectors hold made
            /// up ones, and say so.
            pub checks_signatures: bool,
        }

        impl Spec {
            pub fn mainnet(fork: Fork) -> Spec {
                Spec {
                    fork,
                    $($name: $mainnet,)*
                    versions: versions(0),
                    epochs: MAINNET_EPOCHS,
                    blob_schedule: vec![(412_672, 15), (419_072, 21)],
                    gas_limit_schedule: vec![(505_600, 200_000_000)],
                    terminal_total_difficulty: MAINNET_DIFFICULTY,
                    terminal_block_hash: [0; 32],
                    deposit_contract_address: MAINNET_DEPOSIT_CONTRACT,
                    eip8288: false,
                    proof_epoch: u64::MAX,
                    proof_version: [0xe8,0x28,0x80,0],
                    checks_signatures: true,
                }
            }

            /// The preset and configuration for tests.
            pub fn minimal(fork: Fork) -> Spec {
                Spec {
                    fork,
                    $($name: $minimal,)*
                    versions: versions(1),
                    epochs: MINIMAL_EPOCHS,
                    blob_schedule: Vec::new(),
                    gas_limit_schedule: Vec::new(),
                    terminal_total_difficulty: MINIMAL_DIFFICULTY,
                    terminal_block_hash: [0; 32],
                    deposit_contract_address: MINIMAL_DEPOSIT_CONTRACT,
                    eip8288: false,
                    proof_epoch: u64::MAX,
                    proof_version: [0xe8,0x28,0x80,1],
                    checks_signatures: true,
                }
            }

            /// Changes a setting by its name in lower case. Says whether there
            /// is one.
            pub fn set(&mut self, name: &str, value: u64) -> bool {
                $(
                    if name == stringify!($name) {
                        self.$name = value;
                        return true;
                    }
                )*
                false
            }
        }
    };
}

settings! {
    // Phase0
    max_committees_per_slot: 64, 4;
    target_committee_size: 128, 4;
    max_validators_per_committee: 2048, 2048;
    shuffle_round_count: 90, 10;
    hysteresis_quotient: 4, 4;
    hysteresis_downward_multiplier: 1, 1;
    hysteresis_upward_multiplier: 5, 5;
    min_deposit_amount: 1_000_000_000, 1_000_000_000;
    max_effective_balance: 32_000_000_000, 32_000_000_000;
    effective_balance_increment: 1_000_000_000, 1_000_000_000;
    min_attestation_inclusion_delay: 1, 1;
    slots_per_epoch: 32, 8;
    min_seed_lookahead: 1, 1;
    max_seed_lookahead: 4, 4;
    epochs_per_eth1_voting_period: 64, 4;
    slots_per_historical_root: 8192, 64;
    min_epochs_to_inactivity_penalty: 4, 4;
    epochs_per_historical_vector: 65_536, 64;
    epochs_per_slashings_vector: 8192, 64;
    historical_roots_limit: 16_777_216, 16_777_216;
    validator_registry_limit: 1_099_511_627_776, 1_099_511_627_776;
    base_reward_factor: 64, 64;
    whistleblower_reward_quotient: 512, 512;
    proposer_reward_quotient: 8, 8;
    inactivity_penalty_quotient: 67_108_864, 33_554_432;
    min_slashing_penalty_quotient: 128, 64;
    proportional_slashing_multiplier: 1, 2;
    max_proposer_slashings: 16, 16;
    max_attester_slashings: 2, 2;
    max_attestations: 128, 128;
    max_deposits: 16, 16;
    max_voluntary_exits: 16, 16;
    // Altair
    inactivity_penalty_quotient_altair: 50_331_648, 50_331_648;
    min_slashing_penalty_quotient_altair: 64, 64;
    proportional_slashing_multiplier_altair: 2, 2;
    sync_committee_size: 512, 32;
    epochs_per_sync_committee_period: 256, 8;
    min_sync_committee_participants: 1, 1;
    update_timeout: 8192, 64;
    // Bellatrix
    inactivity_penalty_quotient_bellatrix: 16_777_216, 16_777_216;
    min_slashing_penalty_quotient_bellatrix: 32, 32;
    proportional_slashing_multiplier_bellatrix: 3, 3;
    max_bytes_per_transaction: 1_073_741_824, 1_073_741_824;
    max_transactions_per_payload: 1_048_576, 1_048_576;
    bytes_per_logs_bloom: 256, 256;
    max_extra_data_bytes: 32, 32;
    // Capella
    max_bls_to_execution_changes: 16, 16;
    max_withdrawals_per_payload: 16, 4;
    max_validators_per_withdrawals_sweep: 16_384, 16;
    // Deneb
    max_blob_commitments_per_block: 4096, 4096;
    kzg_commitment_inclusion_proof_depth: 17, 17;
    field_elements_per_blob: 4096, 4096;
    // Electra
    min_activation_balance: 32_000_000_000, 32_000_000_000;
    max_effective_balance_electra: 2_048_000_000_000, 2_048_000_000_000;
    min_slashing_penalty_quotient_electra: 4096, 4096;
    whistleblower_reward_quotient_electra: 4096, 4096;
    pending_deposits_limit: 134_217_728, 134_217_728;
    pending_partial_withdrawals_limit: 134_217_728, 64;
    pending_consolidations_limit: 262_144, 64;
    max_attester_slashings_electra: 1, 1;
    max_attestations_electra: 8, 8;
    max_deposit_requests_per_payload: 8192, 8192;
    max_withdrawal_requests_per_payload: 16, 16;
    max_consolidation_requests_per_payload: 2, 2;
    max_pending_partials_per_withdrawals_sweep: 8, 2;
    max_pending_deposits_per_epoch: 16, 16;
    // Fulu
    kzg_commitments_inclusion_proof_depth: 4, 4;
    field_elements_per_cell: 64, 64;
    field_elements_per_ext_blob: 8192, 8192;
    cells_per_ext_blob: 128, 128;
    number_of_columns: 128, 128;
    // Gloas
    ptc_size: 512, 16;
    max_payload_attestations: 4, 4;
    max_builder_deposit_requests_per_payload: 64, 64;
    max_builder_exit_requests_per_payload: 16, 16;
    max_builders_per_withdrawals_sweep: 16_384, 16;
    // Heze
    max_validator_pq_registration_requests_per_payload: 1024, 1024;
    max_builder_pq_registration_requests_per_payload: 1024, 1024;
    // Izar
    ptc_size_izar: 32, 8;
    attesting_set_epochs: 3, 3;
    attesting_set_limit: 16_384, 16_384;
    max_effective_balance_izar: 8_192_000_000_000, 8_192_000_000_000;
    max_attestations_izar: 16, 16;
    max_attestation_signatures_per_block: 1024, 128;
    max_attester_slashing_signatures_per_block: 128, 64;
    max_orbit_attestation_signatures_per_block: 128, 16;
    max_attester_slashings_izar: 64, 32;
    // Configuration
    terminal_block_hash_activation_epoch: u64::MAX, u64::MAX;
    min_genesis_active_validator_count: 16_384, 64;
    min_genesis_time: 1_606_824_000, 1_578_009_600;
    genesis_delay: 604_800, 300;
    slot_duration_ms: 12_000, 6000;
    seconds_per_eth1_block: 14, 14;
    min_validator_withdrawability_delay: 256, 256;
    shard_committee_period: 256, 64;
    eth1_follow_distance: 2048, 16;
    proposer_reorg_cutoff_bps: 1667, 1667;
    attestation_due_bps: 3333, 3333;
    aggregate_due_bps: 6667, 6667;
    sync_message_due_bps: 3333, 3333;
    contribution_due_bps: 6667, 6667;
    min_builder_withdrawability_delay: 64, 2;
    attestation_due_bps_gloas: 2500, 2500;
    aggregate_due_bps_gloas: 5000, 5000;
    sync_message_due_bps_gloas: 2500, 2500;
    contribution_due_bps_gloas: 5000, 5000;
    payload_due_bps: 5000, 5000;
    payload_attestation_due_bps: 7500, 7500;
    inactivity_score_bias: 4, 4;
    inactivity_score_recovery_rate: 16, 16;
    ejection_balance: 16_000_000_000, 16_000_000_000;
    min_per_epoch_churn_limit: 4, 2;
    churn_limit_quotient: 65_536, 32;
    max_per_epoch_activation_churn_limit: 8, 4;
    min_per_epoch_churn_limit_electra: 128_000_000_000, 64_000_000_000;
    max_per_epoch_activation_exit_churn_limit: 256_000_000_000, 128_000_000_000;
    churn_limit_quotient_gloas: 32_768, 16;
    consolidation_churn_limit_quotient: 65_536, 32;
    max_per_epoch_activation_churn_limit_gloas: 256_000_000_000, 128_000_000_000;
    proposer_score_boost: 40, 40;
    reorg_head_weight_threshold: 20, 20;
    reorg_parent_weight_threshold: 160, 160;
    reorg_max_epochs_since_finalization: 2, 2;
    attester_slashings_disabled_epoch: 501_248, crate::FAR_FUTURE;
    deposit_chain_id: 1, 5;
    deposit_network_id: 1, 5;
    max_payload_size: 10_485_760, 10_485_760;
    max_request_blocks: 1024, 1024;
    epochs_per_subnet_subscription: 256, 256;
    attestation_propagation_slot_range: 32, 32;
    maximum_gossip_clock_disparity: 500, 500;
    subnets_per_node: 2, 2;
    attestation_subnet_count: 64, 64;
    attestation_subnet_extra_bits: 0, 0;
    max_request_blocks_deneb: 128, 128;
    min_epochs_for_blob_sidecars_requests: 4096, 4096;
    blob_sidecar_subnet_count: 6, 6;
    max_blobs_per_block: 6, 6;
    blob_sidecar_subnet_count_electra: 9, 9;
    max_blobs_per_block_electra: 9, 9;
    number_of_custody_groups: 128, 128;
    data_column_sidecar_subnet_count: 128, 128;
    samples_per_slot: 8, 8;
    custody_requirement: 4, 4;
    validator_custody_requirement: 8, 8;
    balance_per_additional_custody_group: 32_000_000_000, 32_000_000_000;
    min_epochs_for_data_column_sidecars_requests: 4096, 4096;
    max_request_payloads: 128, 128;
    min_transaction_gas: 4096, 4096;
    unregistered_validator_withdrawability_delay: 16_384, 16_384;
    core_size: 7168, 7168;
    orbit_size: 1024, 1024;
    attestation_subnet_count_izar: 1, 1;
    subnets_per_node_izar: 1, 1;
}

const MAINNET_EPOCHS: [u64; 10] = [
    0,
    74_240,
    144_896,
    194_048,
    269_568,
    364_032,
    411_392,
    505_600,
    u64::MAX,
    u64::MAX,
];

const MINIMAL_EPOCHS: [u64; 10] = [
    0,
    u64::MAX,
    u64::MAX,
    u64::MAX,
    u64::MAX,
    u64::MAX,
    u64::MAX,
    u64::MAX,
    u64::MAX,
    u64::MAX,
];

/// 58750000000000000000000.
const MAINNET_DIFFICULTY: [u8; 32] = [
    0x00, 0x00, 0x38, 0xd7, 0x28, 0xa1, 0x08, 0xd8, 0x70, 0x0c, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// 2 to the 256, minus 2 to the 10.
const MINIMAL_DIFFICULTY: [u8; 32] = [
    0x00, 0xfc, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
];

const MAINNET_DEPOSIT_CONTRACT: [u8; 20] = [
    0x00, 0x00, 0x00, 0x00, 0x21, 0x9a, 0xb5, 0x40, 0x35, 0x6c, 0xbb, 0x83, 0x9c, 0xbe, 0x05, 0x30,
    0x3d, 0x77, 0x05, 0xfa,
];

const MINIMAL_DEPOSIT_CONTRACT: [u8; 20] = [
    0x12, 0x34, 0x56, 0x78, 0x90, 0x12, 0x34, 0x56, 0x78, 0x90, 0x12, 0x34, 0x56, 0x78, 0x90, 0x12,
    0x34, 0x56, 0x78, 0x90,
];

/// Fork versions, whose first byte counts the forks.
fn versions(last: u8) -> [[u8; 4]; 10] {
    let mut versions = [[0, 0, 0, last]; 10];
    let mut i = 0;
    while i < 10 {
        versions[i][0] = i as u8;
        i += 1;
    }
    versions
}

impl Spec {
    /// Set a start epoch without changing any regular fork's storage index.
    pub fn set_start(&mut self, fork: Fork, epoch: u64) {
        if fork == Fork::Eip8288 {
            self.proof_epoch = epoch;
        } else if let Some(planned) = self.epochs.get_mut(fork.index()) {
            *planned = epoch;
        }
    }

    /// The version that a fork has on this network.
    pub fn version_of(&self, fork: Fork) -> [u8; 4] {
        if fork == Fork::Eip8288 {
            return self.proof_version;
        }
        match self.versions.get(fork.index()) {
            Some(version) => *version,
            None => [0; 4],
        }
    }

    /// The first epoch of a fork.
    pub fn start_of(&self, fork: Fork) -> u64 {
        if fork == Fork::Eip8288 {
            return self.proof_epoch;
        }
        match self.epochs.get(fork.index()) {
            Some(epoch) => *epoch,
            None => crate::FAR_FUTURE,
        }
    }

    /// Whether attesters can be slashed in an epoch. Each network sets one from which they can't
    /// be until Izar, so that one broken key can't slash many of them (EIP-8560).
    pub fn slashes_attesters(&self, epoch: u64) -> bool {
        epoch < self.attester_slashings_disabled_epoch || epoch >= self.start_of(Fork::Izar)
    }

    /// The same network under the rules of another fork.
    pub fn at(&self, fork: Fork) -> Spec {
        let mut spec = self.clone();
        spec.fork = fork;
        spec
    }

    /// EIP-8288 is inactive on all forks before Heze.
    pub fn has_8288(&self) -> bool {
        (self.eip8288 && self.fork >= Fork::Heze)
            || self.fork == Fork::Eip8288
            || (self.proof_epoch != crate::FAR_FUTURE && self.fork >= Fork::Izar)
    }

    /// Iterate in upgrade order. The optional fork has no effect on other networks.
    pub fn forks(&self) -> &'static [Fork] {
        if self.proof_epoch != crate::FAR_FUTURE {
            &PROOF_FORKS
        } else {
            &FORKS
        }
    }

    pub fn previous_fork(&self, fork: Fork) -> Fork {
        let mut before = Fork::Phase0;
        for candidate in self.forks() {
            if *candidate >= fork {
                break;
            }
            before = *candidate;
        }
        before
    }

    /// Whether the rules of a fork apply.
    pub fn has(&self, fork: Fork) -> bool {
        if fork == Fork::Eip8288 {
            return self.has_8288();
        }
        self.fork >= fork
    }

    /// How many subnets the votes of a slot are spread over.
    pub fn attestation_subnets(&self) -> u64 {
        if self.has(Fork::Izar) {
            self.attestation_subnet_count_izar
        } else {
            self.attestation_subnet_count
        }
    }

    /// How many of them each node stays in.
    pub fn subnets_of_node(&self) -> u64 {
        if self.has(Fork::Izar) {
            self.subnets_per_node_izar
        } else {
            self.subnets_per_node
        }
    }

    /// The members of a payload timeliness committee.
    pub fn ptc_seats(&self) -> u64 {
        if self.has(Fork::Izar) {
            self.ptc_size_izar
        } else {
            self.ptc_size
        }
    }

    /// The fork that is active in an epoch.
    pub fn fork_at(&self, epoch: u64) -> Fork {
        let mut found = Fork::Phase0;
        let mut i = 1;
        while i < FORKS.len() {
            if epoch >= self.epochs[i] {
                found = FORKS[i];
            }
            i += 1;
        }
        if found == Fork::Heze && self.proof_epoch != crate::FAR_FUTURE && epoch >= self.proof_epoch
        {
            return Fork::Eip8288;
        }
        found
    }

    /// Whether a field that came with one fork and left with another is there.
    pub fn presence(&self, from: Fork, until: Option<Fork>) -> Presence {
        if self.fork < from {
            return Presence::Never;
        }
        match until {
            Some(until) if self.fork >= until => {
                if until > Fork::Gloas {
                    Presence::Gone
                } else {
                    Presence::Never
                }
            }
            _ => Presence::Here,
        }
    }

    /// As `presence`, for a field that another one replaces in its place.
    pub fn presence_until_replaced(&self, from: Fork, until: Fork) -> Presence {
        if self.fork < from || self.fork >= until {
            Presence::Never
        } else {
            Presence::Here
        }
    }

    /// The most blobs that a block may have from Fulu on, and the epoch since
    /// which it is so (EIP-7892).
    pub fn blob_parameters(&self, epoch: u64) -> (u64, u64) {
        match latest(&self.blob_schedule, epoch) {
            Some(entry) => entry,
            None => (
                self.epochs[Fork::Electra as usize],
                self.max_blobs_per_block_electra,
            ),
        }
    }

    /// How many blobs a block of an epoch can have, from Deneb on.
    pub fn max_blobs(&self, epoch: u64) -> u64 {
        match self.fork_at(epoch) {
            Fork::Phase0 | Fork::Altair | Fork::Bellatrix | Fork::Capella => 0,
            Fork::Deneb => self.max_blobs_per_block,
            Fork::Electra => self.max_blobs_per_block_electra,
            _ => self.blob_parameters(epoch).1,
        }
    }

    /// The gas limit that proposers work towards, if one is scheduled.
    pub fn scheduled_gas_limit(&self, epoch: u64) -> Option<u64> {
        latest(&self.gas_limit_schedule, epoch).map(|(_, limit)| limit)
    }
}

/// The entry with the greatest epoch that isn't after `epoch`. Of two with the same epoch, the
/// first counts, as in the specs, which sort them in a way that keeps their order.
fn latest(schedule: &[(u64, u64)], epoch: u64) -> Option<(u64, u64)> {
    let mut found: Option<(u64, u64)> = None;
    let mut i = 0;
    while i < schedule.len() {
        let entry = schedule[i];
        let is_later = match found {
            Some((start, _)) => entry.0 > start,
            None => true,
        };
        if entry.0 <= epoch && is_later {
            found = Some(entry);
        }
        i += 1;
    }
    found
}
