// The numbers that are the same on every network.

pub const GENESIS_SLOT: u64 = 0;
pub const GENESIS_EPOCH: u64 = 0;
pub const BASE_REWARDS_PER_EPOCH: u64 = 4;
pub const DEPOSIT_TREE_DEPTH: usize = 32;

/// First bytes of withdrawal credentials.
pub const BLS_WITHDRAWAL: u8 = 0x00;
pub const ETH1_WITHDRAWAL: u8 = 0x01;
pub const COMPOUNDING_WITHDRAWAL: u8 = 0x02;
pub const BUILDER_WITHDRAWAL: u8 = 0xb0;

/// What signatures are for.
pub const DOMAIN_BEACON_PROPOSER: [u8; 4] = [0x00, 0, 0, 0];
pub const DOMAIN_BEACON_ATTESTER: [u8; 4] = [0x01, 0, 0, 0];
pub const DOMAIN_RANDAO: [u8; 4] = [0x02, 0, 0, 0];
pub const DOMAIN_DEPOSIT: [u8; 4] = [0x03, 0, 0, 0];
pub const DOMAIN_VOLUNTARY_EXIT: [u8; 4] = [0x04, 0, 0, 0];
pub const DOMAIN_SELECTION_PROOF: [u8; 4] = [0x05, 0, 0, 0];
pub const DOMAIN_AGGREGATE_AND_PROOF: [u8; 4] = [0x06, 0, 0, 0];
pub const DOMAIN_SYNC_COMMITTEE: [u8; 4] = [0x07, 0, 0, 0];
pub const DOMAIN_SYNC_COMMITTEE_SELECTION_PROOF: [u8; 4] = [0x08, 0, 0, 0];
pub const DOMAIN_CONTRIBUTION_AND_PROOF: [u8; 4] = [0x09, 0, 0, 0];
pub const DOMAIN_BLS_TO_EXECUTION_CHANGE: [u8; 4] = [0x0a, 0, 0, 0];
pub const DOMAIN_BEACON_BUILDER: [u8; 4] = [0x0b, 0, 0, 0];
pub const DOMAIN_PTC_ATTESTER: [u8; 4] = [0x0c, 0, 0, 0];
pub const DOMAIN_PROPOSER_PREFERENCES: [u8; 4] = [0x0d, 0, 0, 0];
pub const DOMAIN_BUILDER_DEPOSIT: [u8; 4] = [0x0e, 0, 0, 0];
pub const DOMAIN_ORBIT: [u8; 4] = [0x12, 0, 0, 0];

/// The flags of a validator's participation in an epoch, by their bits.
pub const TIMELY_SOURCE: usize = 0;
pub const TIMELY_TARGET: usize = 1;
pub const TIMELY_HEAD: usize = 2;

/// What each flag is worth, of `WEIGHT_DENOMINATOR`.
pub const FLAG_WEIGHTS: [u64; 3] = [14, 26, 14];
/// From Izar on, which has no sync committees.
pub const FLAG_WEIGHTS_IZAR: [u64; 3] = [15, 26, 15];
pub const SYNC_REWARD_WEIGHT: u64 = 2;
pub const PROPOSER_WEIGHT: u64 = 8;
pub const WEIGHT_DENOMINATOR: u64 = 64;

pub const UNSET_DEPOSIT_REQUESTS_START: u64 = u64::MAX;
pub const FULL_EXIT_REQUEST_AMOUNT: u64 = 0;

/// Marks the index of a builder where that of a validator could be.
pub const BUILDER_INDEX_FLAG: u64 = 1 << 40;
/// Says that the proposer built the payload.
pub const SELF_BUILD: u64 = u64::MAX;
/// The part of a slot's balance that has to attest to a block before its
/// builder has to pay, as a fraction.
pub const BUILDER_PAYMENT_THRESHOLD: (u64, u64) = (6, 10);
pub const PAYLOAD_BUILDER_VERSION: u8 = 0;

/// How many of a committee put its votes together, on average.
pub const TARGET_AGGREGATORS_PER_COMMITTEE: u64 = 16;
pub const TARGET_AGGREGATORS_PER_SYNC_SUBCOMMITTEE: u64 = 16;
pub const SYNC_COMMITTEE_SUBNET_COUNT: u64 = 4;

/// The first byte of the hash of a blob's commitment.
pub const BLOB_HASH_VERSION: u8 = 0x01;

/// The encoding of the point at infinity.
pub const INFINITY_SIGNATURE: [u8; 96] = {
    let mut bytes = [0; 96];
    bytes[0] = 0xc0;
    bytes
};
