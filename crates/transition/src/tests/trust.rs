// How long it is safe to start from a state, against the tables in the specification's
// weak-subjectivity.md of each fork.

use crate::{Shared, Step};
use types::{BeaconState, FAR_FUTURE, Fork, Spec, Ssz, Validator};

const ETH: u64 = 1_000_000_000;

fn period(fork: Fork, count: u64, balance: u64) -> u64 {
    let s = Spec::mainnet(fork);
    let mut state = BeaconState::zero(&s);
    for _ in 0..count {
        state.validators.push(Validator {
            pubkey: [1; 48],
            withdrawal_credentials: [1; 32],
            effective_balance: balance * ETH,
            slashed: false,
            activation_eligibility_epoch: 0,
            activation_epoch: 0,
            exit_epoch: FAR_FUTURE,
            withdrawable_epoch: FAR_FUTURE,
            version: 0,
            pq_pubkey: [0; 40],
            vrf_root: [0; 40],
            execution_address: [0; 20],
            max_effective_balance: 0,
        });
    }
    Step::new(&s, &mut state, &mut Shared::new()).weak_subjectivity_period()
}

#[test]
fn before_electra() {
    for (balance, count, epochs) in [
        (28, 32_768, 504),
        (28, 65_536, 752),
        (28, 131_072, 1248),
        (28, 262_144, 2241),
        (28, 524_288, 2241),
        (32, 32_768, 665),
        (32, 65_536, 1075),
        (32, 131_072, 1894),
        (32, 262_144, 3532),
        (32, 524_288, 3532),
    ] {
        assert_eq!(period(Fork::Phase0, count, balance), epochs);
        assert_eq!(period(Fork::Deneb, count, balance), epochs);
    }
}

#[test]
fn since_electra() {
    for (total, epochs) in [
        (1_048_576, 665),
        (2_097_152, 1075),
        (4_194_304, 1894),
        (8_388_608, 3532),
        (16_777_216, 3532),
        (33_554_432, 3532),
    ] {
        assert_eq!(period(Fork::Electra, total / 2048, 2048), epochs);
        assert_eq!(period(Fork::Fulu, total / 2048, 2048), epochs);
    }
    for (total, epochs) in [
        (1_048_576, 620),
        (2_097_152, 911),
        (4_194_304, 1348),
        (8_388_608, 1348),
        (16_777_216, 1484),
        (33_554_432, 1566),
        (67_108_864, 1611),
        (134_217_728, 1635),
    ] {
        assert_eq!(period(Fork::Gloas, total / 2048, 2048), epochs);
        assert_eq!(period(Fork::Heze, total / 2048, 2048), epochs);
    }
}

#[test]
fn without_validators() {
    for fork in [Fork::Phase0, Fork::Electra, Fork::Gloas] {
        assert!(period(fork, 0, 32) >= 256);
    }
}
