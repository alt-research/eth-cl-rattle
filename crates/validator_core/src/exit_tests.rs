// Exits: each refusal, the version that an exit is signed for, and signatures that the state
// transition takes in each fork. The keys and networks are made up here.

use crate::answers::Syncing;
use crate::exits::*;
use crate::keymanager::{Asked, read_request, signed_exit};
use crate::remote::request;
use crate::signing::Chain;
use bls::SecretKey;
use transition::{Shared, Step};
use types::*;

const ETH: u64 = 1_000_000_000;
const ROOT: Root = [7; 32];

fn key(number: u64) -> SecretKey {
    let mut secret = [0; 32];
    secret[24..].copy_from_slice(&(number + 1).to_be_bytes());
    SecretKey::from_bytes(&secret).unwrap()
}

fn active(activation_epoch: u64) -> Standing {
    Standing {
        pubkey: [1; 48],
        index: 3,
        status: "active_ongoing".to_string(),
        slashed: false,
        activation_epoch,
        exit_epoch: FAR_FUTURE,
        withdrawable_epoch: FAR_FUTURE,
    }
}

/// A network with the minimal preset, at `fork` from epoch 0.
fn spec(fork: Fork) -> Spec {
    let mut s = Spec::minimal(fork);
    for other in FORKS {
        s.epochs[other.index()] = if other <= fork { 0 } else { FAR_FUTURE };
    }
    s
}

#[test]
fn refusals() {
    let s = spec(Fork::Electra);
    let period = s.shard_committee_period;
    let now = 100 + period;
    let ok = active(100);
    assert_eq!(check(&s, &ok, 0, now, now, false), Ok(()));
    // Older epochs are fine too.
    assert_eq!(check(&s, &ok, 0, 0, now, false), Ok(()));

    let later = check(&s, &ok, 0, now + 1, now, false);
    assert_eq!(
        later,
        Err(Why::Later {
            epoch: now + 1,
            current: now
        })
    );
    assert_eq!(check(&s, &ok, 0, now + 1, now, true), Ok(()));

    let mut slashed = active(100);
    slashed.slashed = true;
    slashed.exit_epoch = now + 3;
    assert_eq!(check(&s, &slashed, 0, now, now, false), Err(Why::Slashed));

    let mut leaving = active(100);
    leaving.exit_epoch = now + 3;
    assert_eq!(
        check(&s, &leaving, 0, now, now, false),
        Err(Why::Leaving {
            exit_epoch: now + 3
        })
    );
    let mut gone = active(100);
    gone.exit_epoch = now - 1;
    assert_eq!(
        check(&s, &gone, 0, now, now, false),
        Err(Why::Leaving {
            exit_epoch: now - 1
        })
    );

    let pending = active(FAR_FUTURE);
    assert_eq!(
        check(&s, &pending, 0, now, now, false),
        Err(Why::NotActive {
            activation_epoch: FAR_FUTURE
        })
    );
    let queued = active(now + 2);
    assert_eq!(
        check(&s, &queued, 0, now, now, false),
        Err(Why::NotActive {
            activation_epoch: now + 2
        })
    );

    // Active for one epoch too few, and then just long enough.
    let young = active(101);
    assert_eq!(
        check(&s, &young, 0, now, now, false),
        Err(Why::TooYoung {
            eligible_epoch: now + 1
        })
    );
    // An exit to keep for later counts from its own epoch.
    assert_eq!(check(&s, &young, 0, now + 1, now, true), Ok(()));
    assert_eq!(
        check(&s, &young, 0, now, now, true),
        Err(Why::TooYoung {
            eligible_epoch: now + 1
        })
    );

    assert_eq!(
        check(&s, &ok, 1, now, now, false),
        Err(Why::Withdrawing { amount: 1 })
    );
    // Before Electra, nothing waits for partial withdrawals.
    assert_eq!(check(&spec(Fork::Deneb), &ok, 1, now, now, false), Ok(()));
    // From Izar on, no exit is signed any more, also none that would be kept until then.
    let mut izar = spec(Fork::Heze);
    izar.epochs[Fork::Izar.index()] = now + 1;
    assert_eq!(check(&izar, &ok, 0, now, now, true), Ok(()));
    let late = check(&izar, &ok, 0, now + 1, now, true);
    assert_eq!(late, Err(Why::Requested));
    assert_eq!(check(&izar, &ok, 0, now, now + 1, false), late);

    for why in [
        Why::Unknown,
        Why::Slashed,
        Why::Optimistic,
        Why::TooYoung { eligible_epoch: 9 },
        Why::Requested,
    ] {
        assert!(!why.explain().is_empty());
    }
}

#[test]
fn nodes_and_networks() {
    let good = Syncing {
        head_slot: 10,
        sync_distance: 0,
        is_syncing: false,
        is_optimistic: false,
        is_execution_offline: false,
    };
    assert_eq!(check_node(&good), Ok(()));
    let mut syncing = good;
    syncing.is_syncing = true;
    syncing.sync_distance = 40;
    assert_eq!(check_node(&syncing), Err(Why::Syncing { distance: 40 }));
    let mut optimistic = good;
    optimistic.is_optimistic = true;
    assert_eq!(check_node(&optimistic), Err(Why::Optimistic));
    let mut offline = good;
    offline.is_execution_offline = true;
    assert_eq!(check_node(&offline), Err(Why::ExecutionOffline));

    assert_eq!(check_network(&ROOT, None), Ok(()));
    assert_eq!(check_network(&ROOT, Some(&ROOT)), Ok(()));
    assert_eq!(
        check_network(&ROOT, Some(&[8; 32])),
        Err(Why::OtherNetwork {
            theirs: ROOT,
            ours: [8; 32]
        })
    );

    let s = spec(Fork::Fulu);
    assert_eq!(check_settings(&s, &s), Ok(()));
    let mut other = s.clone();
    other.versions[Fork::Capella.index()] = [9; 4];
    assert!(check_settings(&s, &other).is_err());
    let mut other = s.clone();
    other.epochs[Fork::Gloas.index()] = 5;
    assert!(check_settings(&s, &other).is_err());
    let mut other = s.clone();
    other.shard_committee_period = 1;
    assert!(check_settings(&s, &other).is_err());
}

#[test]
fn versions() {
    // Bellatrix at 0, Capella at 2, Deneb at 4, Electra at 6.
    let mut s = Spec::minimal(Fork::Electra);
    for fork in FORKS {
        s.epochs[fork.index()] = match fork {
            Fork::Capella => 2,
            Fork::Deneb => 4,
            Fork::Electra => 6,
            _ if fork <= Fork::Bellatrix => 0,
            _ => FAR_FUTURE,
        };
    }
    let capella = s.version_of(Fork::Capella);
    let bellatrix = s.version_of(Fork::Bellatrix);
    // In Capella, an older epoch is of the version before.
    assert_eq!(version(&s, 3, 3), capella);
    assert_eq!(version(&s, 1, 3), bellatrix);
    assert_eq!(version(&s, 0, 3), bellatrix);
    // In Bellatrix, the epoch's own.
    assert_eq!(version(&s, 1, 1), bellatrix);
    // From Deneb on, always Capella's: also for an epoch long ago, and for one in Deneb that
    // is signed in Capella to keep.
    for (epoch, current) in [(0, 4), (1, 9), (5, 5), (7, 7), (4, 3), (100, 0)] {
        assert_eq!(version(&s, epoch, current), capella, "{epoch} {current}");
    }
}

/// A state of eight active validators with the rules of `fork`, in epoch `epoch`, which came
/// through the forks of `s`.
fn state(s: &Spec, epoch: u64) -> BeaconState {
    let fork = s.fork_at(epoch);
    let mut state = BeaconState::zero(&s.at(fork));
    state.slot = epoch * s.slots_per_epoch;
    state.genesis_validators_root = ROOT;
    let before = match fork.index() {
        0 => fork,
        index => FORKS[index - 1],
    };
    state.fork.previous_version = s.version_of(before);
    state.fork.current_version = s.version_of(fork);
    state.fork.epoch = s.start_of(fork);
    for i in 0..8 {
        state.validators.push(Validator {
            pubkey: key(i).public_key().to_bytes(),
            withdrawal_credentials: [0; 32],
            effective_balance: 32 * ETH,
            activation_eligibility_epoch: 0,
            activation_epoch: 0,
            exit_epoch: FAR_FUTURE,
            withdrawable_epoch: FAR_FUTURE,
            aside: Aside::default(),
        });
        state.balances.push(32 * ETH);
    }
    state
}

/// Whether the state transition takes an exit that is signed as `validator exit` signs it.
fn is_taken(s: &Spec, now: u64, exit: VoluntaryExit, by: u64) -> bool {
    let chain = Chain {
        spec: s.clone(),
        genesis_validators_root: ROOT,
    };
    let message = leaving(&chain, &exit, now);
    let signed = SignedVoluntaryExit {
        message: exit,
        signature: key(by).sign(message.signing_root()).to_bytes(),
    };
    let mut state = state(s, now);
    let mut shared = Shared::new();
    let mut rules = s.at(s.fork_at(now));
    rules.shard_committee_period = 0;
    let mut step = Step::new(&rules, &mut state, &mut shared);
    step.check_voluntary_exit(&signed).is_ok() && step.settle().is_ok()
}

#[test]
fn signatures_that_blocks_take() {
    // Before Deneb, with an epoch of the fork and one of the fork before it.
    let mut s = Spec::minimal(Fork::Capella);
    for fork in FORKS {
        s.epochs[fork.index()] = match fork {
            Fork::Capella => 2,
            _ if fork <= Fork::Bellatrix => 0,
            _ => FAR_FUTURE,
        };
    }
    let exit = |epoch, index| VoluntaryExit {
        epoch,
        validator_index: index,
    };
    assert!(is_taken(&s, 3, exit(3, 1), 1));
    assert!(is_taken(&s, 3, exit(1, 1), 1));
    assert!(is_taken(&s, 1, exit(1, 2), 2));
    // Signed by another key.
    assert!(!is_taken(&s, 3, exit(3, 1), 2));

    // From Deneb on, in each fork, with exits of now and of long ago.
    for fork in [
        Fork::Deneb,
        Fork::Electra,
        Fork::Fulu,
        Fork::Gloas,
        Fork::Heze,
    ] {
        let mut s = Spec::minimal(fork);
        for other in FORKS {
            s.epochs[other.index()] = if other < fork {
                0
            } else if other == fork {
                3
            } else {
                FAR_FUTURE
            };
        }
        assert!(is_taken(&s, 5, exit(5, 4), 4), "{fork:?}");
        assert!(is_taken(&s, 5, exit(0, 4), 4), "{fork:?}");
        assert!(is_taken(&s, 5, exit(2, 5), 5), "{fork:?}");
        assert!(!is_taken(&s, 5, exit(5, 4), 5), "{fork:?}");
    }
}

#[test]
fn answers_of_nodes() {
    let one = br#"{"execution_optimistic":false,"finalized":false,"data":{"index":"3","balance":"32000000000","status":"active_ongoing","validator":{"pubkey":"0x010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101","withdrawal_credentials":"0x0000000000000000000000000000000000000000000000000000000000000000","effective_balance":"32000000000","slashed":false,"activation_eligibility_epoch":"0","activation_epoch":"0","exit_epoch":"18446744073709551615","withdrawable_epoch":"18446744073709551615"}}}"#;
    let found = read_standings(one).unwrap();
    assert_eq!(found, vec![active(0)]);
    let text = std::str::from_utf8(one).unwrap();
    let start = text.find(r#""data":"#).unwrap() + 7;
    let list = format!(r#"{{"data":[{}]}}"#, &text[start..text.len() - 1]);
    assert_eq!(read_standings(list.as_bytes()).unwrap(), vec![active(0)]);
    assert_eq!(read_standings(b"{}"), None);

    let pending = br#"{"version":"electra","data":[{"validator_index":"3","amount":"5","withdrawable_epoch":"9"},{"validator_index":"4","amount":"7","withdrawable_epoch":"9"},{"validator_index":"3","amount":"2","withdrawable_epoch":"10"}]}"#;
    assert_eq!(read_pending(pending, 3), Some(7));
    assert_eq!(read_pending(pending, 5), Some(0));
    assert_eq!(read_pending(br#"{"data":[]}"#, 3), Some(0));
    assert_eq!(read_pending(br#"{"data":[{"amount":"1"}]}"#, 3), None);

    assert_eq!(epoch_in_query("/x"), Ok(None));
    assert_eq!(epoch_in_query("/x?epoch=12"), Ok(Some(12)));
    assert_eq!(epoch_in_query("/x?other=1&epoch=0"), Ok(Some(0)));
    assert!(epoch_in_query("/x?epoch=-1").is_err());
    assert!(epoch_in_query("/x?epoch=+1").is_err());
    assert!(epoch_in_query("/x?epoch=").is_err());
    assert!(epoch_in_query("/x?epoch=99999999999999999999").is_err());

    let s = spec(Fork::Electra);
    // Slots of 6 seconds and 8 of them in an epoch: epoch 2 begins 96 s after the genesis.
    assert_eq!(seconds_until(&s, 1000, 2, 1_000_000), 96);
    assert_eq!(seconds_until(&s, 1000, 2, 1_096_000), 0);
    assert_eq!(seconds_until(&s, 1000, 2, 2_000_000), 0);
}

#[test]
fn the_key_manager() {
    let pubkey = format!("0x{}", "01".repeat(48));
    let path = format!("/eth/v1/validator/{pubkey}/voluntary_exit");
    assert_eq!(
        read_request("POST", &path, b""),
        Ok(Asked::Exit([1; 48], None))
    );
    assert_eq!(
        read_request("POST", &format!("{path}?epoch=7"), b""),
        Ok(Asked::Exit([1; 48], Some(7)))
    );
    assert_eq!(read_request("GET", &path, b"").unwrap_err().0, 405);
    assert_eq!(
        read_request("POST", &format!("{path}?epoch=x"), b"")
            .unwrap_err()
            .0,
        400
    );
    let short = "/eth/v1/validator/0x0101/voluntary_exit";
    assert_eq!(read_request("POST", short, b"").unwrap_err().0, 400);

    let s = spec(Fork::Electra);
    let signed = SignedVoluntaryExit {
        message: VoluntaryExit {
            epoch: 7,
            validator_index: 3,
        },
        signature: [2; 96],
    };
    let text = String::from_utf8(signed_exit(&s, &signed)).unwrap();
    let parsed = json::parse(text.as_bytes()).unwrap();
    let data = parsed.get("data").unwrap();
    let message = data.get("message").unwrap();
    assert_eq!(message.get("epoch").unwrap().text(), Some("7"));
    assert_eq!(message.get("validator_index").unwrap().text(), Some("3"));
    assert_eq!(
        data.get("signature").unwrap().text(),
        Some(json::to_hex(&[2; 96]).as_str())
    );
}

#[test]
fn what_a_signer_is_asked() {
    let mut s = spec(Fork::Fulu);
    s.versions[Fork::Capella.index()] = [3, 0, 0, 9];
    let chain = Chain {
        spec: s,
        genesis_validators_root: ROOT,
    };
    let exit = VoluntaryExit {
        epoch: 5,
        validator_index: 3,
    };
    let message = leaving(&chain, &exit, 6);
    let body = request(&chain, message.message(), message.signing_root());
    let parsed = json::parse(&body).unwrap();
    assert_eq!(parsed.get("type").unwrap().text(), Some("VOLUNTARY_EXIT"));
    let fork = parsed.get("fork_info").unwrap().get("fork").unwrap();
    for name in ["previous_version", "current_version"] {
        assert_eq!(fork.get(name).unwrap().text(), Some("0x03000009"));
    }
    let root = parsed
        .get("fork_info")
        .unwrap()
        .get("genesis_validators_root");
    assert_eq!(root.unwrap().text(), Some(json::to_hex(&ROOT).as_str()));
    let asked = parsed.get("voluntary_exit").unwrap();
    assert_eq!(asked.get("epoch").unwrap().text(), Some("5"));
    assert_eq!(asked.get("validator_index").unwrap().text(), Some("3"));
    assert_eq!(
        parsed.get("signingRoot").unwrap().text(),
        Some(json::to_hex(message.signing_root()).as_str())
    );
}
