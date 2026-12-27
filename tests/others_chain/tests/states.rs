// States, blocks and operations that other clients keep: what once fooled them, and files for
// their fuzzers, their command lines and their benchmarks.

use others_chain::*;
use std::path::Path;
use transition::{Invalid, Outcome as Done, Shared, Step, check_state, is_valid_genesis_state};
use types::{
    Attestation, AttesterSlashing, BeaconBlock, BeaconBlockBody, BeaconState, FAR_FUTURE, FORKS,
    Fork, ProposerSlashing, SignedBeaconBlock, Spec, Ssz, Validator, encode,
};

fn reason(invalid: Invalid) -> String {
    format!("refused: {}", invalid.0)
}

/// Does something to a state, and compares what comes out.
fn check(
    s: &Spec,
    mut state: BeaconState,
    post: &BeaconState,
    apply: impl Fn(&mut Step) -> Done,
) -> Outcome {
    let mut shared = Shared::new();
    let mut step = Step::new(s, &mut state, &mut shared);
    apply(&mut step).map_err(reason)?;
    step.settle().map_err(reason)?;
    let root = step.state_root();
    if encode(s, &state) != encode(s, post) {
        let (ours, theirs) = (state.leaves(s).into_roots(), post.leaves(s).into_roots());
        let differ = |i: &usize| ours.get(*i) != theirs.get(*i);
        let places: Vec<usize> = (0..theirs.len()).filter(differ).collect();
        return Err(format!("the state's fields {places:?} differ"));
    }
    ensure(root == post.root(s), "the remembered root is wrong")
}

/// Something that has to be refused, for the reason that is given.
fn refused(done: Done, why: &str) -> Outcome {
    match done {
        Ok(()) => Err("accepted, but it's invalid".to_string()),
        Err(invalid) => same("the reason", invalid.0, why),
    }
}

/// Once made by a fuzzer. Teku's `FuzzRegressionTest`: the slashing is invalid, and Teku ended
/// with an exception instead.
#[test]
fn slashing_of_teku() {
    let Some(teku) = client("teku") else { return };
    let folder =
        teku.join("ethereum/spec/src/test/resources/tech/pegasys/teku/spec/fuzz/issue2345");
    let s = Spec::minimal(Fork::Phase0);
    let mut state: BeaconState = load(&s, &folder.join("state.ssz"));
    let slashing: AttesterSlashing = load(&s, &folder.join("attester_slashing.ssz"));
    let mut shared = Shared::new();
    let done = Step::new(&s, &mut state, &mut shared).process_attester_slashing(&slashing);
    let mut report = Report::new("Teku, slashing 2345");
    println!("  {:?}", done);
    report.note(
        "attester_slashing",
        ensure(done.is_err(), "accepted, but it's invalid"),
    );
    report.end(1);
}

/// One case for each kind of operation, which Teku's fuzzer starts from. Learned from
/// `FuzzUtilTest`: the minimal preset with Fulu's rules, Electra's for a deposit, and no
/// signature is checked.
#[test]
fn operations_of_teku() {
    let Some(teku) = client("teku") else { return };
    let folder = teku.join("fuzz/src/test/resources/minimal");
    let mut report = Report::new("Teku, operations for its fuzzer");
    let rules = |fork: Fork| {
        let mut s = from_start(Spec::minimal(fork));
        s.checks_signatures = false;
        s
    };
    let s = &rules(Fork::Fulu);

    fn run<T: Ssz>(
        s: &Spec,
        folder: &Path,
        case: &str,
        file: &str,
        apply: impl Fn(&mut Step, &T) -> Done,
    ) -> (String, Outcome) {
        let (kind, name) = case.split_once('/').unwrap();
        let folder = folder
            .join("operations")
            .join(kind)
            .join("pyspec_tests")
            .join(name);
        let input: T = load_snappy(s, &folder.join(format!("{file}.ssz_snappy")));
        let pre = load_snappy(s, &folder.join("pre.ssz_snappy"));
        let post = load_snappy(s, &folder.join("post.ssz_snappy"));
        (
            case.to_string(),
            check(s, pre, &post, |step| apply(step, &input)),
        )
    }

    let f = &folder;
    let mut outcomes = vec![
        run(
            s,
            f,
            "attestation/one_basic_attestation",
            "attestation",
            |step, x| step.process_attestation(x, 0),
        ),
        run(
            s,
            f,
            "attester_slashing/basic_surround",
            "attester_slashing",
            |step, x| step.process_attester_slashing(x),
        ),
        run(
            s,
            f,
            "block_header/basic_block_header",
            "block",
            |step, x: &BeaconBlock| step.process_block_header(x),
        ),
        run(
            s,
            f,
            "proposer_slashing/basic",
            "proposer_slashing",
            |step, x| step.process_proposer_slashing(x),
        ),
        run(s, f, "voluntary_exit/basic", "voluntary_exit", |step, x| {
            step.process_voluntary_exit(x)
        }),
        run(
            s,
            f,
            "sync_aggregate/sync_committee_rewards_nonduplicate_committee",
            "sync_aggregate",
            |step, x| step.process_sync_aggregate(x),
        ),
        run(
            s,
            f,
            "execution_payload/success_regular_payload",
            "body",
            |step, x: &BeaconBlockBody| step.process_execution_payload(x),
        ),
        run(
            s,
            f,
            "bls_to_execution_change/success",
            "address_change",
            |step, x| step.process_bls_to_execution_change(x),
        ),
        run(
            s,
            f,
            "deposit_request/process_deposit_request_max_effective_balance_compounding",
            "deposit_request",
            |step, x| {
                step.process_deposit_request(x);
                Ok(())
            },
        ),
        run(
            s,
            f,
            "withdrawal_request/basic_withdrawal_request",
            "withdrawal_request",
            |step, x| step.process_withdrawal_request(x),
        ),
        run(
            s,
            f,
            "consolidation_request/basic_consolidation_in_current_consolidation_epoch",
            "consolidation_request",
            |step, x| step.process_consolidation_request(x),
        ),
    ];
    outcomes.push(run(
        &rules(Fork::Electra),
        f,
        "deposit/top_up__max_effective_balance",
        "deposit",
        |step, x| step.process_deposit(x),
    ));
    for (case, outcome) in outcomes {
        report.note(&case, outcome);
    }

    let folder = folder.join("sanity/blocks/pyspec_tests/attestation");
    let file = |name: &str| folder.join(format!("{name}.ssz_snappy"));
    let blocks: [SignedBeaconBlock; 2] = [
        load_snappy(s, &file("blocks_0")),
        load_snappy(s, &file("blocks_1")),
    ];
    let outcome = check(
        s,
        load_snappy(s, &file("pre")),
        &load_snappy(s, &file("post")),
        |step| {
            for block in &blocks {
                step.apply(block)?;
            }
            Ok(())
        },
    );
    report.note("two blocks", outcome);
    report.end(13);
}

/// Three blocks of a chain with mainnet's preset. Learned from `TransitionCommandTest`: they
/// lead from one state to the other, and one of them is also there as text.
#[test]
fn blocks_of_teku() {
    let Some(teku) = client("teku") else { return };
    let folder = teku.join("teku/src/test/resources/tech/pegasys/teku/cli/subcommand/transition");
    let s = Spec::mainnet(Fork::Phase0);
    let mut report = Report::new("Teku, blocks for its command line");
    let post: BeaconState = load(&s, &folder.join("state-from-slot-10.ssz"));
    let as_text: SignedBeaconBlock =
        read(&s, &hex(text(&folder.join("block-8.hex")).trim())).unwrap();
    for (case, first) in [
        ("as SSZ", load(&s, &folder.join("block-8.ssz"))),
        ("as text", as_text),
    ] {
        let blocks: [SignedBeaconBlock; 3] = [
            first,
            load(&s, &folder.join("block-9.ssz")),
            load(&s, &folder.join("block-10.ssz")),
        ];
        let pre: BeaconState = load(&s, &folder.join("state-from-slot-7.ssz"));
        let outcome = check(&s, pre, &post, |step| {
            for block in &blocks {
                step.apply(block)?;
            }
            Ok(())
        });
        report.note(case, outcome);
    }
    report.end(2);
}

/// Two inputs of Beaconfuzz that Prysm once accepted: a vote of a committee that isn't there,
/// and a slashing of a validator that can no longer be slashed.
#[test]
fn beaconfuzz_of_prysm() {
    let Some(prysm) = client("prysm") else { return };
    let folder = prysm.join("beacon-chain/core/blocks/testdata");
    let s = Spec::mainnet(Fork::Phase0);
    let mut report = Report::new("Prysm, Beaconfuzz");

    let mut state: BeaconState = load(&s, &folder.join("beaconfuzz_78_beacon.ssz"));
    let vote: Attestation = load(&s, &folder.join("beaconfuzz_78_attestation.ssz"));
    let mut shared = Shared::new();
    let done = Step::new(&s, &mut state, &mut shared).process_attestation(&vote, 0);
    report.note("78", refused(done, "there is no such committee"));

    let mut state: BeaconState = load(&s, &folder.join("beaconfuzz_91_beacon.ssz"));
    let slashing: ProposerSlashing = load(&s, &folder.join("beaconfuzz_91_proposer_slashing.ssz"));
    let mut shared = Shared::new();
    let done = Step::new(&s, &mut state, &mut shared).process_proposer_slashing(&slashing);
    report.note("91", refused(done, "a proposer can't be slashed"));

    // It has an offset that doesn't point to the first byte after the fixed part.
    let bytes = bytes(&prysm.join("proto/eth/v1/testdata/invalid-offset.attestation.ssz"));
    let is_read = Attestation::read(&s, &bytes).is_ok();
    report.note("the offset", ensure(!is_read, "a wrong offset is read"));
    report.end(3);
}

/// States and a block with 128 votes for 16,384 validators. Learned from Prysm's benchmarks:
/// the block is valid on the first state, with these settings, and an epoch can end on the
/// second.
#[test]
fn benchmark_of_prysm() {
    let Some(prysm) = client("prysm") else { return };
    let folder = prysm.join("testing/benchmark/benchmark_files");
    let mut s = Spec::mainnet(Fork::Phase0);
    s.shard_committee_period = 0;
    s.min_validator_withdrawability_delay = 0;
    s.target_committee_size = 128;
    s.max_attestations = 128;
    let mut report = Report::new("Prysm, benchmark");

    let mut state: BeaconState = load(&s, &folder.join("bState1Epoch-128Atts-16384Vals.ssz"));
    let block: SignedBeaconBlock = load(&s, &folder.join("fullBlock-128Atts-16384Vals.ssz"));
    let votes = block.message.body.attestations.len();
    report.note("votes", same("the number of votes", votes, 128));
    let mut shared = Shared::new();
    // This includes all signatures and the root of the state.
    let done = Step::new(&s, &mut state, &mut shared).apply(&block);
    report.note("the block", done.map_err(reason));
    let done = check_state(&s, &state);
    report.note("the state after it", done.map_err(reason));

    let mut state: BeaconState = load(&s, &folder.join("bState2Epochs-128Atts-16384Vals.ssz"));
    let mut shared = Shared::new();
    let mut step = Step::new(&s, &mut state, &mut shared);
    let done = step.process_epoch().and_then(|()| step.settle());
    report.note("the epoch", done.map_err(reason));
    report.end(4);
}

/// The states that networks started with. Each names the root of its first validators, and all
/// signatures of the network depend on that.
#[test]
fn genesis_states() {
    let (Some(teku), Some(prysm)) = (client("teku"), client("prysm")) else {
        return;
    };
    let grandine = client("grandine").unwrap();
    let mut report = Report::new("Teku, Prysm and Grandine, first states");
    let s = Spec::mainnet(Fork::Phase0);
    let networks = teku.join("ethereum/networks/src/main/resources/tech/pegasys/teku/networks");
    let mainnet = [
        networks.join("mainnet-genesis.ssz"),
        prysm.join("beacon-chain/db/kv/testdata/mainnet.genesis.ssz"),
        grandine.join("predefined_chains/assets/mainnet_genesis_state.ssz"),
    ];
    for path in &mainnet {
        let state: BeaconState = load(&s, path);
        let outcome = (|| {
            same(
                "the validators' root",
                state.genesis_validators_root,
                root(MAINNET),
            )?;
            // Nimbus, Lodestar and Grandine all have this one.
            let expected = "7e76880eb67bbdc86250aa578958e9d0675e64e714337855204fb5abaaf82c2b";
            same("the root", state.root(&s), root(expected))?;
            check_state(&s, &state).map_err(reason)?;
            ensure(
                is_valid_genesis_state(&s, &state),
                "it can't start a network",
            )
        })();
        report.note(&path.display().to_string(), outcome);
    }
    // Teku's `Eth2NetworkConfigurationTest`: the root is that of the validators. These have
    // another preset, in which only the lists of votes are of another length.
    for (name, s) in [
        ("gnosis-genesis.ssz", &s),
        ("chiado-genesis.ssz", &s),
        (
            "lukso-genesis.ssz",
            &from_start(Spec::mainnet(Fork::Bellatrix)),
        ),
    ] {
        let state: BeaconState = load(s, &networks.join(name));
        let ours = state.validators.root(s);
        report.note(name, same("the root", ours, state.genesis_validators_root));
    }
    let s = from_start(Spec::mainnet(Fork::Capella));
    let state: BeaconState = load(
        &s,
        &prysm.join("beacon-chain/db/kv/testdata/capella_genesis.ssz"),
    );
    let ours = state.validators.root(&s);
    let outcome = same("the root", ours, state.genesis_validators_root)
        .and_then(|()| check_state(&s, &state).map_err(reason));
    report.note("capella_genesis.ssz", outcome);
    report.end(7);
}

/// The first state of a network that starts with Gloas, and the file with its settings.
/// Learned from Teku's `AnchorPointTest`: the first block isn't empty there, since it holds
/// the bid that the state has.
#[test]
fn gloas_from_the_start() {
    let Some(teku) = client("teku") else { return };
    let folder =
        teku.join("ethereum/spec/src/test/resources/tech/pegasys/teku/spec/datastructures/state");
    let file = bytes(&folder.join("gloas-genesis-minimal-config.yaml"));
    let s = config::read(&file).unwrap().at(Fork::Gloas);
    let state: BeaconState = load(&s, &folder.join("gloas-genesis-minimal.ssz"));
    let mut report = Report::new("Teku, Gloas from the start");
    let mut block = BeaconBlock::zero(&s);
    block.state_root = state.root(&s);
    block.body.signed_execution_payload_bid.message = state.latest_execution_payload_bid.clone();
    let mut header = state.latest_block_header;
    report.note(
        "the body",
        same("its root", block.body.root(&s), header.body_root),
    );
    header.state_root = block.state_root;
    report.note(
        "the block",
        same("its root", block.root(&s), header.root(&s)),
    );
    report.note("the fork", same("the first one", s.fork_at(0), Fork::Gloas));
    let store = fork_choice::Store::new(&s, state, &block);
    report.note("a store", store.map(|_| ()).map_err(reason));
    // No fork is left out of what the file says.
    let known = FORKS.iter().filter(|fork| s.start_of(**fork) == 0).count();
    report.note("the schedule", same("forks from the start", known, 8));
    report.end(5);
}

/// Learned from Prysm's `weak_subjectivity_test.go`: for how many epochs it is safe to start
/// from a state. The specs' own table has no balances as low as these.
#[test]
fn weak_subjectivity() {
    for (count, epochs) in [
        (32_768, 277),
        (65_536, 298),
        (131_072, 340),
        (262_144, 424),
        (524_288, 593),
        (1_048_576, 931),
    ] {
        let s = Spec::mainnet(Fork::Phase0);
        let mut state = BeaconState::zero(&s);
        let mut validator = Validator::zero(&s);
        validator.effective_balance = 22_000_000_000;
        validator.exit_epoch = FAR_FUTURE;
        for _ in 0..count {
            state.validators.push(validator.clone());
        }
        let ours = Step::new(&s, &mut state, &mut Shared::new()).weak_subjectivity_period();
        assert_eq!(ours, epochs, "{count} validators");
    }
}
