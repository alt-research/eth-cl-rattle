// What explorers are shown, with small chains that nobody has signed.

use crate::apart::{Apart, Question};
use crate::api::Api;
use crate::clock::milliseconds;
use crate::desk::Desk;
use crate::network::Order;
use crate::node::{Node, Origin, Settings, open};
use crate::queue::Queue;
use crate::telling::Teller;
use crate::votes::Waiting;
use beacon_api::{
    About, AttestationReward, BlockPlace, Exploring, Id, Identity, MetaData, Operation, Refusal,
    StatePlace, Stored, Validating, parse_request,
};
use follow::{Block, Genesis, Place};
use gossip::{Seen, Topic};
use json::Json;
use kzg::Setup;
use std::sync::LazyLock;
use store::Record;
use transition::{Shared, Step};
use types::network::DataColumnSidecar;
use types::{
    Aside, Attestation, AttestationData, AttesterSlashing, BeaconBlock, BeaconBlockBody,
    BeaconState, Bits, Checkpoint, FAR_FUTURE, FORKS, Fork, IndexedAttestation, Memo,
    ProposerSlashing, Root, Seq, SignedBeaconBlock, SignedBlsToExecutionChange,
    SignedExecutionPayloadEnvelope, Spec, Ssz, SyncCommittee, Validator, encode,
};

const COUNT: u64 = 64;

static SETUP: LazyLock<Setup> = LazyLock::new(|| {
    let text = include_str!("../../../../crates/kzg/trusted_setup_4096.json");
    Setup::from_json_text(text, false).unwrap()
});

/// All forks up to one have started.
pub fn spec(fork: Fork) -> Spec {
    let mut spec = Spec::minimal(fork);
    for other in FORKS {
        spec.epochs[other.index()] = if other <= fork { 0 } else { FAR_FUTURE };
    }
    spec.checks_signatures = false;
    spec
}

/// A state that a chain can begin with, some slots ago.
pub fn genesis(s: &Spec, slots: u64) -> BeaconState {
    let mut state = BeaconState::zero(s);
    state.genesis_time = milliseconds() / 1000 - slots * s.slot_duration_ms / 1000 - 1;
    state.fork.current_version = s.version_of(s.fork);
    state.fork.previous_version = state.fork.current_version;
    state.latest_block_header.body_root = BeaconBlockBody::zero(s).root(s);
    for index in 0..COUNT {
        state.validators.push(Validator {
            pubkey: [index as u8 + 1; 48],
            withdrawal_credentials: [1; 32],
            effective_balance: 32_000_000_000,
            activation_eligibility_epoch: 0,
            activation_epoch: 0,
            exit_epoch: FAR_FUTURE,
            withdrawable_epoch: FAR_FUTURE,
            aside: Aside::default(),
        });
        state.balances.push(32_000_000_000);
        state.previous_epoch_participation.push(0);
        state.current_epoch_participation.push(0);
        state.inactivity_scores.push(0);
    }
    // Some are in it more than once.
    let committee = |first: u8| {
        let mut keys = Vec::new();
        for i in 0..s.sync_committee_size {
            keys.push([first + i as u8 % 24; 48]);
        }
        Memo::new(SyncCommittee {
            pubkeys: Seq::new(keys),
            aggregate_pubkey: [0; 48],
        })
    };
    state.current_sync_committee = committee(1);
    state.next_sync_committee = committee(30);
    state.genesis_validators_root = state.validators.root(s);
    state
}

/// Opens a node that begins with a state.
pub(super) fn with_genesis(
    name: &str,
    spec: &Spec,
    state: &BeaconState,
    look: impl FnOnce(&mut Node),
) {
    with_client(name, spec, state, None, look);
}

/// The same with an execution client.
pub fn with_client(
    name: &str,
    spec: &Spec,
    state: &BeaconState,
    engine: Option<(&str, &str)>,
    look: impl FnOnce(&mut Node),
) {
    let folder = std::env::temp_dir().join(format!("explorer-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&folder);
    std::fs::create_dir_all(&folder).unwrap();
    let file = folder.join("genesis.ssz");
    std::fs::write(&file, encode(spec, state)).unwrap();
    let data = folder.join("data");
    let settings = Settings {
        spec,
        folder: data.to_str().unwrap(),
        start: "",
        engine,
        threads: 1,
        light: true,
        ignores_age: true,
        trusted: None,
    };
    let genesis = Genesis {
        time: state.genesis_time,
        validators_root: state.genesis_validators_root,
    };
    let origin = Origin::File(file.to_str().unwrap());
    let mut node = open(&settings, genesis, origin).unwrap();
    node.tick();
    look(&mut node);
    std::fs::remove_dir_all(&folder).unwrap();
}

/// Everything else that the API needs.
pub(super) struct Rest {
    seen: Seen,
    desk: Desk,
    votes: Waiting,
    orders: Queue<Order>,
    pub(super) teller: Teller,
    held: peers::Pool,
    identity: Identity,
    config: Json,
}

impl Rest {
    pub(super) fn new() -> Rest {
        Rest {
            seen: Seen::new(),
            desk: Desk::new(),
            votes: Waiting::new(),
            orders: Queue::new(),
            teller: Teller::alone(),
            held: peers::Pool::new(0),
            config: Json::Null,
            identity: Identity {
                peer_id: String::new(),
                enr: String::new(),
                p2p_addresses: Vec::new(),
                discovery_addresses: Vec::new(),
                metadata: MetaData {
                    sequence_number: 0,
                    attestation_subnets: [0; 8],
                    sync_subnets: 0,
                    custody_group_count: 0,
                },
            },
        }
    }

    pub(super) fn api<'n, 'a>(&'n mut self, node: &'n mut Node<'a>) -> Api<'n, 'a> {
        Api {
            node,
            seen: &mut self.seen,
            desk: &mut self.desk,
            votes: &mut self.votes,
            orders: &self.orders,
            teller: &self.teller,
            held: &self.held,
            setup: &SETUP,
            columns: &[],
            config: &self.config,
            identity: &self.identity,
            peers: &[],
            subnet_peers: &[],
            blobs: None,
            slasher: None,
            waiting_for_chain: false,
            archive: None,
            blinding: None,
            beside: None,
        }
    }

    pub(super) fn desk(&mut self) -> &mut Desk {
        &mut self.desk
    }

    /// The topics and the data that were published since the last call.
    pub(super) fn published(&self) -> Vec<(Topic, Vec<u8>)> {
        let mut found = Vec::new();
        for order in self.orders.take() {
            if let Order::Publish { topic, data, .. } = order {
                found.push((topic, data));
            }
        }
        found
    }
}

/// A request that nobody reads.
fn request() -> beacon_api::Request {
    match parse_request(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n") {
        beacon_api::Parsed::Done { request, .. } => request,
        _ => panic!("the request can't be read"),
    }
}

/// The node that answers a question about something, and only knows that.
fn apart<'a>(api: &Api<'_, 'a>, about: About) -> Apart<'a> {
    let question = api.question(&request(), &about);
    let Question { matter, shared, .. } = question;
    Apart::new(api.node.settings.spec, matter, shared, &|| false)
}

/// The same for a state, and where that is.
fn apart_at<'a>(api: &Api<'_, 'a>, id: Id) -> (Apart<'a>, StatePlace) {
    let apart = apart(api, About::State(id));
    let place = beacon_api::Node::find_state(&apart, &id).unwrap();
    (apart, place)
}

/// Adds a block on the head, with the votes of the slot before it. In the first half of an
/// epoch, one validator stays away. So do some of the sync committee.
pub(super) fn extend(node: &mut Node, slot: u64) -> Root {
    let head = node.store.find(&node.head).unwrap();
    let mut state = node.store.state(head).unwrap().clone();
    let mut shared = Shared::new();
    // The slots between them can bring a new fork.
    let before = node.spec_at(node.store.entries[head].slot);
    let mut step = Step::new(&before, &mut state, &mut shared);
    step.process_slots(slot).unwrap();
    let s = node.spec_at(slot);
    let mut block = BeaconBlock::zero(&s);
    block.slot = slot;
    block.proposer_index = step.proposer().unwrap();
    block.parent_root = step.state.latest_block_header.root(&s);
    let voted = slot - 1;
    let epoch = voted / s.slots_per_epoch;
    let justified = if epoch == step.current_epoch() {
        step.state.current_justified_checkpoint
    } else {
        step.state.previous_justified_checkpoint
    };
    let committees = step.committees(epoch).unwrap();
    // From Electra on, votes look different, and these chains do without them.
    let count = if s.has(Fork::Electra) {
        0
    } else {
        committees.per_slot
    };
    let mut lengths = Vec::new();
    for index in 0..count {
        lengths.push(committees.get(&s, voted, index).len());
    }
    for (index, length) in lengths.into_iter().enumerate() {
        let mut bits = Bits::zeros(length);
        let is_away = index == 0 && voted % s.slots_per_epoch < 4;
        for i in usize::from(is_away)..length {
            bits.set(i, true);
        }
        let mut attestation = Attestation::zero(&s);
        attestation.aggregation_bits = bits;
        attestation.data = AttestationData {
            slot: voted,
            index: index as u64,
            beacon_block_root: step.block_root_at(voted).unwrap(),
            source: justified,
            target: Checkpoint {
                epoch,
                root: step.block_root(epoch).unwrap(),
            },
        };
        block.body.attestations.push(attestation);
    }
    for i in 0..20 {
        let bits = &mut block.body.sync_aggregate.sync_committee_bits;
        bits.set(i, true);
    }
    // A chain in Bellatrix has no payloads here, as if it hadn't merged yet.
    if s.has(Fork::Capella) && !s.has(Fork::Gloas) {
        let payload = &mut block.body.execution_payload;
        payload.parent_hash = step.state.latest_execution_payload_header.block_hash;
        payload.prev_randao = step.randao_mix(step.current_epoch()).unwrap();
        payload.timestamp = step.time_at(slot).unwrap();
        for withdrawal in step.withdrawals().unwrap() {
            payload.withdrawals.push(withdrawal);
        }
    }
    step.process_block(&block).unwrap();
    block.state_root = step.state_root();
    let root = block.root(&s);
    let mut signed = SignedBeaconBlock::zero(&s);
    signed.message = block;
    node.add(&signed).unwrap();
    save(node, &s, root, signed, Vec::new());
    node.settle().unwrap();
    assert_eq!(node.head, root);
    root
}

pub fn save(
    node: &mut Node,
    s: &Spec,
    root: Root,
    signed: SignedBeaconBlock,
    columns: Vec<(u64, Vec<u8>)>,
) {
    let block = Block {
        place: Place {
            slot: signed.message.slot,
            root,
        },
        ssz: encode(s, &signed),
        signed,
    };
    node.save(block, columns).unwrap();
}

fn balance(state: &BeaconState, index: u64) -> i64 {
    *state.balances.get(index as usize).unwrap() as i64
}

/// The state after a block.
fn state_of(node: &Node, root: &Root) -> BeaconState {
    let place = node.store.find(root).unwrap();
    node.store.state(place).unwrap().clone()
}

fn moved(s: &Spec, state: &BeaconState, slot: u64) -> BeaconState {
    let mut state = state.clone();
    let mut shared = Shared::new();
    let mut step = Step::new(s, &mut state, &mut shared);
    step.process_slots(slot).unwrap();
    state
}

fn is_unknown<T>(answer: Result<T, Refusal>) -> bool {
    matches!(answer, Err(Refusal::Unknown(_)))
}

/// Slots without a block, one at the end of an epoch and one before the head.
pub(super) const EMPTY: [u64; 2] = [23, 33];

/// A chain of four epochs, of which the first two are final.
pub(super) fn with_chain(name: &str, look: impl FnOnce(&mut Node, &Spec, &[Root])) {
    let spec = spec(Fork::Altair);
    with_genesis(name, &spec, &genesis(&spec, 34), |node| {
        let mut roots = vec![node.head];
        for slot in 1..=34 {
            let last = roots[roots.len() - 1];
            roots.push(if EMPTY.contains(&slot) {
                last
            } else {
                extend(node, slot)
            });
        }
        assert_eq!(node.store.finalized.epoch, 2);
        look(node, &spec, &roots);
    });
}

/// A node tells who had to propose in the epoch before, also if nobody did.
#[test]
fn proposers_of_the_last_epoch_are_known() {
    // The second epoch, from slot 8 on, has all of its blocks, some or none.
    let epochs = [8..16, 8..11, 13..16, 8..8];
    for (fork, blocks) in [Fork::Altair, Fork::Fulu]
        .into_iter()
        .flat_map(|fork| epochs.clone().map(|blocks| (fork, blocks)))
    {
        let s = spec(fork);
        let name = format!("proposers-{fork:?}-{}-{}", blocks.start, blocks.end);
        with_genesis(&name, &s, &genesis(&s, 18), |node| {
            let mut rest = Rest::new();
            let start = node.store.time_ms - 18 * s.slot_duration_ms;
            for slot in 1..8 {
                extend(node, slot);
            }
            for slot in blocks.clone() {
                extend(node, slot);
            }
            let mut asked = |node: &mut Node, slot: u64, epoch: u64| {
                node.store.time_ms = start + slot * s.slot_duration_ms;
                rest.api(node).block_duties(epoch, 1)
            };
            let then = asked(node, 15, 1).unwrap();
            assert_eq!(then.list.len(), 8);
            extend(node, 16);
            extend(node, 17);
            let later = asked(node, 18, 1).unwrap();
            assert_eq!(later.dependent_root, then.dependent_root);
            for (new, old) in later.list.iter().zip(&then.list) {
                assert_eq!(
                    (new.slot, new.validator_index, new.pubkey),
                    (old.slot, old.validator_index, old.pubkey)
                );
            }
            assert_eq!(later.list.len(), 8);
            assert_eq!(asked(node, 18, 2).unwrap().list.len(), 8);
            assert!(matches!(asked(node, 18, 0), Err(Refusal::Bad(_))));
        });
    }
}

/// Compares what the API says of a block's rewards with how the balances changed. Gives
/// whether anyone of the sync committee lost something, and whether anyone gained.
fn check_rewards(node: &mut Node, s: &Spec, slot: u64, root: Root, parent: Root) -> [bool; 2] {
    let after = state_of(node, &root);
    let before = moved(s, &state_of(node, &parent), slot);
    let mut rest = Rest::new();
    let api = &mut rest.api(node);
    let block = beacon_api::Node::find_block(api, &Id::Root(root)).unwrap();
    let sync = apart(api, About::SyncCommittee(Id::Root(root))).sync_rewards(&block);
    let sync = sync.unwrap();
    // 32 places for 24 validators, each of whom is named once.
    assert_eq!(sync.len(), 24);
    let shown = apart(api, About::Proposer(Id::Slot(slot))).block_rewards(&block);
    let shown = shown.unwrap();
    let proposer = shown.proposer_index;
    assert!(shown.attestations > 0 && shown.sync_aggregate > 0);
    assert_eq!(shown.total, shown.attestations + shown.sync_aggregate);
    let mut signs = [false; 2];
    for index in 0..COUNT {
        let gained = balance(&after, index) - balance(&before, index);
        let mut wanted = 0;
        for (member, reward) in &sync {
            if *member == index {
                signs[(*reward > 0) as usize] = true;
                wanted += reward;
            }
        }
        if index == proposer {
            wanted += shown.total as i64;
        }
        assert_eq!(gained, wanted, "slot {slot}, validator {index}");
    }
    signs
}

#[test]
fn rewards_are_what_the_balances_gain() {
    with_chain("rewards", |node, s, roots| {
        // Two come after an empty slot, and two start an epoch.
        for slot in [24, 32, 34] {
            let (root, parent) = (roots[slot as usize], roots[slot as usize - 1]);
            assert_eq!(check_rewards(node, s, slot, root, parent), [true; 2]);
        }
    });
}

/// Blocks look different after a fork, and the one that begins it builds on one from before.
#[test]
fn rewards_of_blocks_around_a_fork() {
    let mut s = spec(Fork::Altair);
    s.epochs[Fork::Bellatrix.index()] = 1;
    let before = s.at(Fork::Altair);
    with_genesis("rewards-fork", &before, &genesis(&before, 10), |node| {
        let mut parent = node.head;
        for slot in 1..=9 {
            let root = extend(node, slot);
            if slot >= 7 {
                let s = node.spec_at(slot - 1);
                assert_eq!(check_rewards(node, &s, slot, root, parent), [true; 2]);
            }
            parent = root;
        }
        assert_eq!(node.spec_at(8).fork, Fork::Bellatrix);
    });
}

fn rewards(
    api: &Api,
    epoch: u64,
    validators: Option<&[u64]>,
) -> Result<beacon_api::AttestationRewards, Refusal> {
    apart(api, About::Epoch(epoch)).attestation_rewards(epoch, validators)
}

#[test]
fn rewards_of_an_epoch_are_what_its_end_pays() {
    with_chain("epochs", |node, s, roots| {
        let mut rest = Rest::new();
        // The last slot of the first pair has no block, that of the second one has.
        for (epoch, last) in [(1, 23), (2, 31)] {
            let mut before = state_of(node, &roots[last as usize]);
            if before.slot < last {
                before = moved(s, &before, last);
            }
            let after = moved(s, &before, last + 1);
            let api = &mut rest.api(node);
            let shown = rewards(api, epoch, None).unwrap();
            assert_eq!(shown.ideal.len(), 32);
            assert_eq!(shown.each.len(), COUNT as usize);
            assert!(!shown.is_finalized && !shown.is_optimistic);
            let mut signs = [false; 2];
            for reward in &shown.each {
                let index = reward.validator_index;
                let sum = reward.head + reward.target + reward.source + reward.inactivity;
                assert_eq!(sum, balance(&after, index) - balance(&before, index));
                assert_eq!(reward.inclusion_delay, None);
                signs[(sum > 0) as usize] = true;
            }
            assert_eq!(signs, [true; 2]);
            // Each part has its own name. Who stayed away loses nothing for the head.
            let best = shown.ideal[31];
            assert!(best.source > 0 && best.source < best.target);
            let parts = |reward: &AttestationReward| [reward.source, reward.target, reward.head];
            let ideal = [best.source, best.target, best.head].map(|part| part as i64);
            assert!(shown.each.iter().any(|reward| parts(reward) == ideal));
            assert!(shown.each.iter().any(|reward| {
                let [source, target, head] = parts(reward);
                target < source && source < 0 && head == 0
            }));
            let some = rewards(api, epoch, Some(&[3, 9, 64, u64::MAX]));
            let some = some.unwrap().each;
            assert!(some == [shown.each[3], shown.each[9]]);
            let none = rewards(api, epoch, Some(&[]));
            assert!(none.unwrap().each.is_empty());
        }
        let api = &mut rest.api(node);
        // The first is final for too long, and the others can still get votes.
        for epoch in [0, 3, 4] {
            assert!(is_unknown(rewards(api, epoch, None)));
        }
        let far = rewards(api, u64::MAX, None);
        assert!(matches!(far, Err(Refusal::Bad(_))));
        // These blocks are only in the database.
        for slot in [0, 5] {
            let id = Id::Root(roots[slot]);
            let block = beacon_api::Node::find_block(api, &id).unwrap();
            assert!(is_unknown(
                apart(api, About::Proposer(id)).block_rewards(&block)
            ));
            assert!(is_unknown(
                apart(api, About::SyncCommittee(id)).sync_rewards(&block)
            ));
        }
        // The state before the last final block is gone, but not the one after it.
        let id = Id::Root(roots[16]);
        let block = beacon_api::Node::find_block(api, &id).unwrap();
        assert!(is_unknown(
            apart(api, About::Proposer(id)).block_rewards(&block)
        ));
        let sync = apart(api, About::SyncCommittee(id)).sync_rewards(&block);
        assert_eq!(sync.unwrap().len(), 24);
    });
}

#[test]
fn blocks_of_phase_0_have_no_rewards_of_their_own() {
    let s = spec(Fork::Phase0);
    with_genesis("phase0", &s, &genesis(&s, 1), |node| {
        let mut rest = Rest::new();
        let api = &mut rest.api(node);
        let block = beacon_api::Node::find_block(api, &Id::Head).unwrap();
        let proposer = apart(api, About::Proposer(Id::Head)).block_rewards(&block);
        assert!(matches!(proposer, Err(Refusal::Bad(_))));
        let sync = apart(api, About::SyncCommittee(Id::Head)).sync_rewards(&block);
        assert!(matches!(sync, Err(Refusal::Bad(_))));
    });
}

#[test]
fn the_state_of_an_empty_slot_is_made() {
    with_chain("empty", |node, s, roots| {
        let wanted = moved(s, &state_of(node, &roots[32]), 33);
        let mut rest = Rest::new();
        let api = &mut rest.api(node);
        let (apart, place) = apart_at(api, Id::Slot(33));
        let Some(Stored::Value(state)) = beacon_api::Node::state(&apart, &place) else {
            panic!("there is no state");
        };
        assert_eq!((place.slot, place.root), (33, wanted.root(s)));
        assert!(*state == wanted);
    });
}

#[test]
fn committees_of_states() {
    with_chain("committees", |node, s, roots| {
        let head = state_of(node, &roots[34]);
        let mut rest = Rest::new();
        let api = &mut rest.api(node);
        // One state is that of a block, the other one that of an empty slot.
        for slot in [34, 33] {
            let (mut apart, place) = apart_at(api, Id::Slot(slot));
            let epoch = 4;
            let found = apart.committees(&place, epoch).unwrap();
            let mut everyone: Vec<u64> = Vec::new();
            for committee in &found {
                assert_eq!(committee.slot / 8, epoch);
                everyone.extend(&committee.validators);
            }
            everyone.sort();
            assert_eq!(everyone, (0..COUNT).collect::<Vec<_>>());
            let mut state = head.clone();
            let mut shared = Shared::new();
            let mut step = Step::new(s, &mut state, &mut shared);
            let committees = step.committees(epoch).unwrap();
            for committee in &found {
                let wanted = committees.members(s, committee.slot, committee.index);
                assert_eq!(committee.validators, wanted);
            }
            let far = apart.committees(&place, epoch + 2);
            assert!(matches!(far, Err(Refusal::Bad(_))));

            // A period has eight epochs here.
            let now = (0..32).map(|i| i % 24).collect::<Vec<_>>();
            let next = (0..32).map(|i| 29 + i % 24).collect::<Vec<_>>();
            for (epoch, wanted) in [(0, &now), (7, &now), (8, &next), (15, &next)] {
                assert_eq!(apart.sync_committee(&place, epoch).as_ref(), Ok(wanted));
            }
            let far = apart.sync_committee(&place, 16);
            assert!(matches!(far, Err(Refusal::Bad(_))));
            let early = apart.payload_committee(&place, slot);
            assert!(matches!(early, Err(Refusal::Bad(_))));
        }
        let leaves = api.leaves().unwrap();
        assert_eq!(leaves.len(), 1);
        assert_eq!((leaves[0].root, leaves[0].slot), (roots[34], 34));
        assert!(leaves[0].is_full && !leaves[0].is_optimistic);
    });
}

#[test]
fn from_gloas_on() {
    let s = spec(Fork::Gloas);
    let mut state = genesis(&s, 1);
    let mut window = state.ptc_window.to_vec();
    let slots = s.slots_per_epoch as usize;
    for (i, members) in window.iter_mut().enumerate() {
        let first = i as u64;
        let size = members.len() as u64;
        *members = types::Ptc::new((first..first + size).collect());
    }
    state.ptc_window.replace(window);
    with_genesis("gloas", &s, &state, |node| {
        let root = node.head;
        let mut rest = Rest::new();
        {
            let api = &mut rest.api(node);
            let (mut apart, place) = apart_at(api, Id::Head);
            // The window begins with the epoch before.
            for slot in [0, 3, 15] {
                let members = apart.payload_committee(&place, slot).unwrap();
                assert_eq!(members[0], slots as u64 + slot);
                assert_eq!(members.len() as u64, s.ptc_size);
            }
            let far = apart.payload_committee(&place, 16);
            assert!(matches!(far, Err(Refusal::Bad(_))));
            assert!(beacon_api::Node::envelope(api, &root).is_none());
            for leaf in api.leaves().unwrap() {
                assert_eq!((leaf.root, leaf.slot), (root, 0));
            }
        }
        let ssz = encode(&s, &SignedExecutionPayloadEnvelope::zero(&s));
        let record = Record::envelope(0, root, ssz.clone());
        node.database.save(&[record]).unwrap();
        let api = rest.api(node);
        let found = beacon_api::Node::envelope(&api, &root);
        assert!(matches!(found, Some((Stored::Encoded(bytes), false)) if bytes == ssz));
    });
}

#[test]
fn blobs_come_from_their_columns() {
    for fork in [Fork::Fulu, Fork::Gloas] {
        let s = spec(fork);
        let name = format!("blobs-{}", fork.name());
        with_genesis(&name, &s, &genesis(&s, 5), |node| {
            let mut signed = SignedBeaconBlock::zero(&s);
            signed.message.slot = 3;
            let commitments = Seq::new(vec![[7; 48], [8; 48]]);
            let body = &mut signed.message.body;
            if fork == Fork::Gloas {
                let bid = &mut body.signed_execution_payload_bid.message;
                bid.blob_kzg_commitments = commitments;
            } else {
                body.blob_kzg_commitments = commitments;
            }
            let mut columns = Vec::new();
            let mut wanted = [Vec::new(), Vec::new()];
            // One is missing, which isn't a part of the blobs themselves.
            for index in 0..100u64 {
                let mut sidecar = DataColumnSidecar::zero(&s);
                sidecar.index = index;
                for (blob, wanted) in wanted.iter_mut().enumerate() {
                    let byte = index as u8 + 100 * blob as u8;
                    sidecar.column.push(Seq::new(vec![byte; 2048]));
                    if index < 64 {
                        wanted.extend([byte; 2048]);
                    }
                }
                columns.push((index, encode(&s, &sidecar)));
            }
            let root = signed.message.root(&s);
            let mut other = signed.clone();
            other.message.slot = 4;
            let other_root = other.message.root(&s);
            let some = columns[1..].to_vec();
            save(node, &s, root, signed, columns);
            save(node, &s, other_root, other, some);
            let mut rest = Rest::new();
            let api = rest.api(node);
            let find = |root| beacon_api::Node::find_block(&api, &Id::Root(root)).unwrap();
            let block: BlockPlace = find(root);
            assert!(api.blobs(&block, None).unwrap() == wanted);
            let hash = transition::versioned_hash(&[8; 48]);
            assert!(api.blobs(&block, Some(&[hash])).unwrap() == wanted[1..]);
            assert!(api.blobs(&block, Some(&[[1; 32]])).unwrap().is_empty());
            let found = api.columns(&block, None).unwrap();
            assert_eq!(found.len(), 100);
            let found = api.columns(&block, Some(&[99, 5, 100])).unwrap();
            let indices = found.iter().map(|column| column.index);
            assert_eq!(indices.collect::<Vec<_>>(), [5, 99]);
            // Without the first column, there is no blob.
            let block = find(other_root);
            assert!(is_unknown(api.blobs(&block, None)));
            assert_eq!(api.columns(&block, None).unwrap().len(), 99);
        });
    }
}

#[test]
fn operations_are_checked_kept_and_published() {
    let s = spec(Fork::Electra);
    let mut state = genesis(&s, 5);
    // The credentials of a validator that has to name an address before it can withdraw.
    let key = [9; 48];
    let mut credentials = hashes::sha256(&key);
    credentials[0] = 0;
    let mut validators = state.validators.to_vec();
    validators[4].withdrawal_credentials = credentials;
    state.validators.replace(validators);
    state.genesis_validators_root = state.validators.root(&s);
    with_genesis("operations", &s, &state, |node| {
        let mut rest = Rest::new();

        let mut change = SignedBlsToExecutionChange::zero(&s);
        change.message.validator_index = 4;
        change.message.from_bls_pubkey = key;
        let mut wrong_change = change.clone();
        wrong_change.message.validator_index = 5;

        let mut proposer = ProposerSlashing::zero(&s);
        proposer.signed_header_1.message.proposer_index = 6;
        proposer.signed_header_2.message.proposer_index = 6;
        let wrong_proposer = proposer.clone();
        proposer.signed_header_2.message.body_root = [1; 32];

        let mut attester = AttesterSlashing::zero(&s);
        for attestation in [&mut attester.attestation_1, &mut attester.attestation_2] {
            *attestation = IndexedAttestation {
                attesting_indices: Seq::new(vec![7, 8]),
                data: AttestationData::zero(&s),
                signature: [0; 96],
                pq_signatures: types::Seq::new(Vec::new()),
            };
        }
        let wrong_attester = attester.clone();
        attester.attestation_2.data.beacon_block_root = [1; 32];

        for (wrong, right, topic, data) in [
            (
                Operation::CredentialsChange(wrong_change),
                Operation::CredentialsChange(change.clone()),
                Topic::CredentialsChange,
                encode(&s, &change),
            ),
            (
                Operation::ProposerSlashing(wrong_proposer),
                Operation::ProposerSlashing(proposer.clone()),
                Topic::ProposerSlashing,
                encode(&s, &proposer),
            ),
            (
                Operation::AttesterSlashing(wrong_attester),
                Operation::AttesterSlashing(attester.clone()),
                Topic::AttesterSlashing,
                encode(&s, &attester),
            ),
        ] {
            let refused = rest.api(node).take_operation(wrong);
            assert!(matches!(refused, Err(Refusal::Bad(_))));
            assert!(rest.published().is_empty());
            assert_eq!(rest.api(node).take_operation(right.clone()), Ok(()));
            assert!(rest.published() == [(topic, data)]);
            // Once more is no fault, but the others know it by now.
            assert_eq!(rest.api(node).take_operation(right), Ok(()));
            assert!(rest.published().is_empty());
        }
        let api = rest.api(node);
        assert!(api.pooled_credentials_changes().unwrap() == [change]);
        assert!(api.pooled_proposer_slashings().unwrap() == [proposer]);
        assert!(api.pooled_attester_slashings().unwrap() == [attester]);
        assert!(api.pooled_exits().unwrap().is_empty());
    });
}

#[test]
fn syncing_uses_the_distance_of_the_reported_head() {
    use beacon_api::Node as _;
    let s = spec(Fork::Altair);
    with_genesis("sync-distance", &s, &genesis(&s, 0), |node| {
        let mut rest = Rest::new();
        let mut api = rest.api(node);
        let start = api.node.store.genesis_time_ms;
        for slot in [2, 3, 4, 32] {
            api.node.store.on_tick(start + slot * s.slot_duration_ms);
            let status = api.syncing();
            assert_eq!((status.head_slot, status.distance), (0, slot));
            assert_eq!(status.is_syncing, slot > 2);
        }
        // A shared stretch of missed slots still permits validator work.
        assert!(matches!(api.payload_data(32), Ok(None)));
        api.waiting_for_chain = true;
        assert!(matches!(api.payload_data(32), Err(Refusal::Behind)));
        api.waiting_for_chain = false;
        extend(api.node, 31);
        let status = api.syncing();
        assert_eq!((status.head_slot, status.distance), (31, 1));
        assert!(!status.is_syncing);
        api.waiting_for_chain = true;
        assert!(api.syncing().is_syncing);
    });
}
