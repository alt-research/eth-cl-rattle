// The archive of old states, on a chain of real blocks with votes, so that it becomes final.
// The archive makes each final state as it was, also when one of its files is damaged, and
// the Beacon API's answer waits for it.

use super::explorer::{Rest, extend, genesis, spec, with_genesis};
use super::light::with_real_keys;
use crate::archive::{Archive, Layers, Worker};
use crate::files::parse_block;
use crate::node::{Node, Origin, Settings, open, open_with};
use crate::queue::Bell;
use crate::server::Server;
use beacon_api::Connection;
use follow::Genesis;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::time::Duration;
use store::{Kind, Name, Record};
use transition::{Shared, Step};
use types::{BeaconState, FAR_FUTURE, Fork, Ssz, encode};

const LAST: u64 = 44;
/// Slots without a block, among them the first of an epoch.
const EMPTY: [u64; 3] = [7, 16, 29];
/// A diff every four slots, and only one whole state: the genesis.
const LAYERS: Layers = Layers {
    diffs: 4,
    states: 1 << 30,
};

/// Makes the chain, and gives the encoding of the state at each slot.
fn chain(node: &mut Node, archive: &mut Archive) -> Vec<Vec<u8>> {
    let place = node.store.find(&node.head).unwrap();
    let first = node.store.state(place).unwrap();
    let mut states = vec![encode(&node.spec_at(0), first)];
    grow(node, archive, 1..=LAST, &EMPTY, &mut states);
    states
}

/// Adds a block at each slot that isn't empty, and the encoding of the state at each slot.
fn grow(
    node: &mut Node,
    archive: &mut Archive,
    slots: std::ops::RangeInclusive<u64>,
    empty: &[u64],
    states: &mut Vec<Vec<u8>>,
) {
    let place = node.store.find(&node.head).unwrap();
    let mut last: BeaconState = node.store.state(place).unwrap().clone();
    for slot in slots {
        let s = node.spec_at(slot);
        if empty.contains(&slot) {
            let mut moved = last.clone();
            let mut shared = Shared::new();
            // The slots can bring a new fork.
            Step::new(&node.spec_at(last.slot), &mut moved, &mut shared)
                .process_slots(slot)
                .unwrap();
            states.push(encode(&s, &moved));
        } else {
            let root = extend(node, slot);
            let place = node.store.find(&root).unwrap();
            last = node.store.state(place).unwrap().clone();
            states.push(encode(&s, &last));
        }
        archive.run(node);
    }
}

/// Runs the archive's worker on a thread of its own, with a chain.
fn with_archive(name: &str, look: impl FnOnce(&mut Node, &mut Archive, &[Vec<u8>])) {
    let spec = spec(Fork::Altair);
    with_genesis(name, &spec, &genesis(&spec, LAST + 2), |node| {
        run_archive(node, look);
    });
}

/// The same with a node that is there.
fn run_archive<T>(
    node: &mut Node,
    look: impl FnOnce(&mut Node, &mut Archive, &[Vec<u8>]) -> T,
) -> T {
    let (mut archive, worker) = Archive::new(node, LAYERS);
    std::thread::scope(|scope| {
        scope.spawn(move || Worker::run(worker));
        let states = chain(node, &mut archive);
        // The worker writes its diffs meanwhile.
        let final_slot = node.store.finalized.epoch * 8;
        assert!(final_slot >= 24, "only up to {final_slot}");
        wait(|| {
            archive.run(node);
            let index = node.database.index();
            let newest = index.archived_before(final_slot);
            newest.is_some_and(|name| name.kind == Kind::Diff && name.slot + 8 > final_slot)
        });
        let result = look(node, &mut archive, &states);
        drop(archive);
        result
    })
}

fn diffs_on_disk(node: &Node) -> usize {
    std::fs::read_dir(format!("{}/diffs", node.settings.folder))
        .unwrap()
        .count()
}

/// A node that starts again gets its blocks again, and prunes. With the archive, its diffs,
/// blocks and states stay, and so do the states that it makes. Without, its diffs go.
#[test]
fn a_start_again_keeps_the_archive() {
    let spec = spec(Fork::Altair);
    let state = genesis(&spec, LAST + 2);
    let folder = std::env::temp_dir().join(format!("archive-again-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&folder);
    std::fs::create_dir_all(&folder).unwrap();
    let file = folder.join("genesis.ssz");
    std::fs::write(&file, encode(&spec, &state)).unwrap();
    let data = folder.join("data");
    let settings = Settings {
        spec: &spec,
        folder: data.to_str().unwrap(),
        start: "",
        engine: None,
        threads: 1,
        light: true,
        ignores_age: true,
        trusted: None,
    };
    let genesis = || Genesis {
        time: state.genesis_time,
        validators_root: state.genesis_validators_root,
    };
    let window = Some(LAYERS.states);
    let origin = Origin::File(file.to_str().unwrap());
    let mut node = open_with(&settings, genesis(), origin, window).unwrap();
    node.tick();
    let (states, diffs) = run_archive(&mut node, |node, _, states| {
        (states.to_vec(), diffs_on_disk(node))
    });
    assert!(diffs >= 2, "{diffs}");
    drop(node);
    let mut node = open_with(&settings, genesis(), Origin::Folder, window).unwrap();
    node.tick();
    assert_eq!(diffs_on_disk(&node), diffs);
    let final_slot = node.store.finalized.epoch * 8;
    assert!(final_slot >= 24);
    let (mut archive, worker) = Archive::new(&mut node, LAYERS);
    std::thread::scope(|scope| {
        scope.spawn(move || Worker::run(worker));
        for slot in 0..=final_slot {
            assert!(
                made(&mut node, &mut archive, slot) == states[slot as usize],
                "slot {slot}"
            );
        }
        drop(archive);
    });
    drop(node);
    let node = open(&settings, genesis(), Origin::Folder).unwrap();
    assert_eq!(diffs_on_disk(&node), 0);
    drop(node);
    let _ = std::fs::remove_dir_all(&folder);
}

/// A node that starts again after an epoch whose first slot was empty, so that the final
/// block, and the state that the node saved, are of the epoch before. The node has the rules of
/// a `config.yaml`, which begin with those of Phase 0. `next_fork` is the epoch of Bellatrix.
fn archive_after_an_empty_slot(next_fork: u64) {
    let mut spec = spec(Fork::Altair);
    spec.epochs[Fork::Bellatrix.index()] = next_fork;
    let rules = spec.at(Fork::Phase0);
    let (stop, last) = (280, 300);
    let empty = [7, 64, 256];
    let state = with_real_keys(&spec, genesis(&spec, last + 2));
    let folder =
        std::env::temp_dir().join(format!("archive-empty-{next_fork}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&folder);
    std::fs::create_dir_all(&folder).unwrap();
    let file = folder.join("genesis.ssz");
    std::fs::write(&file, encode(&spec, &state)).unwrap();
    let data = folder.join("data");
    let settings = Settings {
        spec: &rules,
        folder: data.to_str().unwrap(),
        start: "",
        engine: None,
        threads: 1,
        light: false,
        ignores_age: true,
        trusted: None,
    };
    let genesis = || Genesis {
        time: state.genesis_time,
        validators_root: state.genesis_validators_root,
    };
    let window = Some(LAYERS.states);
    let origin = Origin::File(file.to_str().unwrap());
    let mut node = open_with(&settings, genesis(), origin, window).unwrap();
    node.tick();
    let (mut archive, worker) = Archive::new(&mut node, LAYERS);
    let mut states = vec![encode(&node.spec_at(0), &state)];
    std::thread::scope(|scope| {
        scope.spawn(move || Worker::run(worker));
        grow(&mut node, &mut archive, 1..=stop, &empty, &mut states);
        drop(archive);
    });
    let (head, anchor) = (node.head, node.anchor);
    assert_eq!(node.store.finalized.epoch, 33);
    // A fork can't begin with the state of a block of the fork before.
    let expected = if next_fork == 32 { 264 } else { 255 };
    assert_eq!(anchor.slot, expected);
    let diffs = diffs_on_disk(&node);
    drop(node);

    let mut node = open_with(&settings, genesis(), Origin::Folder, window).unwrap();
    node.tick();
    assert_eq!((node.head, node.anchor), (head, anchor));
    assert_eq!(diffs_on_disk(&node), diffs);
    // This one begins before the anchor, so it is offered the anchor's state, which has gone on
    // to the epoch's first slot.
    let files = node.database.files();
    let (mut archive, worker) = Archive::with(&rules, files, 0, LAYERS);
    std::thread::scope(|scope| {
        scope.spawn(move || Worker::run(worker));
        archive.run(&mut node);
        grow(
            &mut node,
            &mut archive,
            stop + 1..=last,
            &empty,
            &mut states,
        );
        let final_slot = node.store.finalized.epoch * 8;
        assert!(final_slot > 264, "only up to {final_slot}");
        wait(|| {
            archive.run(&mut node);
            let newest = node.database.index().archived_before(final_slot);
            newest.is_some_and(|name| name.kind == Kind::Diff && name.slot + 8 > final_slot)
        });
        for slot in 0..=final_slot {
            assert!(
                made(&mut node, &mut archive, slot) == states[slot as usize],
                "slot {slot}"
            );
        }
        drop(archive);
    });
    drop(node);
    let _ = std::fs::remove_dir_all(&folder);
}

#[test]
fn a_start_after_an_empty_first_slot_keeps_the_archive() {
    archive_after_an_empty_slot(FAR_FUTURE);
}

#[test]
fn a_start_after_a_fork_that_began_with_an_empty_slot_keeps_the_archive() {
    archive_after_an_empty_slot(32);
}

fn wait(mut is_done: impl FnMut() -> bool) {
    for _ in 0..4_000 {
        if is_done() {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    panic!("the archive took too long");
}

/// The state of a slot, as the archive makes it.
fn made(node: &mut Node, archive: &mut Archive, slot: u64) -> Vec<u8> {
    let mut found = None;
    wait(|| {
        archive.run(node);
        if let Some(built) = archive.built(slot) {
            assert_eq!(built.root, built.state.root(&built.s));
            found = Some(encode(&built.s, &built.state));
            return true;
        }
        assert!(archive.is_making(node.database.index(), slot));
        false
    });
    found.unwrap()
}

#[test]
fn each_final_state_comes_back() {
    with_archive("each", |node, archive, states| {
        let final_slot = node.store.finalized.epoch * 8;
        for slot in 0..=final_slot {
            assert!(
                made(node, archive, slot) == states[slot as usize],
                "slot {slot}"
            );
        }
        let index = node.database.index();
        let diffs: Vec<u64> = (0..=final_slot)
            .filter_map(|slot| index.archived_before(slot))
            .filter(|name| name.kind == Kind::Diff)
            .map(|name| name.slot)
            .collect();
        assert!(diffs.len() > 4, "{diffs:?}");
        // All blocks stay.
        assert_eq!(index.blocks_between(1, LAST).len() as u64, LAST - 3);
    });
}

#[test]
fn a_damaged_diff_costs_time_but_not_the_state() {
    with_archive("damaged", |node, archive, states| {
        let final_slot = node.store.finalized.epoch * 8;
        let name = node.database.index().archived_before(final_slot).unwrap();
        assert_eq!(name.kind, Kind::Diff);
        let path = format!("{}/{}", node.settings.folder, name.path());
        let mut bytes = std::fs::read(&path).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 1;
        std::fs::write(&path, bytes).unwrap();
        // The states after it begin with the genesis instead.
        for slot in name.slot..=final_slot {
            assert!(
                made(node, archive, slot) == states[slot as usize],
                "slot {slot}"
            );
        }
        // So they do when it is gone.
        std::fs::remove_file(path).unwrap();
        for slot in (name.slot..=final_slot).rev() {
            assert!(
                made(node, archive, slot) == states[slot as usize],
                "slot {slot}"
            );
        }
    });
}

#[test]
fn blocks_of_another_fork_are_left_out() {
    with_archive("fork", |node, archive, states| {
        // A block of slot 7, which is empty, on the parent of the block of slot 8.
        let eight = node.database.index().blocks_between(8, 8)[0];
        let name = Name::of_block(Kind::Block, 8, eight.root);
        let record = node.database.files().read(&name).unwrap().unwrap();
        let (s, mut signed) = parse_block(node.settings.spec, &record.content, "").unwrap();
        signed.message.slot = 7;
        signed.message.body.graffiti = [7; 32];
        let root = signed.message.root(&s);
        let fork = Record::block(root, encode(&s, &signed)).unwrap();
        assert_eq!(fork.parent, record.parent);
        node.database.save(&[fork]).unwrap();
        assert_eq!(node.database.index().blocks_between(7, 8).len(), 2);
        for slot in 6..=12 {
            assert!(
                made(node, archive, slot) == states[slot as usize],
                "slot {slot}"
            );
        }
    });
}

/// Asks for a state over the API until the answer is there, and gives its status and body.
fn ask(node: &mut Node, archive: &mut Archive, path: &str, accept: &str) -> (u16, Vec<u8>, u64) {
    let mut rest = Rest::new();
    let mut connection = Connection::new();
    let request = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nAccept: {accept}\r\n\r\n");
    connection.receive(request.as_bytes());
    let mut rounds = 0;
    wait(|| {
        archive.run(node);
        let mut api = rest.api(node);
        api.archive = Some(archive);
        connection.serve(&mut api);
        rounds += 1;
        !connection.is_waiting()
    });
    let mut response = http::Response::new(1 << 24);
    let mut is_done = false;
    while !is_done {
        let bytes = connection.to_send().to_vec();
        assert!(!bytes.is_empty());
        is_done = response.take(&bytes).unwrap();
        connection.sent(bytes.len());
    }
    (response.status, response.body, rounds)
}

/// What a client sends while it waits for an old state doesn't fill the memory, and it still
/// gets the state, and then the answers to the requests that came early.
#[test]
fn waiting_clients_are_read_only_so_far() {
    with_archive("early", |node, archive, states| {
        let mut rest = Rest::new();
        let mut connection = Connection::new();
        let path = "/eth/v2/debug/beacon/states/9";
        let old = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nAccept: {SSZ}\r\n\r\n");
        connection.receive(old.as_bytes());
        let mut api = rest.api(node);
        api.archive = Some(archive);
        connection.serve(&mut api);
        assert!(connection.is_waiting() && !connection.is_parked());
        let small = "GET /eth/v1/node/version HTTP/1.1\r\nHost: localhost\r\n\r\n";
        let mut early = 0;
        while connection.wants_input() {
            connection.receive(small.as_bytes());
            early += 1;
        }
        assert_eq!(early, (1usize << 16).div_ceil(small.len()));
        // Nor does it get another answer meanwhile.
        connection.serve(&mut api);
        assert!(connection.is_waiting() && connection.to_send().is_empty());
        let mut answers = Vec::new();
        wait(|| {
            archive.run(node);
            let mut api = rest.api(node);
            api.archive = Some(archive);
            connection.serve(&mut api);
            let count = connection.to_send().len();
            if count > 0 {
                answers.push(connection.to_send().to_vec());
                connection.sent(count);
                // The rest of this answer, if its head went alone.
                while !connection.to_send().is_empty() {
                    let more = connection.to_send().to_vec();
                    answers.last_mut().unwrap().extend_from_slice(&more);
                    connection.sent(more.len());
                }
            }
            answers.len() > early
        });
        assert!(answers[0].ends_with(&states[9]));
        assert!(
            answers[1..]
                .iter()
                .all(|answer| answer.starts_with(b"HTTP/1.1 200"))
        );
    });
}

/// What a client heard on a connection within a second: the status, or none if it still waits.
fn status_within_a_second(stream: &mut TcpStream) -> Option<u16> {
    stream
        .set_read_timeout(Some(Duration::from_secs(1)))
        .unwrap();
    let mut heard = Vec::new();
    let mut buffer = [0; 4096];
    while !heard.windows(4).any(|end| end == b"\r\n\r\n") {
        match stream.read(&mut buffer) {
            Ok(0) | Err(_) => break,
            Ok(count) => heard.extend_from_slice(&buffer[..count]),
        }
    }
    let line = String::from_utf8_lossy(&heard);
    line.split(' ')
        .nth(1)
        .and_then(|status| status.parse().ok())
}

/// Clients that wait for old states don't keep others out. A request for little still comes in
/// while they wait, and a client past those that may wait is told at once to ask again later.
#[test]
fn waiting_clients_leave_room_for_others() {
    let spec = spec(Fork::Altair);
    with_genesis("waiting", &spec, &genesis(&spec, LAST + 2), |node| {
        // Its worker doesn't run, so that each old state waits.
        let (mut archive, _worker) = Archive::new(node, LAYERS);
        chain(node, &mut archive);
        let port = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let mut server = Server::new("127.0.0.1", Some(port), None, None, &Bell::new()).unwrap();
        server.most_clients = 2;
        server.most_waiting = 3;
        let client = std::thread::spawn(move || {
            let ask = |path: &str, accept: &str| {
                let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
                let request =
                    format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nAccept: {accept}\r\n\r\n");
                stream.write_all(request.as_bytes()).unwrap();
                stream
            };
            let mut old: Vec<TcpStream> = [3, 9, 12, 20]
                .iter()
                .map(|slot| ask(&format!("/eth/v2/debug/beacon/states/{slot}"), SSZ))
                .collect();
            let heard: Vec<Option<u16>> = old.iter_mut().map(status_within_a_second).collect();
            let mut small = ask("/eth/v1/node/version", JSON);
            (heard, status_within_a_second(&mut small))
        });
        let mut rest = Rest::new();
        while !client.is_finished() {
            archive.run(node);
            let mut api = rest.api(node);
            api.archive = Some(&archive);
            server.round(&mut api, &|_| String::new(), 0);
            std::thread::sleep(Duration::from_millis(1));
        }
        let (mut heard, small) = client.join().unwrap();
        heard.sort();
        assert_eq!(heard, vec![None, None, None, Some(503)]);
        assert_eq!(small, Some(200));
    });
}

const SSZ: &str = "application/octet-stream";
const JSON: &str = "application/json";

#[test]
fn the_api_waits_for_an_old_state() {
    with_archive("api", |node, archive, states| {
        let final_slot = node.store.finalized.epoch * 8;
        for slot in [1, 7, final_slot - 3] {
            let path = format!("/eth/v2/debug/beacon/states/{slot}");
            let (status, body, rounds) = ask(node, archive, &path, SSZ);
            assert_eq!(status, 200);
            assert!(body == states[slot as usize], "slot {slot}");
            // It waited for it.
            assert!(rounds > 1);
        }
        // The same state again is there at once, also by its root.
        let path = format!("/eth/v1/beacon/states/{}/root", final_slot - 3);
        let (status, body, rounds) = ask(node, archive, &path, JSON);
        assert_eq!((status, rounds), (200, 1));
        let text = String::from_utf8(body).unwrap();
        let root = &text[text.find("0x").unwrap()..][..66];
        let path = format!("/eth/v1/beacon/states/{root}/finality_checkpoints");
        let (status, _, rounds) = ask(node, archive, &path, JSON);
        assert_eq!((status, rounds), (200, 1));
        let (status, _, _) = ask(node, archive, "/eth/v1/beacon/states/genesis/root", JSON);
        assert_eq!(status, 200);
        // A state that isn't final comes from the chain, without waiting.
        let path = format!("/eth/v2/debug/beacon/states/{LAST}");
        let (status, body, rounds) = ask(node, archive, &path, SSZ);
        assert_eq!((status, rounds), (200, 1));
        assert!(body == states[LAST as usize]);
        let (status, _, _) = ask(node, archive, "/eth/v2/debug/beacon/states/0x1234", SSZ);
        assert_eq!(status, 400);
    });
}

#[test]
fn the_options_name_the_layers() {
    let layers = |text: &str| {
        let arguments = text.split(' ').map(str::to_string).collect();
        crate::commands::options(arguments)
            .and_then(|options| crate::commands::archive_layers(&options))
    };
    assert_eq!(layers("node"), Ok(None));
    let default = Layers {
        diffs: 1 << 8,
        states: 1 << 15,
    };
    assert_eq!(layers("node --archive"), Ok(Some(default)));
    let small = Layers {
        diffs: 1 << 5,
        states: 1 << 8,
    };
    assert_eq!(
        layers("node --archive --hierarchy-exponents 5,8"),
        Ok(Some(small))
    );
    assert_eq!(
        layers("node --hierarchy-exponents=5,8 --archive"),
        Ok(Some(small))
    );
    for wrong in ["8,8", "9,8", "4,8", "5,33", "5", "5,8,9", "a,8"] {
        let text = format!("node --archive --hierarchy-exponents {wrong}");
        assert!(layers(&text).is_err(), "{wrong}");
    }
    assert!(layers("node --hierarchy-exponents 5,8").is_err());
}

/// On a real network, with the archive's own code but without a node: ARCHIVE_CONFIG,
/// ARCHIVE_STATE and ARCHIVE_BLOCKS name its config.yaml, a final state and a folder of the
/// blocks after it, as SLOT.ssz. Each block counts as final once it is applied. The
/// archive keeps a diff every 2^EXPONENT slots, 8 unless ARCHIVE_EXPONENT says otherwise,
/// and makes the states in between, each of which is timed and checked by its root.
#[test]
#[ignore]
fn real_states_come_back() {
    use crate::files::{read, read_block, read_state};
    use std::time::Instant;
    let variable = |name: &str| std::env::var(name).unwrap();
    let spec = config::read(&read(&variable("ARCHIVE_CONFIG")).unwrap()).unwrap();
    let (s0, first) = read_state(&spec, &variable("ARCHIVE_STATE"), 1).unwrap();
    let exponent: u32 = std::env::var("ARCHIVE_EXPONENT").map_or(8, |text| text.parse().unwrap());
    let path = std::env::temp_dir().join(format!("archive-real-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&path);
    let folder = database::Folder::open(path.to_str().unwrap()).unwrap();
    let files = folder.files();
    let start = follow::last_block(&s0, &first);
    let state = Record::state(start, encode(&s0, &first)).unwrap();
    let mut index = store::Index::new();
    index.keep_archive(1 << 15);
    index.add(&state.name);
    files.write(&[state]).unwrap();
    let layers = Layers {
        diffs: 1 << exponent,
        states: 1 << 15,
    };
    let (mut archive, worker) = Archive::with(&spec, folder.files(), first.slot, layers);
    let mut names: Vec<String> = std::fs::read_dir(variable("ARCHIVE_BLOCKS"))
        .unwrap()
        .map(|entry| entry.unwrap().path().to_str().unwrap().to_string())
        .filter(|name| name.ends_with(".ssz"))
        .collect();
    names.sort();
    std::thread::scope(|scope| {
        scope.spawn(move || Worker::run(worker));
        let mut state = first.clone();
        let mut s = s0.clone();
        s.checks_signatures = false;
        let mut shared = transition::Shared::new();
        // The root of the state at each slot with a block.
        let mut roots = Vec::new();
        let clock = Instant::now();
        for name in &names {
            let (_, signed) = read_block(&spec, name).unwrap();
            let root = signed.message.root(&s);
            let mut step = Step::new(&s, &mut state, &mut shared);
            step.apply(&signed).unwrap();
            s = step.s.clone();
            let block = Record::block(root, encode(&s, &signed)).unwrap();
            index.add(&block.name);
            files.write(&[block]).unwrap();
            roots.push((signed.message.slot, signed.message.state_root));
            let place = store::Place {
                slot: signed.message.slot,
                root,
            };
            archive.offer(&index, place, s.clone(), &state);
            for name in archive.take_done() {
                index.add(&name);
            }
        }
        println!("{} blocks applied in {:?}", names.len(), clock.elapsed());
        let last = roots.last().unwrap().0;
        wait(|| {
            for name in archive.take_done() {
                index.add(&name);
            }
            index.archived_before(last).unwrap().slot + (1 << exponent) > last
        });
        let mut sizes = Vec::new();
        for entry in std::fs::read_dir(path.join("diffs")).unwrap() {
            sizes.push(entry.unwrap().metadata().unwrap().len());
        }
        sizes.sort();
        println!("{} diffs of {:?} bytes", sizes.len(), sizes);
        // States at the start of each window, in the middle, and at its end.
        let window = 1u64 << exponent;
        let mut asked = Vec::new();
        for (slot, root) in &roots {
            let place = slot % window;
            if place < 2 || place == window / 2 || place + 1 == window || *slot == last {
                asked.push((*slot, *root));
            }
        }
        for (slot, root) in asked {
            let clock = Instant::now();
            let mut found = None;
            for _ in 0..600_000 {
                for name in archive.take_done() {
                    index.add(&name);
                }
                if let Some(built) = archive.built(slot) {
                    found = Some(built.root);
                    break;
                }
                assert!(archive.is_making(&index, slot), "slot {slot}");
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
            let start = index.archived_before(slot).unwrap();
            println!(
                "slot {slot} from the {} of slot {}: {:?}",
                if start.kind == Kind::Diff {
                    "diff"
                } else {
                    "state"
                },
                start.slot,
                clock.elapsed()
            );
            assert_eq!(found, Some(root), "slot {slot}");
        }
        drop(archive);
    });
    let _ = std::fs::remove_dir_all(&path);
}
