// The endpoints for light clients, `debug/fork_choice` and `node/version` v2.

use super::{BLOCK, get, get_as, small};
use crate::*;
use types::light::{LightClientBootstrap, LightClientFinalityUpdate, LightClientUpdate};
use types::{Checkpoint, Fork, Spec, Ssz, encode};

const SSZ: &str = "application/octet-stream";

pub fn bootstrap(s: &Spec) -> LightClientBootstrap {
    let mut bootstrap = LightClientBootstrap::zero(s);
    bootstrap.header.beacon.slot = 8;
    bootstrap.header.beacon.state_root = [4; 32];
    bootstrap
}

/// Updates whose slots are their numbers, and whose digests too.
pub fn updates(s: &Spec, count: u64) -> Vec<LightUpdate> {
    let mut found = Vec::new();
    for number in 0..count {
        let mut update = LightClientUpdate::zero(s);
        update.attested_header.beacon.slot = number;
        update.signature_slot = number + 1;
        found.push(LightUpdate {
            fork: s.fork,
            digest: [number as u8; 4],
            update,
        });
    }
    found
}

pub fn finality(s: &Spec) -> LightClientFinalityUpdate {
    let mut update = LightClientFinalityUpdate::zero(s);
    update.attested_header.beacon.slot = 8;
    update.finalized_header.beacon.slot = 7;
    update.signature_slot = 9;
    update
}

/// A block before Gloas, and one of Gloas with all three nodes.
pub fn fork_choice() -> ForkChoice {
    let checkpoint = |epoch: u64, byte: u8| Checkpoint {
        epoch,
        root: [byte; 32],
    };
    let old = ChoiceNode {
        slot: 7,
        root: [7; 32],
        state: PayloadState::Full,
        parent_root: [6; 32],
        parent_state: None,
        justified: checkpoint(1, 1),
        finalized: checkpoint(0, 0),
        weight: 30,
        validity: Validity::Valid,
        execution_block_hash: [9; 32],
        block_hash: [9; 32],
        payload_votes: 0,
        payload_present: 0,
        payload_available: 0,
    };
    let pending = ChoiceNode {
        slot: 8,
        root: BLOCK,
        state: PayloadState::Pending,
        parent_root: [7; 32],
        parent_state: Some(PayloadState::Full),
        weight: 20,
        validity: Validity::Optimistic,
        execution_block_hash: [9; 32],
        block_hash: [8; 32],
        payload_votes: 3,
        payload_present: 2,
        payload_available: 1,
        ..old
    };
    let empty = ChoiceNode {
        state: PayloadState::Empty,
        parent_root: BLOCK,
        parent_state: Some(PayloadState::Pending),
        weight: 5,
        ..pending
    };
    ForkChoice {
        justified: checkpoint(1, 1),
        finalized: checkpoint(0, 0),
        nodes: vec![old, pending, empty],
    }
}

fn asked(node: &mut super::Small) -> Vec<String> {
    std::mem::take(&mut node.serving.asked)
}

#[test]
fn starting_points() {
    for fork in [Fork::Altair, Fork::Deneb, Fork::Gloas] {
        let mut node = small(fork);
        let s = node.spec.clone();
        let path = format!(
            "/eth/v1/beacon/light_client/bootstrap/0x{}",
            "01".repeat(32)
        );
        let data = String::from_utf8(to_json(&s, &bootstrap(&s))).unwrap();
        let name = fork.name();
        let body = format!(r#"{{"version":"{name}","data":{data}}}"#);
        assert_eq!(get(&mut node, &path), (200, body));
        let (status, head, ssz) = get_as(&mut node, &path, SSZ);
        assert_eq!(status, 200);
        assert!(
            head.contains(&format!("Eth-Consensus-Version: {name}")),
            "{head}"
        );
        assert_eq!(ssz, encode(&s, &bootstrap(&s)));
        assert_eq!(asked(&mut node), ["bootstrap 1", "bootstrap 1"]);
        let other = format!(
            "/eth/v1/beacon/light_client/bootstrap/0x{}",
            "02".repeat(32)
        );
        assert_eq!(get(&mut node, &other).0, 404);
        let wrong = "/eth/v1/beacon/light_client/bootstrap/head";
        assert_eq!(get(&mut node, wrong).0, 400);
    }
}

#[test]
fn best_updates() {
    let mut node = small(Fork::Electra);
    let s = node.spec.clone();
    let path = "/eth/v1/beacon/light_client/updates?start_period=4&count=5";
    let mut list = Vec::new();
    for update in updates(&s, 2) {
        let data = String::from_utf8(to_json(&s, &update.update)).unwrap();
        list.push(format!(r#"{{"version":"electra","data":{data}}}"#));
    }
    assert_eq!(get(&mut node, path), (200, format!("[{}]", list.join(","))));
    // Each with its length, which counts the digest too, and the digest.
    let mut expected = Vec::new();
    for update in updates(&s, 2) {
        let ssz = encode(&s, &update.update);
        expected.extend_from_slice(&(ssz.len() as u64 + 4).to_le_bytes());
        expected.extend_from_slice(&update.digest);
        expected.extend(ssz);
    }
    assert_eq!(get_as(&mut node, path, SSZ).2, expected);
    assert_eq!(asked(&mut node), ["updates 4 5", "updates 4 5"]);
    let none = "/eth/v1/beacon/light_client/updates?start_period=4&count=0";
    assert_eq!(get(&mut node, none), (200, "[]".to_string()));
    for wrong in [
        "start_period=4",
        "count=1",
        "start_period=x&count=1",
        "start_period=-1&count=1",
    ] {
        let path = format!("/eth/v1/beacon/light_client/updates?{wrong}");
        assert_eq!(get(&mut node, &path).0, 400, "{wrong}");
    }
}

#[test]
fn latest_updates() {
    let mut node = small(Fork::Capella);
    let s = node.spec.clone();
    let path = "/eth/v1/beacon/light_client/finality_update";
    let data = String::from_utf8(to_json(&s, &finality(&s))).unwrap();
    let body = format!(r#"{{"version":"capella","data":{data}}}"#);
    assert_eq!(get(&mut node, path), (200, body));
    assert_eq!(get_as(&mut node, path, SSZ).2, encode(&s, &finality(&s)));
    let path = "/eth/v1/beacon/light_client/optimistic_update";
    assert_eq!(get(&mut node, path).0, 404);
    assert_eq!(asked(&mut node), ["finality", "finality", "optimistic"]);
    assert_eq!(get_as(&mut node, path, "text/html").0, 406);
}

#[test]
fn nodes_of_the_fork_choice() {
    let mut node = small(Fork::Gloas);
    let root = |byte: &str| format!("0x{}", byte.repeat(32));
    let (one, zero) = (root("01"), root("00"));
    let justified = format!(r#"{{"epoch":"1","root":"{one}"}}"#);
    let finalized = format!(r#"{{"epoch":"0","root":"{zero}"}}"#);
    let checkpoints =
        format!(r#""justified_checkpoint":{justified},"finalized_checkpoint":{finalized}"#);

    let v1 = format!(
        concat!(
            r#"{{{c},"fork_choice_nodes":["#,
            r#"{{"slot":"7","block_root":"{seven}","parent_root":"{six}","justified_epoch":"1","finalized_epoch":"0","weight":"30","validity":"valid","execution_block_hash":"{nine}","extra_data":{{}}}},"#,
            r#"{{"slot":"8","block_root":"{one}","parent_root":"{seven}","justified_epoch":"1","finalized_epoch":"0","weight":"20","validity":"optimistic","execution_block_hash":"{eight}","extra_data":{{}}}}"#,
            r#"],"extra_data":{{}}}}"#
        ),
        c = checkpoints,
        seven = root("07"),
        six = root("06"),
        nine = root("09"),
        eight = root("08"),
        one = one,
    );
    // Version 1 shows the hash of the block's own payload, as all other clients do.
    assert_eq!(get(&mut node, "/eth/v1/debug/fork_choice"), (200, v1));

    let node_v2 = |slot,
                   block: &str,
                   status,
                   parent: &str,
                   parent_status: &str,
                   weight,
                   validity,
                   votes: [u8; 3]| {
        format!(
            r#"{{"slot":"{slot}","block_root":"{block}","payload_status":"{status}","parent_root":"{parent}","parent_payload_status":{parent_status},{checkpoints},"weight":"{weight}","validity":"{validity}","execution_block_hash":"{nine}","payload_attester_count":"{}","payload_availability_yes_count":"{}","payload_data_availability_yes_count":"{}","extra_data":{{}}}}"#,
            votes[0],
            votes[1],
            votes[2],
            nine = root("09"),
        )
    };
    let nodes = [
        node_v2(
            7,
            &root("07"),
            "full",
            &root("06"),
            "null",
            30,
            "valid",
            [0, 0, 0],
        ),
        node_v2(
            8,
            &one,
            "pending",
            &root("07"),
            r#""full""#,
            20,
            "optimistic",
            [3, 2, 1],
        ),
        node_v2(
            8,
            &one,
            "empty",
            &one,
            r#""pending""#,
            5,
            "optimistic",
            [3, 2, 1],
        ),
    ];
    let v2 = format!(
        r#"{{"data":{{{checkpoints},"fork_choice_nodes":[{}],"extra_data":{{}}}}}}"#,
        nodes.join(",")
    );
    assert_eq!(get(&mut node, "/eth/v2/debug/fork_choice"), (200, v2));
    assert_eq!(asked(&mut node), ["fork choice", "fork choice"]);
    assert_eq!(get(&mut node, "/eth/v3/debug/fork_choice").0, 404);
}

#[test]
fn version_2() {
    let mut node = small(Fork::Gloas);
    let body = r#"{"data":{"beacon_node":{"code":"RC","name":"test","version":"\"1\"","commit":"0x00000000"}}}"#;
    assert_eq!(
        get(&mut node, "/eth/v2/node/version"),
        (200, body.to_string())
    );
    // With an execution client, whose name can have any characters.
    node.client = Some(ClientVersion {
        code: "NM".to_string(),
        name: "Nether\"mind".to_string(),
        version: "v1.35.8".to_string(),
        commit: "0xc066aee2".to_string(),
    });
    let client = r#"{"code":"NM","name":"Nether\"mind","version":"v1.35.8","commit":"0xc066aee2"}"#;
    let body = body.replace("}}}", &format!("}},\"execution_client\":{client}}}}}"));
    assert_eq!(get(&mut node, "/eth/v2/node/version"), (200, body));
}
