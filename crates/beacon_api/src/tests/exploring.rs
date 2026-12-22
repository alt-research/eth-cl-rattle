// The endpoints for explorers, with a node that makes its answers up.

use super::serving::{attestation, crowded, empty, error, exit, list, post, post_as};
use super::serving::{post_versioned, round_trip, signed_block};
use super::{BLOCK, STATE, Small, get, get_as, small};
use crate::*;
use types::network::DataColumnSidecar;
use types::{
    Attestation, AttesterSlashing, FAR_FUTURE, Fork, ProposerSlashing, Root,
    SignedBlsToExecutionChange, SignedVoluntaryExit, Ssz, encode,
};

const SSZ: &str = "application/octet-stream";
const JSON: &str = "application/json";
/// How an answer about the block of `Small` starts, and one about its state.
const OF_BLOCK: &str = r#"{"execution_optimistic":false,"finalized":false,"data":"#;
const OF_STATE: &str = r#"{"execution_optimistic":true,"finalized":false,"data":"#;

impl Exploring for Small {
    fn attestation_rewards(
        &mut self,
        epoch: u64,
        validators: Option<&[u64]>,
    ) -> Result<AttestationRewards, Refusal> {
        self.hears(format!("rewards {epoch} {validators:?}"))?;
        let inclusion_delay = (self.spec.fork == Fork::Phase0).then_some(6);
        Ok(AttestationRewards {
            is_optimistic: true,
            is_finalized: true,
            ideal: vec![IdealReward {
                effective_balance: 1,
                head: 2,
                target: 3,
                source: 4,
                inclusion_delay,
            }],
            each: vec![AttestationReward {
                validator_index: 5,
                head: 0,
                target: i64::MIN,
                source: -4,
                inclusion_delay,
                inactivity: -7,
            }],
        })
    }

    fn block_rewards(&mut self, block: &BlockPlace) -> Result<BlockRewards, Refusal> {
        self.hears(format!("block rewards {}", block.root[0]))?;
        Ok(BlockRewards {
            proposer_index: 1,
            total: 2,
            attestations: 3,
            sync_aggregate: 4,
            proposer_slashings: 5,
            attester_slashings: 6,
        })
    }

    fn sync_rewards(&mut self, block: &BlockPlace) -> Result<Vec<(u64, i64)>, Refusal> {
        self.hears(format!("sync rewards {}", block.root[0]))?;
        Ok(vec![(9, 10), (2, -10), (3, 0)])
    }

    fn committees(&mut self, state: &StatePlace, epoch: u64) -> Result<Vec<Committee>, Refusal> {
        self.hears(format!("committees {} {epoch}", state.slot))?;
        let mut found = Vec::new();
        for slot in 8..10 {
            for index in 0..2 {
                let validators = vec![slot, index];
                found.push(Committee {
                    index,
                    slot,
                    validators,
                });
            }
        }
        Ok(found)
    }

    fn sync_committee(&mut self, state: &StatePlace, epoch: u64) -> Result<Vec<u64>, Refusal> {
        self.hears(format!("sync committee {} {epoch}", state.slot))?;
        Ok((10..18).collect())
    }

    fn payload_committee(&mut self, state: &StatePlace, slot: u64) -> Result<Vec<u64>, Refusal> {
        self.hears(format!("payload committee {} {slot}", state.slot))?;
        Ok(vec![3, 1])
    }

    fn columns(
        &self,
        _block: &BlockPlace,
        indices: Option<&[u64]>,
    ) -> Result<Vec<DataColumnSidecar>, Refusal> {
        let mut found = Vec::new();
        for index in indices.unwrap_or(&[1, 2, 3]) {
            let mut column = DataColumnSidecar::zero(&self.spec);
            column.index = *index;
            found.push(column);
        }
        Ok(found)
    }

    fn blobs(&self, _block: &BlockPlace, hashes: Option<&[Root]>) -> Result<Vec<Vec<u8>>, Refusal> {
        let blobs = [vec![1, 2], vec![3, 4]];
        Ok(match hashes {
            Some(hashes) => hashes
                .iter()
                .map(|hash| blobs[hash[0] as usize].clone())
                .collect(),
            None => blobs.to_vec(),
        })
    }

    fn leaves(&mut self) -> Result<Vec<Leaf>, Refusal> {
        self.hears("leaves".to_string())?;
        let leaf = Leaf {
            root: BLOCK,
            slot: 8,
            is_optimistic: true,
            is_full: false,
        };
        let other = Leaf {
            is_full: true,
            is_optimistic: false,
            ..leaf
        };
        Ok(vec![leaf, other])
    }

    fn pooled_votes(
        &mut self,
        slot: Option<u64>,
        committee: Option<u64>,
    ) -> Result<(Fork, Vec<Attestation>), Refusal> {
        self.hears(format!("votes {slot:?} {committee:?}"))?;
        Ok((self.spec.fork, vec![attestation(&self.spec)]))
    }

    fn pooled_attester_slashings(&self) -> Result<Vec<AttesterSlashing>, Refusal> {
        Ok(vec![Ssz::zero(&self.spec)])
    }

    fn pooled_proposer_slashings(&self) -> Result<Vec<ProposerSlashing>, Refusal> {
        Ok(vec![Ssz::zero(&self.spec); 2])
    }

    fn pooled_exits(&self) -> Result<Vec<SignedVoluntaryExit>, Refusal> {
        Ok(vec![exit()])
    }

    fn pooled_credentials_changes(&self) -> Result<Vec<SignedBlsToExecutionChange>, Refusal> {
        Ok(Vec::new())
    }

    fn take_operation(&mut self, operation: Operation) -> Result<(), Refusal> {
        let (name, index) = match operation {
            Operation::AttesterSlashing(slashing) => {
                ("attester slashing", slashing.attestation_1.data.slot)
            }
            Operation::ProposerSlashing(slashing) => (
                "proposer slashing",
                slashing.signed_header_1.message.proposer_index,
            ),
            Operation::CredentialsChange(change) => {
                ("credentials change", change.message.validator_index)
            }
        };
        let at = self.serving.asked.len();
        if let Some(refusal) = &self.serving.refusal
            && self.serving.only.contains(&at)
        {
            self.serving.asked.push("refused".to_string());
            return Err(refusal.clone());
        }
        self.hears(format!("{name} {index}"))
    }

    fn light_bootstrap(
        &mut self,
        block: &Root,
    ) -> Result<(Fork, types::light::LightClientBootstrap), Refusal> {
        self.hears(format!("bootstrap {}", block[0]))?;
        if *block != BLOCK {
            return Err(Refusal::Unknown("not final".to_string()));
        }
        Ok((self.spec.fork, super::light::bootstrap(&self.spec)))
    }

    fn light_updates(&mut self, start: u64, count: u64) -> Result<Vec<LightUpdate>, Refusal> {
        self.hears(format!("updates {start} {count}"))?;
        Ok(super::light::updates(&self.spec, count.min(2)))
    }

    fn light_finality_update(
        &mut self,
    ) -> Result<(Fork, types::light::LightClientFinalityUpdate), Refusal> {
        self.hears("finality".to_string())?;
        Ok((self.spec.fork, super::light::finality(&self.spec)))
    }

    fn light_optimistic_update(
        &mut self,
    ) -> Result<(Fork, types::light::LightClientOptimisticUpdate), Refusal> {
        self.hears("optimistic".to_string())?;
        Err(Refusal::Unknown("none yet".to_string()))
    }

    fn fork_choice(&mut self) -> Result<ForkChoice, Refusal> {
        self.hears("fork choice".to_string())?;
        Ok(super::light::fork_choice())
    }
}

/// What the node was asked since the last call.
fn asked(node: &mut Small) -> Vec<String> {
    std::mem::take(&mut node.serving.asked)
}

fn ok(body: String) -> (u16, String) {
    (200, body)
}

#[test]
fn rewards_of_blocks() {
    let mut node = small(Fork::Gloas);
    let path = "/eth/v1/beacon/rewards/blocks";
    let body = r#"{"proposer_index":"1","total":"2","attestations":"3","sync_aggregate":"4","proposer_slashings":"5","attester_slashings":"6"}"#;
    let found = get(&mut node, &format!("{path}/head"));
    assert_eq!(found, ok(format!("{OF_BLOCK}{body}}}")));
    assert_eq!(asked(&mut node), ["block rewards 1"]);
    assert_eq!(get(&mut node, &format!("{path}/9")).0, 404);
    assert_eq!(get(&mut node, &format!("{path}/x")).0, 400);
    node.serving.refusal = Some(Refusal::Unknown("it's too old".to_string()));
    let found = get(&mut node, &format!("{path}/head"));
    assert_eq!(found, error(404, "it's too old"));
}

#[test]
fn rewards_of_the_sync_committee() {
    let mut node = crowded();
    let path = "/eth/v1/beacon/rewards/sync_committee/head";
    let [nine, two, three] = [("9", "10"), ("2", "-10"), ("3", "0")]
        .map(|(index, reward)| format!(r#"{{"validator_index":"{index}","reward":"{reward}"}}"#));
    let all = ok(format!("{OF_BLOCK}[{nine},{two},{three}]}}"));
    assert_eq!(post(&mut node, path, "[]"), all);
    // The specification lets the body be missing.
    assert_eq!(post_as(&mut node, path, "", b""), all);
    // Validator 3 by its key, and one that isn't in the committee.
    let key = format!("0x{:02x}{}", 3u8.wrapping_mul(77), "00".repeat(47));
    let some = ok(format!("{OF_BLOCK}[{nine},{three}]}}"));
    let body = format!(r#"["9","{key}","50","9"]"#);
    assert_eq!(post(&mut node, path, &body), some);
    assert_eq!(asked(&mut node), ["sync rewards 1"; 3]);

    let numbers = error(400, "the body has something else than texts");
    assert_eq!(post(&mut node, path, "[9]"), numbers);
    assert_eq!(post(&mut node, path, "{}").0, 400);
    assert_eq!(post(&mut node, path, r#"["-1"]"#).0, 400);
    assert_eq!(post(&mut node, path, "[").0, 400);
    // A body has to say what it is.
    assert_eq!(post_as(&mut node, path, "", b"[]").0, 415);
    let html = format!("Content-Type: {JSON}\r\nAccept: text/html\r\n");
    assert_eq!(post_as(&mut node, path, &html, b"[]").0, 406);
    let nowhere = "/eth/v1/beacon/rewards/sync_committee/9";
    assert_eq!(post(&mut node, nowhere, "[]").0, 404);
    assert!(asked(&mut node).is_empty());
}

#[test]
fn rewards_of_attestations() {
    let path = "/eth/v1/beacon/rewards/attestations/12";
    for (fork, delay) in [
        (Fork::Phase0, r#""inclusion_delay":"6","#),
        (Fork::Gloas, ""),
    ] {
        let mut node = small(fork);
        let known = crowded().state.validators.to_vec();
        node.state.validators.replace(known);
        let ideal = format!(
            r#"{{"effective_balance":"1","head":"2","target":"3","source":"4",{delay}"inactivity":"0"}}"#
        );
        let each = format!(
            r#"{{"validator_index":"5","head":"0","target":"-9223372036854775808","source":"-4",{delay}"inactivity":"-7"}}"#
        );
        let body = format!(
            r#"{{"execution_optimistic":true,"finalized":true,"data":{{"ideal_rewards":[{ideal}],"total_rewards":[{each}]}}}}"#
        );
        assert_eq!(
            post(&mut node, path, r#"["7","5","7","999"]"#),
            ok(body.clone())
        );
        assert_eq!(post(&mut node, path, "[]"), ok(body));
        assert_eq!(
            asked(&mut node),
            ["rewards 12 Some([5, 7])", "rewards 12 None"]
        );
    }
    let mut node = crowded();
    // An unknown key isn't the same as no key at all.
    let body = format!(r#"["0x{}"]"#, "ee".repeat(48));
    assert_eq!(post(&mut node, path, &body).0, 200);
    assert_eq!(asked(&mut node), ["rewards 12 Some([])"]);
    let wrong = "/eth/v1/beacon/rewards/attestations/head";
    assert_eq!(post(&mut node, wrong, "[]").0, 400);
    assert_eq!(get(&mut node, path).0, 405);
}

#[test]
fn balances_and_identities() {
    let mut node = crowded();
    let path = "/eth/v1/beacon/states/head/validator_balances";
    let two = r#"[{"index":"1","balance":"32"},{"index":"4","balance":"31"}]"#;
    let two = ok(format!("{OF_STATE}{two}}}"));
    assert_eq!(get(&mut node, &format!("{path}?id=4,1,999&id=1")), two);
    assert_eq!(post(&mut node, path, r#"["4","1","999"]"#), two);
    let (_, everyone) = get(&mut node, path);
    assert_eq!(everyone.matches("index").count(), 100);
    assert_eq!(post(&mut node, path, "[]").1, everyone);
    assert_eq!(get(&mut node, &format!("{path}?id=x")).0, 400);
    let (status, head, body) = get_as(&mut node, &format!("{path}?id=4,1"), SSZ);
    assert!(status == 200 && head.contains(SSZ));
    let numbers = [1u64, 32, 4, 31].map(u64::to_le_bytes).concat();
    assert_eq!(body, numbers);

    let path = "/eth/v1/beacon/states/head/validator_identities";
    let key = format!("{:02x}{}", 4u8.wrapping_mul(77), "00".repeat(47));
    let four = format!(r#"[{{"index":"4","pubkey":"0x{key}","activation_epoch":"0"}}]"#);
    let four = ok(format!("{OF_STATE}{four}}}"));
    assert_eq!(post(&mut node, path, &format!(r#"["0x{key}"]"#)), four);
    assert_eq!(get(&mut node, path).0, 405);
    let fields = format!("Content-Type: {JSON}\r\nAccept: {SSZ}\r\n");
    let request = super::serving::posted(path, &fields, b"[]");
    let (status, _, body) = super::split(&super::exchange(&mut node, &request).0);
    assert_eq!((status, body.len()), (200, 100 * (8 + 48 + 8)));
}

#[test]
fn parts_of_a_state() {
    let mut node = small(Fork::Fulu);
    let states = "/eth/v1/beacon/states";
    let root = format!(r#"{OF_STATE}{{"root":"0x{}"}}}}"#, "02".repeat(32));
    assert_eq!(STATE, [2; 32]);
    assert_eq!(get(&mut node, &format!("{states}/head/root")), ok(root));
    assert_eq!(get(&mut node, &format!("{states}/9/root")).0, 404);

    // Slot 8 of the minimal preset is in epoch 1.
    let mut mixes = node.state.randao_mixes.to_vec();
    let length = mixes.len() as u64;
    mixes[0] = [0xa; 32];
    mixes[1] = [0xb; 32];
    mixes[2] = [0xc; 32];
    node.state.randao_mixes.replace(mixes);
    let mix = |byte: &str| {
        ok(format!(
            r#"{OF_STATE}{{"randao":"0x{}"}}}}"#,
            byte.repeat(32)
        ))
    };
    let path = format!("{states}/head/randao");
    assert_eq!(get(&mut node, &path), mix("0b"));
    assert_eq!(get(&mut node, &format!("{path}?epoch=0")), mix("0a"));
    // This would be the entry of an epoch that is long over.
    assert_eq!(get(&mut node, &format!("{path}?epoch=2")).0, 400);
    node.state.slot = 8 * (length + 1);
    assert_eq!(get(&mut node, &format!("{path}?epoch=1")).0, 400);
    assert_eq!(get(&mut node, &format!("{path}?epoch=2")), mix("0c"));
}

#[test]
fn committees() {
    let mut node = small(Fork::Fulu);
    let path = "/eth/v1/beacon/states/head/committees";
    let one = |slot: u64, index: u64| {
        format!(r#"{{"index":"{index}","slot":"{slot}","validators":["{slot}","{index}"]}}"#)
    };
    let [a, b, c, d] = [one(8, 0), one(8, 1), one(9, 0), one(9, 1)];
    for (query, wanted) in [
        ("", format!("{a},{b},{c},{d}")),
        ("?slot=9", format!("{c},{d}")),
        ("?index=1&epoch=1", format!("{b},{d}")),
        ("?slot=8&index=1", b.clone()),
    ] {
        let found = get(&mut node, &format!("{path}{query}"));
        assert_eq!(found, ok(format!("{OF_STATE}[{wanted}]}}")));
        assert_eq!(asked(&mut node), ["committees 8 1"]);
    }
    let other = error(400, "Slot does not belong in epoch");
    assert_eq!(get(&mut node, &format!("{path}?slot=9&epoch=2")), other);
    assert_eq!(get(&mut node, &format!("{path}?slot=x")).0, 400);
    assert!(asked(&mut node).is_empty());
    assert_eq!(get(&mut node, &format!("{path}?index=5")).0, 400);

    asked(&mut node);
    let path = "/eth/v1/beacon/states/head/sync_committees";
    let text = |range: std::ops::Range<u64>| {
        let texts = range.map(|i| format!("\"{i}\"")).collect::<Vec<_>>();
        format!("[{}]", texts.join(","))
    };
    let parts = [text(10..12), text(12..14), text(14..16), text(16..18)].join(",");
    let all = text(10..18);
    let body = format!(r#"{OF_STATE}{{"validators":{all},"validator_aggregates":[{parts}]}}}}"#);
    assert_eq!(get(&mut node, path), ok(body));
    get(&mut node, &format!("{path}?epoch=70"));
    let wanted = ["sync committee 8 1", "sync committee 8 70"];
    assert_eq!(asked(&mut node), wanted);

    let path = "/eth/v1/beacon/states/head/ptc?slot=7";
    let body = format!(r#"{OF_STATE}{{"slot":"7","validators":["3","1"]}}}}"#);
    assert_eq!(get(&mut node, path), ok(body));
    let numbers = [7u64, 3, 1].map(u64::to_le_bytes).concat();
    assert_eq!(get_as(&mut node, path, SSZ).2, numbers);
    assert_eq!(asked(&mut node), ["payload committee 8 7"; 2]);
    node.serving.refusal = Some(Refusal::Bad("it isn't known".to_string()));
    assert_eq!(get(&mut node, path), error(400, "it isn't known"));
}

#[test]
fn lists_of_a_state() {
    let before = [
        ("pending_deposits", Fork::Deneb, Fork::Electra),
        ("pending_partial_withdrawals", Fork::Deneb, Fork::Electra),
        ("pending_consolidations", Fork::Deneb, Fork::Electra),
        ("proposer_lookahead", Fork::Electra, Fork::Fulu),
        ("builder_pending_payments", Fork::Fulu, Fork::Gloas),
        ("builder_pending_withdrawals", Fork::Fulu, Fork::Gloas),
    ];
    for (part, without, with) in before {
        let path = format!("/eth/v1/beacon/states/head/{part}");
        assert_eq!(get(&mut small(without), &path).0, 400);
        let mut node = small(with);
        let s = node.spec.clone();
        node.state.pending_deposits.push(Ssz::zero(&s));
        node.state.pending_partial_withdrawals.push(Ssz::zero(&s));
        node.state.pending_consolidations.push(Ssz::zero(&s));
        node.state.builder_pending_withdrawals.push(Ssz::zero(&s));
        let (state, name) = (&node.state, with.name());
        let (text, ssz) = match part {
            "pending_deposits" => (
                to_json(&s, &state.pending_deposits),
                encode(&s, &state.pending_deposits),
            ),
            "pending_partial_withdrawals" => (
                to_json(&s, &state.pending_partial_withdrawals),
                encode(&s, &state.pending_partial_withdrawals),
            ),
            "pending_consolidations" => (
                to_json(&s, &state.pending_consolidations),
                encode(&s, &state.pending_consolidations),
            ),
            "proposer_lookahead" => (
                to_json(&s, &state.proposer_lookahead),
                encode(&s, &state.proposer_lookahead),
            ),
            "builder_pending_payments" => (
                to_json(&s, &state.builder_pending_payments),
                encode(&s, &state.builder_pending_payments),
            ),
            _ => (
                to_json(&s, &state.builder_pending_withdrawals),
                encode(&s, &state.builder_pending_withdrawals),
            ),
        };
        assert!(text.len() > 2);
        let text = String::from_utf8(text).unwrap();
        let (status, head, body) = get_as(&mut node, &path, JSON);
        let wanted = format!(
            r#"{{"version":"{name}","execution_optimistic":true,"finalized":false,"data":{text}}}"#
        );
        assert_eq!((status, String::from_utf8(body).unwrap()), ok(wanted));
        assert!(head.contains(&format!("Eth-Consensus-Version: {name}")));
        assert!(get_as(&mut node, &path, SSZ).2 == ssz);
    }
}

#[test]
fn builders() {
    let mut node = small(Fork::Gloas);
    let s = node.spec.clone();
    // What is final is epoch 7. One is too new, one is active and one has left.
    for (key, deposit_epoch, withdrawable_epoch) in
        [(1, 7, FAR_FUTURE), (2, 6, FAR_FUTURE), (3, 0, 9)]
    {
        let mut builder = types::Builder::zero(&s);
        builder.pubkey = [key; 48];
        builder.deposit_epoch = deposit_epoch;
        builder.withdrawable_epoch = withdrawable_epoch;
        node.state.builders.push(builder);
    }
    let mut each = Vec::new();
    let statuses = ["pending", "active", "exited"];
    for (index, builder) in node.state.builders.to_vec().iter().enumerate() {
        let text = String::from_utf8(to_json(&s, builder)).unwrap();
        let status = statuses[index];
        each.push(format!(
            r#"{{"index":"{index}","status":"{status}","builder":{text}}}"#
        ));
    }
    let path = "/eth/v1/beacon/states/head/builders";
    let key = "02".repeat(48);
    for (body, wanted) in [
        ("{}".to_string(), each.join(",")),
        (r#"{"ids":["2"]}"#.to_string(), each[2].clone()),
        (
            format!(r#"{{"ids":["0x{key}","0"],"statuses":["active","exited"]}}"#),
            each[1].clone(),
        ),
        (r#"{"statuses":["pending"]}"#.to_string(), each[0].clone()),
    ] {
        let found = post(&mut node, path, &body);
        assert_eq!(found, ok(format!("{OF_STATE}[{wanted}]}}")));
    }
    assert_eq!(post_as(&mut node, path, "", b"").0, 200);
    let of_validators = r#"{"statuses":["active_ongoing"]}"#;
    assert_eq!(post(&mut node, path, of_validators).0, 400);
    assert_eq!(post(&mut node, path, "[]").0, 400);
    assert_eq!(post(&mut small(Fork::Fulu), path, "{}").0, 400);
}

#[test]
fn settings() {
    let mut node = small(Fork::Altair);
    node.spec.epochs[Fork::Altair.index()] = 5;
    node.spec.epochs[Fork::Bellatrix.index()] = FAR_FUTURE;
    for fork in types::FORKS {
        if fork > Fork::Bellatrix {
            node.spec.epochs[fork.index()] = FAR_FUTURE;
        }
    }
    let hex = |fork| {
        let version: [u8; 4] = node.spec.version_of(fork);
        version.map(|byte| format!("{byte:02x}")).concat()
    };
    let (first, second) = (hex(Fork::Phase0), hex(Fork::Altair));
    let body = format!(
        r#"{{"data":[{{"previous_version":"0x{first}","current_version":"0x{first}","epoch":"0"}},{{"previous_version":"0x{first}","current_version":"0x{second}","epoch":"5"}}]}}"#
    );
    let path = "/eth/v1/config/fork_schedule";
    assert_eq!(get(&mut node, path), ok(body));
    node.spec.deposit_chain_id = 11;
    node.spec.deposit_contract_address = [0xab; 20];
    let address = "ab".repeat(20);
    let body = format!(r#"{{"data":{{"chain_id":"11","address":"0x{address}"}}}}"#);
    let path = "/eth/v1/config/deposit_contract";
    assert_eq!(get(&mut node, path), ok(body));
}

#[test]
fn heads() {
    let mut node = small(Fork::Gloas);
    let root = "01".repeat(32);
    let body = format!(
        r#"{{"data":[{{"root":"0x{root}","slot":"8","execution_optimistic":true,"payload_status":"empty"}},{{"root":"0x{root}","slot":"8","execution_optimistic":false,"payload_status":"full"}}]}}"#
    );
    let path = "/eth/v2/debug/beacon/heads";
    assert_eq!(get(&mut node, path), ok(body));
}

#[test]
fn what_blocks_have() {
    let mut node = small(Fork::Fulu);
    let s = node.spec.clone();
    node.block = signed_block(&s);
    let votes = String::from_utf8(to_json(&s, &node.block.message.body.attestations)).unwrap();
    let body = format!(
        r#"{{"version":"fulu","execution_optimistic":false,"finalized":false,"data":{votes}}}"#
    );
    let path = "/eth/v2/beacon/blocks/head/attestations";
    assert_eq!(get(&mut node, path), ok(body));
    node.has_bad_data = true;
    assert_eq!(get(&mut node, path).0, 500);

    let path = "/eth/v1/beacon/blobs/head";
    let both = ok(format!(r#"{OF_BLOCK}["0x0102","0x0304"]}}"#));
    assert_eq!(get(&mut node, path), both);
    assert_eq!(get_as(&mut node, path, SSZ).2, [1, 2, 3, 4]);
    let one = format!("{path}?versioned_hashes=0x{}", "01".repeat(32));
    let second = ok(format!(r#"{OF_BLOCK}["0x0304"]}}"#));
    assert_eq!(get(&mut node, &one), second);
    let wrong = format!("{path}?versioned_hashes=0x01");
    assert_eq!(get(&mut node, &wrong).0, 400);

    for fork in [Fork::Fulu, Fork::Gloas] {
        let mut node = small(fork);
        let s = node.spec.clone();
        round_trip(&s, &DataColumnSidecar::zero(&s));
        let path = "/eth/v1/debug/beacon/data_column_sidecars/head?indices=2,7";
        let columns = node
            .columns(&node.find_block(&Id::Head).unwrap(), Some(&[2, 7]))
            .unwrap();
        let text = list(&s, columns.clone());
        let name = fork.name();
        let body = format!(
            r#"{{"version":"{name}","execution_optimistic":false,"finalized":false,"data":{text}}}"#
        );
        assert_eq!(get(&mut node, path), ok(body));
        let ssz = get_as(&mut node, path, SSZ).2;
        // Two offsets, and then the columns.
        let [first, second] = [encode(&s, &columns[0]), encode(&s, &columns[1])];
        let offsets = [8, 8 + first.len() as u32].map(u32::to_le_bytes).concat();
        assert!(ssz == [offsets, first, second].concat());
        assert_eq!(get(&mut node, &format!("{path},x")).0, 400);
    }
}

#[test]
fn what_waits_for_a_block() {
    let mut node = small(Fork::Gloas);
    let s = node.spec.clone();
    let pool = "/eth/v1/beacon/pool";
    let slashing: AttesterSlashing = Ssz::zero(&s);
    let one = list(&s, vec![slashing]);
    let versioned = |data: &str| ok(format!(r#"{{"version":"gloas","data":{data}}}"#));
    let plain = |data: &str| ok(format!(r#"{{"data":{data}}}"#));
    let found = get(&mut node, "/eth/v2/beacon/pool/attester_slashings");
    assert_eq!(found, versioned(&one));
    let found = get(&mut node, &format!("{pool}/attester_slashings"));
    assert_eq!(found, plain(&one));
    let slashing: ProposerSlashing = Ssz::zero(&s);
    let two = list(&s, vec![slashing.clone(), slashing]);
    let found = get(&mut node, &format!("{pool}/proposer_slashings"));
    assert_eq!(found, plain(&two));
    let found = get(&mut node, &format!("{pool}/voluntary_exits"));
    assert_eq!(found, plain(&list(&s, vec![exit()])));
    let found = get(&mut node, &format!("{pool}/bls_to_execution_changes"));
    assert_eq!(found, plain("[]"));

    let path = "/eth/v2/beacon/pool/attestations";
    let votes = list(&s, vec![attestation(&s)]);
    assert_eq!(get(&mut node, path), versioned(&votes));
    get(&mut node, &format!("{path}?slot=3&committee_index=4"));
    let wanted = ["votes None None", "votes Some(3) Some(4)"];
    assert_eq!(asked(&mut node), wanted);
    node.serving.refusal = Some(Refusal::Missing);
    assert_eq!(get(&mut node, path).0, 501);
}

#[test]
fn operations_to_hand_in() {
    let mut node = small(Fork::Fulu);
    let s = node.spec.clone();
    let mut slashing: AttesterSlashing = Ssz::zero(&s);
    slashing.attestation_1.data.slot = 5;
    let text = to_json(&s, &slashing);
    let path = "/eth/v2/beacon/pool/attester_slashings";
    assert_eq!(post_versioned(&mut node, path, JSON, &text), empty(200));
    let missing = error(400, "the header Eth-Consensus-Version is missing");
    let body = String::from_utf8(text).unwrap();
    assert_eq!(post(&mut node, path, &body), missing);
    let old = format!("Content-Type: {JSON}\r\nEth-Consensus-Version: deneb\r\n");
    assert_eq!(post_as(&mut node, path, &old, body.as_bytes()).0, 400);
    // The first version of the endpoint has no such header.
    let path = "/eth/v1/beacon/pool/attester_slashings";
    assert_eq!(post(&mut node, path, &body), empty(200));
    assert_eq!(asked(&mut node), ["attester slashing 5"; 2]);

    let mut slashing: ProposerSlashing = Ssz::zero(&s);
    slashing.signed_header_1.message.proposer_index = 6;
    let body = String::from_utf8(to_json(&s, &slashing)).unwrap();
    let path = "/eth/v1/beacon/pool/proposer_slashings";
    assert_eq!(post(&mut node, path, &body), empty(200));
    assert_eq!(asked(&mut node), ["proposer slashing 6"]);
    assert_eq!(post_as(&mut node, path, "", body.as_bytes()).0, 415);
    assert_eq!(post_as(&mut node, path, "", b"").0, 415);
    assert_eq!(post(&mut node, path, "{}").0, 400);
    assert!(asked(&mut node).is_empty());
    node.serving.refusal = Some(Refusal::Bad("nobody did that".to_string()));
    let refused = error(400, "nobody did that");
    assert_eq!(post(&mut node, path, &body), refused);

    // One bad item doesn't stop the others.
    asked(&mut node);
    node.serving.only = vec![1];
    let mut changes = Vec::new();
    for index in 1..4 {
        let mut change: SignedBlsToExecutionChange = Ssz::zero(&s);
        change.message.validator_index = index;
        changes.push(change);
    }
    let path = "/eth/v1/beacon/pool/bls_to_execution_changes";
    let failures = r#"{"code":400,"message":"some failures","failures":[{"index":1,"message":"nobody did that"}]}"#;
    let found = post(&mut node, path, &list(&s, changes));
    assert_eq!(found, (400, failures.to_string()));
    let wanted = ["credentials change 1", "refused", "credentials change 3"];
    assert_eq!(asked(&mut node), wanted);
}
