// Hashes of execution blocks, from their payloads, and small functions of the specs.

use beacon_api::FromJson;
use hashes::{keccak256, sha256};
use json::Json;
use others_chain::*;
use payload_hash::{block_hash, ordered_root};
use std::path::Path;
use transition::{math::square_root, requests_list, shuffle::Shuffle};
use types::{
    DepositRequest, ExecutionPayload, ExecutionPayloadEnvelope, ExecutionRequests, Fork, Root, Seq,
    SignedExecutionPayloadEnvelope, Spec, Ssz, Withdrawal,
};

fn hash_of(s: &Spec, envelope: &ExecutionPayloadEnvelope) -> Root {
    let parent = &envelope.parent_beacon_block_root;
    block_hash(s, &envelope.payload, parent, &envelope.execution_requests)
}

/// Payloads of public networks with Gloas. Each says which hash its block has.
#[test]
fn envelopes() {
    let (Some(teku), Some(lodestar), Some(grandine)) =
        (client("teku"), client("lodestar"), client("grandine"))
    else {
        return;
    };
    let s = &Spec::mainnet(Fork::Gloas);
    let signed = |path: &Path| -> ExecutionPayloadEnvelope {
        let envelope: SignedExecutionPayloadEnvelope = load(s, path);
        envelope.message
    };
    let mut report = Report::new("Teku, Lodestar and Grandine, payloads");
    let folder = "ethereum/spec/src/test/resources/tech/pegasys/teku/spec/datastructures/execution";
    let first = signed(
        &teku
            .join(folder)
            .join("sepolia-signed-execution-payload-envelope-11411808.ssz"),
    );
    let outcome = (|| {
        let hash = "c65d9b821d3ed3edd2a7a4b6534bbb3fe2e2b0cc5c8d1c374a65adc479fd9e7d";
        same("the slot", first.payload.slot_number, 11_411_808)?;
        same("the number", first.payload.block_number, 11_969_803)?;
        same(
            "the number of transactions",
            first.payload.transactions.len(),
            110,
        )?;
        same(
            "the hash that it says",
            first.payload.block_hash,
            root(hash),
        )?;
        same("our hash", hash_of(s, &first), root(hash))
    })();
    report.note("slot 11411808", outcome);

    let folder = lodestar.join("packages/beacon-node/test/fixtures/gloas");
    let second = signed(&folder.join("sepoliaExecutionPayloadEnvelope11451369.ssz"));
    let outcome = same("our hash", hash_of(s, &second), second.payload.block_hash);
    report.note("slot 11451369", outcome);

    let folder = grandine.join("execution_engine/src/fixtures");
    let file = bytes(&folder.join("glamsterdam_devnet_8_slot_653401_envelope.json"));
    let json = json::parse(&file).ok().unwrap();
    let third = ExecutionPayloadEnvelope::from_json(s, &json).ok().unwrap();
    let outcome = (|| {
        let payload = &third.payload;
        let transactions: Vec<&[u8]> = payload.transactions.iter().map(|x| &x[..]).collect();
        let theirs = "cf87a52162bfd02ce9a9938739ac68925ae017e997e18cb84bb31e81f7c76e22";
        same(
            "the transactions",
            ordered_root(&transactions),
            root(theirs),
        )?;
        let theirs = "efa5604e8650c056d6d2e686d258cf3f3b73aa4d7ccf41f567f761d118226db1";
        same(
            "the access list",
            keccak256(&payload.block_access_list),
            root(theirs),
        )?;
        let list = requests_list(s, &third.execution_requests);
        let list: Vec<Root> = list.iter().map(|request| sha256(request)).collect();
        let theirs = "737e865b174797788efa7ec0fadb0e25e5bc2e01877ba5db18cc87ab083dbdc5";
        same("the requests", sha256(&list.concat()), root(theirs))?;
        same("our hash", hash_of(s, &third), payload.block_hash)
    })();
    report.note("slot 653401 of a devnet", outcome);

    // Any other field gives another hash.
    let mut other = first.clone();
    other.payload.slot_number += 1;
    let is_other = hash_of(s, &other) != first.payload.block_hash;
    report.note(
        "another slot",
        ensure(is_other, "the hash doesn't depend on the slot"),
    );
    report.end(4);
}

/// The payload that Lodestar's `root_test.zig` makes up for each fork.
fn made_up(s: &Spec, transactions: Vec<Vec<u8>>) -> ExecutionPayload {
    let mut payload = ExecutionPayload::zero(s);
    payload.parent_hash = [0x11; 32];
    payload.fee_recipient = [0x22; 20];
    payload.state_root = [0x33; 32];
    payload.receipts_root = [0x44; 32];
    payload.logs_bloom = std::array::from_fn(|i| i as u8);
    payload.prev_randao = [0x55; 32];
    payload.block_number = 21_000_000;
    payload.gas_limit = 36_000_000;
    payload.gas_used = 12_345_678;
    payload.timestamp = 1_750_000_000;
    payload.extra_data = Seq::new(b"lodestar".to_vec());
    payload.base_fee_per_gas[..8].copy_from_slice(&1_234_567_890_123u64.to_le_bytes());
    payload.transactions = Seq::new(transactions.into_iter().map(Seq::new).collect());
    if s.has(Fork::Capella) {
        for i in 0..16 {
            payload.withdrawals.push(Withdrawal {
                index: 1_000_000 + i,
                validator_index: 500_000 + i * 3,
                address: [0x70 + i as u8; 20],
                amount: 17_000_000 + i * 1000,
            });
        }
    }
    if s.has(Fork::Deneb) {
        payload.blob_gas_used = 393_216;
        payload.excess_blob_gas = 1234;
    }
    if s.has(Fork::Gloas) {
        payload.block_access_list = Seq::new(vec![0xc3, 1, 2, 3]);
        payload.slot_number = 13_000_000;
    }
    payload
}

/// Bytes that a seed gives, which start like a transaction with a type.
fn transaction(seed: usize, length: usize) -> Vec<u8> {
    let mut bytes: Vec<u8> = (0..length).map(|j| (seed * 31 + j * 7) as u8).collect();
    bytes[0] = 2;
    bytes
}

/// Learned from Lodestar's `root_test.zig`. It has the hashes from Python's libraries for RLP
/// and for tries.
#[test]
fn hashes_of_every_fork() {
    let transactions: Vec<Vec<u8>> = (0..200).map(|i| transaction(i, 1 + (i % 9) * 11)).collect();
    let from_heze = "7e9eec301ec9ace56b872927044e9736ac6f90ca45b4a0fc82c53d292b16585e";
    let from_electra = "1941d61f1d59dc8efee161dfe1810bde75996f499087dccccf44bf34e432ce45";
    for (fork, hash) in [
        (
            Fork::Bellatrix,
            "33ae12e22cfee539420823b73464325df4d86120febe6eab2b91df89bf9247da",
        ),
        (
            Fork::Capella,
            "b6f59257a3ce673b367c7ff2b40744e840d85ce6416e8710502242ed980a324c",
        ),
        (
            Fork::Deneb,
            "e4719330bc2498bf325ca88bd3a80baa9c250a9bbff7390c54d4cb68ffec3d68",
        ),
        (Fork::Electra, from_electra),
        (Fork::Fulu, from_electra),
        (
            Fork::Gloas,
            "0384d7d2f4f88f1ac3927ae9059a08e063e6a5cf7a9088572b52a693ac71ce5f",
        ),
        (Fork::Heze, from_heze),
        (Fork::Izar, from_heze),
    ] {
        let s = &Spec::mainnet(fork);
        let mut requests = ExecutionRequests::zero(s);
        if s.has(Fork::Electra) {
            let mut deposit = DepositRequest::zero(s);
            deposit.amount = 32_000_000_000;
            deposit.index = 7;
            requests.deposits.push(deposit);
            requests.deposits.push(Ssz::zero(s));
            requests.withdrawals.push(Ssz::zero(s));
            requests.consolidations.push(Ssz::zero(s));
        }
        if s.has(Fork::Gloas) {
            requests.builder_deposits.push(Ssz::zero(s));
            requests.builder_exits.push(Ssz::zero(s));
        }
        if s.has(Fork::Heze) {
            requests.validator_pq_registrations.push(Ssz::zero(s));
            requests.builder_pq_registrations.push(Ssz::zero(s));
        }
        let payload = made_up(s, transactions.clone());
        let ours = block_hash(s, &payload, &[0x66; 32], &requests);
        assert_eq!(ours, root(hash), "{}", fork.name());
    }

    let s = &Spec::mainnet(Fork::Bellatrix);
    let none = ExecutionRequests::zero(s);
    // Leaves around the 32 bytes from which on a node of the trie stands as its hash.
    for (length, hash) in [
        (
            28,
            "f1a656a11787a584f6e7ba9670b2d1379e6f13172a4c3ac9828bc36f9a6e5988",
        ),
        (
            29,
            "123fb2513409bc5e00ccbee19fb886c1da9e800cc87e8ab5fff3a2c918bef07b",
        ),
        (
            30,
            "f2c9ae6bd9e229b1e8c91fdaa2a039e00ec6fe1375593a5af0c2138dac9706bf",
        ),
    ] {
        let payload = made_up(s, vec![transaction(0, length), transaction(1, length)]);
        assert_eq!(
            block_hash(s, &payload, &[0; 32], &none),
            root(hash),
            "{length} bytes"
        );
    }

    // The example in the description of the engine API.
    let mut payload = ExecutionPayload::zero(s);
    payload.parent_hash = root("a0513a503d5bd6e89a144c3268e5b7e9da9dbf63df125a360e3950a7d0d67131");
    payload.fee_recipient = fixed("a94f5374fce5edbc8e2a8697c15331677e6ebf0b");
    payload.state_root = root("ca3149fa9e37db08d1cd49c9061db1002ef1cd58db2210f2115c8c989b2bdf45");
    payload.receipts_root =
        root("56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421");
    payload.block_number = 1;
    payload.gas_limit = 0x98_9680;
    payload.timestamp = 5;
    payload.base_fee_per_gas[0] = 7;
    let hash = "b084c10440f05f5a23a55d1d7ebcb1b3892935fb56f23cdc9a7f42c348eed174";
    assert_eq!(block_hash(s, &payload, &[0; 32], &none), root(hash));
}

/// Numbers as bytes, from Lighthouse. Longer ones than ours have zeros at the end.
#[test]
fn numbers_of_lighthouse() {
    let Some(lighthouse) = client("lighthouse") else {
        return;
    };
    let folder = lighthouse.join("consensus/int_to_bytes/src/specs");
    let file = bytes(&folder.join("test_vector_int_to_bytes.yml"));
    let cases = yaml::parse(&file).unwrap();
    let s = &Spec::mainnet(Fork::Phase0);
    let mut report = Report::new("Lighthouse, numbers as bytes");
    for case in cases.get("test_cases").unwrap().items() {
        let member = |name: &str| match case.get(name) {
            Some(Json::Number(text) | Json::Text(text)) => text.clone(),
            _ => panic!("no {name}"),
        };
        let theirs = hex(&member("bytes"));
        assert_eq!(theirs.len().to_string(), member("byte_length"));
        let number: u64 = member("int").parse().unwrap();
        let mut ours = match theirs.len() {
            1 => types::encode(s, &(number as u8)),
            2 => types::encode(s, &(number as u16)),
            _ => types::encode(s, &number),
        };
        ours.resize(theirs.len().max(ours.len()), 0);
        let mut wanted = theirs;
        wanted.resize(ours.len(), 0);
        report.note(&member("int"), same("the bytes", ours, wanted));
    }
    report.end(60);
}

/// Learned from Lodestar's `shuffle.test.ts`, which has the first list from the specs' tests,
/// and from Nimbus's tests of its `integer_squareroot`.
#[test]
fn small_functions() {
    let shuffled = |seed: Root, count: u32, rounds: u64| {
        let shuffle = Shuffle::new(seed, count as u64, rounds);
        let mut items: Vec<u32> = (0..count).collect();
        shuffle.apply(&mut items);
        let one_by_one = (0..count as u64).map(|i| shuffle.at(i) as u32);
        assert!(
            items.iter().copied().eq(one_by_one),
            "at() has another order"
        );
        items
    };
    let seed = root("4fe91d85d6bc19b20413659c61f3c690a1c4d48be41cab8363a130cebabada97");
    let theirs = [
        99, 71, 51, 5, 78, 61, 12, 17, 30, 3, 59, 47, 6, 9, 1, 41, 18, 37, 55, 43, 20, 31, 38, 79,
        29, 69, 70, 54, 53, 36, 34, 62, 77, 87, 39, 96, 56, 92, 16, 82, 40, 27, 58, 14, 68, 76, 80,
        13, 28, 81, 64, 26, 19, 60, 90, 2, 98, 67, 66, 52, 46, 95, 49, 72, 8, 21, 75, 57, 97, 83,
        84, 88, 86, 7, 74, 32, 63, 85, 23, 65, 24, 91, 0, 48, 35, 15, 44, 25, 22, 73, 93, 45, 4,
        33, 89, 94, 10, 42, 11, 50,
    ];
    assert_eq!(shuffled(seed, 100, 10), theirs);
    assert_eq!(shuffled([0; 32], 9, 32), [6, 2, 3, 5, 1, 7, 8, 0, 4]);
    assert_eq!(shuffled([0; 32], 5, 0), [0, 1, 2, 3, 4]);

    for (number, square) in [
        (u64::MAX, u32::MAX as u64),
        (u64::MAX - 1, u32::MAX as u64),
        ((u32::MAX as u64).pow(2), u32::MAX as u64),
        ((u32::MAX as u64).pow(2) - 1, u32::MAX as u64 - 1),
        (0, 0),
        (1, 1),
        (3, 1),
        (4, 2),
    ] {
        assert_eq!(square_root(number), square, "{number}");
    }
}
