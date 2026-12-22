// The crate's small tests. They are apart from the code, because all of that is proved
// never to panic, and a test that fails has to.

use crate::*;
use bls::SecretKey;
use transition::signing::domain;
use types::builder::*;
use types::*;

fn key(number: u8) -> SecretKey {
    let mut secret = [0; 32];
    secret[31] = number;
    SecretKey::from_bytes(&secret).unwrap()
}

fn spec() -> Spec {
    Spec::mainnet(Fork::Fulu)
}

fn registration() -> ValidatorRegistration {
    ValidatorRegistration {
        fee_recipient: [0xfe; 20],
        gas_limit: 60_000_000,
        timestamp: 1_800_000_000,
        pubkey: key(1).public_key().to_bytes(),
    }
}

fn expected() -> Expected {
    let mut withdrawals: Seq<Withdrawal, shape::Withdrawals> = Seq::new(Vec::new());
    withdrawals.push(Withdrawal::zero(&spec()));
    Expected {
        fork: Fork::Fulu,
        parent_hash: [1; 32],
        prev_randao: [2; 32],
        timestamp: 1_800_000_012,
        block_number: 100,
        withdrawals_root: withdrawals.root(&spec()),
        parent_gas_limit: 45_000_000,
        max_blobs: 9,
        registration: registration(),
        relay_pubkey: None,
        min_value: Wei::default(),
    }
}

/// A bid that is as it should be, by the builder with key 2.
fn bid(expected: &Expected) -> BuilderBid {
    let s = spec();
    let mut bid = BuilderBid::zero(&s);
    let header = &mut bid.header;
    header.parent_hash = expected.parent_hash;
    header.block_hash = [3; 32];
    header.prev_randao = expected.prev_randao;
    header.timestamp = expected.timestamp;
    header.block_number = expected.block_number;
    header.withdrawals_root = expected.withdrawals_root;
    header.gas_limit = gas_limit_towards(expected.parent_gas_limit, 60_000_000);
    header.transactions_root = [4; 32];
    bid.value = Wei::from_gwei(5_000_000).to_le();
    bid.pubkey = key(2).public_key().to_bytes();
    bid
}

fn signed(bid: BuilderBid) -> SignedBuilderBid {
    let s = spec();
    let signature = key(2).sign(&builder_root(&s, &bid)).to_bytes();
    SignedBuilderBid {
        message: bid,
        signature,
    }
}

#[test]
fn builders_sign_for_the_network_and_not_a_fork() {
    // The domain that MEV-Boost has for mainnet.
    let s = spec();
    let found = domain(&s, DOMAIN_APPLICATION_BUILDER, [0; 4], [0; 32]);
    assert_eq!(
        json::to_hex(&found),
        "0x00000001f5a5fd42d16a20302798ef6ed309979b43003d2320d9f0e8ea9831a9"
    );
    let earlier = Spec::mainnet(Fork::Electra);
    let message = registration();
    assert!(builder_root(&s, &message) == builder_root(&earlier, &message));
    let signature = key(1).sign(&builder_root(&s, &message)).to_bytes();
    let mut signed = SignedValidatorRegistration { message, signature };
    assert!(is_registration_signed(&s, &signed));
    signed.message.gas_limit += 1;
    assert!(!is_registration_signed(&s, &signed));
}

#[test]
fn a_good_bid_passes() {
    let expected = expected();
    assert_eq!(
        check_bid(&spec(), &signed(bid(&expected)), &expected),
        Ok(())
    );
}

#[test]
fn bad_bids_fail() {
    let s = spec();
    let expected = expected();
    type Change = fn(&mut BuilderBid);
    let cases: Vec<(&str, Change)> = vec![
        ("builds on another one", |bid| {
            bid.header.parent_hash = [9; 32]
        }),
        ("wrong randomness", |bid| bid.header.prev_randao = [9; 32]),
        ("wrong time", |bid| bid.header.timestamp += 12),
        ("wrong number", |bid| bid.header.block_number += 1),
        ("wrong withdrawals", |bid| {
            bid.header.withdrawals_root = [9; 32]
        }),
        ("gas limit", |bid| bid.header.gas_limit = 60_000_000),
        ("too many blobs", |bid| {
            bid.blob_kzg_commitments = Seq::new(vec![[0; 48]; 10]);
        }),
        ("no transactions", |bid| {
            let empty: Seq<Transaction, shape::Transactions> = Seq::new(Vec::new());
            bid.header.transactions_root = empty.root(&Spec::mainnet(Fork::Fulu));
        }),
        ("worth too little", |bid| bid.value = [0; 32]),
        ("no hash of its own", |bid| bid.header.block_hash = [0; 32]),
    ];
    for (reason, change) in cases {
        let mut wrong = bid(&expected);
        change(&mut wrong);
        let found = check_bid(&s, &signed(wrong), &expected).unwrap_err();
        assert!(found.contains(reason), "{reason}: {found}");
    }

    // Signed by another key, or changed after it was signed.
    let mut wrong = signed(bid(&expected));
    wrong.message.pubkey = key(3).public_key().to_bytes();
    assert!(
        check_bid(&s, &wrong, &expected)
            .unwrap_err()
            .contains("signature")
    );
    let mut wrong = signed(bid(&expected));
    wrong.message.value = Wei::from_gwei(6_000_000).to_le();
    assert!(
        check_bid(&s, &wrong, &expected)
            .unwrap_err()
            .contains("signature")
    );

    // A relay's address names the key that signs.
    let mut pinned = expected.clone();
    pinned.relay_pubkey = Some(key(3).public_key().to_bytes());
    let found = check_bid(&s, &signed(bid(&expected)), &pinned).unwrap_err();
    assert!(found.contains("relay"));

    // Less than the least that is worth it.
    let mut picky = expected.clone();
    picky.min_value = Wei::from_gwei(5_000_001);
    assert!(
        check_bid(&s, &signed(bid(&expected)), &picky)
            .unwrap_err()
            .contains("little")
    );
    picky.min_value = Wei::from_gwei(5_000_000);
    assert_eq!(check_bid(&s, &signed(bid(&expected)), &picky), Ok(()));

    // Another fork than the slot's.
    let mut other = expected.clone();
    other.fork = Fork::Electra;
    assert!(
        check_bid(&s, &signed(bid(&expected)), &other)
            .unwrap_err()
            .contains("fork")
    );
    let gloas = Spec::mainnet(Fork::Gloas);
    let mut late = expected.clone();
    late.fork = Fork::Gloas;
    assert!(check_bid(&gloas, &signed(bid(&expected)), &late).is_err());
}

#[test]
fn the_gas_limit_moves_towards_the_target() {
    assert_eq!(gas_limit_towards(45_000_000, 45_000_000), 45_000_000);
    assert_eq!(gas_limit_towards(45_000_000, 60_000_000), 45_043_944);
    assert_eq!(gas_limit_towards(45_000_000, 30_000_000), 44_956_056);
    assert_eq!(gas_limit_towards(45_000_000, 45_010_000), 45_010_000);
    assert_eq!(gas_limit_towards(0, 30_000_000), 0);
}

#[test]
fn amounts_of_wei() {
    let mut be = [0u8; 32];
    be[31] = 1;
    be[0] = 0x80;
    let wei = Wei::from_be(&be);
    assert_eq!(wei.parts, [1, 0, 0, 1 << 63]);
    let mut le = be;
    le.reverse();
    assert!(Wei::from_le(&le) == wei);
    assert!(wei.to_le() == le);
    assert_eq!(Wei::from_gwei(3).parts, [3_000_000_000, 0, 0, 0]);
    assert_eq!(Wei::from_gwei(u64::MAX).parts[1], 999_999_999);
    assert!(Wei::from_gwei(1).is_less_than(&Wei::from_gwei(2)));
    assert!(!Wei::from_gwei(2).is_less_than(&Wei::from_gwei(2)));
    assert!(Wei::from_gwei(2).is_less_than(&wei));
}

#[test]
fn the_boost_factor_decides() {
    let (one, two) = (Wei::from_gwei(1_000), Wei::from_gwei(2_000));
    // Whoever pays more, and the node's own if both pay the same.
    assert_eq!(choose(&one, &two, 100, false), Choice::Builder);
    assert_eq!(choose(&two, &one, 100, false), Choice::Local);
    assert_eq!(choose(&one, &one, 100, false), Choice::Local);
    // 0 and the largest number are switches.
    assert_eq!(choose(&Wei::default(), &two, 0, false), Choice::Local);
    assert_eq!(choose(&two, &one, u64::MAX, false), Choice::Builder);
    // The builder's value counts half, a little more, or three times.
    assert_eq!(choose(&one, &two, 50, false), Choice::Local);
    assert_eq!(choose(&one, &two, 51, false), Choice::Builder);
    assert_eq!(choose(&two, &one, 300, false), Choice::Builder);
    // A factor that takes more than 256 bits.
    let most = Wei {
        parts: [u64::MAX; 4],
    };
    assert_eq!(choose(&most, &most, u64::MAX - 1, false), Choice::Builder);
    assert!(prefers_local(&most, &most, 100));
    // The execution client can advise against the builder.
    assert_eq!(choose(&one, &two, 100, true), Choice::Local);
}

#[test]
fn missed_slots_stop_builders() {
    use Slot::*;
    let breaker = Breaker::new();
    let mut recent = vec![Filled; 32];
    assert_eq!(breaker.trips(&recent, 32, 2), None);
    assert!(breaker.trips(&recent, 32, 4).is_some());
    recent[..3].copy_from_slice(&[Missed, Missed, Missed]);
    assert_eq!(breaker.trips(&recent, 32, 2), None);
    recent[3] = Withheld;
    assert!(breaker.trips(&recent, 32, 2).unwrap().contains("in a row"));
    let mut recent = vec![Filled; 64];
    for i in 0..9 {
        recent[2 * i + 1] = Missed;
    }
    assert!(breaker.trips(&recent, 32, 0).unwrap().contains("epoch"));
    // Only the last epoch counts.
    recent.rotate_right(32);
    assert_eq!(breaker.trips(&recent, 32, 0), None);
    assert_eq!(breaker.trips(&[], 32, 0), None);
}

#[test]
fn registrations_go_once_an_epoch() {
    let s = spec();
    let mut first = SignedValidatorRegistration {
        message: registration(),
        signature: [0; 96],
    };
    let mut registry = Registry::new();
    assert_eq!(registry.take(5, &[first]).len(), 1);
    assert_eq!(registry.take(5, &[first]).len(), 0);
    assert_eq!(registry.take(6, &[first]).len(), 1);
    // A newer one goes at once, and an older one never.
    let mut newer = first;
    newer.message.timestamp += 1;
    newer.message.gas_limit = 30_000_000;
    assert_eq!(registry.take(6, &[newer]).len(), 1);
    assert_eq!(
        registry.of(&newer.message.pubkey).unwrap().gas_limit,
        30_000_000
    );
    assert_eq!(registry.take(7, &[first]).len(), 0);
    // What didn't get to the builder goes again.
    registry.forget_sent(&[newer]);
    assert_eq!(registry.take(6, &[newer]).len(), 1);
    first.message.pubkey = key(2).public_key().to_bytes();
    assert_eq!(registry.take(6, &[first, newer]).len(), 1);
    assert_eq!(registry.len(), 2);
    // JSON as builders take it.
    let relay = Relay::parse("http://localhost").unwrap();
    let request = String::from_utf8(relay.register(&s, &[newer])).unwrap();
    assert!(
        request
            .starts_with("POST /eth/v1/builder/validators HTTP/1.1\r\nHost: localhost:18550\r\n")
    );
    assert!(request.contains("[{\"message\":{\"fee_recipient\":\"0xfefe"));
    assert!(request.contains("\"gas_limit\":\"30000000\",\"timestamp\":\"1800000001\""));
}

#[test]
fn addresses_of_relays() {
    let pubkey = key(2).public_key().to_bytes();
    let url = format!("http://{}@relay.example:9062/api/", json::to_hex(&pubkey));
    let relay = Relay::parse(&url).unwrap();
    assert_eq!(relay.host, "relay.example:9062");
    assert_eq!(relay.base, "/api");
    assert!(relay.pubkey == Some(pubkey));
    let plain = Relay::parse("http://mev-boost:18550").unwrap();
    assert_eq!(
        (plain.host.as_str(), plain.base.as_str(), plain.pubkey),
        ("mev-boost:18550", "", None)
    );
    assert!(!relay.is_tls && !plain.is_tls);
    let secure = Relay::parse(&format!("https://{}@relay.example", json::to_hex(&pubkey))).unwrap();
    assert_eq!(secure.host, "relay.example:443");
    assert!(secure.is_tls && secure.pubkey == Some(pubkey));
    let secure = Relay::parse("https://relay.example:9062/x").unwrap();
    assert_eq!(
        (secure.host.as_str(), secure.base.as_str()),
        ("relay.example:9062", "/x")
    );
    for bad in [
        "ftp://relay",
        "https://",
        "http://",
        "http://0x12@relay",
        "http://a@b@c",
        "http://relay/a b",
    ] {
        assert!(Relay::parse(bad).is_none(), "{bad}");
    }
    let request = plain.header(7, &[1; 32], &pubkey, 1_800_000_000_123, 950);
    let text = String::from_utf8(request).unwrap();
    let path = format!(
        "/eth/v1/builder/header/7/0x{}/{}",
        "01".repeat(32),
        json::to_hex(&pubkey)
    );
    assert!(
        text.starts_with(&format!("GET {path} HTTP/1.1\r\n")),
        "{text}"
    );
    assert!(text.contains("Date-Milliseconds: 1800000000123\r\nX-Timeout-Ms: 950\r\n"));
    assert!(text.ends_with("\r\n\r\n"));
    assert!(
        String::from_utf8(plain.status())
            .unwrap()
            .starts_with("GET /eth/v1/builder/status ")
    );
}

#[test]
fn answers_of_builders() {
    let s = spec();
    let expected = expected();
    let signed = signed(bid(&expected));
    let mut body = b"{\"version\":\"fulu\",\"data\":".to_vec();
    body.extend_from_slice(&beacon_api::to_json(&s, &signed));
    body.push(b'}');
    let answer = Answer { status: 200, body };
    let read = read_bid(&s, &answer).unwrap().unwrap();
    assert!(read == signed);
    assert_eq!(check_bid(&s, &read, &expected), Ok(()));
    let text = String::from_utf8(answer.body.clone()).unwrap();
    assert!(text.contains("\"value\":\"5000000000000000\""));
    // The bid of another fork, none, and an error.
    let electra = Spec::mainnet(Fork::Electra);
    assert!(read_bid(&electra, &answer).err().unwrap().contains("fulu"));
    assert!(
        read_bid(
            &s,
            &Answer {
                status: 204,
                body: Vec::new()
            }
        )
        .unwrap()
        .is_none()
    );
    let refused = Answer {
        status: 400,
        body: b"{\"code\":400,\"message\":\"unknown hash\"}".to_vec(),
    };
    assert_eq!(
        read_bid(&s, &refused).err().unwrap(),
        "it answered 400: unknown hash"
    );
    assert!(
        read_bid(
            &s,
            &Answer {
                status: 200,
                body: b"{}".to_vec()
            }
        )
        .is_err()
    );

    // What a builder gives for the block.
    let mut both = ExecutionPayloadAndBlobsBundle::zero(&s);
    both.execution_payload.block_number = 100;
    both.blobs_bundle.commitments.push([5; 48]);
    let mut body = b"{\"version\":\"fulu\",\"data\":".to_vec();
    body.extend_from_slice(&beacon_api::to_json(&s, &both));
    body.push(b'}');
    let revealed = read_revealed(&s, &Answer { status: 200, body }).unwrap();
    assert_eq!(revealed.payload.block_number, 100);
    assert_eq!(revealed.commitments, vec![[5; 48]]);
    assert!(
        read_accepted(&Answer {
            status: 202,
            body: Vec::new()
        })
        .is_ok()
    );
    assert!(
        read_accepted(&Answer {
            status: 502,
            body: Vec::new()
        })
        .is_err()
    );

    let relay = Relay::parse("http://mev-boost:18550").unwrap();
    let blinded = SignedBlindedBeaconBlock::zero(&s);
    let text = String::from_utf8(relay.submit(&s, &blinded, true)).unwrap();
    assert!(text.starts_with("POST /eth/v2/builder/blinded_blocks HTTP/1.1\r\n"));
    assert!(text.contains("Eth-Consensus-Version: fulu\r\n"));
    assert!(text.contains("\"execution_payload_header\":{"));
}
