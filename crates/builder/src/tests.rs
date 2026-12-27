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

// Builders that a proposer asks itself, from Gloas on.

/// The table of `specs/gloas/validator.md` in the builder specs, "Default auth data".
#[test]
fn default_auth_data_is_the_specs() {
    let table = [
        ("https://builder.example.com/", "builder.example.com"),
        (
            "HTTPS://Builder.Example.com:443/bids?x=1",
            "builder.example.com",
        ),
        ("https://builder.example.com:8080", "builder.example.com"),
        (
            "https://user:pw@builder.example.com/",
            "builder.example.com",
        ),
        ("https://10.0.0.5:18550/eth/v1/builder", "10.0.0.5"),
        ("https://[0:0:0:0:0:0:0:1]:8443/", "[::1]"),
        ("https://[::ffff:192.0.2.1]/", "[::ffff:c000:201]"),
    ];
    for (url, data) in table {
        assert_eq!(auth_data_of(url).unwrap(), data.as_bytes(), "{url}");
        // What the node can connect to has the same.
        if let Ok(parsed) = BuilderUrl::parse(url) {
            assert_eq!(parsed.default_auth_data(), data.as_bytes(), "{url}");
        }
    }
    assert!(auth_data_of("ftp://builder.example.com").is_err());
    assert!(auth_data_of("https://").is_err());
}

#[test]
fn builder_urls_are_read_strictly() {
    let url = BuilderUrl::parse("HTTPS://Builder.Example.com:8443/api/").unwrap();
    assert_eq!(url.name, "builder.example.com");
    assert_eq!(url.port, 8443);
    assert_eq!(url.base, "/api");
    assert!(url.is_tls);
    assert_eq!(url.host(), "builder.example.com:8443");
    assert_eq!(url.text, "HTTPS://Builder.Example.com:8443/api/");
    let plain = BuilderUrl::parse("http://10.0.0.5").unwrap();
    assert_eq!(
        (plain.port, plain.base.as_str(), plain.is_tls),
        (80, "", false)
    );
    assert_eq!(BuilderUrl::parse("https://b.example").unwrap().port, 443);
    let six = BuilderUrl::parse("http://[2001:DB8::0:1]:18550").unwrap();
    assert_eq!(six.host(), "[2001:db8::1]:18550");
    for wrong in [
        "builder.example.com",
        "ftp://builder.example.com",
        "https://user:pw@builder.example.com/",
        "https://builder.example.com/?x=1",
        "https://builder.example.com/#top",
        "https://builder.example.com:0",
        "https://builder.example.com:65536",
        "https://builder.example.com:-1",
        "https://builder.example.com:",
        "https://",
        "https://:443",
        "https://bad name.example",
        "https://[::1",
        "https://[::1]x",
        "https://[1:2:3:4:5:6:7:8:9]",
        "https://[1::2::3]",
        "https://[::256.0.0.1]",
        "https://[::01.2.3.4]",
        "https://b.example/a b",
        "https://b.example/a\r\nX-Evil: 1",
    ] {
        assert!(BuilderUrl::parse(wrong).is_err(), "{wrong}");
    }
    let long = format!("https://b.example/{}", "a".repeat(MOST_URL as usize));
    assert!(BuilderUrl::parse(&long).is_err());
    let name = format!("https://{}.example", "a".repeat(250));
    assert!(BuilderUrl::parse(&name).is_err());
}

/// RFC 5952, section 4.
#[test]
fn ipv6_is_written_as_rfc_5952_says() {
    let cases = [
        ("2001:db8:0:0:0:0:2:1", "2001:db8::2:1"),
        ("2001:0db8:0000:0000:0000:0000:0002:0001", "2001:db8::2:1"),
        ("2001:db8:0:1:1:1:1:1", "2001:db8:0:1:1:1:1:1"),
        ("2001:0:0:1:0:0:0:1", "2001:0:0:1::1"),
        ("2001:db8:0:0:1:0:0:1", "2001:db8::1:0:0:1"),
        ("0:0:0:0:0:0:0:0", "::"),
        ("::", "::"),
        ("1::", "1::"),
        ("FE80::ABCD", "fe80::abcd"),
        ("::ffff:192.0.2.1", "::ffff:c000:201"),
        ("1:2:3:4:5:6:7:8", "1:2:3:4:5:6:7:8"),
    ];
    for (text, short) in cases {
        let groups = ipv6_groups(text).unwrap();
        assert_eq!(ipv6_text(&groups), short, "{text}");
    }
    for wrong in [
        "",
        ":",
        ":::",
        "1:2:3:4:5:6:7",
        "1::2:3:4:5:6:7:8",
        "12345::",
        "g::",
        "::1.2.3",
    ] {
        assert!(ipv6_groups(wrong).is_none(), "{wrong}");
    }
}

#[test]
fn only_addresses_of_the_internet_are_public() {
    for public in [
        [8, 8, 8, 8],
        [1, 1, 1, 1],
        [100, 63, 0, 1],
        [172, 32, 0, 1],
        [192, 0, 1, 1],
    ] {
        assert!(is_public_v4(public), "{public:?}");
    }
    for private in [
        [0, 0, 0, 0],
        [10, 1, 2, 3],
        [127, 0, 0, 1],
        [100, 64, 0, 1],
        [169, 254, 169, 254],
        [172, 16, 0, 1],
        [192, 168, 1, 1],
        [192, 0, 2, 1],
        [198, 18, 0, 1],
        [203, 0, 113, 9],
        [224, 0, 0, 1],
        [255, 255, 255, 255],
    ] {
        assert!(!is_public_v4(private), "{private:?}");
    }
    let six = |text: &str| is_public_v6(ipv6_groups(text).unwrap());
    assert!(six("2606:4700::1111"));
    assert!(six("::ffff:8.8.8.8"));
    assert!(six("64:ff9b::808:808"));
    assert!(six("2002:808:808::1"));
    for private in [
        "::",
        "::1",
        "::ffff:127.0.0.1",
        "::ffff:10.0.0.1",
        "::127.0.0.1",
        "64:ff9b::a00:1",
        "2002:a00:1::1",
        "fc00::1",
        "fd12:3456::1",
        "fe80::1",
        "fec0::1",
        "ff02::1",
        "2001:db8::1",
        "100::1",
        "2001::1",
    ] {
        assert!(!six(private), "{private}");
    }
}

fn gloas() -> Spec {
    Spec::mainnet(Fork::Gloas)
}

/// The examples of `examples/gloas` in the builder specs.
#[test]
fn the_specs_examples_are_read_and_written() {
    let s = gloas();
    let signature = "1b66ac1fb663c9bc59509846d6ec05345bd908eda73e670af888da41af171505cc411d61\
                     252fb6cb3fa0017b679f8bb2305b26a285fa2737f175668d0dff91cc1b66ac1fb663c9bc\
                     59509846d6ec05345bd908eda73e670af888da41af171505";
    let auth_json = format!(
        r#"{{"message":{{"data":"0x1234567890abcdef","slot":"1"}},"signature":"0x{signature}"}}"#
    );
    let auth_ssz = json::hex(&format!(
        "640000{signature}0c00000001000000000000001234567890abcdef",
        signature = format_args!("00{signature}")
    ))
    .unwrap();
    let value = json::parse(auth_json.as_bytes()).unwrap();
    let auth = <SignedBuilderRequestAuth as beacon_api::FromJson>::from_json(&s, &value).unwrap();
    assert_eq!(auth.message.slot, 1);
    assert_eq!(
        &auth.message.data[..],
        &[0x12, 0x34, 0x56, 0x78, 0x90, 0xab, 0xcd, 0xef]
    );
    let mut written = Vec::new();
    auth.write(&s, &mut written);
    assert_eq!(written, auth_ssz);
    assert_eq!(beacon_api::to_json(&s, &auth), auth_json.as_bytes());
    assert!(SignedBuilderRequestAuth::read(&s, &auth_ssz).unwrap() == auth);

    let preferences =
        BuilderPreferences::read(&s, &json::hex("00ca9a3b00000000").unwrap()).unwrap();
    assert_eq!(preferences.max_execution_payment, 1_000_000_000);
    assert_eq!(
        beacon_api::to_json(&s, &preferences),
        br#"{"max_execution_payment":"1000000000"}"#
    );

    let request = BuilderPreferencesRequest { preferences, auth };
    let mut written = Vec::new();
    request.write(&s, &mut written);
    let mut expected = json::hex("00ca9a3b000000000c000000").unwrap();
    expected.extend_from_slice(&auth_ssz);
    assert_eq!(written, expected);
    let text = String::from_utf8(beacon_api::to_json(&s, &request)).unwrap();
    assert_eq!(
        text,
        format!(r#"{{"preferences":{{"max_execution_payment":"1000000000"}},"auth":{auth_json}}}"#)
    );
}

/// A bid, which the builder of index 7 signs.
fn direct_bid(s: &Spec) -> SignedExecutionPayloadBid {
    let mut bid = SignedExecutionPayloadBid::zero(s);
    bid.message.builder_index = 7;
    bid.message.slot = 100;
    bid.message.value = 5;
    bid.message.execution_payment = 3;
    bid
}

fn answer_of(status: u16, body: &[u8]) -> Answer {
    Answer {
        status,
        body: body.to_vec(),
    }
}

#[test]
fn direct_bids_are_read_and_bad_answers_refused() {
    let s = gloas();
    let bid = direct_bid(&s);
    let mut body = b"{\"version\":\"gloas\",\"data\":".to_vec();
    body.extend_from_slice(&beacon_api::to_json(&s, &bid));
    body.push(b'}');
    let read = read_direct_bid(&s, &answer_of(200, &body))
        .unwrap()
        .unwrap();
    assert!(read == bid);
    assert!(read_direct_bid(&s, &answer_of(204, b"")).unwrap().is_none());
    // Another fork, no fork, no data, cut off, garbage, not JSON, errors.
    let heze = String::from_utf8(body.clone())
        .unwrap()
        .replace("gloas", "heze");
    let cut = body.get(..body.len() / 2).unwrap().to_vec();
    for wrong in [
        answer_of(200, heze.as_bytes()),
        answer_of(200, b"{\"data\":{}}"),
        answer_of(200, b"{\"version\":\"gloas\"}"),
        answer_of(200, b"{\"version\":\"gloas\",\"data\":{\"message\":{}}}"),
        answer_of(200, &cut),
        answer_of(200, b"\x00\xff\xfe"),
        answer_of(200, b""),
        answer_of(400, b"{\"code\":400,\"message\":\"no\"}"),
        answer_of(401, b""),
        answer_of(500, b"<html>"),
        answer_of(302, b""),
    ] {
        assert!(
            read_direct_bid(&s, &wrong).is_err(),
            "{:?}",
            String::from_utf8_lossy(&wrong.body)
        );
    }
    // What a builder says goes into the log only in a few words.
    let long = format!("{{\"message\":\"{}\\r\\nX: 1\"}}", "a".repeat(1000));
    let Err(reason) = read_direct_bid(&s, &answer_of(400, long.as_bytes())) else {
        panic!("an error was taken");
    };
    assert!(reason.len() < 300 && !reason.contains('\r') && !reason.contains('\n'));
    assert!(read_taken(&answer_of(202, b"")).is_ok());
    assert!(read_taken(&answer_of(200, b"")).is_ok());
    assert!(read_taken(&answer_of(400, b"")).is_err());
    assert!(read_taken(&answer_of(0, b"")).is_err());
}

#[test]
fn requests_to_builders_have_the_apis_heads() {
    let s = gloas();
    let url = BuilderUrl::parse("https://builder.example.com:8443/base/").unwrap();
    let mut auth = SignedBuilderRequestAuth::zero(&s);
    auth.message.slot = 100;
    let asked = url.ask_bid(
        &s,
        100,
        &[1; 32],
        &[2; 32],
        &[3; 48],
        &auth,
        1_800_000_000_123,
        500,
    );
    let text = String::from_utf8(asked).unwrap();
    let path = format!(
        "POST /base/eth/v1/builder/execution_payload_bid/100/0x{}/0x{}/0x{} HTTP/1.1\r\n",
        "01".repeat(32),
        "02".repeat(32),
        "03".repeat(48)
    );
    assert!(text.starts_with(&path), "{text}");
    for field in [
        "Host: builder.example.com:8443\r\n",
        "Eth-Consensus-Version: gloas\r\n",
        "Date-Milliseconds: 1800000000123\r\n",
        "X-Timeout-Ms: 500\r\n",
        "Content-Type: application/json\r\n",
    ] {
        assert!(text.contains(field), "{field}");
    }
    let (_, body) = text.split_once("\r\n\r\n").unwrap();
    assert!(body.starts_with("{\"message\":{\"data\":\"0x\",\"slot\":\"100\"}"));
    assert!(text.contains(&format!("Content-Length: {}\r\n", body.len())));

    let request = BuilderPreferencesRequest {
        preferences: BuilderPreferences {
            max_execution_payment: 9,
        },
        auth: auth.clone(),
    };
    let text = String::from_utf8(url.submit_preferences(&s, &[3; 48], &request)).unwrap();
    let path = format!(
        "POST /base/eth/v1/builder/builder_preferences/0x{} HTTP/1.1\r\n",
        "03".repeat(48)
    );
    assert!(text.starts_with(&path));
    let block = SignedBeaconBlock::zero(&s);
    let sent = url.submit_block(&s, &block);
    let text = String::from_utf8_lossy(&sent);
    assert!(text.starts_with("POST /base/eth/v1/builder/beacon_blocks HTTP/1.1\r\n"));
    assert!(text.contains("Content-Type: application/octet-stream\r\n"));
    let mut ssz = Vec::new();
    block.write(&s, &mut ssz);
    assert!(sent.ends_with(&ssz));
}

#[test]
fn bids_are_weighed_with_their_payments_and_boosts() {
    assert_eq!(bid_total(5, 3, 10), 8);
    assert_eq!(bid_total(5, 30, 10), 15);
    assert_eq!(bid_total(5, 30, 0), 5);
    assert_eq!(bid_total(u64::MAX, 1, u64::MAX), u64::MAX);
    assert_eq!(
        weight(u64::MAX, u64::MAX),
        (u64::MAX as u128) * (u64::MAX as u128)
    );
    let local = Wei::from_gwei(100);
    assert!(!beats_local(&local, 100, 100), "the own payload wins a tie");
    assert!(beats_local(&local, 101, 100));
    assert!(beats_local(&local, 91, 110));
    assert!(!beats_local(&local, 90, 110));
    assert!(
        !beats_local(&local, u64::MAX, 0),
        "0 is always the own payload"
    );
    assert!(
        beats_local(&local, 0, u64::MAX),
        "the highest boost is always the bid"
    );
    assert!(beats_local(&Wei::from_gwei(0), 1, 1));
}

/// The domain of builders' requests is that of the genesis fork, with no root of validators,
/// as for registrations, and so is the same in all forks.
#[test]
fn requests_are_signed_for_the_genesis_fork() {
    let mut auth = BuilderRequestAuth::zero(&gloas());
    auth.slot = 9;
    auth.data = Seq::new(b"builder.example.com".to_vec());
    let root = auth_root(&gloas(), &auth);
    assert_eq!(root, auth_root(&Spec::mainnet(Fork::Heze), &auth));
    let s = gloas();
    let version = s.version_of(Fork::Phase0);
    let domain = domain(&s, [0x0b, 0, 0, 1], version, [0; 32]);
    assert_eq!(root, transition::signing::signing_root(&s, &auth, &domain));
    let mut other = auth.clone();
    other.slot = 10;
    assert_ne!(root, auth_root(&s, &other));
}

#[test]
fn a_builder_writes_no_lines_into_the_log() {
    // Line ends, a terminal's escapes, and far too much.
    let message = format!(
        "no bid\\nThe block of slot 9 is in\\u001b[2J{}",
        "x".repeat(10_000)
    );
    let refused = Answer {
        status: 400,
        body: format!(r#"{{"code":400,"message":"{message}"}}"#).into_bytes(),
    };
    let s = Spec::mainnet(Fork::Fulu);
    let said = [
        read_status(&refused).err().unwrap(),
        read_bid(&s, &refused).err().unwrap(),
        read_direct_bid(&s, &refused).err().unwrap(),
    ];
    for said in said {
        assert!(said.starts_with("it answered 400: no bid"), "{said}");
        assert!(!said.contains(char::is_control), "{said:?}");
        assert!(said.len() < 300, "{} bytes", said.len());
    }
}
