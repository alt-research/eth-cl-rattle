// Tests of requests and answers as bytes, also with the bytes of other clients.

mod common;

use common::{GENESIS_ROOT, Noise, answer, hex, network, read_answer, read_request, request};
use reqresp::{
    Answer, AnswerReader, BlocksByRange, Chunk, Code, ColumnsByRange, Limits, Malformed, PROTOCOLS,
    Protocol, Request, RequestReader, StatusV1, answer_limits, request_limits, write_answer,
    write_error, write_framed, write_request,
};
use snappy::{FrameError, frame, masked_crc32c};
use std::path::PathBuf;
use transition::signing::fork_digest;
use types::network::DataColumnSidecar;
use types::{
    Attestation, AttesterSlashing, Bits, FORKS, Fork, Seq, SignedBeaconBlock, Spec, Ssz, encode,
};

const WHOLE: fn() -> usize = || usize::MAX;
const BYTES: fn() -> usize = || 1;

fn blocks(count: u64) -> Request {
    Request::BlocksByRange(BlocksByRange {
        start_slot: 0,
        count,
        step: 1,
    })
}

fn digest(s: &Spec, fork: Fork) -> [u8; 4] {
    fork_digest(s, s.start_of(fork), GENESIS_ROOT)
}

#[test]
fn names() {
    for (i, protocol) in PROTOCOLS.iter().enumerate() {
        assert_eq!(protocol.index(), i);
        assert_eq!(Protocol::from_id(protocol.id()), Some(*protocol));
        assert!(protocol.id().starts_with("/eth2/beacon_chain/req/"));
        assert!(protocol.id().ends_with("/ssz_snappy"));
    }
    assert_eq!(
        Protocol::from_id("/eth2/beacon_chain/req/ping/2/ssz_snappy"),
        None
    );
    assert_eq!(Protocol::from_id(""), None);
}

/// Which methods each fork has, by the specification of each.
#[test]
fn methods_of_each_fork() {
    let count = |fork| PROTOCOLS.iter().filter(|p| p.is_served(fork)).count();
    let counts: Vec<usize> = FORKS.iter().map(|fork| count(*fork)).collect();
    // Heze only changes what the blocks and payloads hold. Izar has no light clients.
    assert_eq!(counts, [8, 13, 13, 13, 15, 15, 18, 16, 16, 12]);
    assert!(Protocol::StatusV2.is_served(Fork::Electra));
    assert!(!Protocol::StatusV1.is_served(Fork::Gloas));
    assert!(!Protocol::BlobsByRoot.is_served(Fork::Gloas));
    assert!(!Protocol::PayloadsByRoot.is_served(Fork::Fulu));
}

/// The limits that can be known without this crate: sizes from the specification, and
/// Lighthouse's number for the longest block of Phase0.
#[test]
fn known_limits() {
    let exactly = |n| Limits { least: n, most: n };
    let up_to = |n| Limits { least: 0, most: n };
    let (phase0, deneb) = (network(Fork::Phase0), network(Fork::Deneb));
    let (electra, fulu) = (network(Fork::Electra), network(Fork::Fulu));
    assert_eq!(request_limits(&phase0, Protocol::StatusV1), exactly(84));
    assert_eq!(request_limits(&fulu, Protocol::StatusV2), exactly(92));
    assert_eq!(request_limits(&fulu, Protocol::MetaDataV3), exactly(0));
    assert_eq!(request_limits(&fulu, Protocol::BlocksByRange), exactly(24));
    assert_eq!(request_limits(&fulu, Protocol::BlocksByHead), exactly(40));
    assert_eq!(
        request_limits(&phase0, Protocol::BlocksByRoot),
        up_to(1024 * 32)
    );
    assert_eq!(
        request_limits(&deneb, Protocol::BlocksByRoot),
        up_to(128 * 32)
    );
    assert_eq!(
        request_limits(&deneb, Protocol::BlobsByRoot),
        up_to(768 * 40)
    );
    assert_eq!(
        request_limits(&electra, Protocol::BlobsByRoot),
        up_to(1152 * 40)
    );
    let columns = Limits {
        least: 20,
        most: 20 + 128 * 8,
    };
    assert_eq!(request_limits(&fulu, Protocol::ColumnsByRange), columns);
    // An offset, a root, another offset and the columns.
    let ids = up_to(128 * (4 + 32 + 4 + 128 * 8));
    assert_eq!(request_limits(&fulu, Protocol::ColumnsByRoot), ids);

    let answers = |s: &Spec, protocol| answer_limits(s, protocol).unwrap();
    assert_eq!(answers(&phase0, Protocol::MetaDataV2), exactly(17));
    assert_eq!(answers(&phase0, Protocol::MetaDataV3), exactly(25));
    assert_eq!(answers(&phase0, Protocol::MetaDataV4), exactly(24));
    let longest = Limits {
        least: 404,
        most: 157_756,
    };
    assert_eq!(answers(&phase0, Protocol::BlocksByRange), longest);
    let bellatrix = answers(&network(Fork::Bellatrix), Protocol::BlocksByRange);
    assert_eq!(bellatrix.most, 10_485_760);
    // The index, the blob, two points, the header and a branch of 17.
    let blob = 8 + 131_072 + 48 + 48 + 208 + 17 * 32;
    assert_eq!(answers(&deneb, Protocol::BlobsByRoot), exactly(blob));
    assert_eq!(answer_limits(&fulu, Protocol::BlobsByRoot), None);
    assert_eq!(answer_limits(&electra, Protocol::ColumnsByRoot), None);
    assert_eq!(answer_limits(&fulu, Protocol::PayloadsByRoot), None);
}

/// Blocks and columns with full lists are just as long as the limits say.
#[test]
fn full_lists() {
    for fork in [Fork::Phase0, Fork::Altair] {
        let s = network(fork);
        let mut block = SignedBeaconBlock::zero(&s);
        let body = &mut block.message.body;
        let mut slashing = AttesterSlashing::zero(&s);
        slashing.attestation_1.attesting_indices = Seq::new(vec![0; 2048]);
        slashing.attestation_2.attesting_indices = Seq::new(vec![0; 2048]);
        let mut attestation = Attestation::zero(&s);
        attestation.aggregation_bits = Bits::zeros(2048);
        body.proposer_slashings = Seq::new(vec![Ssz::zero(&s); 16]);
        body.attester_slashings = Seq::new(vec![slashing; 2]);
        body.attestations = Seq::new(vec![attestation; 128]);
        body.deposits = Seq::new(vec![Ssz::zero(&s); 16]);
        body.voluntary_exits = Seq::new(vec![Ssz::zero(&s); 16]);
        let limits = answer_limits(&s, Protocol::BlocksByRoot).unwrap();
        assert_eq!(limits.most, encode(&s, &block).len() as u64);
        assert!(SignedBeaconBlock::read(&s, &encode(&s, &block)).is_ok());
    }
    for fork in [Fork::Fulu, Fork::Gloas] {
        let s = network(fork);
        let mut column = DataColumnSidecar::zero(&s);
        let limits = answer_limits(&s, Protocol::ColumnsByRoot).unwrap();
        assert_eq!(limits.least, encode(&s, &column).len() as u64);
        // The most in mainnet's schedule.
        column.column = Seq::new(vec![Ssz::zero(&s); 21]);
        column.kzg_commitments = Seq::new(vec![[0; 48]; 21]);
        column.kzg_proofs = Seq::new(vec![[0; 48]; 21]);
        assert_eq!(limits.most, encode(&s, &column).len() as u64);
    }
}

/// Requests of every kind, whole, byte by byte, and cut at every byte.
#[test]
fn requests_there_and_back() {
    let mut noise = Noise(1);
    for fork in FORKS {
        let s = network(fork);
        for protocol in PROTOCOLS {
            if !protocol.is_served(fork) {
                continue;
            }
            for most in [0, 3, 128] {
                let sent = request(&s, protocol, most, &mut noise);
                let bytes = write_request(&s, &sent);
                assert!(read_request(&s, protocol, &bytes, WHOLE) == Ok(sent.clone()));
                assert!(read_request(&s, protocol, &bytes, BYTES) == Ok(sent.clone()));
                let mut long = bytes.clone();
                long.push(0);
                let result = read_request(&s, protocol, &long, WHOLE);
                assert!(result == Err(Malformed::TooMuchData), "{protocol:?}");
                if most == 128 {
                    continue;
                }
                for end in 0..bytes.len() {
                    let result = read_request(&s, protocol, &bytes[..end], WHOLE);
                    assert!(result == Err(Malformed::Truncated), "{protocol:?} {end}");
                }
            }
        }
    }
}

/// Answers of every kind from every fork, in the same ways.
#[test]
fn answers_there_and_back() {
    let mut noise = Noise(2);
    let s = network(Fork::Heze);
    let mut kinds = 0;
    for protocol in PROTOCOLS {
        let mut asked = request(&s, protocol, 0, &mut noise);
        if let Request::BlocksByRange(range) = &mut asked {
            *range = BlocksByRange {
                start_slot: 0,
                count: 2,
                step: 1,
            };
        }
        for fork in FORKS {
            let Some(sent) = answer(&s, protocol, fork, &mut noise) else {
                continue;
            };
            assert!(sent.is_for(protocol));
            let bytes = write_answer(&s, GENESIS_ROOT, &sent);
            let has_fork = protocol.has_context();
            assert_eq!(&bytes[1..5] == digest(&s, fork).as_slice(), has_fork);
            if asked.most_chunks(&s) == 0 {
                asked = many(&s, protocol);
            }
            let whole = Chunk::Data(if has_fork { fork } else { s.fork }, sent);
            for cut in [WHOLE, BYTES] {
                let (chunks, fault) = read_answer(&s, &asked, &bytes, cut);
                assert_eq!(fault, None, "{protocol:?} {fork:?}");
                assert!(chunks == [whole.clone()], "{protocol:?} {fork:?}");
            }
            kinds += 1;
            let step = (bytes.len() / 1000).max(1);
            for end in (1..bytes.len()).step_by(step) {
                let (chunks, fault) = read_answer(&s, &asked, &bytes[..end], WHOLE);
                assert!(chunks.is_empty());
                assert_eq!(fault, Some(Malformed::Truncated), "{protocol:?} {end}");
            }
        }
    }
    // Seven kinds that are alike in 10 forks, blocks 3 times 10, the rest twice in 2, 4 and 3
    // forks, and the four of light clients in the 8 forks from Altair until Izar.
    assert_eq!(kinds, 70 + 30 + 4 + 8 + 6 + 32);
}

/// A request that allows several chunks.
fn many(s: &Spec, protocol: Protocol) -> Request {
    let mut noise = Noise(9);
    loop {
        let asked = request(s, protocol, 10, &mut noise);
        if asked.most_chunks(s) > 1 {
            return asked;
        }
    }
}

/// How many chunks each request allows.
#[test]
fn most_chunks() {
    let (phase0, fulu) = (network(Fork::Phase0), network(Fork::Fulu));
    let range = |count, step| {
        Request::BlocksByRange(BlocksByRange {
            start_slot: 5,
            count,
            step,
        })
    };
    assert_eq!(range(5, 1).most_chunks(&phase0), 5);
    assert_eq!(range(u64::MAX, 1).most_chunks(&phase0), 1024);
    assert_eq!(range(u64::MAX, 1).most_chunks(&fulu), 128);
    assert_eq!(range(5, 2).most_chunks(&fulu), 1);
    assert_eq!(range(0, 1).most_chunks(&fulu), 0);
    let columns = Request::ColumnsByRange(ColumnsByRange {
        start_slot: 0,
        count: u64::MAX,
        columns: Seq::new((0..128).collect()),
    });
    assert_eq!(columns.most_chunks(&fulu), 16_384);
    assert_eq!(Request::Ping(3).most_chunks(&fulu), 1);
}

/// An answer with blocks of several forks, and with an error at its end.
#[test]
fn several_chunks() {
    let s = network(Fork::Gloas);
    let mut noise = Noise(3);
    let mut bytes = Vec::new();
    let mut sent = Vec::new();
    for fork in [Fork::Electra, Fork::Fulu, Fork::Gloas] {
        let block = answer(&s, Protocol::BlocksByRange, fork, &mut noise).unwrap();
        bytes.extend(write_answer(&s, GENESIS_ROOT, &block));
        sent.push(Chunk::Data(fork, block));
    }
    let good = bytes.len();
    bytes.extend(write_error(Code::ResourceUnavailable, b"no more"));
    let error = Chunk::Error(Code::ResourceUnavailable, b"no more".to_vec());
    for cut in [WHOLE, BYTES] {
        let (chunks, fault) = read_answer(&s, &blocks(3), &bytes[..good], cut);
        assert!(chunks == sent && fault.is_none());
        let (chunks, fault) = read_answer(&s, &blocks(4), &bytes, cut);
        assert!(chunks[..3] == sent && chunks[3] == error && fault.is_none());
        let (chunks, fault) = read_answer(&s, &blocks(2), &bytes, cut);
        assert!(chunks == sent[..2] && fault == Some(Malformed::TooManyChunks));
    }
    // Nothing at all is a fine answer, too.
    let (chunks, fault) = read_answer(&s, &blocks(3), &[], WHOLE);
    assert!(chunks.is_empty() && fault.is_none());
}

/// The epochs from which more blobs are allowed have digests of their own.
#[test]
fn digests_of_blob_schedule() {
    let s = network(Fork::Fulu);
    let mut seen = Vec::new();
    for epoch in [411_392, 412_672, 419_072] {
        let mut block = SignedBeaconBlock::zero(&s);
        block.message.slot = epoch * 32;
        let bytes = write_answer(&s, GENESIS_ROOT, &Answer::Block(block));
        seen.push(bytes[1..5].to_vec());
        let (chunks, fault) = read_answer(&s, &blocks(1), &bytes, WHOLE);
        assert!(fault.is_none());
        assert!(matches!(chunks[..], [Chunk::Data(Fork::Fulu, _)]));
    }
    seen.dedup();
    assert_eq!(seen.len(), 3);
}

#[test]
fn errors() {
    let s = network(Fork::Fulu);
    let long = vec![b'x'; 1000];
    for byte in 1..=255u8 {
        let code = Code::from_byte(byte).unwrap();
        assert_eq!(code.byte(), byte);
        for message in [&b""[..], b"text", &long] {
            let bytes = write_error(code, message);
            let cut = &message[..message.len().min(256)];
            let (chunks, fault) = read_answer(&s, &blocks(1), &bytes, BYTES);
            assert!(fault.is_none() && chunks == [Chunk::Error(code, cut.to_vec())]);
        }
    }
    // The code counts, whatever becomes of the message.
    let error = Chunk::Error(Code::ServerError, Vec::new());
    for rest in [
        "",
        "0a",
        "0aff06",
        "ffff03",
        "0a00112233445566",
        "80808080808080808080808010",
    ] {
        let bytes = [vec![2], hex(rest)].concat();
        for cut in [WHOLE, BYTES] {
            let (chunks, fault) = read_answer(&s, &blocks(1), &bytes, cut);
            assert!(fault.is_none() && chunks == [error.clone()], "{rest}");
        }
    }
}

#[test]
fn unknown_and_wrong_forks() {
    let s = network(Fork::Fulu);
    let framed = frame(&[0; 500]);
    let nobody = [1, 2, 3, 4];
    let bytes = write_framed(nobody, 500, &framed);
    let (_, fault) = read_answer(&s, &blocks(1), &bytes, WHOLE);
    assert_eq!(fault, Some(Malformed::UnknownFork(nobody)));
    // Fulu has no blobs apart from columns, and Electra no columns.
    for (protocol, fork) in [
        (Protocol::BlobsByRange, Fork::Fulu),
        (Protocol::BlobsByRange, Fork::Capella),
        (Protocol::ColumnsByRange, Fork::Electra),
        (Protocol::PayloadsByRange, Fork::Fulu),
    ] {
        let bytes = write_framed(digest(&s, fork), 500, &framed);
        let (_, fault) = read_answer(&s, &many(&s, protocol), &bytes, WHOLE);
        assert_eq!(fault, Some(Malformed::UnknownFork(digest(&s, fork))));
    }
}

/// Chunks that are already in frames, as a store may keep them.
#[test]
fn framed_chunks() {
    let s = network(Fork::Fulu);
    let block = answer(&s, Protocol::BlocksByRoot, Fork::Deneb, &mut Noise(4)).unwrap();
    let mut data = Vec::new();
    block.write(&s.at(Fork::Deneb), &mut data);
    let bytes = write_framed(digest(&s, Fork::Deneb), data.len(), &frame(&data));
    assert_eq!(bytes, write_answer(&s, GENESIS_ROOT, &block));
}

/// Lodestar's messages, made by another encoder: `messages.ts`.
#[test]
fn lodestar_messages() {
    let s = network(Fork::Altair);
    let status = StatusV1 {
        fork_digest: [0xda; 4],
        finalized_root: [0xda; 32],
        finalized_epoch: 9,
        head_root: [0xda; 32],
        head_slot: 9,
    };
    let bytes = hex(
        "54 ff060000734e61507059 001b0000097802c15400da8a010004090009017e2b001c09000000
         00000000",
    );
    let read = read_request(&s, Protocol::StatusV1, &bytes, BYTES);
    assert!(read == Ok(Request::StatusV1(status)));

    let ping = hex("08 ff060000734e61507059 010c00000175de410100000000000000");
    assert!(read_request(&s, Protocol::Ping, &ping, BYTES) == Ok(Request::Ping(1)));
    assert_eq!(write_request(&s, &Request::Ping(1)), ping);

    let metadata = hex(
        "00 11 ff060000734e61507059 01150000ff4669fc080000000000000000000000000000
         0000",
    );
    let (chunks, fault) = read_answer(&s, &Request::MetaDataV2, &metadata, BYTES);
    assert_eq!(fault, None);
    let [Chunk::Data(_, Answer::MetaDataV2(data))] = &chunks[..] else {
        panic!("no metadata");
    };
    assert_eq!((data.seq_number, data.attnets.count()), (8, 0));

    let phase0 = hex(
        "9403 ff060000734e61507059 00340000fff3b3f594031064000000dafe01007a0100040900
         09011108fe6f000054feb4008ab4007e0100fecc0011cc0cdc0000003e0400",
    );
    let altair = hex(
        "b404 ff060000734e61507059 00420000bab7f8feb4041064000000dafe01007a01000c995f
         0100010100090105ee70000d700054ee44000d44fe0100fecc0011cc0c7c0100003e0400fe0100fe01007e
         0100",
    );
    for (fork, slot, body) in [(Fork::Phase0, 9, phase0), (Fork::Altair, 90_009, altair)] {
        let bytes = [&[0][..], &digest(&s, fork), &body].concat();
        let (chunks, fault) = read_answer(&s, &blocks(1), &bytes, BYTES);
        assert_eq!(fault, None);
        let [Chunk::Data(at, Answer::Block(block))] = &chunks[..] else {
            panic!("no block");
        };
        assert_eq!((*at, block.message.slot), (fork, slot));
        assert_eq!(block.message.proposer_index, 9);
        assert_eq!(block.message.body.randao_reveal, [0xda; 96]);
        assert_eq!(block.message.body.eth1_data.deposit_count, 9);
    }

    let error = hex("02 0a ff060000734e61507059010e000049b97aaf544553545f4552524f52");
    let (chunks, _) = read_answer(&s, &blocks(1), &error, BYTES);
    assert!(chunks == [Chunk::Error(Code::ServerError, b"TEST_ERROR".to_vec())]);
    assert_eq!(write_error(Code::ServerError, b"TEST_ERROR"), error);
}

/// An answer from Lighthouse's tests of its codec, with a status in it.
#[test]
fn lighthouse_status() {
    let s = network(Fork::Phase0);
    let bytes = hex(
        "0054ff060000734e615070590032000006e71e7b54989925efd6c9cbcb8ceb9b5f71216f5137
         282bf6a1e3b50f64e42d6c7fb347abe07eb0db8200000005029e2800",
    );
    let asked = Request::StatusV1(StatusV1::zero(&s));
    let (chunks, fault) = read_answer(&s, &asked, &bytes, BYTES);
    assert_eq!(fault, None);
    let [Chunk::Data(_, Answer::StatusV1(status))] = &chunks[..] else {
        panic!("no status");
    };
    assert_eq!(status.fork_digest, hex("9925efd6").as_slice());
    assert_eq!(status.finalized_epoch, 0);
}

/// What Lighthouse and Lodestar test that they refuse.
#[test]
fn malformed() {
    let s = network(Fork::Fulu);
    let identifier = "ff060000734e61507059";
    let read = |protocol, bytes: &[u8]| {
        let whole = read_request(&s, protocol, bytes, WHOLE);
        assert!(whole == read_request(&s, protocol, bytes, BYTES));
        whole.err()
    };
    // A length of more than ten bytes, one of more than 64 bits, and one with bytes too
    // many, which is allowed.
    let long = hex("80808080808080808080808010");
    assert_eq!(read(Protocol::StatusV1, &long), Some(Malformed::BadLength));
    let big = hex("80808080808080808002");
    assert_eq!(read(Protocol::StatusV1, &big), Some(Malformed::BadLength));
    let padded = [hex("8800"), frame(&[0; 8])].concat();
    assert_eq!(read(Protocol::Ping, &padded), None);
    // Lengths that no such request has.
    let zeros = [0; 12];
    assert_eq!(
        read(Protocol::StatusV1, &zeros),
        Some(Malformed::WrongLength(0))
    );
    assert_eq!(
        read(Protocol::BlocksByRoot, &hex("8120")),
        Some(Malformed::WrongLength(4097))
    );
    // Padding without end.
    for (protocol, start, count) in [(Protocol::Ping, "08", 32), (Protocol::StatusV1, "54", 31)] {
        let bytes = hex(&format!("{start}{identifier}{}", "fe000000".repeat(count)));
        let error = Malformed::BadFrame(FrameError::TooLong);
        assert_eq!(read(protocol, &bytes), Some(error));
    }
    // Junk in the place of frames, after a claim of ten megabytes.
    let mut junk = [vec![0], digest(&s, Fork::Fulu).to_vec(), hex("80808005")].concat();
    junk.extend([0xbb; 16]);
    let (_, fault) = read_answer(&s, &blocks(1), &junk, WHOLE);
    assert_eq!(fault, Some(Malformed::BadFrame(FrameError::BadIdentifier)));
    // More than MAX_PAYLOAD_SIZE.
    let over = [vec![0], digest(&s, Fork::Fulu).to_vec(), hex("81808005")].concat();
    let (_, fault) = read_answer(&s, &blocks(1), &over, WHOLE);
    assert_eq!(fault, Some(Malformed::WrongLength(10_485_761)));
    // The right frames, but not the right data in them.
    let mut inner = masked_crc32c(&[9; 24]).to_le_bytes().to_vec();
    inner.extend([9; 24]);
    let columns = [hex("18"), hex(identifier), vec![1, 28, 0, 0], inner].concat();
    let fault = read(Protocol::ColumnsByRange, &columns);
    assert!(matches!(fault, Some(Malformed::BadData(_))));
}

/// An empty list may come with a stream identifier or without. Asking for metadata sends
/// nothing, and a complete request can be answered before the stream is closed.
#[test]
fn empty_requests() {
    let s = network(Fork::Fulu);
    let empty = Request::BlocksByRoot(Seq::new(Vec::new()));
    assert_eq!(write_request(&s, &empty), [0]);
    assert!(read_request(&s, Protocol::BlocksByRoot, &[0], WHOLE) == Ok(empty.clone()));
    let with_identifier = hex("00ff060000734e61507059");
    assert!(read_request(&s, Protocol::BlocksByRoot, &with_identifier, BYTES) == Ok(empty));
    for (request, protocol) in [
        (Request::MetaDataV3, Protocol::MetaDataV3),
        (Request::MetaDataV4, Protocol::MetaDataV4),
    ] {
        assert_eq!(write_request(&s, &request), []);
        assert!(RequestReader::new(&s, protocol).is_complete());
    }

    let ping = write_request(&s, &Request::Ping(7));
    let mut reader = RequestReader::new(&s, Protocol::Ping);
    reader.feed(&ping[..ping.len() - 1]).unwrap();
    assert!(!reader.is_complete());
    reader.feed(&ping[ping.len() - 1..]).unwrap();
    assert!(reader.is_complete());
    assert!(reader.finish(&s) == Ok(Request::Ping(7)));

    let mut answers = AnswerReader::new(&s, &Request::Ping(7));
    assert!(!answers.is_over());
    let bytes = write_answer(&s, GENESIS_ROOT, &Answer::Ping(8));
    answers
        .feed(&s, GENESIS_ROOT, &bytes, &mut Vec::new())
        .unwrap();
    assert!(answers.is_over());
}

/// A big block of a test network, with the frames of another encoder. It's in Lodestar's
/// repository, and `LODESTAR_BLOCK` names its folder, `goerliShadowForkBlock.13249`.
#[test]
fn big_block() {
    let Some(folder) = std::env::var_os("LODESTAR_BLOCK").map(PathBuf::from) else {
        eprintln!("LODESTAR_BLOCK isn't set, so the big block is left out");
        return;
    };
    let data = std::fs::read(folder.join("serialized.ssz")).unwrap();
    let framed = std::fs::read(folder.join("streamed.snappy")).unwrap();
    let s = network(Fork::Fulu);
    let bytes = write_framed(digest(&s, Fork::Bellatrix), data.len(), &framed);
    let mut noise = Noise(5);
    for most in [1, 100, 5000, usize::MAX - 1] {
        let (chunks, fault) = read_answer(&s, &blocks(1), &bytes, || 1 + noise.below(most));
        assert_eq!(fault, None);
        let [Chunk::Data(Fork::Bellatrix, Answer::Block(block))] = &chunks[..] else {
            panic!("no block");
        };
        assert!(encode(&s.at(Fork::Bellatrix), block) == data);
    }
}

#[test]
fn proof_fork_range_uses_each_envelopes_own_schema_and_digest() {
    let mut s = network(Fork::Izar);
    s.proof_epoch = s.start_of(Fork::Heze) + 1;
    let first = s.proof_epoch * s.slots_per_epoch;
    let request = Request::PayloadsByRange(reqresp::SlotRange {
        start_slot: first - 1,
        count: 2,
    });
    let mut wire = Vec::new();
    let mut expected = Vec::new();
    for (slot, fork) in [(first - 1, Fork::Heze), (first, Fork::Eip8288)] {
        let mut envelope = types::SignedExecutionPayloadEnvelope::zero(&s.at(fork));
        envelope.message.payload.slot_number = slot;
        if fork == Fork::Eip8288 {
            envelope.message.payload.dependency_proof = Seq::new(vec![
                0x42;
                types::shape::MAX_DEPENDENCY_PROOF_BYTES
                    as usize
            ]);
        }
        let sent = Answer::Payload(envelope);
        let bytes = write_answer(&s, GENESIS_ROOT, &sent);
        assert_eq!(&bytes[1..5], &digest(&s, fork));
        wire.extend(bytes);
        expected.push(Chunk::Data(fork, sent));
    }
    let (got, fault) = read_answer(&s, &request, &wire, || 127);
    assert!(fault.is_none());
    assert!(got == expected);
}
