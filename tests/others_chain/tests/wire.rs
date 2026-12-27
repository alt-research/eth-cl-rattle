// What goes over the network: Snappy, requests with their answers, and gossip.
//
// Some cases of other clients are only a few bytes in the source of a test. These stand here,
// written anew, with the client that they are learned from.

use gossip::Topic;
use others_chain::*;
use reqresp::{
    Answer, AnswerReader, Chunk, Code, Malformed, MetaDataV2, Protocol, Request, RequestReader,
    StatusV1, write_answer, write_request,
};
use snappy::{
    STREAM_IDENTIFIER, compress, decompress, decompressed_length, masked_crc32c, unframe,
};
use transition::signing::fork_digest;
use types::{Fork, Root, SignedBeaconBlock, SignedVoluntaryExit, Spec, Ssz, encode};

const COMPRESSED: u8 = 0;
const UNCOMPRESSED: u8 = 1;
const SKIPPABLE: u8 = 0x80;

/// A chunk of a stream, with the checksum of what it should hold.
fn chunk(kind: u8, data: &[u8], body: &[u8]) -> Vec<u8> {
    let mut whole = vec![kind];
    whole.extend_from_slice(&(body.len() as u32 + 4).to_le_bytes()[..3]);
    whole.extend_from_slice(&masked_crc32c(data).to_le_bytes());
    whole.extend_from_slice(body);
    whole
}

fn stream(chunks: &[Vec<u8>]) -> Vec<u8> {
    let mut all = STREAM_IDENTIFIER.to_vec();
    all.extend(chunks.concat());
    all
}

/// All text in quotes.
fn quoted(source: &str) -> Vec<&str> {
    source.split('"').skip(1).step_by(2).collect()
}

/// The list that belongs to a test of Lodestar with one input for each item: it stands right
/// before the test's name.
fn list_before<'a>(source: &'a str, name: &str) -> Vec<&'a str> {
    let before = until(source, name);
    let (_, list) = before.rsplit_once("it.each([").unwrap();
    quoted(until(list, "])("))
}

/// Raw Snappy in frames, valid and not, with the checksum of what it should come to. Learned
/// from Lodestar's `uncompress.test.ts`, which has the bytes.
#[test]
fn snappy_of_lodestar() {
    let Some(lodestar) = client("lodestar") else {
        return;
    };
    let folder = lodestar.join("packages/reqresp/test/unit/encodingStrategies/sszSnappy");
    let source = text(&folder.join("snappyFrames/uncompress.test.ts"));
    let mut report = Report::new("Lodestar, Snappy");
    let rows = |source: &str| -> Vec<(String, Vec<u8>, Vec<u8>)> {
        between(source, "{name: \"", "\"},")
            .iter()
            .map(|row| {
                let row = format!("{{name: \"{row}\"");
                let parts = quoted(&row);
                let [name, raw, decoded] = parts[..] else {
                    panic!("another kind of row: {row}");
                };
                (name.to_string(), hex(raw), hex(decoded))
            })
            .collect()
    };
    let invalid = rows(until(&source, "for (const {name, raw, decoded}"));
    let valid = until(
        after(&source, "for (const {name, raw, decoded}"),
        "\"accepts valid $name\"",
    );
    let valid = rows(&valid[valid.find("it.each").unwrap()..]);
    for (name, raw, decoded) in &invalid {
        let framed = stream(&[chunk(COMPRESSED, decoded, raw)]);
        // Neither of them may be read, whatever length it was said to have.
        let mut is_read = decompress(raw, 1 << 17).is_ok();
        for length in [decoded.len(), decoded.len() + 1, 1, 8] {
            // Without data to wait for, nothing of a stream is read.
            is_read |= length > 0 && unframe(&framed, length).is_ok();
        }
        report.note(name, ensure(!is_read, "read, but it's invalid"));
    }
    for (name, raw, decoded) in &valid {
        let plain = decompress(raw, decoded.len());
        let framed = unframe(&stream(&[chunk(COMPRESSED, decoded, raw)]), decoded.len());
        let is_right =
            plain.as_ref() == Ok(decoded) && (decoded.is_empty() || framed.as_ref() == Ok(decoded));
        report.note(name, ensure(is_right, &format!("{plain:?} and {framed:?}")));
    }
    assert!(
        invalid.len() >= 11 && valid.len() >= 6,
        "the rows can't be found"
    );
    for raw in list_before(&source, "\"rejects oversized declared output") {
        let framed = stream(&[chunk(COMPRESSED, &[], &hex(raw))]);
        let outcome = unframe(&framed, 1 << 20);
        report.note(
            &format!("the length {raw}"),
            ensure(outcome.is_err(), "read"),
        );
    }
    for raw in list_before(&source, "\"rejects malformed length %s\"") {
        let input = hex(raw);
        let outcome = decompressed_length(&input).and_then(|_| decompress(&input, 1 << 17));
        report.note(
            &format!("the length {raw}"),
            ensure(outcome.is_err(), "read"),
        );
    }
    for raw in list_before(&source, "\"accepts valid length prefix in %s\"") {
        let outcome = unframe(&stream(&[chunk(COMPRESSED, b"A", &hex(raw))]), 1);
        report.note(
            &format!("the length {raw}"),
            same("the data", outcome, Ok(b"A".to_vec())),
        );
    }
    // Data that isn't shorter than its frame may take, and more than that.
    for length in [1, 127, 128, 16_383, 16_384, 65_535, 65_536] {
        let data = vec![0x61; length];
        let packed = stream(&[chunk(COMPRESSED, &data, &compress(&data))]);
        report.note(
            &format!("{length} bytes"),
            same("the data", unframe(&packed, length), Ok(data)),
        );
    }
    let data = vec![4; 65_537];
    let packed = stream(&[chunk(COMPRESSED, &data, &compress(&data))]);
    report.note(
        "65537 bytes",
        ensure(unframe(&packed, 65_537).is_err(), "read"),
    );
    report.end(40);
}

/// A block that took several frames, as another program has written them.
#[test]
fn stream_of_lodestar() {
    let Some(lodestar) = client("lodestar") else {
        return;
    };
    let folder = lodestar.join("packages/reqresp/test/fixtures/goerliShadowForkBlock.13249");
    let plain = bytes(&folder.join("serialized.ssz"));
    let framed = bytes(&folder.join("streamed.snappy"));
    let mut report = Report::new("Lodestar, a block in frames");
    report.note(
        "the stream",
        ensure(
            unframe(&framed, plain.len()).as_ref() == Ok(&plain),
            "other data",
        ),
    );
    let s = Spec::mainnet(Fork::Bellatrix);
    let block = read::<SignedBeaconBlock>(&s, &plain);
    report.note("the block", block.map(|_| ()));
    let ours = snappy::frame(&plain);
    let back = unframe(&ours, plain.len());
    report.note(
        "our own stream",
        ensure(back.as_ref() == Ok(&plain), "other data"),
    );
    report.end(3);
}

/// Learned from Teku's `SnappyUtilTest` and `SnappyFramedCompressorTest`.
#[test]
fn snappy_like_teku() {
    let large: Vec<u8> = (0..76_800u32).map(|i| i as u8).collect();
    assert_eq!(masked_crc32c(b""), 0xa282_ead8);
    assert_eq!(masked_crc32c(b"123456789"), 0xc78a_b0e5);
    assert_eq!(masked_crc32c(&large), 0x5db4_2102);

    let chunk_of = |kind: u8, body: &[u8]| {
        let mut chunk = vec![kind];
        chunk.extend_from_slice(&(body.len() as u32).to_le_bytes()[..3]);
        chunk.extend_from_slice(body);
        chunk
    };
    // No room for a checksum, or only for that.
    for body in [&[][..], &[0; 3], &[0; 4]] {
        assert!(unframe(&stream(&[chunk_of(COMPRESSED, body)]), 1).is_err());
    }
    assert!(unframe(&stream(&[chunk_of(UNCOMPRESSED, &[0; 3])]), 1).is_err());
    let one = chunk(UNCOMPRESSED, &[1], &[1]);
    let skipped = chunk_of(SKIPPABLE, &[9; 5]);
    assert_eq!(unframe(&stream(&[skipped, one.clone()]), 1), Ok(vec![1]));
    // Data in as many frames as it has bytes, and one more byte than there should be.
    assert_eq!(unframe(&stream(&vec![one.clone(); 2]), 2), Ok(vec![1; 2]));
    // Four of them take 46 bytes, but four bytes may take 36 by the consensus specs.
    let four = vec![one.clone(); 4];
    assert!(unframe(&stream(&four), 4).is_err());
    let two = chunk(UNCOMPRESSED, &[1, 1], &[1, 1]);
    assert!(unframe(&stream(&[two]), 1).is_err());

    // Two cases in which Teku's own code decides in another way. Its decoder refuses a stream
    // that says twice what it is. In Snappy's format that is no fault, since streams can be
    // joined, and the consensus specs don't forbid it.
    let twice = [&STREAM_IDENTIFIER[..], &STREAM_IDENTIFIER[..], &one].concat();
    assert_eq!(unframe(&twice, 1), Ok(vec![1]));
    // And it reads 65,536 bytes that take two bytes each. By the consensus specs, no more
    // than `max_compressed_len` may be read.
    let mut raw = vec![0x80, 0x80, 0x04];
    for _ in 0..65_536 {
        raw.extend_from_slice(&[0, 7]);
    }
    let data = vec![7; 65_536];
    assert_eq!(decompress(&raw, data.len()), Ok(data.clone()));
    assert!(unframe(&stream(&[chunk(COMPRESSED, &data, &raw)]), data.len()).is_err());
}

/// Reads a request all at once and byte by byte, which has to come to the same.
fn read_request(s: &Spec, protocol: Protocol, input: &[u8]) -> Result<Request, Malformed> {
    let outcomes = [input.len().max(1), 1].map(|size| {
        let mut reader = RequestReader::new(s, protocol);
        for piece in input.chunks(size) {
            reader.feed(piece)?;
        }
        reader.finish(s)
    });
    let [whole, pieces] = outcomes;
    assert!(whole == pieces, "it matters how the bytes come in");
    whole
}

/// Reads an answer in the same two ways. Gives what came before a fault, too.
fn read_answer(
    s: &Spec,
    root: Root,
    request: &Request,
    input: &[u8],
) -> (Vec<Chunk>, Option<Malformed>) {
    let outcomes = [input.len().max(1), 1].map(|size| {
        let mut reader = AnswerReader::new(s, request);
        let mut chunks = Vec::new();
        for piece in input.chunks(size) {
            if let Err(fault) = reader.feed(s, root, piece, &mut chunks) {
                return (chunks, Some(fault));
            }
        }
        match reader.finish() {
            Ok(last) => {
                chunks.extend(last);
                (chunks, None)
            }
            Err(fault) => (chunks, Some(fault)),
        }
    });
    let [whole, pieces] = outcomes;
    assert!(whole == pieces, "it matters how the bytes come in");
    whole
}

/// Messages as Lodestar has recorded them. Learned from its `messages.ts`, where their bytes
/// are, and from `encoders.ts`, which has the answers that they are parts of.
#[test]
fn messages_of_lodestar() {
    let Some(lodestar) = client("lodestar") else {
        return;
    };
    let source = text(&lodestar.join("packages/reqresp/test/fixtures/messages.ts"));
    // Each is there twice, cut in two ways.
    let message = |name: &str| -> Vec<u8> {
        let part = until(after(&source, &format!("export const {name}:")), "\n};");
        let whole = |mark: &str| {
            hex(&quoted(until(after(part, mark), "]"))
                .concat()
                .replace("0x", ""))
        };
        let (chunks, pieces) = (whole("  chunks: ["), whole("asyncChunks: ["));
        assert!(chunks == pieces, "{name} is there in two ways");
        chunks
    };
    let mut report = Report::new("Lodestar, messages");
    let mut s = Spec::mainnet(Fork::Phase0);
    s.epochs[Fork::Altair.index()] = 90_009 / 32;
    let no_root = [0; 32];

    let ping = message("sszSnappyPing");
    let is_ping = |request: Result<Request, Malformed>| match request {
        Ok(Request::Ping(number)) => same("the number", number, 1),
        _ => Err("isn't read as a ping".to_string()),
    };
    report.note("ping", is_ping(read_request(&s, Protocol::Ping, &ping)));

    let status = StatusV1 {
        fork_digest: [0xda; 4],
        finalized_root: [0xda; 32],
        finalized_epoch: 9,
        head_root: [0xda; 32],
        head_slot: 9,
    };
    let outcome = match read_request(&s, Protocol::StatusV1, &message("sszSnappyStatus")) {
        Ok(Request::StatusV1(ours)) => ensure(ours == status, "another status"),
        _ => Err("isn't read as a status".to_string()),
    };
    report.note("status", outcome);

    let metadata = [&[0][..], &message("sszSnappyAltairMetadata")].concat();
    let request = Request::read(&s, Protocol::MetaDataV2, &[]).unwrap();
    let mut wanted = MetaDataV2::zero(&s);
    wanted.seq_number = 8;
    let (chunks, fault) = read_answer(&s, no_root, &request, &metadata);
    let is_right = fault.is_none() && chunks == [Chunk::Data(s.fork, Answer::MetaDataV2(wanted))];
    report.note("metadata", ensure(is_right, "other metadata"));

    // Blocks on both sides of a fork, which their digests tell apart.
    let block = |fork: Fork, slot: u64| {
        let mut block = SignedBeaconBlock::zero(&s.at(fork));
        block.signature = [0xda; 96];
        block.message.slot = slot;
        block.message.proposer_index = 9;
        block.message.parent_root = [0xda; 32];
        block.message.state_root = [0xda; 32];
        block.message.body.randao_reveal = [0xda; 96];
        block.message.body.eth1_data.deposit_root = [0xda; 32];
        block.message.body.eth1_data.deposit_count = 9;
        block.message.body.eth1_data.block_hash = [0xda; 32];
        block.message.body.graffiti = [0xda; 32];
        block
    };
    let blocks = [
        (Fork::Phase0, 0, block(Fork::Phase0, 9), "Phase0"),
        (Fork::Altair, 2812, block(Fork::Altair, 90_009), "Altair"),
    ];
    let range = [9u64.to_le_bytes(), 2u64.to_le_bytes(), 1u64.to_le_bytes()].concat();
    let request = Request::read(&s, Protocol::BlocksByRange, &range).unwrap();
    let mut both = Vec::new();
    for (fork, epoch, block, name) in &blocks {
        let mut input = vec![0];
        input.extend_from_slice(&fork_digest(&s, *epoch, no_root));
        input.extend(message(&format!("sszSnappySignedBeaconBlock{name}")));
        both.extend_from_slice(&input);
        let (chunks, fault) = read_answer(&s, no_root, &request, &input);
        let is_right =
            fault.is_none() && chunks == [Chunk::Data(*fork, Answer::Block(block.clone()))];
        report.note(
            &format!("a block of {name}"),
            ensure(is_right, "another block"),
        );
    }
    let (chunks, fault) = read_answer(&s, no_root, &request, &both);
    report.note(
        "blocks of two forks",
        ensure(fault.is_none() && chunks.len() == 2, "other blocks"),
    );

    // Pings one after the other can't be an answer to one ping. What follows the first one
    // is refused. Lodestar's reader leaves it to the caller how many there may be.
    let answer = [&[0][..], &ping].concat();
    let request = Request::Ping(1);
    let (chunks, fault) = read_answer(&s, no_root, &request, &answer);
    let is_right = fault.is_none() && chunks == [Chunk::Data(s.fork, Answer::Ping(1))];
    report.note("a ping's answer", ensure(is_right, "another answer"));
    let (chunks, fault) = read_answer(&s, no_root, &request, &answer.repeat(2));
    report.note(
        "two answers to a ping",
        ensure(
            chunks.len() == 1 && fault == Some(Malformed::TooManyChunks),
            "it isn't noticed",
        ),
    );

    // Answers that are errors, and ones that can't be read.
    let error = |code: Code, text: &[u8]| Chunk::Error(code, text.to_vec());
    let told = hex("020aff060000734e61507059010e000049b97aaf544553545f4552524f52");
    for (name, input, wanted, is_whole) in [
        ("nothing", vec![], vec![], true),
        ("only the first byte", vec![0], vec![], false),
        (
            "a bad request",
            vec![1],
            vec![error(Code::InvalidRequest, b"")],
            true,
        ),
        (
            "a fault",
            vec![2],
            vec![error(Code::ServerError, b"")],
            true,
        ),
        (
            "a fault with a text",
            told,
            vec![error(Code::ServerError, b"TEST_ERROR")],
            true,
        ),
        // Not as the specs want it. The code is what counts, and the text isn't used.
        (
            "a fault with a bare text",
            [&[2][..], b"TEST_ERROR00000000"].concat(),
            vec![error(Code::ServerError, b"")],
            true,
        ),
        (
            "a fault after an answer",
            [&answer[..], &[2]].concat(),
            vec![
                Chunk::Data(s.fork, Answer::Ping(1)),
                error(Code::ServerError, b""),
            ],
            true,
        ),
    ] {
        let (chunks, fault) = read_answer(&s, no_root, &request, &input);
        let is_right = chunks == wanted && fault.is_none() == is_whole;
        report.note(name, ensure(is_right, &format!("another end: {fault:?}")));
    }

    // Requests that can't be read.
    let empty_frames = [&[8][..], &STREAM_IDENTIFIER, &[0x80, 0, 0, 0].repeat(32)].concat();
    for (name, protocol, input) in [
        (
            "a length of 13 bytes",
            Protocol::StatusV1,
            hex("80808080808080808080808010"),
        ),
        ("no length", Protocol::StatusV1, vec![0; 12]),
        ("a length as text", Protocol::StatusV1, b"4".to_vec()),
        ("no body", Protocol::StatusV1, vec![]),
        ("frames without data", Protocol::Ping, empty_frames),
        (
            "no frames",
            Protocol::StatusV1,
            [&[84][..], b"wrong snappy data"].concat(),
        ),
    ] {
        let outcome = read_request(&s, protocol, &input);
        report.note(name, ensure(outcome.is_err(), "read, but it's invalid"));
    }
    report.end(20);
}

/// Learned from Teku's `BeaconChainMethodsTest`, which has a status as another client sent it,
/// and from its `LengthPrefixedEncodingTest`.
#[test]
fn requests_like_teku() {
    let s = Spec::mainnet(Fork::Phase0);
    let status = StatusV1 {
        fork_digest: [0; 4],
        finalized_root: [0; 32],
        finalized_epoch: 0,
        head_root: root("30a903798306695d21d1faa76363a0070677130835e503760b0e84479b7819e6"),
        head_slot: 0,
    };
    // The same in two ways, since Snappy leaves some choice.
    let first = "54ff060000734e61507059003300007e8c1ea2540000aa01009c30a903798306695d21d1faa76363\
                 a0070677130835e503760b0e84479b7819e60000000000000000";
    let second = "54ff060000734e61507059002d00007e8c1ea2540000aa01007c30a903798306695d21d1faa7636\
                  3a0070677130835e503760b0e84479b7819e6114b";
    for input in [first, second] {
        let read = read_request(&s, Protocol::StatusV1, &hex(input));
        assert!(read == Ok(Request::StatusV1(status)), "{input}");
        let answer = [&[0][..], &hex(input)].concat();
        let (chunks, fault) = read_answer(&s, [0; 32], &Request::StatusV1(status), &answer);
        assert!(fault.is_none() && chunks == [Chunk::Data(s.fork, Answer::StatusV1(status))]);
    }
    let ours = write_request(&s, &Request::StatusV1(status));
    assert!(read_request(&s, Protocol::StatusV1, &ours) == Ok(Request::StatusV1(status)));
    let end = ours.len() - 5;
    assert!(read_request(&s, Protocol::StatusV1, &ours[..end]).is_err());
    // What comes after the message isn't part of it.
    assert!(read_request(&s, Protocol::StatusV1, &[&ours[..], &[1, 2, 3, 4]].concat()).is_err());
    for input in [
        "aaaaaaaaaaaaaaaaaaaa80",
        "52",
        "55",
        "54",
        "",
        "80",
        "80808001",
        "8180800501",
    ] {
        assert!(
            read_request(&s, Protocol::StatusV1, &hex(input)).is_err(),
            "{input}"
        );
    }
    // A request for a block is a length and its root.
    let request = Request::read(&s, Protocol::BlocksByRoot, &[0; 32]).unwrap();
    let written = write_request(&s, &request);
    assert_eq!(written[0], 0x20);
    assert_eq!(unframe(&written[1..], 32), Ok(vec![0; 32]));
    assert!(read_request(&s, Protocol::BlocksByRoot, &written) == Ok(request));
    let names = [
        "beacon_blocks_by_range/2",
        "beacon_blocks_by_root/2",
        "blob_sidecars_by_root/1",
        "blob_sidecars_by_range/1",
        "status/1",
        "status/2",
        "execution_payload_envelopes_by_root/1",
        "execution_payload_envelopes_by_range/1",
        "light_client_bootstrap/1",
        "light_client_updates_by_range/1",
        "light_client_finality_update/1",
        "light_client_optimistic_update/1",
    ];
    for name in names {
        let id = format!("/eth2/beacon_chain/req/{name}/ssz_snappy");
        let known = reqresp::PROTOCOLS
            .iter()
            .any(|protocol| protocol.id() == id);
        assert!(known, "{id}");
    }
}

/// What ethlambda's fuzzer of requests and answers starts from. Learned from its
/// `p2p_reqresp_decode`: a byte for the type, then the bytes.
#[test]
fn answers_of_ethlambda() {
    let Some(ethlambda) = client("ethlambda") else {
        return;
    };
    let folder = ethlambda.join("fuzz/corpus/p2p_reqresp_decode");
    let input = |name: &str, kind: u8| {
        let input = bytes(&folder.join(name));
        assert_eq!(input[0] % 16, kind, "{name}");
        input[1..].to_vec()
    };
    let s = every_fork(Spec::minimal(Fork::Gloas));
    let mut report = Report::new("ethlambda, requests and answers");
    let same_bytes = |ours: &Request, x: &[u8]| {
        let mut out = Vec::new();
        ours.write(&s, &mut out);
        ensure(out == x, "it is written in another way")
    };
    for (name, kind, protocol) in [
        ("status-v2", 1, Protocol::StatusV2),
        ("blocks-by-range-request", 5, Protocol::BlocksByRange),
    ] {
        let x = input(name, kind);
        let request = Request::read(&s, protocol, &x);
        let request = request.map_err(|fault| fault.name().to_string());
        report.note(name, request.and_then(|request| same_bytes(&request, &x)));
    }
    let metadata = read::<reqresp::MetaDataV3>(&s, &input("metadata-v3", 4));
    let outcome = metadata.and_then(|metadata| {
        same("the number", metadata.seq_number, 9)?;
        same("the groups", metadata.custody_group_count, 4)
    });
    report.note("metadata-v3", outcome);

    let slots = |chunks: &[Chunk]| -> Vec<(Fork, Option<u64>)> {
        let slot = |chunk: &Chunk| match chunk {
            Chunk::Data(fork, answer) => (*fork, answer.slot()),
            Chunk::Error(..) => (Fork::Phase0, None),
        };
        chunks.iter().map(slot).collect()
    };
    let range = [0u64.to_le_bytes(), 128u64.to_le_bytes(), 1u64.to_le_bytes()].concat();
    let blocks = Request::read(&s, Protocol::BlocksByRange, &range).unwrap();
    let mut range = [0u64.to_le_bytes(), 128u64.to_le_bytes()].concat();
    range.extend_from_slice(&20u32.to_le_bytes());
    range.extend_from_slice(&0u64.to_le_bytes());
    let columns = Request::read(&s, Protocol::ColumnsByRange, &range).unwrap();
    for (name, kind, request, wanted) in [
        (
            "blocks-response-two-forks",
            13,
            &blocks,
            [(Fork::Phase0, Some(3)), (Fork::Electra, Some(42))],
        ),
        (
            "sidecars-response-two-forks",
            14,
            &columns,
            [(Fork::Fulu, Some(49)), (Fork::Gloas, Some(57))],
        ),
    ] {
        let x = input(name, kind);
        let (chunks, fault) = read_answer(&s, [0; 32], request, &x);
        let outcome = same(
            "what is read",
            (slots(&chunks), fault),
            (wanted.to_vec(), None),
        );
        report.note(name, outcome);
        // Written again and read again, they are the same.
        let mut again = Vec::new();
        for chunk in &chunks {
            if let Chunk::Data(_, answer) = chunk {
                again.extend(write_answer(&s, [0; 32], answer));
            }
        }
        let (back, _) = read_answer(&s, [0; 32], request, &again);
        report.note(
            &format!("{name}, again"),
            ensure(back == chunks, "other answers"),
        );
    }
    let x = input("blocks-response-max-varint", 13);
    let (chunks, fault) = read_answer(&s, [0; 32], &blocks, &x);
    let outcome = ensure(
        chunks.is_empty() && fault.is_some(),
        "read, but it's invalid",
    );
    report.note("blocks-response-max-varint", outcome);
    same("files", files(&folder).len(), 6).unwrap();
    report.end(8);
}

/// What ethlambda's fuzzer of gossip starts from: a byte for the topic, one for the fork and
/// for whether the rest is in Snappy, and the message.
#[test]
fn gossip_of_ethlambda() {
    let Some(ethlambda) = client("ethlambda") else {
        return;
    };
    let folder = ethlambda.join("fuzz/corpus/p2p_gossip_decode");
    let message = |name: &str| {
        let input = bytes(&folder.join(name));
        let rest = &input[2..];
        if input[1] & 0x80 == 0 {
            return Ok(rest.to_vec());
        }
        decompress(rest, 10_485_760).map_err(|error| format!("{error:?}"))
    };
    let mut report = Report::new("ethlambda, gossip");
    let minimal = |fork: Fork| every_fork(Spec::minimal(fork));
    let exit = message("voluntary-exit-snappy")
        .and_then(|x| read::<SignedVoluntaryExit>(&minimal(Fork::Phase0), &x));
    report.note("voluntary-exit-snappy", exit.map(|_| ()));
    for (name, fork) in [
        ("phase0-block-topic", Fork::Phase0),
        ("electra-block-snappy", Fork::Electra),
    ] {
        let s = minimal(fork);
        let outcome = message(name).and_then(|x| {
            let block = read::<SignedBeaconBlock>(&s, &x)?;
            // Its slot says which fork's rules it has to follow.
            same(
                "the fork",
                s.fork_at(block.message.slot / s.slots_per_epoch),
                fork,
            )?;
            ensure(encode(&s, &block) == x, "it is written in another way")
        });
        report.note(name, outcome);
    }
    // Five bytes that say that they are four gigabytes.
    let bomb = message("snappy-length-bomb");
    report.note(
        "snappy-length-bomb",
        ensure(bomb.is_err(), "read, but it's invalid"),
    );
    let topic = Topic::read(b"/eth2/01020304/not_a_topic/ssz_snappy");
    report.note(
        "unknown-topic",
        ensure(topic.is_none(), "an unknown topic is known"),
    );
    same("files", files(&folder).len(), 5).unwrap();
    report.end(5);
}

/// Learned from the tests in Lighthouse's `codec.rs`, which take valid messages apart.
#[test]
fn answers_like_lighthouse() {
    let s = every_fork(Spec::mainnet(Fork::Phase0));
    let none = [0; 32];
    // A status as another client sent it.
    let input = "0054ff060000734e615070590032000006e71e7b54989925efd6c9cbcb8ceb9b5f71216f5137282b\
                 f6a1e3b50f64e42d6c7fb347abe07eb0db8200000005029e2800";
    let mut status = StatusV1::zero(&s);
    let request = Request::StatusV1(status);
    let (chunks, fault) = read_answer(&s, none, &request, &hex(input));
    let is_status = matches!(chunks[..], [Chunk::Data(_, Answer::StatusV1(_))]);
    assert!(is_status && fault.is_none(), "{fault:?}");

    // Padding before a message, up to one step more than may be read for its length: 130 bytes
    // for the 84 of a status. The stream says what it is a second time after the padding.
    status.finalized_epoch = 1;
    status.head_slot = 1;
    let data = encode(&s, &status);
    let body = snappy::frame(&data);
    assert_eq!(snappy::max_compressed_len(84), 130);
    let padded = |count: usize| {
        let padding = [0xfe, 0, 0, 0].repeat(count);
        [&[0, 84][..], &STREAM_IDENTIFIER, &padding, &body].concat()
    };
    let most = (130 - 10 - body.len()) / 4;
    let (chunks, fault) = read_answer(&s, none, &request, &padded(most));
    assert!(fault.is_none() && chunks == [Chunk::Data(s.fork, Answer::StatusV1(status))]);
    let (chunks, fault) = read_answer(&s, none, &request, &padded(most + 1));
    assert!(chunks.is_empty() && fault.is_some());

    // Lengths that no status and no block has.
    let mut lengths = vec![hex("8180800501"), hex("8080808080808080808001")];
    lengths.push(hex("8080808080808080808004"));
    for length in lengths {
        let input = [&[0][..], &length, &body].concat();
        let (chunks, fault) = read_answer(&s, none, &request, &input);
        assert!(chunks.is_empty() && fault.is_some(), "{length:?}");
    }

    let range = [0u64.to_le_bytes(), 9u64.to_le_bytes(), 1u64.to_le_bytes()].concat();
    let blocks = Request::read(&s, Protocol::BlocksByRange, &range).unwrap();
    let block = |fork: Fork| {
        let mut block = SignedBeaconBlock::zero(&s.at(fork));
        block.message.slot = s.start_of(fork) * s.slots_per_epoch;
        write_answer(&s, none, &Answer::Block(block))
    };
    let (first, second) = (block(Fork::Phase0), block(Fork::Altair));
    let phase0 = fork_digest(&s, 0, none);
    let altair = fork_digest(&s, s.start_of(Fork::Altair), none);
    let with = |digest: [u8; 4], answer: &[u8]| [&[0][..], &digest, &answer[5..]].concat();
    assert_eq!(with(phase0, &first), first);
    assert_eq!(with(altair, &second), second);
    let junk = [&[0][..], &altair, &hex("80808005"), &[0xbb; 16]].concat();
    for (name, input, is_whole) in [
        ("a block of Phase 0", first.clone(), true),
        ("a block of Altair", second.clone(), true),
        ("without a digest", [&[0][..], &first[5..]].concat(), false),
        (
            "a block of Phase 0 as one of Altair",
            with(altair, &first),
            false,
        ),
        (
            "a block of Altair as one of Phase 0",
            with(phase0, &second),
            false,
        ),
        ("the digest of no fork", with([42; 4], &first), false),
        ("only a part of the digest", first[..4].to_vec(), false),
        ("no frames, but ten megabytes", junk, false),
    ] {
        let (chunks, fault) = read_answer(&s, none, &blocks, &input);
        assert_eq!(
            (chunks.len(), fault.is_none()),
            (is_whole as usize, is_whole),
            "{name}"
        );
    }

    // Metadata has no digest before it.
    let request = Request::read(&s, Protocol::MetaDataV2, &[]).unwrap();
    let metadata = write_answer(&s, none, &Answer::MetaDataV2(MetaDataV2::zero(&s)));
    let (chunks, fault) = read_answer(&s, none, &request, &metadata);
    assert!(chunks.len() == 1 && fault.is_none());
    let input = [&[0][..], &altair, &metadata[1..]].concat();
    let (chunks, fault) = read_answer(&s, none, &request, &input);
    assert!(chunks.is_empty() && fault.is_some());
}
