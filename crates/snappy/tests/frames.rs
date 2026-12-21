// Tests of the checksum and of the framing format, against known values, against the
// cases of other implementations, and with streams that are cut or broken.

use snappy::{
    FrameError, STREAM_IDENTIFIER, SnappyError, Unframer, compress, crc32c, decompress, frame,
    masked_crc32c, max_compressed_len, unframe,
};
use std::path::PathBuf;

fn hex(text: &str) -> Vec<u8> {
    let digits: Vec<u8> = text
        .chars()
        .filter_map(|c| c.to_digit(16).map(|d| d as u8))
        .collect();
    digits
        .chunks(2)
        .map(|pair| pair[0] << 4 | pair[1])
        .collect()
}

/// Numbers that look random, from Knuth's generator.
struct Noise(u64);

impl Noise {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1);
        self.0 >> 33
    }

    fn bytes(&mut self, count: usize) -> Vec<u8> {
        (0..count).map(|_| self.next() as u8).collect()
    }
}

/// A chunk with some body.
fn chunk(kind: u8, body: &[u8]) -> Vec<u8> {
    let size = body.len();
    let mut out = vec![kind, size as u8, (size >> 8) as u8, (size >> 16) as u8];
    out.extend_from_slice(body);
    out
}

/// A chunk with data, and with the right checksum of `data`.
fn data_chunk(kind: u8, body: &[u8], data: &[u8]) -> Vec<u8> {
    let mut inner = masked_crc32c(data).to_le_bytes().to_vec();
    inner.extend_from_slice(body);
    chunk(kind, &inner)
}

fn stream(chunks: &[Vec<u8>]) -> Vec<u8> {
    let mut out = STREAM_IDENTIFIER.to_vec();
    for chunk in chunks {
        out.extend_from_slice(chunk);
    }
    out
}

/// Reads a stream with at most `step` bytes at a time.
fn unframe_in_steps(input: &[u8], length: usize, step: usize) -> Result<Vec<u8>, FrameError> {
    let mut unframer = Unframer::new(length);
    let mut rest = input;
    while !rest.is_empty() && !unframer.is_done() {
        let (bytes, after) = rest.split_at(unframer.missing().min(step).min(rest.len()));
        unframer.take(bytes)?;
        rest = after;
    }
    if !rest.is_empty() {
        return Err(FrameError::TooMuchData);
    }
    unframer.finish()
}

/// The checksum bit by bit, straight from its definition.
fn slow_crc32c(bytes: &[u8]) -> u32 {
    let mut sum = u32::MAX;
    for byte in bytes {
        sum ^= u32::from(*byte);
        for _ in 0..8 {
            sum = sum >> 1 ^ if sum & 1 == 1 { 0x82f6_3b78 } else { 0 };
        }
    }
    !sum
}

/// The values of RFC 3720, B.4, and the usual one for the nine digits.
#[test]
fn known_checksums() {
    let up: Vec<u8> = (0..32).collect();
    let down: Vec<u8> = (0..32).rev().collect();
    let read_command = hex(
        "01c00000 00000000 00000000 00000000 14000000 00000400 00000014 00000018 28000000
         00000000 02000000 00000000",
    );
    assert_eq!(crc32c(&[0; 32]), 0x8a91_36aa);
    assert_eq!(crc32c(&[0xff; 32]), 0x62a8_ab43);
    assert_eq!(crc32c(&up), 0x46dd_794e);
    assert_eq!(crc32c(&down), 0x113f_db5c);
    assert_eq!(crc32c(&read_command), 0xd996_3a56);
    assert_eq!(crc32c(b"123456789"), 0xe306_9283);
    assert_eq!(crc32c(b""), 0);
}

#[test]
fn checksums_by_definition() {
    let mut noise = Noise(1);
    for length in 0..600 {
        let bytes = noise.bytes(length);
        assert_eq!(crc32c(&bytes), slow_crc32c(&bytes), "{length} bytes");
    }
}

#[test]
fn there_and_back() {
    let mut noise = Noise(2);
    for length in [
        0, 1, 7, 8, 59, 60, 255, 65_535, 65_536, 65_537, 131_072, 200_000,
    ] {
        let text: Vec<u8> = (0..length).map(|i| (i / 9 % 13) as u8).collect();
        for data in [vec![0; length], noise.bytes(length), text] {
            let framed = frame(&data);
            assert!(framed.len() <= max_compressed_len(length), "{length}");
            assert!(unframe(&framed, length).as_ref() == Ok(&data), "{length}");
            for step in [1, 3, 1000] {
                let result = unframe_in_steps(&framed, length, step);
                if length > 0 {
                    assert!(result.as_ref() == Ok(&data), "{length} by {step}");
                }
            }
            if length > 0 {
                assert_eq!(unframe(&framed, length - 1), Err(FrameError::TooMuchData));
            }
            assert_eq!(unframe(&framed, length + 1), Err(FrameError::Truncated));
        }
    }
}

/// Streams with both kinds of chunks, with skipped ones and with two identifiers, cut at
/// every byte. No part is taken for the whole, and none is called broken either.
#[test]
fn cut_at_every_byte() {
    let mut noise = Noise(3);
    let (text, random) = (vec![5; 300], noise.bytes(200));
    let whole = stream(&[
        data_chunk(0, &compress(&text), &text),
        chunk(0xfe, &[0; 9]),
        STREAM_IDENTIFIER.to_vec(),
        chunk(0x80, &[]),
        data_chunk(1, &random, &random),
    ]);
    let data = [text, random].concat();
    assert_eq!(unframe(&whole, 500).as_ref(), Ok(&data));
    for end in 0..whole.len() {
        assert_eq!(unframe(&whole[..end], 500), Err(FrameError::Truncated));
        assert_eq!(
            unframe_in_steps(&whole[..end], 500, 2),
            Err(FrameError::Truncated)
        );
    }
    // And in two pieces.
    for middle in 0..=whole.len() {
        let mut unframer = Unframer::new(500);
        for mut piece in [&whole[..middle], &whole[middle..]] {
            while !piece.is_empty() {
                let (now, after) = piece.split_at(unframer.missing().min(piece.len()));
                unframer.take(now).unwrap();
                piece = after;
            }
        }
        assert_eq!(unframer.finish().as_ref(), Ok(&data));
    }
}

/// A change of a single bit never gives other data. At most a copy comes from another
/// place with the same bytes.
#[test]
fn every_flipped_bit() {
    let mut noise = Noise(4);
    let (text, random) = (vec![5; 300], noise.bytes(100));
    let whole = stream(&[
        data_chunk(0, &compress(&text), &text),
        data_chunk(1, &random, &random),
    ]);
    let data = [text, random].concat();
    let mut refused = 0;
    for i in 0..whole.len() * 8 {
        let mut broken = whole.clone();
        broken[i / 8] ^= 1 << (i % 8);
        match unframe(&broken, 400) {
            Ok(same) => assert_eq!(same, data, "bit {i}"),
            Err(_) => refused += 1,
        }
    }
    assert!(refused > whole.len() * 7);
}

#[test]
fn broken_streams() {
    let good = data_chunk(1, b"data", b"data");
    let cases: Vec<(Vec<u8>, FrameError)> = vec![
        (good.clone(), FrameError::BadIdentifier),
        (chunk(0xfe, &[0; 3]), FrameError::BadIdentifier),
        (chunk(0xff, b"sNaPpy"), FrameError::BadIdentifier),
        (chunk(0xff, b"sNaPpYY"), FrameError::BadIdentifier),
        (stream(&[chunk(0xff, b"")]), FrameError::BadIdentifier),
        (stream(&[chunk(0x02, b"")]), FrameError::UnknownChunk),
        (stream(&[chunk(0x7f, b"")]), FrameError::UnknownChunk),
        (stream(&[chunk(1, &[0; 3])]), FrameError::BadSize),
        (stream(&[chunk(0, &[0; 3])]), FrameError::BadSize),
        (stream(&[chunk(1, &[0; 8])]), FrameError::BadChecksum),
        (
            stream(&[data_chunk(1, b"datas", b"datas")]),
            FrameError::TooMuchData,
        ),
        (
            stream(&[data_chunk(0, &compress(b"datas"), b"datas")]),
            FrameError::TooMuchData,
        ),
        (
            stream(&[data_chunk(0, b"", b"")]),
            FrameError::BadData(SnappyError::Truncated),
        ),
        (
            stream(&[good.clone(), good.clone()]),
            FrameError::TooMuchData,
        ),
        (stream(&[chunk(0xfe, &[0; 33])]), FrameError::TooLong),
    ];
    for (i, (input, error)) in cases.iter().enumerate() {
        assert_eq!(unframe(input, 4), Err(*error), "case {i}");
    }
    // The kinds that may be skipped, and those that may not.
    for kind in 0..=255u8 {
        let result = unframe(&stream(&[chunk(kind, b"abc"), good.clone()]), 4);
        assert_eq!(result.is_ok(), (0x80..0xff).contains(&kind), "{kind}");
    }
}

/// A chunk that is too long is refused by its header, before anybody waits for it. The
/// first is Lodestar's.
#[test]
fn too_long_by_the_header() {
    for (kind, size, length, error) in [
        (1, 100_000, 1 << 20, FrameError::BadSize),
        (1, 65_541, 1 << 20, FrameError::BadSize),
        (0, 76_495 + 4, 1 << 20, FrameError::BadSize),
        (0, 200, 100, FrameError::TooLong),
        (0xfe, 0xff_ffff, 1 << 20, FrameError::TooLong),
    ] {
        let mut unframer = Unframer::new(length);
        unframer.take(&STREAM_IDENTIFIER[..4]).unwrap();
        unframer.take(&STREAM_IDENTIFIER[4..]).unwrap();
        let header = [kind, size as u8, (size >> 8) as u8, (size >> 16) as u8];
        assert_eq!(unframer.take(&header), Err(error), "{kind} {size}");
    }
}

/// Lighthouse's case: empty chunks to skip, more of them than there is room for.
#[test]
fn endless_padding() {
    let mut input = STREAM_IDENTIFIER.to_vec();
    for _ in 0..30 {
        input.extend_from_slice(&chunk(0xfe, &[]));
    }
    assert_eq!(unframe(&input, 60), Err(FrameError::TooLong));
}

/// Lodestar's cases of raw blocks in a chunk whose checksum is right, and what they hold.
#[test]
fn lodestar_blocks() {
    let good = [
        ("010041", "41"),
        ("0500410101", "4141414141"),
        ("0500410e0100", "4141414141"),
        ("0500410f01000000", "4141414141"),
        ("0200410042", "4142"),
        ("81000041", "41"),
        ("8180000041", "41"),
        ("818080000041", "41"),
        ("81808080000041", "41"),
        ("081841414141414141f00041", "4141414141414141"),
        ("0814414141414141f0014141", "4141414141414141"),
        ("081841414141414141f4000041", "4141414141414141"),
    ];
    for (raw, data) in good {
        let (raw, data) = (hex(raw), hex(data));
        let input = stream(&[data_chunk(0, &raw, &data)]);
        assert_eq!(unframe(&input, data.len()), Ok(data));
    }
    let empty = stream(&[data_chunk(0, &hex("00"), b""), data_chunk(1, b"a", b"a")]);
    assert_eq!(unframe(&empty, 1), Ok(b"a".to_vec()));
    let bad = [
        ("08", "0000000000000000"),
        ("080041", "4100000000000000"),
        ("01044142", "41"),
        ("01004101", "41"),
        ("0100410101", "41"),
        ("010041020100", "41"),
        ("0100410301000000", "41"),
        ("02004103ffffffff", "4100"),
        ("01fc00000080", "00"),
        ("00fcffffffff", ""),
        ("00fcfaffffff", ""),
        ("818004", ""),
        ("ffffffff0f", ""),
        ("", ""),
        ("80", ""),
        ("80808080", ""),
        ("8080808080", ""),
        ("808080808000", ""),
        ("818080808080808080000041", "41"),
        ("ffffffff10", ""),
        ("ffffffff7f", ""),
    ];
    for (raw, data) in bad {
        let input = stream(&[data_chunk(0, &hex(raw), &hex(data))]);
        let result = unframe(&input, 1 << 20);
        assert!(result.is_err(), "{raw}");
        assert_ne!(result, Err(FrameError::Truncated), "{raw}");
        assert_ne!(result, Err(FrameError::BadChecksum), "{raw}");
    }
}

/// Lodestar's messages, which another encoder made.
#[test]
fn lodestar_messages() {
    let mut status = vec![0xda; 84];
    status[36..44].copy_from_slice(&9u64.to_le_bytes());
    status[76..].copy_from_slice(&9u64.to_le_bytes());
    let mut numbers = vec![9];
    numbers.resize(16, 0);
    for (framed, data) in [
        (
            "ff060000734e61507059011400000b5ee91209000000000000000000000000000000",
            numbers,
        ),
        (
            "ff060000734e61507059010c00000175de410100000000000000",
            vec![1, 0, 0, 0, 0, 0, 0, 0],
        ),
        (
            "ff060000734e61507059001b0000097802c15400da8a010004090009017e2b001c0900000000000000",
            status,
        ),
        (
            "ff060000734e61507059010e000049b97aaf544553545f4552524f52",
            b"TEST_ERROR".to_vec(),
        ),
    ] {
        assert_eq!(unframe(&hex(framed), data.len()), Ok(data));
    }
}

/// Google's test data, from the folder `testdata` of google/snappy that `SNAPPY` names.
#[test]
fn google_test_data() {
    let Some(folder) = std::env::var_os("SNAPPY").map(PathBuf::from) else {
        eprintln!("SNAPPY isn't set, so Google's test data is left out");
        return;
    };
    let mut names: Vec<_> = std::fs::read_dir(&folder)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    names.sort();
    let (mut good, mut bad, mut bytes) = (0, 0, 0);
    for path in names {
        let data = std::fs::read(&path).unwrap();
        if path.extension().is_some_and(|end| end == "snappy") {
            assert!(decompress(&data, 1 << 24).is_err(), "{path:?}");
            let framed = stream(&[data_chunk(0, &data, b"")]);
            assert!(unframe(&framed, 1 << 24).is_err(), "{path:?}");
            bad += 1;
            continue;
        }
        let packed = compress(&data);
        assert!(decompress(&packed, data.len()).as_ref() == Ok(&data));
        let framed = frame(&data);
        assert!(framed.len() <= max_compressed_len(data.len()));
        assert!(unframe(&framed, data.len()).as_ref() == Ok(&data));
        assert!(unframe_in_steps(&framed, data.len(), 1000).as_ref() == Ok(&data));
        good += 1;
        bytes += data.len();
        println!("{path:?}: {} to {} bytes", data.len(), framed.len());
    }
    println!("{good} files with {bytes} bytes, and {bad} broken ones");
    assert!(good > 0 && bad > 0);
}
