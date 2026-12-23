// The crate's small tests. They are apart from the code, because all of that is proved
// never to panic, and a test that fails has to.

use crate::keccak::{keccak256, shake256};
use crate::sha256::{Hasher, PADDING, schedule, sha256, sha256_pair};

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn standard_messages() {
    let empty = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    let abc = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    let two_blocks = "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1";
    let million = "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0";
    assert_eq!(hex(&sha256(b"")), empty);
    assert_eq!(hex(&sha256(b"abc")), abc);
    let text = b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    assert_eq!(hex(&sha256(text)), two_blocks);
    assert_eq!(hex(&sha256(&vec![b'a'; 1_000_000])), million);
}

#[test]
fn the_padding_is_a_schedule() {
    let mut block = [0; 16];
    block[0] = 0x80000000;
    block[15] = 512;
    assert_eq!(schedule(&block), PADDING);
}

#[test]
fn pairs_and_pieces_agree_with_the_whole() {
    let data: Vec<u8> = (0..200u32).map(|i| (i * 7 + 3) as u8).collect();
    let left: [u8; 32] = data[..32].try_into().unwrap();
    let right: [u8; 32] = data[32..64].try_into().unwrap();
    assert_eq!(sha256_pair(&left, &right), sha256(&data[..64]));
    for cut in 0..data.len() {
        let mut hasher = Hasher::new();
        hasher.update(&data[..cut]);
        hasher.update(&data[cut..]);
        assert_eq!(hasher.finish(), sha256(&data));
    }
}

#[test]
fn levels_are_hashed_like_single_pairs() {
    let mut nodes = Vec::new();
    for i in 0..75u32 {
        nodes.push(crate::sha256(&i.to_le_bytes()));
    }
    let spare = crate::sha256(b"spare");
    for count in [0, 1, 2, 15, 16, 17, 32, 33, 75] {
        let mut above = Vec::new();
        crate::sha256_level(&nodes[..count], &spare, &mut above);
        assert_eq!(above.len(), count.div_ceil(2));
        for (i, parent) in above.iter().enumerate() {
            let right = nodes[..count].get(2 * i + 1).unwrap_or(&spare);
            assert_eq!(*parent, crate::sha256_pair(&nodes[2 * i], right));
        }
    }
}

#[test]
fn blocks_are_hashed_like_short_messages() {
    let mut blocks = [[0u8; 64]; 8];
    let mut messages = Vec::new();
    for (lane, block) in blocks.iter_mut().enumerate() {
        let length = 6 * lane + 13;
        let message: Vec<u8> = (0..length).map(|i| (31 * i + 7 * lane) as u8).collect();
        block[..length].copy_from_slice(&message);
        block[length] = 0x80;
        block[56..].copy_from_slice(&(8 * length as u64).to_be_bytes());
        messages.push(message);
    }
    let hashes = crate::sha256_blocks(&blocks);
    for (hash, message) in hashes.iter().zip(&messages) {
        assert_eq!(*hash, crate::sha256(message));
    }
}

/// The test cases 1, 2 and 6 of RFC 4231: a short key, a short key with a
/// longer message, and a key longer than a block.
#[test]
fn hmac() {
    use crate::hmac_sha256;
    let cases: [(&[u8], &[u8], &str); 3] = [
        (
            &[0x0b; 20],
            b"Hi There",
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
        ),
        (
            b"Jefe",
            b"what do ya want for nothing?",
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
        ),
        (
            &[0xaa; 131],
            b"Test Using Larger Than Block-Size Key - Hash Key First",
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54",
        ),
    ];
    for (key, message, expected) in cases {
        let mac = hmac_sha256(key, message);
        let mut text = String::new();
        for byte in mac {
            text.push_str(&format!("{byte:02x}"));
        }
        assert_eq!(text, expected);
    }
}

#[test]
fn shake_and_keccak() {
    // Made by Python's hashlib, for lengths around that of a block.
    let expected = [
        (
            0,
            "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762fd75dc4ddd8c0f200",
        ),
        (
            3,
            "43a0b197b976835b9874524272a43a8ecbf2891579772b66e9c32f767014a6d00b03c51dfb29e779",
        ),
        (
            135,
            "0213fc98352f009fafdf8ee1ea36391485a85aa6f6c07a5cd81266d21eb17f9af3e3a6aa4a5e0379",
        ),
        (
            136,
            "c00f43811e5b4a38e14e3c06d8a5ce34115a19cd604ce5bac6c3823b76046d5c6b149f173bef3089",
        ),
        (
            137,
            "3c983983487bcbe74feba53b35bb1e05812379cb4116d9761f78d2ce3177866edc88e750bfaf43bd",
        ),
        (
            300,
            "685d9873233fd4c7ce4bb15d7b947c9841f0e5cc18847a4ef07769ccb13022be75ab878b1c49a037",
        ),
    ];
    for (length, hash) in expected {
        let data: Vec<u8> = (0..length).map(|i: u32| (i * 7 + 3) as u8).collect();
        assert_eq!(hex(&shake256::<40>(&data)), hash, "{length}");
    }
    let empty = "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470";
    assert_eq!(hex(&keccak256(b"")), empty);
}
