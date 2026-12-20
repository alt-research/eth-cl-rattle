// The crate's small tests. They are apart from the code, because all of that is proved
// never to panic, and a test that fails has to.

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
