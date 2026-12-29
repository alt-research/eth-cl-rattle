// Known hashes: of the empty string and "abc", of the empty trie, and the
// withdrawals and transactions of nobody.

use hashes::keccak256;
use payload_hash::ordered_root;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[test]
fn keccak_of_known_messages() {
    assert_eq!(
        hex(&keccak256(b"")),
        "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
    );
    assert_eq!(
        hex(&keccak256(b"abc")),
        "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"
    );
}

#[test]
fn root_of_nothing() {
    assert_eq!(
        hex(&ordered_root(&[])),
        "56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421"
    );
}

// Protocol 13 interoperability vector from the two ELs. One explicit message
// and one zero message, resolved against the 40-byte signing digest.
// Expected hashes independently computed with hashlib and Keccak-256.
#[test]
fn protocol_13_elided_frame_commitment() {
    let encoded = concat!(
        "06f90120820539c080941111111111111111111111111111111111111111f8f9f875034094000000",
        "00000000000000000000000000000081a3c48275308080b85628280714f6b7273be10c1a80722d05",
        "0bcaf4209269d2c72146b997826536aa3bf26e35e4cf7628a6a2dc09090909090909090909090909",
        "09090909090909090909090909090909090909090909090909090900001a74f87503409400000000",
        "000000000000000000000000000081a3c48275308080b856282898d9f3b2a481cc51a30b7f192fb2",
        "6b01be89440adbc30ef07e821d26828034e35e1f4ec24f4b2e0e0000000000000000000000000000",
        "000000000000000000000000000000000000000000000000000000001a74ca010380c48275308080",
        "80c9872386f26fc1000001c0",
    );

    use types::{ExecutionPayload, Fork, Spec, Ssz, Transaction};

    let raw = (0..encoded.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&encoded[i..i + 2], 16).unwrap())
        .collect();
    let mut spec = Spec::minimal(Fork::Heze);
    spec.eip8288 = true;
    let mut payload = ExecutionPayload::zero(&spec);
    let tx = Transaction::new(raw);
    payload.transactions.push(tx.clone());
    payload.transactions.push(tx);
    let deps = payload_hash::block_deps_hash(&payload).unwrap();
    assert_eq!(
        hex(&deps),
        "42149c8c5c7fe79731820059ac20bbe2fba87d4fcd9ed4d26bfc7c5251308dd4"
    );
}
