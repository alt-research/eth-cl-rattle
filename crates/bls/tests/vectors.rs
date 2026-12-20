// The official vectors: ethereum/bls12-381-tests, and the `bls` folder of
// ethereum/cryptography-specs.
//
//     VECTORS=folder cargo test --release -p bls --test vectors -- --nocapture

mod vectors_common;

use bls::{
    Affine, Fp, Fp2, G2Affine, PublicKey, SecretKey, Signature, SignatureSet, aggregate,
    aggregate_verify, eth_aggregate_pubkeys, eth_fast_aggregate_verify, fast_aggregate_verify,
    hash_to_g2_affine, verify, verify_batch,
};
use vectors_common::{Value, each, each_altered};

const BLS: &str = "bls";
const ETH: &str = "crypto/tests/bls";

/// All keys of a list, if they are valid.
fn keys(list: &Value) -> Option<Vec<PublicKey>> {
    let keys = list.list().iter();
    keys.map(|key| PublicKey::from_bytes(&key.array()?))
        .collect()
}

#[test]
fn deserialization_g1() {
    each(&format!("{BLS}/deserialization_G1"), |input, output| {
        // These have infinity as a valid point, so they aren't about keys.
        let bytes: Option<[u8; 48]> = input.get("pubkey").array();
        let point = bytes.and_then(|bytes| Affine::<Fp>::from_bytes(&bytes));
        if let (Some(bytes), Some(point)) = (bytes, point) {
            assert_eq!(point.to_bytes(), bytes);
            let key = PublicKey::from_bytes(&bytes);
            assert_eq!(key.is_none(), point.is_infinity());
        }
        point.is_some() == output.truth()
    });
}

#[test]
fn deserialization_g2() {
    each(&format!("{BLS}/deserialization_G2"), |input, output| {
        let bytes: Option<[u8; 96]> = input.get("signature").array();
        let point = bytes.and_then(|bytes| Signature::from_bytes(&bytes));
        if let (Some(bytes), Some(point)) = (bytes, point) {
            assert_eq!(point.to_bytes(), bytes);
        }
        point.is_some() == output.truth()
    });
}

#[test]
fn hash_to_g2() {
    // The same tag as in RFC 9380, section J.10.1.
    let tag = b"QUUX-V01-CS02-with-BLS12381G2_XMD:SHA-256_SSWU_RO_";
    let coordinate = |value: &Value| {
        let halves: Vec<Fp> = value
            .text()
            .split(',')
            .map(|half| {
                let half = Value::Text(half.to_string());
                Fp::from_bytes(&half.array().unwrap()).unwrap()
            })
            .collect();
        Fp2 {
            c0: halves[0],
            c1: halves[1],
        }
    };
    each(&format!("{BLS}/hash_to_G2"), |input, output| {
        // The message is text, unlike all others.
        let message = match input.get("msg") {
            Value::Null => "",
            message => message.text(),
        };
        let expected: G2Affine = Affine {
            x: coordinate(output.get("x")),
            y: coordinate(output.get("y")),
        };
        hash_to_g2_affine(message.as_bytes(), tag) == expected
    });
}

#[test]
fn sign() {
    each(&format!("{BLS}/sign"), |input, output| {
        let message = input.get("message").bytes();
        let key = input.get("privkey").array();
        match key.and_then(|key| SecretKey::from_bytes(&key)) {
            Some(key) => {
                let signature = key.sign(&message).to_bytes();
                assert!(verify(&key.public_key(), &message, &signature));
                output.bytes() == signature
            }
            None => output.is_null(),
        }
    });
}

fn run_verify(input: &Value, change: bool) -> bool {
    let key = input.get("pubkey").array();
    let mut message = input.get("message").bytes();
    if change {
        message[0] ^= 1;
    }
    let key = key.and_then(|key| PublicKey::from_bytes(&key));
    match (key, input.get("signature").array()) {
        (Some(key), Some(signature)) => verify(&key, &message, &signature),
        _ => false,
    }
}

#[test]
fn verify_one() {
    let folder = format!("{BLS}/verify");
    each(&folder, |input, output| {
        run_verify(input, false) == output.truth()
    });
    each_altered(&folder, |input| run_verify(input, true));
}

#[test]
fn aggregate_signatures() {
    each(&format!("{BLS}/aggregate"), |input, output| {
        match input.arrays().and_then(|list| aggregate(&list)) {
            Some(sum) => !output.is_null() && output.bytes() == sum,
            None => output.is_null(),
        }
    });
}

fn run_aggregate_verify(input: &Value, change: bool) -> bool {
    let messages = input.get("messages").list().iter();
    let mut messages: Vec<Vec<u8>> = messages.map(|m| m.bytes()).collect();
    if change {
        messages[0][0] ^= 1;
    }
    let messages: Vec<&[u8]> = messages.iter().map(|m| &m[..]).collect();
    match (keys(input.get("pubkeys")), input.get("signature").array()) {
        (Some(keys), Some(signature)) => aggregate_verify(&keys, &messages, &signature),
        _ => false,
    }
}

#[test]
fn aggregate_verify_all() {
    let folder = format!("{BLS}/aggregate_verify");
    each(&folder, |input, output| {
        run_aggregate_verify(input, false) == output.truth()
    });
    each_altered(&folder, |input| run_aggregate_verify(input, true));
}

fn run_batch(input: &Value, change: bool) -> bool {
    let messages = input.get("messages").list();
    let signatures = input.get("signatures").list();
    let Some(keys) = keys(input.get("pubkeys")) else {
        return false;
    };
    assert!(keys.len() == messages.len() && keys.len() == signatures.len());
    let mut sets = Vec::new();
    for i in 0..keys.len() {
        let mut message = messages[i].array().unwrap();
        if change && i == 0 {
            message[0] ^= 1;
        }
        let signature = signatures[i].array();
        match signature.and_then(|s| SignatureSet::new(&[keys[i]], &message, &s)) {
            Some(set) => sets.push(set),
            None => return false,
        }
    }
    verify_batch(&sets)
}

#[test]
fn batch_verify() {
    let folder = format!("{BLS}/batch_verify");
    each(&folder, |input, output| {
        run_batch(input, false) == output.truth()
    });
    each_altered(&folder, |input| run_batch(input, true));
}

fn run_fast(input: &Value, change: bool) -> bool {
    let mut message = input.get("message").bytes();
    if change {
        message[0] ^= 1;
    }
    match (keys(input.get("pubkeys")), input.get("signature").array()) {
        (Some(keys), Some(signature)) => fast_aggregate_verify(&keys, &message, &signature),
        _ => false,
    }
}

#[test]
fn fast_aggregate_verify_all() {
    let folder = format!("{BLS}/fast_aggregate_verify");
    each(&folder, |input, output| {
        run_fast(input, false) == output.truth()
    });
    each_altered(&folder, |input| run_fast(input, true));
}

#[test]
fn eth_fast_aggregate_verify_all() {
    each(
        &format!("{ETH}/eth_fast_aggregate_verify"),
        |input, output| {
            let message = input.get("message").bytes();
            let result = match (keys(input.get("pubkeys")), input.get("signature").array()) {
                (Some(keys), Some(signature)) => {
                    eth_fast_aggregate_verify(&keys, &message, &signature)
                }
                _ => false,
            };
            result == output.truth()
        },
    );
}

#[test]
fn eth_aggregate_pubkeys_all() {
    each(
        &format!("{ETH}/eth_aggregate_pubkeys"),
        |input, output| match keys(input).and_then(|keys| eth_aggregate_pubkeys(&keys)) {
            Some(sum) => !output.is_null() && output.bytes() == sum,
            None => output.is_null(),
        },
    );
}
