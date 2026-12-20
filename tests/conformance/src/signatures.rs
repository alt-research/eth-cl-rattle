// The vectors of ethereum/bls12-381-tests, and those for the two functions that
// the consensus layer adds.

use crate::inputs::{answer, array, arrays, bytes, each, expect, same, slices};
use crate::tally::Tally;
use bls::{Affine, Fp, Fp2, G2Affine, PublicKey, SecretKey, Signature, SignatureSet};
use json::Json;

/// The tag in RFC 9380, section J.10.1.
const TAG: &[u8] = b"QUUX-V01-CS02-with-BLS12381G2_XMD:SHA-256_SSWU_RO_";

pub fn run(folder: &str, tally: &mut Tally) {
    each(folder, "bls", tally, |handler, input, output| {
        case(handler, input, output)
    });
}

fn case(handler: &str, input: &Json, output: &Json) -> Option<Result<(), String>> {
    Some(match handler {
        "deserialization_G1" => {
            // Infinity is a point, though not a key.
            let point = match input.get("pubkey") {
                Some(key) => array(key).and_then(|key| Affine::<Fp>::from_bytes(&key)),
                None => None,
            };
            answer(Some(point.is_some()), output)
        }
        "deserialization_G2" => {
            let point = match input.get("signature") {
                Some(signature) => array(signature).and_then(|s| Signature::from_bytes(&s)),
                None => None,
            };
            answer(Some(point.is_some()), output)
        }
        "hash_to_G2" => hash_to_g2(input, output),
        "sign" => sign(input, output),
        "aggregate" => {
            let sum = arrays(input).and_then(|list| bls::aggregate(&list));
            same(sum.map(|sum| sum.to_vec()), output)
        }
        "eth_aggregate_pubkeys" => {
            let sum = keys(input).and_then(|keys| bls::eth_aggregate_pubkeys(&keys));
            same(sum.map(|sum| sum.to_vec()), output)
        }
        "verify"
        | "fast_aggregate_verify"
        | "eth_fast_aggregate_verify"
        | "aggregate_verify"
        | "batch_verify" => both(handler, input, output),
        _ => return None,
    })
}

/// Checks the answer, and that no other message has a valid signature.
fn both(handler: &str, input: &Json, output: &Json) -> Result<(), String> {
    let ours = is_valid(handler, input, false) == Some(true);
    answer(Some(ours), output)?;
    // Without keys, the point at infinity signs every message.
    let has_keys = match input.get("pubkeys") {
        Some(list) => !list.items().is_empty(),
        None => true,
    };
    expect(
        !ours || !has_keys || is_valid(handler, input, true) == Some(false),
        "another message is valid too",
    )
}

fn keys(list: &Json) -> Option<Vec<PublicKey>> {
    let mut keys = Vec::new();
    for key in list.items() {
        keys.push(PublicKey::from_bytes(&array(key)?)?);
    }
    Some(keys)
}

/// Nothing if a key or a signature can't be read.
fn is_valid(handler: &str, input: &Json, changes_message: bool) -> Option<bool> {
    let mut messages = match input.get("messages") {
        Some(messages) => crate::inputs::all_bytes(messages)?,
        None => vec![bytes(input.get("message")?)?],
    };
    if changes_message && !messages.is_empty() && !messages[0].is_empty() {
        messages[0][0] ^= 1;
    }
    let keys = match input.get("pubkeys") {
        Some(list) => keys(list)?,
        None => vec![PublicKey::from_bytes(&array(input.get("pubkey")?)?)?],
    };
    if handler == "batch_verify" {
        let signatures: Vec<[u8; 96]> = arrays(input.get("signatures")?)?;
        let mut sets = Vec::new();
        for i in 0..keys.len() {
            let message = <[u8; 32]>::try_from(messages[i].as_slice()).ok()?;
            sets.push(SignatureSet::new(&[keys[i]], &message, &signatures[i])?);
        }
        return Some(bls::verify_batch(&sets));
    }
    let signature = array(input.get("signature")?)?;
    Some(match handler {
        "verify" => bls::verify(&keys[0], &messages[0], &signature),
        "fast_aggregate_verify" => bls::fast_aggregate_verify(&keys, &messages[0], &signature),
        "eth_fast_aggregate_verify" => {
            bls::eth_fast_aggregate_verify(&keys, &messages[0], &signature)
        }
        _ => bls::aggregate_verify(&keys, &slices(&messages), &signature),
    })
}

fn sign(input: &Json, output: &Json) -> Result<(), String> {
    let key = input.get("privkey").and_then(array);
    let message = input.get("message").and_then(bytes).ok_or("no message")?;
    let Some(key) = key.and_then(|key| SecretKey::from_bytes(&key)) else {
        return same(None, output);
    };
    let signature = key.sign(&message).to_bytes();
    expect(
        bls::verify(&key.public_key(), &message, &signature),
        "its own signature is wrong",
    )?;
    same(Some(signature.to_vec()), output)
}

fn coordinate(value: Option<&Json>) -> Option<Fp2> {
    let text = value?.text()?;
    let comma = text.find(',')?;
    let half = |digits: &str| Fp::from_bytes(&array(&Json::Text(digits.to_string()))?);
    Some(Fp2 {
        c0: half(&text[..comma])?,
        c1: half(&text[comma + 1..])?,
    })
}

fn hash_to_g2(input: &Json, output: &Json) -> Result<(), String> {
    // The message is text, unlike all others.
    let message = match input.get("msg") {
        Some(Json::Text(message)) => message.as_str(),
        _ => "",
    };
    let x = coordinate(output.get("x")).ok_or("no x")?;
    let y = coordinate(output.get("y")).ok_or("no y")?;
    let expected: G2Affine = Affine { x, y };
    expect(
        bls::hash_to_g2_affine(message.as_bytes(), TAG) == expected,
        "another point",
    )
}
