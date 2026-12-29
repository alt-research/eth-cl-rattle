use crate::rlp::{put_bytes, put_list};
use crate::{block_deps_hash, checked_block_hash};
use hashes::{keccak256, shake256};
use types::{ExecutionPayload, ExecutionRequests, Fork, Spec, Ssz, Transaction};

// A zero message binds the first claim to the entire signing preimage.
// The last frame affects that preimage even when its signature is inline.
fn mixed(inline: bool) -> Vec<u8> {
    let mut frames = Vec::new();
    for (key, message) in [(2, 0), (1, 0xff), (3, 0)] {
        let mut data = vec![40, 40];
        data.extend_from_slice(&[key; 40]);
        data.extend_from_slice(&[message; 40]);
        let flag = if key == 3 && inline {
            data.extend_from_slice(&[7; 6772]);
            0x80
        } else {
            data.extend_from_slice(&6772u32.to_be_bytes());
            0x40
        };
        let mut fields = vec![3, flag];
        let mut verifier = [0; 20];
        verifier[18..].copy_from_slice(&[0x81, 0xa3]);
        put_bytes(&verifier, &mut fields);
        fields.extend_from_slice(&[0xc4, 0x82, 0x5c, 0x30, 0x80, 0x80]);
        put_bytes(&data, &mut fields);
        put_list(&fields, &mut frames);
    }
    let mut fields = vec![1, 0xc0, 0x80];
    put_bytes(&[1; 20], &mut fields);
    put_list(&frames, &mut fields);
    fields.extend_from_slice(&[0xc2, 1, 1, 0xc0]);
    let mut tx = vec![6];
    put_list(&fields, &mut tx);
    tx
}

#[test]
fn distinct_claims_in_message_then_key_order() {
    let s = Spec::minimal(Fork::Heze);
    let mut payload = ExecutionPayload::zero(&s);
    assert_eq!(block_deps_hash(&payload), Some(keccak256(&[])));
    let signed = mixed(false);
    let message = shake256::<40>(&signed);
    let tx = Transaction::new(mixed(true));
    payload.transactions.push(tx.clone());
    payload.transactions.push(tx);
    let explicit = [[0xff; 40], [1; 40]];
    let two = [message, [2; 40], explicit[0], explicit[1]].concat();
    assert_eq!(block_deps_hash(&payload), Some(keccak256(&two)));
    payload.transactions.push(Transaction::new(signed));
    let three = [message, [2; 40], message, [3; 40], explicit[0], explicit[1]].concat();
    assert_eq!(block_deps_hash(&payload), Some(keccak256(&three)));
}

#[test]
fn reject_invalid_lengths_only_when_active() {
    let mut s = Spec::minimal(Fork::Heze);
    let requests = ExecutionRequests::zero(&s);
    let mut truncated = mixed(false);
    truncated.pop();
    for tx in [
        truncated,
        vec![6, 0xf8, 1, 0x80],
        vec![6, 0xff, 255, 255, 255, 255, 255, 255, 255, 255],
    ] {
        let mut payload = ExecutionPayload::zero(&s);
        payload.transactions.push(Transaction::new(tx));
        s.eip8288 = true;
        assert_eq!(checked_block_hash(&s, &payload, &[0; 32], &requests), None);
        s.eip8288 = false;
        assert!(checked_block_hash(&s, &payload, &[0; 32], &requests).is_some());
    }
}

#[test]
fn no_claims_do_not_excuse_a_truncated_frame_transaction() {
    let mut s = Spec::minimal(Fork::Heze);
    s.eip8288 = true;
    let mut p = ExecutionPayload::zero(&s);
    // Five fields with no frames and no fee or blob lists.
    p.transactions.push(Transaction::new(
        [&[6, 0xd9, 1, 0xc0, 0x80, 0x94][..], &[1; 20], &[0xc0]].concat(),
    ));
    assert_eq!(block_deps_hash(&p), None);
}

#[test]
fn reject_ineligible_elisions_before_hashing() {
    let mut spec = Spec::minimal(Fork::Heze);
    spec.eip8288 = true;
    let bytes = mixed(false);
    let field = [0x81, 0xa3, 0xc4, 0x82, 0x5c, 0x30, 0x80, 0x80];
    let start = bytes.windows(field.len()).position(|p| p == field).unwrap();
    for (pos, b) in [(1, 0xa1), (5, 0x2f), (6, 1), (7, 1)] {
        let mut tx = bytes.clone();
        tx[start + pos] = b;
        let mut p = ExecutionPayload::zero(&spec);
        p.transactions.push(Transaction::new(tx));
        assert_eq!(block_deps_hash(&p), None);
        assert_eq!(
            checked_block_hash(&spec, &p, &[0; 32], &ExecutionRequests::zero(&spec)),
            None
        );
    }
}

#[test]
fn inline_proofs_obey_the_same_static_flags_and_state_rules() {
    let mut spec = Spec::minimal(Fork::Heze);
    spec.eip8288 = true;
    let bytes = mixed(true);
    let start = bytes
        .windows(4)
        .position(|p| p == [3, 0x80, 0x94, 0])
        .unwrap();
    for (offset, b) in [(1, 1), (28, 1), (29, 1)] {
        let mut tx = bytes.clone();
        tx[start + offset] = b;
        let mut p = ExecutionPayload::zero(&spec);
        p.transactions.push(Transaction::new(tx));
        assert_eq!(block_deps_hash(&p), None);
    }
}
