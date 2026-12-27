// EIP-8288. The execution engine verifies the proof. For the execution header
// the consensus client also needs the commitment to the omitted signatures.

use crate::rlp::{put_bytes, put_list};
use hashes::{keccak256, shake256};
use types::{ExecutionPayload, Root};

/// An RLP item including its prefix, and its contents. Only walk the fixed
/// depth needed to find the frames, leaving execution validity to the EL.
fn take<'a>(input: &mut &'a [u8], list: bool) -> Option<(&'a [u8], &'a [u8])> {
    let (tag, rest) = input.split_first()?;
    if (*tag >= 0xc0) != list {
        return None;
    }
    let (prefix, size) = match *tag {
        0..=0x7f => (0, 1),
        0x80..=0xb7 => (1, tag.checked_sub(0x80)? as usize),
        0xc0..=0xf7 => (1, tag.checked_sub(0xc0)? as usize),
        _ => {
            let count = tag.checked_sub(if list { 0xf7 } else { 0xb7 })? as usize;
            let bytes = rest.get(..count)?;
            if bytes.first() == Some(&0) {
                return None;
            }
            let mut size = 0usize;
            for byte in bytes {
                size = size.checked_mul(256)?.checked_add(*byte as usize)?;
            }
            if size < 56 {
                return None;
            }
            (count.checked_add(1)?, size)
        }
    };
    let end = size.checked_add(prefix)?;
    let raw = input.get(..end)?;
    let data = raw.get(prefix..)?;
    if *tag == 0x81 && *data.first()? < 0x80 {
        return None;
    }
    *input = input.get(end..)?;
    Some((raw, data))
}

/// EIP-8141 signs the encoding where every PROOF frame carries the original
/// length in place of the signature. Elided frames already have this form.
fn frame(
    raw: &[u8],
    mut fields: &[u8],
    signed: &mut Vec<u8>,
    claims: &mut Vec<[u8; 80]>,
) -> Option<()> {
    let (_, mode) = take(&mut fields, false)?;
    if mode != [3] {
        signed.extend_from_slice(raw);
        return Some(());
    }
    let (_, flags) = take(&mut fields, false)?;
    let (target, _) = take(&mut fields, false)?;
    let (limits, _) = take(&mut fields, true)?;
    let (value, _) = take(&mut fields, false)?;
    let (_, data) = take(&mut fields, false)?;
    if !fields.is_empty() {
        return None;
    }
    let [key, message, ..] = data else {
        return None;
    };
    let size = 2 + *key as usize + *message as usize;
    let claim = data.get(..size)?;
    let proof = data.get(size..)?;
    if flags == [0x40] {
        if (*key, *message) != (40, 40) || proof != 6772u32.to_be_bytes() {
            return None;
        }
        let mut pair = [0; 80];
        let (msg, pk) = pair.split_at_mut(40);
        msg.copy_from_slice(claim.get(42..82)?);
        pk.copy_from_slice(claim.get(2..42)?);
        claims.push(pair);
        signed.extend_from_slice(raw);
    } else {
        let flag = match flags {
            [] => 0,
            [n] if *n <= 7 => *n,
            _ => return None,
        };
        let mut fields = vec![3, flag | 0x40];
        fields.extend_from_slice(target);
        fields.extend_from_slice(limits);
        fields.extend_from_slice(value);
        let mut shortened = claim.to_vec();
        shortened.extend_from_slice(&u32::try_from(proof.len()).ok()?.to_be_bytes());
        put_bytes(&shortened, &mut fields);
        put_list(&fields, signed);
    }
    Some(())
}

fn transaction(mut bytes: &[u8], all: &mut Vec<[u8; 80]>) -> Option<()> {
    let (_, mut fields) = take(&mut bytes, true)?;
    if !bytes.is_empty() {
        return None;
    }
    let mut encoded = Vec::new();
    for list in [false, true, false, false] {
        encoded.extend_from_slice(take(&mut fields, list)?.0);
    }
    let (_, mut frames) = take(&mut fields, true)?;
    let mut signed = Vec::new();
    let mut claims = Vec::new();
    // Each iteration consumes at least one byte.
    for _ in 0..frames.len() {
        if frames.is_empty() {
            break;
        }
        let (raw, parts) = take(&mut frames, true)?;
        frame(raw, parts, &mut signed, &mut claims)?;
    }
    if claims.is_empty() {
        return Some(());
    }
    put_list(&signed, &mut encoded);
    for _ in 0..2 {
        encoded.extend_from_slice(take(&mut fields, true)?.0);
    }
    if !fields.is_empty() {
        return None;
    }
    let mut message = vec![6];
    put_list(&encoded, &mut message);
    let hash = shake256::<40>(&message);
    for mut pair in claims {
        let msg = pair.get_mut(..40)?;
        if msg == [0; 40] {
            msg.copy_from_slice(&hash);
        }
        all.push(pair);
    }
    Some(())
}

/// The distinct (message, public key) pairs, in byte order.
pub fn block_deps_hash(payload: &ExecutionPayload) -> Option<Root> {
    let mut claims = Vec::new();
    for tx in payload.transactions.iter() {
        if let [6, rest @ ..] = &tx[..] {
            transaction(rest, &mut claims)?;
        }
    }
    claims.sort_unstable();
    claims.dedup();
    Some(keccak256(&claims.concat()))
}
