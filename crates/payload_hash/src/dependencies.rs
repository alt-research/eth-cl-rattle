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

/// RLP integers do not have leading zero bytes, including zero itself.
fn number<'a>(fields: &mut &'a [u8], limit: usize) -> Option<(&'a [u8], &'a [u8])> {
    let (raw, data) = take(fields, false)?;
    if data.len() > limit || data.first() == Some(&0) {
        return None;
    }
    Some((raw, data))
}

/// EIP-8141 signs the encoding where every PROOF frame carries the original
/// length in place of the signature. Elided frames already have this form.
fn frame(
    raw: &[u8],
    mut fields: &[u8],
    sender: &[u8],
    signed: &mut Vec<u8>,
    claims: &mut Vec<[u8; 80]>,
) -> Option<()> {
    let (_, mode) = number(&mut fields, 1)?;
    let (_, flags) = number(&mut fields, 1)?;
    let (target, to) = take(&mut fields, false)?;
    let (limits, mut gas) = take(&mut fields, true)?;
    let (_, execution) = number(&mut gas, 8)?;
    let (_, state) = number(&mut gas, 8)?;
    let (value, amount) = number(&mut fields, 32)?;
    let (_, data) = take(&mut fields, false)?;
    if !fields.is_empty() || !gas.is_empty() || (!to.is_empty() && to.len() != 20) {
        return None;
    }
    if mode != [3] {
        if !matches!(mode, [] | [1..=2]) || !matches!(flags, [] | [1..=7]) {
            return None;
        }
        signed.extend_from_slice(raw);
        return Some(());
    }
    if !state.is_empty() || !amount.is_empty() || !(flags.is_empty() || flags == [0x40]) {
        return None;
    }
    let [key, message, ..] = data else {
        return None;
    };
    let size = 2 + *key as usize + *message as usize;
    if !(32..=64).contains(key)
        || !(32..=64).contains(message)
        || data.get(2..2 + *key as usize)?.iter().all(|b| *b == 0)
    {
        return None;
    }
    let claim = data.get(..size)?;
    let proof = data.get(size..)?;
    if flags == [0x40] {
        // Mirror the EL's can_leave_out before committing an omitted claim.
        // A missing target resolves to the sender. Integer zero encodes as empty.
        let verifier = if to.is_empty() { sender } else { to };
        let limit = execution.iter().fold(0u64, |n, &b| (n << 8) | u64::from(b));
        if verifier.get(..18)? != [0; 18]
            || verifier.get(18..)? != [0x81, 0xa3]
            || limit < 23_600
            || (*key, *message) != (40, 40)
            || proof != 6772u32.to_be_bytes()
        {
            return None;
        }
        let mut pair = [0; 80];
        let (msg, pk) = pair.split_at_mut(40);
        msg.copy_from_slice(claim.get(42..82)?);
        pk.copy_from_slice(claim.get(2..42)?);
        claims.push(pair);
        signed.extend_from_slice(raw);
    } else {
        let mut fields = vec![3, 0x40];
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
    encoded.extend_from_slice(number(&mut fields, 8)?.0);
    let (keys, nonces) = take(&mut fields, true)?;
    if !nonces.is_empty() {
        return None;
    }
    encoded.extend_from_slice(keys);
    encoded.extend_from_slice(number(&mut fields, 8)?.0);
    let (sender, address) = take(&mut fields, false)?;
    if address.len() != 20 {
        return None;
    }
    encoded.extend_from_slice(sender);
    let (_, mut frames) = take(&mut fields, true)?;
    let mut signed = Vec::new();
    let mut claims = Vec::new();
    if frames.is_empty() {
        return None;
    }
    for _ in 0..64 {
        if frames.is_empty() {
            break;
        }
        let (raw, parts) = take(&mut frames, true)?;
        frame(raw, parts, address, &mut signed, &mut claims)?;
    }
    if !frames.is_empty() {
        return None;
    }
    let (fees, mut prices) = take(&mut fields, true)?;
    number(&mut prices, 16)?;
    number(&mut prices, 16)?;
    let (blobs, mut hashes) = take(&mut fields, true)?;
    if !fields.is_empty() || !prices.is_empty() {
        return None;
    }
    for _ in 0..hashes.len() {
        if hashes.is_empty() {
            break;
        }
        if take(&mut hashes, false)?.1.len() != 32 {
            return None;
        }
    }
    if claims.is_empty() {
        return Some(());
    }
    put_list(&signed, &mut encoded);
    encoded.extend_from_slice(fees);
    encoded.extend_from_slice(blobs);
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
    if claims.len() > 87_381 {
        return None;
    }
    Some(keccak256(&claims.concat()))
}
