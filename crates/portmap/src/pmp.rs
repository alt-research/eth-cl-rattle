// NAT-PMP (RFC 6886): datagrams to the default gateway, for its address outside and for
// mappings. Only an answer of the right size, version and kind is read.

use crate::igd::Protocol;

/// The gateway's port.
pub const PORT: u16 = 5351;

/// The lifetime of a mapping that is asked for, in seconds. The RFC recommends two hours;
/// this is as long as Lighthouse's and Nimbus's.
pub const LIFETIME: u32 = 3600;

/// The longest answer that is read.
pub const MOST_ANSWER: usize = 64;

/// A request for the gateway's address outside (section 3.2).
pub const ASK_ADDRESS: [u8; 2] = [0, 0];

fn opcode(protocol: Protocol) -> u8 {
    match protocol {
        Protocol::Udp => 1,
        Protocol::Tcp => 2,
    }
}

/// A request for a mapping, or with a lifetime of 0 and no `external` port, to take one
/// away (sections 3.3 and 3.4).
pub fn ask(protocol: Protocol, internal: u16, external: u16, lifetime: u32) -> [u8; 12] {
    let [i1, i2] = internal.to_be_bytes();
    let [e1, e2] = external.to_be_bytes();
    let [l1, l2, l3, l4] = lifetime.to_be_bytes();
    [0, opcode(protocol), 0, 0, i1, i2, e1, e2, l1, l2, l3, l4]
}

/// Why an answer can't be used.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Refusal {
    /// It isn't an answer to this request.
    Other,
    /// The gateway said no, with this result code (section 3.5).
    Code(u16),
}

/// What a gateway granted.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Grant {
    pub external: u16,
    /// In seconds. 0 means that the mapping was taken away.
    pub lifetime: u32,
    /// The gateway's seconds since it started, which go back when it has lost its mappings.
    pub epoch: u32,
}

fn u16_at(bytes: &[u8], at: usize) -> u16 {
    match bytes.get(at..).and_then(|rest| rest.first_chunk::<2>()) {
        Some(two) => u16::from_be_bytes(*two),
        None => 0,
    }
}

fn u32_at(bytes: &[u8], at: usize) -> u32 {
    match bytes.get(at..).and_then(|rest| rest.first_chunk::<4>()) {
        Some(four) => u32::from_be_bytes(*four),
        None => 0,
    }
}

/// Checks the head of an answer to the request with this opcode.
fn check(answer: &[u8], op: u8, size: usize) -> Result<(), Refusal> {
    if answer.len() < size || answer.len() > MOST_ANSWER {
        return Err(Refusal::Other);
    }
    let (Some(&version), Some(&kind)) = (answer.first(), answer.get(1)) else {
        return Err(Refusal::Other);
    };
    if version != 0 || u16::from(kind) != u16::from(op) + 128 {
        return Err(Refusal::Other);
    }
    match u16_at(answer, 2) {
        0 => Ok(()),
        code => Err(Refusal::Code(code)),
    }
}

/// The gateway's address outside, and its epoch.
pub fn read_address(answer: &[u8]) -> Result<([u8; 4], u32), Refusal> {
    check(answer, 0, 12)?;
    let ip = match answer.get(8..).and_then(|rest| rest.first_chunk::<4>()) {
        Some(ip) => *ip,
        None => return Err(Refusal::Other),
    };
    Ok((ip, u32_at(answer, 4)))
}

/// What was granted for a mapping of `internal`.
pub fn read_grant(answer: &[u8], protocol: Protocol, internal: u16) -> Result<Grant, Refusal> {
    check(answer, opcode(protocol), 16)?;
    if u16_at(answer, 8) != internal {
        return Err(Refusal::Other);
    }
    Ok(Grant {
        external: u16_at(answer, 10),
        lifetime: u32_at(answer, 12),
        epoch: u32_at(answer, 4),
    })
}
