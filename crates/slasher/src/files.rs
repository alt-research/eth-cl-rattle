// What is in the slasher's files after the setup, which each of them begins with. All
// numbers are little-endian. The store's head of each file has a checksum of all of it.
//
// Votes of one target epoch, one after another:
//
//      0   4  the number of the vote's data among those of the target
//      4 128  the data: slot, index, block root, source epoch and root, target epoch and root
//    132  96  the signature
//    228   8  how many validators signed it
//    236      their indices, 8 bytes each
//
// Headers of one epoch, 208 bytes each: slot, proposer, the roots of the parent, the state
// and the body, and the signature.
//
// From Izar on, everyone signs in the new way. Then a mark is where the signature was, and the
// new signatures come after a vote's indices, in the same order, or after the header.
//
// Progress: the number of the last writing whose votes are all in the cells on the disk,
// and the epoch when it was written.

use crate::config::{Config, number};
use hashes::sha256;
use types::{
    AttestationData, BeaconBlockHeader, Checkpoint, IndexedAttestation, PqSignature, Root, Seq,
    Signature, SignedBeaconBlockHeader,
};

/// How long a signature of the new kind is.
const NEW_SIZE: usize = 2264;

/// Stands for a signature of the old kind where there are new ones. A real one never starts
/// like this.
const MARK: Signature = {
    let mut mark = [0; 96];
    mark[0] = 1;
    mark
};

fn new_signature(bytes: &[u8]) -> Option<(PqSignature, &[u8])> {
    let signature = bytes.get(..NEW_SIZE)?;
    let rest = bytes.get(NEW_SIZE..)?;
    Some((Seq::new(signature.to_vec()), rest))
}

pub(crate) fn write_data(out: &mut Vec<u8>, data: &AttestationData) {
    out.extend_from_slice(&data.slot.to_le_bytes());
    out.extend_from_slice(&data.index.to_le_bytes());
    out.extend_from_slice(&data.beacon_block_root);
    out.extend_from_slice(&data.source.epoch.to_le_bytes());
    out.extend_from_slice(&data.source.root);
    out.extend_from_slice(&data.target.epoch.to_le_bytes());
    out.extend_from_slice(&data.target.root);
}

/// What tells the data of votes apart.
pub(crate) fn data_key(data: &AttestationData) -> Root {
    let mut bytes = Vec::with_capacity(128);
    write_data(&mut bytes, data);
    sha256(&bytes)
}

fn root(bytes: &[u8]) -> Option<(Root, &[u8])> {
    let (root, rest) = bytes.split_first_chunk::<32>()?;
    Some((*root, rest))
}

fn checkpoint(bytes: &[u8]) -> Option<(Checkpoint, &[u8])> {
    let (epoch, rest) = number(bytes)?;
    let (root, rest) = root(rest)?;
    Some((Checkpoint { epoch, root }, rest))
}

fn data(bytes: &[u8]) -> Option<(AttestationData, &[u8])> {
    let (slot, rest) = number(bytes)?;
    let (index, rest) = number(rest)?;
    let (beacon_block_root, rest) = root(rest)?;
    let (source, rest) = checkpoint(rest)?;
    let (target, rest) = checkpoint(rest)?;
    let data = AttestationData {
        slot,
        index,
        beacon_block_root,
        source,
        target,
    };
    Some((data, rest))
}

pub(crate) fn write_vote(out: &mut Vec<u8>, number: u32, vote: &IndexedAttestation) {
    out.extend_from_slice(&number.to_le_bytes());
    write_data(out, &vote.data);
    let is_new = !vote.pq_signatures.is_empty();
    out.extend_from_slice(if is_new { &MARK } else { &vote.signature });
    out.extend_from_slice(&(vote.attesting_indices.len() as u64).to_le_bytes());
    for index in vote.attesting_indices.iter() {
        out.extend_from_slice(&index.to_le_bytes());
    }
    for signature in vote.pq_signatures.iter() {
        out.extend_from_slice(signature);
    }
}

fn vote(bytes: &[u8]) -> Option<((u32, IndexedAttestation), &[u8])> {
    let (key, rest) = bytes.split_first_chunk::<4>()?;
    let (data, rest) = data(rest)?;
    let (signature, rest) = rest.split_first_chunk::<96>()?;
    let (count, mut rest) = number(rest)?;
    if count > (rest.len() / 8) as u64 {
        return None;
    }
    let mut indices = Vec::with_capacity(count as usize);
    for _ in 0..count {
        let (index, after) = number(rest)?;
        indices.push(index);
        rest = after;
    }
    let mut signature = *signature;
    let mut signatures = Vec::new();
    if signature == MARK {
        signature = [0; 96];
        for _ in 0..count {
            let (one, after) = new_signature(rest)?;
            signatures.push(one);
            rest = after;
        }
    }
    let vote = IndexedAttestation {
        attesting_indices: Seq::new(indices),
        data,
        signature,
        pq_signatures: Seq::new(signatures),
    };
    Some(((u32::from_le_bytes(*key), vote), rest))
}

/// What a file of votes holds.
pub(crate) fn votes_content(config: Config, votes: &[(u32, IndexedAttestation)]) -> Vec<u8> {
    let mut content = Vec::new();
    config.write(&mut content);
    for (number, vote) in votes {
        write_vote(&mut content, *number, vote);
    }
    content
}

/// The votes in a file, up to the first that can't be read. None if the file is of
/// another setup.
pub(crate) fn read_votes(config: Config, content: &[u8]) -> Vec<(u32, IndexedAttestation)> {
    let mut votes = Vec::new();
    let Some((theirs, mut rest)) = Config::read(content) else {
        return votes;
    };
    if theirs != config {
        return votes;
    }
    // Each one takes some bytes, so there are fewer than bytes.
    for _ in 0..content.len() {
        let Some((one, after)) = vote(rest) else {
            break;
        };
        votes.push(one);
        if after.len() >= rest.len() {
            break;
        }
        rest = after;
    }
    votes
}

fn write_header(out: &mut Vec<u8>, header: &SignedBeaconBlockHeader) {
    let message = &header.message;
    out.extend_from_slice(&message.slot.to_le_bytes());
    out.extend_from_slice(&message.proposer_index.to_le_bytes());
    out.extend_from_slice(&message.parent_root);
    out.extend_from_slice(&message.state_root);
    out.extend_from_slice(&message.body_root);
    if header.pq_signature.is_empty() {
        out.extend_from_slice(&header.signature);
    } else {
        out.extend_from_slice(&MARK);
        out.extend_from_slice(&header.pq_signature);
    }
}

fn header(bytes: &[u8]) -> Option<(SignedBeaconBlockHeader, &[u8])> {
    let (slot, rest) = number(bytes)?;
    let (proposer_index, rest) = number(rest)?;
    let (parent_root, rest) = root(rest)?;
    let (state_root, rest) = root(rest)?;
    let (body_root, rest) = root(rest)?;
    let (signature, mut rest) = rest.split_first_chunk::<96>()?;
    let mut signature = *signature;
    let mut pq_signature = Seq::new(Vec::new());
    if signature == MARK {
        signature = [0; 96];
        (pq_signature, rest) = new_signature(rest)?;
    }
    let message = BeaconBlockHeader {
        slot,
        proposer_index,
        parent_root,
        state_root,
        body_root,
    };
    let header = SignedBeaconBlockHeader {
        message,
        signature,
        pq_signature,
    };
    Some((header, rest))
}

pub(crate) fn headers_content(config: Config, headers: &[SignedBeaconBlockHeader]) -> Vec<u8> {
    let mut content = Vec::with_capacity(headers.len().saturating_mul(208).saturating_add(32));
    config.write(&mut content);
    for one in headers {
        write_header(&mut content, one);
    }
    content
}

pub(crate) fn read_headers(config: Config, content: &[u8]) -> Vec<SignedBeaconBlockHeader> {
    let mut headers = Vec::new();
    let Some((theirs, mut rest)) = Config::read(content) else {
        return headers;
    };
    if theirs != config {
        return headers;
    }
    for _ in 0..rest.len() / 208 {
        let Some((one, after)) = header(rest) else {
            break;
        };
        headers.push(one);
        rest = after;
    }
    headers
}

/// How far the slasher got: the number of the last writing in the cells, and the epoch.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct Progress {
    pub(crate) config: Config,
    pub(crate) part: u64,
    pub(crate) epoch: u64,
}

impl Progress {
    pub(crate) fn content(&self) -> Vec<u8> {
        let mut content = Vec::with_capacity(48);
        self.config.write(&mut content);
        content.extend_from_slice(&self.part.to_le_bytes());
        content.extend_from_slice(&self.epoch.to_le_bytes());
        content
    }

    /// The progress in a file, of any setup.
    pub(crate) fn read(content: &[u8]) -> Option<Progress> {
        let (config, rest) = Config::read(content)?;
        let (part, rest) = number(rest)?;
        let (epoch, rest) = number(rest)?;
        if !rest.is_empty() {
            return None;
        }
        Some(Progress {
            config,
            part,
            epoch,
        })
    }
}
