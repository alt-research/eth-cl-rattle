// What exactly is signed: a message's root, mixed with what it is for and on
// which chain.

use hashes::{sha256, sha256_pair};
use types::{Fork, ForkData, Root, Spec, Ssz};

/// Binds a signature to a purpose, a fork and a chain.
pub fn domain(s: &Spec, purpose: [u8; 4], version: [u8; 4], genesis_root: Root) -> Root {
    let data = fork_data_root(s, version, genesis_root);
    let mut domain = [0; 32];
    let mut i = 0;
    while i < 32 {
        domain[i] = if i < 4 { purpose[i] } else { data[i - 4] };
        i += 1;
    }
    domain
}

pub fn fork_data_root(s: &Spec, current_version: [u8; 4], genesis_validators_root: Root) -> Root {
    let data = ForkData {
        current_version,
        genesis_validators_root,
    };
    data.root(s)
}

/// The message that is signed for an object.
pub fn signing_root<T: Ssz>(s: &Spec, object: &T, domain: &Root) -> Root {
    signing_root_of(&object.root(s), domain)
}

/// The same for an object whose root is known.
pub fn signing_root_of(root: &Root, domain: &Root) -> Root {
    sha256_pair(root, domain)
}

/// Names the rules of an epoch on the network.
pub fn fork_digest(s: &Spec, epoch: u64, genesis_validators_root: Root) -> [u8; 4] {
    let fork = s.fork_at(epoch);
    let version = s.version_of(fork);
    let root = fork_data_root(s, version, genesis_validators_root);
    let mut digest = [root[0], root[1], root[2], root[3]];
    if fork >= Fork::Fulu {
        // More blobs are a change of rules too (EIP-7892).
        let (since, blobs) = s.blob_parameters(epoch);
        let mut bytes = [0; 16];
        bytes[..8].copy_from_slice(&since.to_le_bytes());
        bytes[8..].copy_from_slice(&blobs.to_le_bytes());
        let mask = sha256(&bytes);
        let mut i = 0;
        while i < 4 {
            digest[i] ^= mask[i];
            i += 1;
        }
    }
    digest
}

/// The fork whose rules a digest names.
pub fn fork_of_digest(s: &Spec, digest: [u8; 4], genesis_validators_root: Root) -> Option<Fork> {
    let mut epochs = s.epochs.to_vec();
    epochs.push(s.proof_epoch);
    for (epoch, _) in s.blob_schedule.iter() {
        epochs.push(*epoch);
    }
    for epoch in epochs {
        if epoch != types::FAR_FUTURE && fork_digest(s, epoch, genesis_validators_root) == digest {
            return Some(s.fork_at(epoch));
        }
    }
    None
}
