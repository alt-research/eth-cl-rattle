// A validator's keys, and what it has to do with them.
//
// - Its secret key in a file under a password (EIP-2335), with scrypt, PBKDF2
//   and AES-128-CTR.
// - Many keys from one seed (EIP-2333), and their paths (EIP-2334).
// - Its duties in an epoch, from a state.

mod aes;
mod derive;
mod duties;
mod hmac;
mod keystore;
mod nfkd_tables;
mod password;
mod path;
mod post_quantum;
mod scrypt;

pub use aes::aes128_ctr;
pub use derive::{Secret, child_key, key_at, master_key};
pub use duties::{
    AttesterDuty, ProposerDuty, PtcDuty, SyncDuty, attester_duties, dependent_root,
    proposer_dependent_root, proposer_duties, ptc_dependent_root, ptc_duties, sync_duties,
    upcoming_proposals,
};
pub use hmac::{Hmac, hkdf_expand, hkdf_extract, hmac_sha256, pbkdf2};
pub use keystore::{BadKeystore, Derivation, Keystore, Random, USUAL_COST, USUAL_ROUNDS};
pub use password::normalize;
pub use path::Path;
pub use post_quantum::{PqSecrets, is_pq, pq_name};
pub use scrypt::{Cost, scrypt};

#[cfg(test)]
mod tests;
