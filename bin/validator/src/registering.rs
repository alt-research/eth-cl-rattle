// `validator make-registration`: what registers a post-quantum key for a validator (EIP-8483).
//
// The contract wants to see that the key's owner has it, so the key signs, and that takes one of
// its leaves, like any other signature: the leaf is on the disk as used before the signature is
// there. The validator's withdrawal address sends what this prints. That isn't done here, since
// the program doesn't have that address's key.

use crate::counter::{Counter, why_not};
use crate::keeper::{Keeper, Start};
use crate::keys::{load, password_of};
use crate::making;
use keystore::is_pq;
use std::io::{Write, stdout};
use types::Pubkey;
use validator_core::post_quantum::{message, registration, registration_root};

pub struct Wish<'a> {
    /// Where the keystore is, its password, and the count of its leaves.
    pub keystores: &'a str,
    pub passwords: &'a str,
    pub data: &'a str,
    pub name: &'a str,
    /// The validator that gets the key.
    pub validator: Pubkey,
    pub chain_id: u64,
    /// In ETH, or zero for the usual one (EIP-8148).
    pub sweep_threshold: u16,
}

/// The input of the call to the contract.
pub fn request(wish: &Wish) -> Result<Vec<u8>, String> {
    let path = format!("{}/{}.json", wish.keystores, wish.name);
    let Some((_, keystore)) = making::read(&path)? else {
        return Err(format!("{path} isn't there: `make-key` makes it"));
    };
    if !keystore.pubkey.as_ref().is_some_and(is_pq) {
        return Err(format!("{path} has a BLS key"));
    }
    let (password, _) = password_of(wish.passwords, wish.name)?;
    let secrets = keystore
        .open_pq(&password)
        .map_err(|error| format!("{path}: {error:?}"))?;
    let key = secrets.public_key;
    let (keeper, _) = Keeper::open(wish.data, None, Start::Old)?;
    let mut counter = Counter::open(wish.data, keeper.network(), &[key])?;
    let loaded = load(&path, &secrets, counter.next(&key).unwrap_or(0))?;

    let leaf = match counter.take(&[key])?.pop() {
        Some(Ok(leaf)) => leaf,
        Some(Err(refused)) => return Err(format!("{path}: {}", why_not(refused))),
        None => return Err(format!("{path}: its key got no leaf")),
    };
    let root = registration_root(wish.chain_id, &wish.validator, &key);
    let proof = loaded.signer.lock().sign(leaf, &root);
    let proof = proof.map_err(|error| format!("{path}: {error:?}"))?;
    // The contract takes its fee, and then refuses a wrong one.
    if !xmss::verify(&key, &message(&root), proof.bytes()) {
        return Err(format!("{path} gave a wrong signature"));
    }
    Ok(registration(
        &wish.validator,
        &key,
        &secrets.vrf_root,
        wish.sweep_threshold,
        &proof,
    ))
}

pub fn register(wish: &Wish) -> Result<(), String> {
    let text = format!(
        "The withdrawal address of {} sends this to the contract of EIP-8483 for validators on \
         the chain {}, with the contract's fee:\n{}\n",
        json::to_hex(&wish.validator),
        wish.chain_id,
        json::to_hex(&request(wish)?)
    );
    stdout()
        .write_all(text.as_bytes())
        .map_err(|error| format!("stdout: {error}"))
}
