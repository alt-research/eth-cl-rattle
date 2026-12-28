// `validator make-registration`: what registers a post-quantum key for a validator (EIP-8483),
// before Izar. And `validator make-deposit`: what starts a new validator with such a key, after it.
//
// To register a key, its owner has to show that they have it, so the key signs, and that takes one
// of its leaves, like any other signature: the leaf is on the disk as used before the signature is
// there. The validator's withdrawal address sends what this prints. That isn't done here, since the
// program doesn't have that address's key. A deposit has no signature, and anyone may send it.

use crate::counter::{Counter, why_not};
use crate::keeper::{Keeper, Start};
use crate::keys::{load, password_of};
use crate::making;
use keystore::{PqSecrets, is_pq};
use std::io::{Write, stdout};
use types::{Fork, Pubkey, Spec};
use validator_core::post_quantum::{self, message, registration, registration_root};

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

pub struct Stake<'a> {
    /// Where the keystore is, and its password.
    pub keystores: &'a str,
    pub passwords: &'a str,
    pub name: &'a str,
    /// Where all that is paid out goes. Nothing can change that later.
    pub address: [u8; 20],
    /// How much goes with the deposit, in ETH.
    pub amount: u64,
    /// In ETH, or zero for the usual one (EIP-8148).
    pub sweep_threshold: u16,
}

/// Opens a keystore with a post-quantum key. The path is for errors.
fn open(keystores: &str, passwords: &str, name: &str) -> Result<(String, PqSecrets), String> {
    let path = format!("{keystores}/{name}.json");
    let Some((_, keystore)) = making::read(&path)? else {
        return Err(format!("{path} isn't there: `make-key` makes it"));
    };
    if !keystore.pubkey.as_ref().is_some_and(is_pq) {
        return Err(format!("{path} has a BLS key"));
    }
    let (password, _) = password_of(passwords, name)?;
    let secrets = keystore
        .open_pq(&password)
        .map_err(|error| format!("{path}: {error:?}"))?;
    Ok((path, secrets))
}

/// The input of the call to the contract.
pub fn request(wish: &Wish) -> Result<Vec<u8>, String> {
    let (path, secrets) = open(wish.keystores, wish.passwords, wish.name)?;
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

/// The input of the call to the deposit contract.
pub fn call(stake: &Stake) -> Result<Vec<u8>, String> {
    let Some(gwei) = stake.amount.checked_mul(1_000_000_000) else {
        return Err("--amount is too large".to_string());
    };
    let (_, secrets) = open(stake.keystores, stake.passwords, stake.name)?;
    Ok(post_quantum::deposit(
        &Spec::mainnet(Fork::Izar),
        &secrets.public_key,
        &secrets.vrf_root,
        &stake.address,
        stake.sweep_threshold,
        gwei,
    ))
}

pub fn deposit(stake: &Stake) -> Result<(), String> {
    let call = call(stake)?;
    let text = format!(
        "This goes to the network's deposit contract with exactly {} ETH, but only once Izar is \
         there: before that, the stake is lost. All that is paid out goes to {}, and nothing can \
         change that later.\n{}\n",
        stake.amount,
        json::to_hex(&stake.address),
        json::to_hex(&call)
    );
    stdout()
        .write_all(text.as_bytes())
        .map_err(|error| format!("stdout: {error}"))
}
