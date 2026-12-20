// What is worth keeping from one state to the next: decompressed keys, where
// validators are, and shuffled committees. All of it is either checked against
// the state when it is used, or belongs to a name that commits to its content.

use crate::committees::Committees;
use crate::math::{Invalid, Outcome, ensure};
use bls::{PublicKey, SignatureSet};
use table::Table;
use types::{Pubkey, Root, Signature, Validator};

/// How many epochs' committees are kept.
const COMMITTEES_KEPT: usize = 8;

pub struct Shared {
    keys: Table<Pubkey, Option<PublicKey>>,
    places: Table<Pubkey, usize>,
    pub(crate) committees: Vec<Committees>,
}

impl Shared {
    pub fn new() -> Shared {
        Shared {
            keys: Table::new(),
            places: Table::new(),
            committees: Vec::new(),
        }
    }

    /// A public key as a point, if it is one that signatures can be checked
    /// with.
    pub fn key(&mut self, pubkey: &Pubkey) -> Option<PublicKey> {
        if let Some(known) = self.keys.get(pubkey) {
            return *known;
        }
        let key = PublicKey::from_bytes(pubkey);
        self.keys.insert(*pubkey, key);
        key
    }

    fn key_list(&mut self, pubkeys: &[Pubkey]) -> Outcome<Vec<PublicKey>> {
        let mut keys = Vec::with_capacity(pubkeys.len());
        for pubkey in pubkeys {
            match self.key(pubkey) {
                Some(key) => keys.push(key),
                None => return Err(Invalid("a public key is no valid point")),
            }
        }
        Ok(keys)
    }

    /// What has to hold for a message that several validators signed.
    pub fn signature_set(
        &mut self,
        pubkeys: &[Pubkey],
        message: &Root,
        signature: &Signature,
    ) -> Outcome<SignatureSet> {
        ensure(!pubkeys.is_empty(), "a signature has no signers")?;
        let keys = self.key_list(pubkeys)?;
        match SignatureSet::new(&keys, message, signature) {
            Some(set) => Ok(set),
            None => Err(Invalid("a signature is no valid point")),
        }
    }

    /// Whether one validator signed a message.
    pub fn is_signed(&mut self, pubkey: &Pubkey, message: &Root, signature: &Signature) -> bool {
        match self.signature_set(&[*pubkey], message, signature) {
            Ok(set) => bls::verify_batch(&[set]),
            Err(_) => false,
        }
    }

    /// The sum of public keys. It is part of the state, so it matters even when
    /// signatures aren't checked.
    pub fn aggregate_key(&mut self, pubkeys: &[Pubkey]) -> Outcome<Pubkey> {
        let keys = self.key_list(pubkeys)?;
        match bls::eth_aggregate_pubkeys(&keys) {
            Some(sum) => Ok(sum),
            None => Err(Invalid("there are no keys to add up")),
        }
    }

    /// The index of the validator with a public key.
    pub fn place(&mut self, validators: &[Validator], pubkey: &Pubkey) -> Option<usize> {
        if let Some(place) = self.known_place(validators, pubkey) {
            return Some(place);
        }
        let mut i = 0;
        while i < validators.len() {
            if validators[i].pubkey == *pubkey {
                self.places.insert(*pubkey, i);
                return Some(i);
            }
            i += 1;
        }
        None
    }

    /// The same, if it was found before and is still right.
    fn known_place(&self, validators: &[Validator], pubkey: &Pubkey) -> Option<usize> {
        let place = *self.places.get(pubkey)?;
        if validators.get(place)?.pubkey == *pubkey {
            Some(place)
        } else {
            None
        }
    }

    /// The same for many keys, with one look at each validator.
    pub fn places(&mut self, validators: &[Validator], pubkeys: &[Pubkey]) -> Outcome<Vec<usize>> {
        // Keys that have to be found, and whether that is done.
        let mut missing: Table<Pubkey, bool> = Table::new();
        for pubkey in pubkeys {
            if self.known_place(validators, pubkey).is_none() {
                missing.insert(*pubkey, false);
            }
        }
        let mut left = missing.len();
        let mut i = 0;
        while i < validators.len() && left > 0 {
            let pubkey = validators[i].pubkey;
            if let Some(false) = missing.get(&pubkey) {
                missing.insert(pubkey, true);
                self.places.insert(pubkey, i);
                left -= 1;
            }
            i += 1;
        }
        let mut places = Vec::with_capacity(pubkeys.len());
        for pubkey in pubkeys {
            match self.known_place(validators, pubkey) {
                Some(place) => places.push(place),
                None => return Err(Invalid("no validator has this key")),
            }
        }
        Ok(places)
    }

    /// The committees of an epoch, by the last block that decided them.
    pub(crate) fn find_committees(&self, epoch: u64, decision: &Root) -> Option<usize> {
        let committees = &self.committees[..];
        let mut i = 0;
        while i < committees.len() {
            if committees[i].epoch == epoch && committees[i].decision == *decision {
                return Some(i);
            }
            i += 1;
        }
        None
    }

    /// Gives the place of what it keeps.
    pub(crate) fn keep_committees(&mut self, committees: Committees) -> usize {
        if self.committees.len() >= COMMITTEES_KEPT && !self.committees.is_empty() {
            self.committees.remove(0);
        }
        let place = self.committees.len();
        self.committees.push(committees);
        place
    }
}

impl Default for Shared {
    fn default() -> Shared {
        Shared::new()
    }
}
