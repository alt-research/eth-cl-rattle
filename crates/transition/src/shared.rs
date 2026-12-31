// What is worth keeping from one state to the next: decompressed keys, where
// validators are, and shuffled committees. All of it is either checked against
// the state when it is used, or belongs to a name that commits to its content.

use crate::committees::Committees;
use crate::math::{Invalid, Outcome, divide, ensure};
use crate::validators::is_active;
use crate::weights::Weights;
use bls::{HalfKey, KeySum, PublicKey, SignatureSet};
use std::sync::Arc;
use table::Table;
use types::{Fork, PqPubkey, Pubkey, Root, Signature, Spec, Validator, Validators};

/// How many epochs' committees are kept.
const COMMITTEES_KEPT: usize = 8;

/// For how many validators it is kept where their key is. That is as many as
/// the registry can hold in the first place.
const PLACES_KEPT: usize = 1 << 40;

pub struct Shared {
    /// Siblings of slot zero in the first historical commitment. A cache
    /// only: consumers must verify it against their own finalized state.
    pub genesis_branch: Vec<Root>,
    /// A large network has more than a million, so only the half of each is kept that its bytes
    /// don't hold.
    keys: Table<Pubkey, HalfKey>,
    /// Where the key of the validator with each index is among the entries of
    /// `keys`, plus one, or zero. It is checked against the public key whenever
    /// it is used, so it may be out of date.
    key_places: Vec<u32>,
    places: Table<Pubkey, usize>,
    pq_places: Table<PqPubkey, usize>,
    pub(crate) committees: Vec<Committees>,
    pub(crate) weights: Vec<Weights>,
}

/// Public keys that were decompressed together, each with its bytes. Only `of`
/// makes one, so no key can end up under other bytes. It can be made on
/// another thread than the one that takes it.
pub struct KeyBatch {
    pairs: Vec<(Pubkey, Option<PublicKey>)>,
}

impl KeyBatch {
    pub fn of(pubkeys: &[Pubkey]) -> KeyBatch {
        let keys = PublicKey::from_bytes_all(pubkeys);
        let mut pairs = Vec::with_capacity(pubkeys.len());
        let mut i = 0;
        while i < pubkeys.len() {
            if let (Some(pubkey), Some(key)) = (pubkeys.get(i), keys.get(i)) {
                pairs.push((*pubkey, *key));
            }
            i += 1;
        }
        KeyBatch { pairs }
    }

    /// Keys whose points were saved, with the coordinates that `saved` gave. A key is left
    /// out unless its point lies on the curve and is compressed to its bytes, which makes
    /// it the point that decompressing them finds. That point isn't checked to be in G1
    /// again, so this is only for keys that a registry of validators has, which got there
    /// with a deposit that was checked. A key that is left out can be decompressed.
    pub fn of_saved(saved: &[(Pubkey, [u8; 96])]) -> KeyBatch {
        let mut pairs = Vec::with_capacity(saved.len());
        for (pubkey, coordinates) in saved {
            if let Some(key) = PublicKey::from_coordinates(pubkey, coordinates) {
                pairs.push((*pubkey, Some(key)));
            }
        }
        KeyBatch { pairs }
    }

    /// The keys that are points, with their coordinates, to be saved.
    pub fn saved(&self) -> Vec<(Pubkey, [u8; 96])> {
        let mut saved = Vec::with_capacity(self.pairs.len());
        for (pubkey, key) in &self.pairs {
            if let Some(key) = key {
                saved.push((*pubkey, key.to_coordinates()));
            }
        }
        saved
    }

    /// How many keys it has.
    pub fn len(&self) -> usize {
        self.pairs.len()
    }

    pub fn is_empty(&self) -> bool {
        self.pairs.is_empty()
    }
}

impl Shared {
    pub fn new() -> Shared {
        Shared {
            genesis_branch: Vec::new(),
            keys: Table::new(),
            key_places: Vec::new(),
            places: Table::new(),
            pq_places: Table::new(),
            committees: Vec::new(),
            weights: Vec::new(),
        }
    }

    /// Another one with the same committees and nothing else, for a thread that answers
    /// questions about states. It takes no time to make.
    pub fn with_committees_of(other: &Shared) -> Shared {
        let mut shared = Shared::new();
        for committees in &other.committees {
            shared.committees.push(committees.copy());
        }
        shared
    }

    /// A public key as a point, if it is one that signatures can be checked
    /// with.
    pub fn key(&mut self, pubkey: &Pubkey) -> Option<PublicKey> {
        if let Some(known) = self.keys.get(pubkey) {
            return known.with(pubkey);
        }
        let key = PublicKey::from_bytes(pubkey);
        self.keys.insert(*pubkey, HalfKey::of(&key));
        key
    }

    /// The same for the public key of the validator with an index, if it was
    /// seen for that index. That needs no hash of the public key.
    pub fn known_key_at(&self, index: usize, pubkey: &Pubkey) -> Option<Option<PublicKey>> {
        let place = (*self.key_places.get(index)? as usize).wrapping_sub(1);
        let (known, key) = self.keys.entries().get(place)?;
        if *known == *pubkey {
            Some(key.with(pubkey))
        } else {
            None
        }
    }

    /// The same, whether it was seen or not.
    pub fn key_at(&mut self, index: usize, pubkey: &Pubkey) -> Option<PublicKey> {
        if let Some(key) = self.known_key_at(index, pubkey) {
            return key;
        }
        let key = self.key(pubkey);
        if let Some(place) = self.keys.place_of(pubkey) {
            if index < PLACES_KEPT && place < u32::MAX as usize {
                if self.key_places.len() <= index {
                    self.key_places.resize(index.saturating_add(1), 0);
                }
                if let Some(kept) = self.key_places.get_mut(index) {
                    *kept = (place as u32).saturating_add(1);
                }
            }
        }
        key
    }

    /// The sum of the keys of each group of validators. `None` for one with a key that wasn't
    /// seen for its validator yet, or that is no valid point.
    pub fn sums_of(&self, validators: &Validators, groups: &[&[u64]]) -> Vec<Option<KeySum>> {
        let mut count = 0usize;
        for group in groups {
            count = count.saturating_add(group.len());
        }
        let mut keys = Vec::with_capacity(count);
        let mut counts = Vec::with_capacity(groups.len());
        let mut are_known = Vec::with_capacity(groups.len());
        for group in groups {
            let before = keys.len();
            let is_known = self.push_keys(validators, group, &mut keys);
            if !is_known {
                keys.truncate(before);
            }
            counts.push(keys.len().saturating_sub(before));
            are_known.push(is_known);
        }
        let mut sums = Vec::with_capacity(groups.len());
        for (sum, is_known) in bls::key_sums(&keys, &counts).into_iter().zip(are_known) {
            sums.push(if is_known { Some(sum) } else { None });
        }
        sums
    }

    /// Whether the keys of all members were known. Then they are pushed.
    fn push_keys(
        &self,
        validators: &Validators,
        members: &[u64],
        keys: &mut Vec<PublicKey>,
    ) -> bool {
        for member in members {
            let place = *member as usize;
            let known = match validators.get(place) {
                Some(validator) => self.known_key_at(place, &validator.pubkey),
                None => None,
            };
            match known {
                Some(Some(key)) => keys.push(key),
                _ => return false,
            }
        }
        true
    }

    /// Learns the keys of some validators, and which is whose.
    pub(crate) fn learn_places(&mut self, validators: &Validators, members: &[u64]) {
        let mut new = Vec::new();
        for member in members {
            let place = *member as usize;
            if let Some(validator) = validators.get(place)
                && self.known_key_at(place, &validator.pubkey).is_none()
            {
                new.push((place, validator.pubkey));
            }
        }
        let mut pubkeys = Vec::with_capacity(new.len());
        for (_, pubkey) in &new {
            pubkeys.push(*pubkey);
        }
        self.learn_keys(&pubkeys);
        for (place, pubkey) in &new {
            self.key_at(*place, pubkey);
        }
    }

    /// Keeps the sum of the keys of a whole committee, if the committees are kept that this
    /// block decided.
    pub(crate) fn keep_key_sum(
        &mut self,
        s: &Spec,
        slot: u64,
        decision: &Root,
        index: u64,
        sum: KeySum,
    ) {
        let epoch = divide(slot, s.slots_per_epoch);
        if let Some(place) = self.find_committees(epoch, decision, s.has(Fork::Izar))
            && let Some(committees) = self.committees.get_mut(place)
        {
            committees.keep_key_sum(s, slot, index, sum);
        }
    }

    /// Decompresses those of the public keys that are new, all at once. With
    /// many of them, each takes less than half as long as by itself.
    pub fn learn_keys(&mut self, pubkeys: &[Pubkey]) {
        let mut new = Vec::new();
        for pubkey in pubkeys {
            if self.keys.get(pubkey).is_none() {
                new.push(*pubkey);
            }
        }
        let keys = PublicKey::from_bytes_all(&new);
        let mut i = 0;
        while i < new.len() {
            if let Some(key) = keys.get(i) {
                self.keys.insert(new[i], HalfKey::of(key));
            }
            i += 1;
        }
    }

    /// The public keys of the validators that are active at an epoch, and
    /// that aren't decompressed yet. From Izar on, validators have none of this kind.
    pub fn new_keys(&self, validators: &Validators, epoch: u64) -> Vec<Pubkey> {
        let mut new = Vec::new();
        for page in validators.pages() {
            for validator in page.iter() {
                if is_active(validator, epoch)
                    && validator.pubkey != [0; 48]
                    && self.keys.get(&validator.pubkey).is_none()
                {
                    new.push(validator.pubkey);
                }
            }
        }
        new
    }

    /// Keeps keys that were decompressed elsewhere.
    pub fn take_keys(&mut self, batch: &KeyBatch) {
        for pair in &batch.pairs {
            self.keys.insert(pair.0, HalfKey::of(&pair.1));
        }
    }

    /// Where the keys of the validators on some pages of a registry are, for `take_places`. This
    /// changes nothing, so several threads can each look for those of some pages.
    pub fn find_places(&self, pages: &[Arc<Vec<Validator>>]) -> Vec<u32> {
        let mut places = Vec::new();
        for page in pages {
            for validator in page.iter() {
                let place = match self.keys.place_of(&validator.pubkey) {
                    Some(place) if place < u32::MAX as usize => (place as u32).saturating_add(1),
                    _ => 0,
                };
                places.push(place);
            }
        }
        places
    }

    /// Remembers where the keys of all validators are, from the first one on.
    pub fn take_places(&mut self, places: Vec<u32>) {
        if places.len() <= PLACES_KEPT {
            self.key_places = places;
        }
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

    /// The index of the validator with a public key. `first` says how many validators, from the
    /// first one on, are known not to have it.
    pub(crate) fn place(
        &mut self,
        validators: &Validators,
        pubkey: &Pubkey,
        first: usize,
    ) -> Option<usize> {
        if let Some(place) = self.known_place(validators, pubkey) {
            return Some(place);
        }
        let mut i = 0usize;
        for page in validators.pages() {
            let end = i.saturating_add(page.len());
            if end <= first {
                i = end;
                continue;
            }
            for validator in page.iter() {
                if validator.pubkey == *pubkey {
                    self.places.insert(*pubkey, i);
                    return Some(i);
                }
                i = i.saturating_add(1);
            }
        }
        None
    }

    /// The same for a key from Izar on.
    pub(crate) fn pq_place(
        &mut self,
        validators: &Validators,
        key: &PqPubkey,
        first: usize,
    ) -> Option<usize> {
        if let Some(place) = self.pq_places.get(key)
            && let Some(validator) = validators.get(*place)
            && validator.pq_pubkey() == *key
        {
            return Some(*place);
        }
        let mut i = 0usize;
        for page in validators.pages() {
            let end = i.saturating_add(page.len());
            if end <= first {
                i = end;
                continue;
            }
            for validator in page.iter() {
                if validator.pq_pubkey() == *key {
                    self.pq_places.insert(*key, i);
                    return Some(i);
                }
                i = i.saturating_add(1);
            }
        }
        None
    }

    /// The same as `place`, if it was found before and is still right.
    fn known_place(&self, validators: &Validators, pubkey: &Pubkey) -> Option<usize> {
        let place = *self.places.get(pubkey)?;
        if validators.get(place)?.pubkey == *pubkey {
            Some(place)
        } else {
            None
        }
    }

    /// Finds the validators with some public keys, for `known_place`, with one look at each
    /// validator. Gives the keys that none of them has.
    pub(crate) fn look_for(&mut self, validators: &Validators, pubkeys: &[Pubkey]) -> Vec<Pubkey> {
        // Keys that have to be found, and whether that is done.
        let mut missing: Table<Pubkey, bool> = Table::new();
        for pubkey in pubkeys {
            if self.known_place(validators, pubkey).is_none() {
                missing.insert(*pubkey, false);
            }
        }
        let mut left = missing.len();
        if left == 0 {
            return Vec::new();
        }
        // Most validators have none of the keys, and two bytes of theirs show it.
        let mut may_be = vec![false; 1 << 16];
        for (pubkey, _) in missing.entries() {
            if let Some(may_be) = may_be.get_mut(two_bytes(pubkey)) {
                *may_be = true;
            }
        }
        let mut i = 0usize;
        for page in validators.pages() {
            if left == 0 {
                break;
            }
            for validator in page.iter() {
                if let Some(true) = may_be.get(two_bytes(&validator.pubkey))
                    && let Some(false) = missing.get(&validator.pubkey)
                {
                    missing.insert(validator.pubkey, true);
                    self.places.insert(validator.pubkey, i);
                    left = left.saturating_sub(1);
                }
                i = i.saturating_add(1);
            }
        }
        let mut absent = Vec::new();
        for (pubkey, is_found) in missing.entries() {
            if !*is_found {
                absent.push(*pubkey);
            }
        }
        absent
    }

    /// The indices of the validators with some public keys.
    pub fn places(&mut self, validators: &Validators, pubkeys: &[Pubkey]) -> Outcome<Vec<usize>> {
        self.look_for(validators, pubkeys);
        let mut places = Vec::with_capacity(pubkeys.len());
        for pubkey in pubkeys {
            match self.known_place(validators, pubkey) {
                Some(place) => places.push(place),
                None => return Err(Invalid("no validator has this key")),
            }
        }
        Ok(places)
    }

    /// The committees of an epoch, by the last block that decided them, and by whether they
    /// are made of an attesting set.
    pub(crate) fn find_committees(
        &self,
        epoch: u64,
        decision: &Root,
        is_set: bool,
    ) -> Option<usize> {
        let committees = &self.committees[..];
        let mut i = 0;
        while i < committees.len() {
            if committees[i].epoch == epoch
                && committees[i].decision == *decision
                && committees[i].is_set == is_set
            {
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

    /// Forgets the sums of the committees' public keys, which doesn't change
    /// any result. It is for measuring a block whose committees are new.
    pub fn forget_key_sums(&mut self) {
        for committees in &mut self.committees {
            committees.forget_key_sums();
        }
    }
}

/// A part of a public key that differs between most of them. The first byte has flags.
fn two_bytes(pubkey: &Pubkey) -> usize {
    u16::from_le_bytes([pubkey[1], pubkey[2]]) as usize
}

impl Default for Shared {
    fn default() -> Shared {
        Shared::new()
    }
}
