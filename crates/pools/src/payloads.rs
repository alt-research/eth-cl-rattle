// What the payload committee says of a block's payload: whether it was there in time, and
// whether its blobs were (EIP-7732).

use crate::votes::{Group, decoded};
use bls::Signature;
use table::Table;
use transition::{Outcome, Step, ensure};
use types::network::PayloadAttestationMessage;
use types::{PayloadAttestation, PayloadAttestationData, Root, Spec, Ssz, shape};

/// How many different things are kept for a slot. Of each block there are only four to say.
const MOST_DATA_PER_SLOT: usize = 64;

/// How many slots back signatures are kept. A block has those of the slot before.
const SLOTS_KEPT: u64 = 2;

/// By the slot, the block, and the two answers as bits.
type Key = (u64, Root, u64);

#[derive(Clone)]
struct Entry {
    data: PayloadAttestationData,
    signers: Group<shape::PtcSize>,
}

pub struct PayloadAttestations {
    entries: Table<Key, Entry>,
}

impl Default for PayloadAttestations {
    fn default() -> PayloadAttestations {
        PayloadAttestations::new()
    }
}

fn key(data: &PayloadAttestationData) -> Key {
    let answers = (data.payload_present as u64) | ((data.blob_data_available as u64) << 1);
    (data.slot, data.beacon_block_root, answers)
}

/// All signatures for the same, put together. `None` if they cancel out, since other
/// clients refuse such a sum.
fn aggregate(s: &Spec, entry: &Entry) -> Option<(usize, PayloadAttestation)> {
    let choice = entry.signers.most()?;
    let signature = bls::Signature::aggregate(&choice.signatures);
    if signature.is_infinity() {
        return None;
    }
    let mut attestation = PayloadAttestation::zero(s);
    attestation.data = entry.data;
    attestation.signature = signature.to_bytes();
    attestation.aggregation_bits = choice.bits;
    Some((attestation.aggregation_bits.count(), attestation))
}

/// Puts those with the most signatures first.
fn sorted(mut found: Vec<(usize, PayloadAttestation)>) -> Vec<PayloadAttestation> {
    found.sort_by_key(|(count, _)| usize::MAX.saturating_sub(*count));
    let mut list = Vec::with_capacity(found.len());
    for (_, attestation) in found {
        list.push(attestation);
    }
    list
}

impl PayloadAttestations {
    pub fn new() -> PayloadAttestations {
        PayloadAttestations {
            entries: Table::new(),
        }
    }

    /// Adds the signature of one member. Whoever has several places in the committee
    /// signs for each of them. The state has to know the committee of the slot. `known`
    /// is the signature if it is decoded already. Says whether it is new.
    pub fn add(
        &mut self,
        step: &Step,
        signed: &PayloadAttestationMessage,
        known: Option<Signature>,
    ) -> Outcome<bool> {
        let data = &signed.data;
        let committee = step.ptc(data.slot)?;
        let size = committee.len();
        let mut places = Vec::new();
        let mut place = 0usize;
        for member in committee.iter() {
            if *member == signed.validator_index {
                places.push(place);
            }
            place = place.saturating_add(1);
        }
        ensure(
            !places.is_empty(),
            "a validator isn't in the payload committee",
        )?;
        let signature = decoded(&signed.signature, known)?;
        let key = key(data);
        if !self.entries.contains(&key) {
            let mut count = 0usize;
            for (known, _) in self.entries.entries() {
                if known.0 == data.slot {
                    count = count.saturating_add(1);
                }
            }
            if count >= MOST_DATA_PER_SLOT {
                return Ok(false);
            }
            let entry = Entry {
                data: *data,
                signers: Group::new(size),
            };
            self.entries.insert(key, entry);
        }
        let Some(entry) = self.entries.get_mut(&key) else {
            return Ok(false);
        };
        let mut is_new = false;
        for place in places {
            if entry.signers.add_single(place, signature) {
                is_new = true;
            }
        }
        Ok(is_new)
    }

    /// What a block that builds on this one has to say of its payload. It is `slot` that
    /// the signatures were made in.
    pub fn choose(&self, s: &Spec, slot: u64, block_root: &Root) -> Vec<PayloadAttestation> {
        let mut found = Vec::new();
        for (key, entry) in self.entries.entries() {
            if key.0 == slot
                && key.1 == *block_root
                && let Some(attestation) = aggregate(s, entry)
            {
                found.push(attestation);
            }
        }
        let mut list = sorted(found);
        list.truncate(s.max_payload_attestations as usize);
        list
    }

    /// Everything that is known, of one slot or of all.
    pub fn list(&self, s: &Spec, slot: Option<u64>) -> Vec<PayloadAttestation> {
        let mut found = Vec::new();
        for (key, entry) in self.entries.entries() {
            let is_wanted = match slot {
                Some(slot) => key.0 == slot,
                None => true,
            };
            if is_wanted && let Some(attestation) = aggregate(s, entry) {
                found.push(attestation);
            }
        }
        sorted(found)
    }

    /// Forgets the signatures that are of no use from a slot on.
    pub fn prune(&mut self, slot: u64) {
        self.entries
            .retain(|key, _| key.0.saturating_add(SLOTS_KEPT) >= slot);
    }
}
