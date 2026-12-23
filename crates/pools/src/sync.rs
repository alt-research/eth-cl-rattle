// Signatures of the sync committee for the head.

use crate::votes::Group;
use bls::Signature;
use table::Table;
use transition::constants::{INFINITY_SIGNATURE, SYNC_COMMITTEE_SUBNET_COUNT};
use transition::{Invalid, Outcome, Step, ensure};
use types::network::{SyncCommitteeContribution, SyncCommitteeMessage};
use types::{Fork, Root, Spec, Ssz, SyncAggregate, shape};

/// For how many blocks and parts of the committee signatures of a slot are kept.
const MOST_GROUPS_PER_SLOT: usize = 1024;

/// How many slots back signatures are kept. A block has those of the slot before.
const SLOTS_KEPT: u64 = 3;

type Signers = Group<shape::SyncSubcommittee>;

/// By the slot, the block that is signed, and the part of the committee.
type Key = (u64, Root, u64);

pub struct SyncSignatures {
    groups: Table<Key, Signers>,
}

impl Default for SyncSignatures {
    fn default() -> SyncSignatures {
        SyncSignatures::new()
    }
}

fn part_size(s: &Spec) -> usize {
    (s.sync_committee_size / SYNC_COMMITTEE_SUBNET_COUNT) as usize
}

pub(crate) fn decompress(signature: &types::Signature) -> Outcome<Signature> {
    match Signature::from_bytes(signature) {
        Some(signature) => Ok(signature),
        None => Err(Invalid("a signature is no valid point")),
    }
}

impl SyncSignatures {
    pub fn new() -> SyncSignatures {
        SyncSignatures {
            groups: Table::new(),
        }
    }

    fn group(&mut self, s: &Spec, key: Key) -> Option<&mut Signers> {
        if !self.groups.contains(&key) {
            let mut count = 0usize;
            for (known, _) in self.groups.entries() {
                if known.0 == key.0 {
                    count = count.saturating_add(1);
                }
            }
            if count >= MOST_GROUPS_PER_SLOT {
                return None;
            }
            self.groups.insert(key, Group::new(part_size(s)));
        }
        self.groups.get_mut(&key)
    }

    /// Adds the signature of one member, which came on a subnet. Whoever has
    /// several places in that part of the committee signs for each of them. Says
    /// whether it's new.
    pub fn add_message(
        &mut self,
        step: &Step,
        signed: &SyncCommitteeMessage,
        subnet: u64,
    ) -> Outcome<bool> {
        ensure(
            subnet < SYNC_COMMITTEE_SUBNET_COUNT,
            "there is no such subcommittee",
        )?;
        let pubkey = step.validator(signed.validator_index)?.pubkey;
        let size = part_size(&step.s);
        let start = size.saturating_mul(subnet as usize);
        let mut places = Vec::new();
        for place in 0..size {
            let committee = &step.sync_committee_of(signed.slot).pubkeys;
            if let Some(member) = committee.get(start.saturating_add(place)) {
                if *member == pubkey {
                    places.push(place);
                }
            }
        }
        ensure(!places.is_empty(), "a validator isn't in the subcommittee")?;
        let signature = decompress(&signed.signature)?;
        let key = (signed.slot, signed.beacon_block_root, subnet);
        let Some(group) = self.group(&step.s, key) else {
            return Ok(false);
        };
        let mut is_new = false;
        for place in places {
            if group.add_single(place, signature) {
                is_new = true;
            }
        }
        Ok(is_new)
    }

    /// Adds signatures that are put together already.
    pub fn add_contribution(
        &mut self,
        s: &Spec,
        contribution: &SyncCommitteeContribution,
    ) -> Outcome<bool> {
        ensure(
            contribution.subcommittee_index < SYNC_COMMITTEE_SUBNET_COUNT,
            "there is no such subcommittee",
        )?;
        let signature = decompress(&contribution.signature)?;
        let key = (
            contribution.slot,
            contribution.beacon_block_root,
            contribution.subcommittee_index,
        );
        match self.group(s, key) {
            Some(group) => Ok(group.add_aggregate(&contribution.aggregation_bits, signature)),
            None => Ok(false),
        }
    }

    /// All signatures of a part of the committee that can be put together, for a
    /// validator whose turn it is to do that.
    pub fn contribution(
        &self,
        slot: u64,
        block_root: &Root,
        subcommittee_index: u64,
    ) -> Option<SyncCommitteeContribution> {
        let choice = self
            .groups
            .get(&(slot, *block_root, subcommittee_index))?
            .most()?;
        Some(SyncCommitteeContribution {
            slot,
            beacon_block_root: *block_root,
            subcommittee_index,
            signature: choice.signature(),
            aggregation_bits: choice.bits,
        })
    }

    /// The signatures for a block, which one that builds on it has to have. It
    /// is `slot` that they were made in. If there are none, that's valid too.
    pub fn choose(&self, s: &Spec, slot: u64, block_root: &Root) -> SyncAggregate {
        let mut aggregate = none(s);
        let size = part_size(s);
        let mut signatures = Vec::new();
        for index in 0..SYNC_COMMITTEE_SUBNET_COUNT {
            let Some(group) = self.groups.get(&(slot, *block_root, index)) else {
                continue;
            };
            let Some(choice) = group.most() else {
                continue;
            };
            let start = size.saturating_mul(index as usize);
            for place in 0..size {
                if choice.bits.get(place) {
                    let place = start.saturating_add(place);
                    aggregate.sync_committee_bits.set(place, true);
                }
            }
            signatures.extend_from_slice(&choice.signatures);
        }
        let signature = Signature::aggregate(&signatures);
        if signature.is_infinity() {
            // Nobody signed, or the signatures cancel out.
            return none(s);
        }
        aggregate.sync_committee_signature = signature.to_bytes();
        aggregate
    }

    /// Forgets the signatures that are of no use from a slot on.
    pub fn prune(&mut self, slot: u64) {
        self.groups
            .retain(|key, _| key.0.saturating_add(SLOTS_KEPT) >= slot);
    }
}

/// What a block says if nobody signed. From Izar on, it says nothing of this.
pub(crate) fn none(s: &Spec) -> SyncAggregate {
    let mut aggregate = SyncAggregate::zero(s);
    if !s.has(Fork::Izar) {
        aggregate.sync_committee_signature = INFINITY_SIGNATURE;
    }
    aggregate
}
