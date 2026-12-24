// The signatures of attestations, for which the public keys of all signers have to be added up
// first. That is the most work in a block. It needs nothing that the block changes, so
// `Step::apply_unchecked` only notes it, and other threads can do it meanwhile.

use crate::math::{Invalid, Outcome};
use crate::shared::Shared;
use bls::{KeySum, SignatureSet};
use types::{Bits, Root, Signature, Spec, Validators, shape};

/// How the keys of one committee's signers get added up.
pub(crate) struct Part {
    /// The committee's number in its slot.
    pub index: u64,
    /// The sum of the whole committee's keys, if it is known and of use.
    pub whole: Option<KeySum>,
    /// The group of those who signed, unless `whole` makes it needless.
    pub signed: Option<usize>,
    /// The group of the others, if most signed.
    pub others: Option<usize>,
}

/// Groups of validators whose keys get added up, one group after the other.
pub(crate) struct Groups {
    pub members: Vec<u64>,
    pub counts: Vec<usize>,
}

impl Groups {
    /// Makes a group of the members from `first` on, and gives its number.
    pub fn close(&mut self, first: usize) -> usize {
        let group = self.counts.len();
        self.counts.push(self.members.len().saturating_sub(first));
        group
    }

    /// Adds the members whose bit is as `wanted` says. The bit of the first
    /// member is the one at `offset`.
    pub fn push(
        &mut self,
        members: &[u32],
        bits: &Bits<shape::AggregationBits>,
        offset: usize,
        wanted: bool,
    ) {
        let mut i = 0usize;
        for member in members {
            if bits.get(offset.saturating_add(i)) == wanted {
                self.members.push(*member as u64);
            }
            i = i.saturating_add(1);
        }
    }
}

/// An attestation's signature, and how the keys of its signers get added up.
pub struct VoteCheck {
    pub(crate) groups: Groups,
    pub(crate) parts: Vec<Part>,
    /// The slot of the vote, and the last block that decided its committees.
    pub(crate) slot: u64,
    pub(crate) decision: Option<Root>,
    pub(crate) attesters: Vec<u64>,
    pub(crate) message: Root,
    pub(crate) signature: Signature,
}

fn sum_of(sums: &[Option<KeySum>], group: Option<usize>) -> Option<KeySum> {
    *sums.get(group?)?
}

impl VoteCheck {
    /// The validators whose keys have to be added up, group by group.
    pub fn groups(&self) -> Vec<&[u64]> {
        let mut groups = Vec::with_capacity(self.groups.counts.len());
        let mut start = 0usize;
        for count in &self.groups.counts {
            let end = start.saturating_add(*count);
            groups.push(self.groups.members.get(start..end).unwrap_or(&[]));
            start = end;
        }
        groups
    }

    /// What has to hold for the signature, by the sums of all `groups`. `None` if one that is
    /// needed is missing.
    fn set(&self, sums: &[Option<KeySum>]) -> Option<Outcome<SignatureSet>> {
        let mut with = Vec::with_capacity(self.parts.len());
        let mut without = Vec::with_capacity(self.parts.len());
        for part in &self.parts {
            match part.whole {
                Some(whole) => {
                    with.push(whole);
                    without.push(sum_of(sums, part.others)?);
                }
                None => with.push(sum_of(sums, part.signed)?),
            }
        }
        let set = match KeySum::key(&with, &without) {
            Some(key) => SignatureSet::with_key(key, &self.message, &self.signature),
            None => None,
        };
        Some(set.ok_or(Invalid("a signature is no valid point")))
    }

    /// Keeps the sums of the whole committees that this added up.
    fn keep(&self, s: &Spec, shared: &mut Shared, sums: &[Option<KeySum>]) {
        let Some(decision) = self.decision else {
            return;
        };
        for part in &self.parts {
            if part.whole.is_none()
                && let Some(signed) = sum_of(sums, part.signed)
                && let Some(others) = sum_of(sums, part.others)
            {
                let sum = signed.plus(&others);
                shared.keep_key_sum(s, self.slot, &decision, part.index, sum);
            }
        }
    }

    /// What has to hold for the signature, by the sums of all `groups` as `Shared::sums_of`
    /// gives them.
    pub(crate) fn finish(
        &self,
        s: &Spec,
        shared: &mut Shared,
        validators: &Validators,
        sums: &[Option<KeySum>],
    ) -> Outcome<SignatureSet> {
        if let Some(set) = self.set(sums) {
            self.keep(s, shared, sums);
            return set;
        }
        // Some keys weren't seen yet for their validators.
        shared.learn_places(validators, &self.groups.members);
        let sums = shared.sums_of(validators, &self.groups());
        if let Some(set) = self.set(&sums) {
            self.keep(s, shared, &sums);
            return set;
        }
        // Someone's key is no point. That only matters if they signed.
        let mut pubkeys = Vec::with_capacity(self.attesters.len());
        for index in &self.attesters {
            match validators.get(*index as usize) {
                Some(validator) => pubkeys.push(validator.pubkey),
                None => return Err(Invalid("there is no such validator")),
            }
        }
        shared.signature_set(&pubkeys, &self.message, &self.signature)
    }
}
