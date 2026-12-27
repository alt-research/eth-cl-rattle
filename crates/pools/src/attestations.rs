// Attestations until Izar: who voted for what, and which votes a block gains the most by.

use crate::votes::{Choice, Group, decoded};
use bls::Signature;
use table::Table;
use transition::constants::FLAG_WEIGHTS;
use transition::math::{divide, remainder};
use transition::{Invalid, Outcome, Step, ensure};
use types::network::SingleAttestation;
use types::{Attestation, AttestationData, Bits, Fork, Root, Spec, Ssz, shape};

/// How many different votes are kept for a slot. Honest validators have few
/// reasons to disagree, so this is far more than what is needed.
pub(crate) const MOST_DATA_PER_SLOT: usize = 256;

type Votes = Group<shape::AggregationBits>;
type Votable = Choice<shape::AggregationBits>;

/// The votes of all committees for the same data.
#[derive(Clone)]
struct Entry {
    data: AttestationData,
    /// The block that decided who is in which committee. In a state where that is
    /// another one, the bits stand for other validators.
    decision: Root,
    /// By the committee, in no order.
    committees: Vec<(u64, Votes)>,
}

/// Votes for a while, by the root of their data.
pub struct Attestations {
    entries: Table<Root, Entry>,
}

/// Which flags every validator has, as they will be after the votes that are
/// chosen so far.
pub(crate) struct Credited {
    epoch: u64,
    current: Vec<u8>,
    previous: Vec<u8>,
}

impl Credited {
    pub(crate) fn of(&mut self, epoch: u64) -> &mut Vec<u8> {
        if epoch == self.epoch {
            &mut self.current
        } else {
            &mut self.previous
        }
    }
}

/// An attestation that a block could have.
struct Candidate<'a> {
    entry: &'a Entry,
    /// Which of the committees it is for. All of them from Electra on.
    only: Option<usize>,
    /// The flags that its votes earn, as bits.
    flags: u8,
    parts: Vec<(u64, Votable)>,
    /// What it was worth when it was looked at the last time. That can only get
    /// less, since other votes may do the same.
    worth: u64,
    /// How many attestations were chosen then.
    round: usize,
}

/// The committee that an attestation is for.
fn committee_of(attestation: &Attestation) -> Outcome<u64> {
    let bits = &attestation.committee_bits;
    if bits.is_empty() {
        return Ok(attestation.data.index);
    }
    ensure(bits.count() == 1, "an attestation isn't from one committee")?;
    let mut index = 0;
    for i in 0..bits.len() {
        if bits.get(i) {
            index = i as u64;
        }
    }
    Ok(index)
}

/// Most votes of a committee as one attestation.
fn together(s: &Spec, data: &AttestationData, index: u64, group: &Votes) -> Option<Attestation> {
    let choice = group.most()?;
    let mut attestation = Attestation::zero(s);
    attestation.committee_bits.set(index as usize, true);
    attestation.data = *data;
    attestation.signature = choice.signature();
    attestation.aggregation_bits = choice.bits;
    Some(attestation)
}

/// The flags that new votes for this data earn in a block for the state's slot, as
/// bits. `None` if the block can't have them, also because another block than
/// `decision` decided who is in which committee.
pub(crate) fn flags_for(step: &Step, data: &AttestationData, decision: &Root) -> Option<u8> {
    let epoch = data.target.epoch;
    let is_near = epoch == step.current_epoch() || epoch == step.previous_epoch();
    let earliest = data
        .slot
        .checked_add(step.s.min_attestation_inclusion_delay)?;
    if !is_near || epoch != step.epoch_of(data.slot) || earliest > step.state.slot {
        return None;
    }
    let delay = step.state.slot.saturating_sub(data.slot);
    if !step.s.has(Fork::Deneb) && delay > step.s.slots_per_epoch {
        return None;
    }
    // The first Electra blocks can have votes from before it, but only those of
    // the committee with the number zero.
    if step.s.has(Fork::Electra) && !step.s.has(Fork::Gloas) && data.index != 0 {
        return None;
    }
    // From Gloas on, the index says whether the block's payload was there.
    if step.s.has(Fork::Gloas) && data.index > 1 {
        return None;
    }
    if step.decision_root(epoch) != Some(*decision) {
        return None;
    }
    let parent_slot = step.state.latest_block_header.slot;
    let earned = step.earned_flags(data, delay, parent_slot).ok()?;
    if !step.s.has(Fork::Altair) {
        // There, a vote counts once.
        return Some(1);
    }
    let mut flags = 0;
    let mut bit = 1;
    for flag in earned {
        if flag {
            flags |= bit;
        }
        bit <<= 1;
    }
    if flags == 0 { None } else { Some(flags) }
}

/// What the flags are worth together, of the 64 parts of a reward.
fn weight_of(flags: u8) -> u64 {
    let mut weight: u64 = 0;
    let mut bit = 1;
    for part in FLAG_WEIGHTS {
        if flags & bit != 0 {
            weight = weight.saturating_add(part);
        }
        bit <<= 1;
    }
    weight
}

/// The flags that validators have already in the state.
pub(crate) fn credited(step: &mut Step) -> Outcome<Credited> {
    let epoch = step.current_epoch();
    if step.s.has(Fork::Altair) {
        return Ok(Credited {
            epoch,
            current: step.state.current_epoch_participation.to_vec(),
            previous: step.state.previous_epoch_participation.to_vec(),
        });
    }
    let count = step.state.validators.len();
    let mut lists = [vec![0; count], vec![0; count]];
    let pending = [
        step.state.current_epoch_attestations.to_vec(),
        step.state.previous_epoch_attestations.to_vec(),
    ];
    for (list, attestations) in lists.iter_mut().zip(pending.iter()) {
        for attestation in attestations.iter() {
            let data = &attestation.data;
            let members = step.committee(data.slot, data.index)?;
            let mut place = 0usize;
            for member in &members {
                if attestation.aggregation_bits.get(place) {
                    if let Some(flags) = list.get_mut(*member as usize) {
                        *flags = 1;
                    }
                }
                place = place.saturating_add(1);
            }
        }
    }
    let [current, previous] = lists;
    Ok(Credited {
        epoch,
        current,
        previous,
    })
}

/// What a block gains by the vote of each member of a committee, which gives
/// `flags` to those who don't have them.
fn worths_of(step: &Step, members: &[u64], flags: u8, credited: &[u8]) -> Vec<u64> {
    let mut worths = Vec::with_capacity(members.len());
    for member in members {
        let place = *member as usize;
        let new = match credited.get(place) {
            Some(known) => flags & !*known,
            None => 0,
        };
        let worth = if new == 0 {
            0
        } else {
            match step.state.validators.get(place) {
                Some(validator) => {
                    let increment = step.s.effective_balance_increment;
                    divide(validator.effective_balance, increment).saturating_mul(weight_of(new))
                }
                None => 0,
            }
        };
        worths.push(worth);
    }
    worths
}

impl<'a> Candidate<'a> {
    /// Looks which votes to put together, after others were chosen.
    fn look(&mut self, step: &mut Step, credited: &mut Credited, round: usize) {
        let data = &self.entry.data;
        let known = credited.of(data.target.epoch);
        self.parts.clear();
        self.worth = 0;
        self.round = round;
        let mut place = 0usize;
        for (index, group) in &self.entry.committees {
            let is_wanted = match self.only {
                Some(only) => only == place,
                None => true,
            };
            place = place.saturating_add(1);
            if !is_wanted {
                continue;
            }
            let Ok(members) = step.committee(data.slot, *index) else {
                continue;
            };
            if members.len() != group.members() {
                continue;
            }
            let worths = worths_of(step, &members, self.flags, known);
            if let Some(choice) = group.choose(&worths) {
                self.worth = self.worth.saturating_add(choice.worth);
                self.parts.push((*index, choice));
            }
        }
        // The bits of the committees have to come in their order.
        self.parts.sort_by_key(|part| part.0);
    }

    /// Notes that a block has the votes, and puts them together. `None` if the
    /// signatures cancel out, since other clients refuse such a sum.
    fn take(&self, step: &mut Step, credited: &mut Credited) -> Outcome<Option<Attestation>> {
        let data = &self.entry.data;
        let mut signatures = Vec::new();
        for (_, choice) in &self.parts {
            signatures.extend_from_slice(&choice.signatures);
        }
        let signature = Signature::aggregate(&signatures);
        if signature.is_infinity() {
            return Ok(None);
        }
        let known = credited.of(data.target.epoch);
        let mut attestation = Attestation::zero(&step.s);
        let mut length = 0usize;
        for (_, choice) in &self.parts {
            length = length.saturating_add(choice.bits.len());
        }
        let mut bits = Bits::zeros(length);
        let mut offset = 0usize;
        for (index, choice) in &self.parts {
            let members = step.committee(data.slot, *index)?;
            let mut place = 0usize;
            for member in &members {
                if choice.bits.get(place) {
                    bits.set(offset.saturating_add(place), true);
                    if let Some(flags) = known.get_mut(*member as usize) {
                        *flags |= self.flags;
                    }
                }
                place = place.saturating_add(1);
            }
            offset = offset.saturating_add(choice.bits.len());
            attestation.committee_bits.set(*index as usize, true);
        }
        attestation.aggregation_bits = bits;
        attestation.data = *data;
        attestation.signature = signature.to_bytes();
        Ok(Some(attestation))
    }
}

impl Default for Attestations {
    fn default() -> Attestations {
        Attestations::new()
    }
}

impl Attestations {
    pub fn new() -> Attestations {
        Attestations {
            entries: Table::new(),
        }
    }

    /// How many different votes there are.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// The votes of a committee for this data, which may be the first ones.
    fn group(
        &mut self,
        step: &mut Step,
        data: &AttestationData,
        index: u64,
        length: usize,
    ) -> Outcome<Option<&mut Votes>> {
        let root = data.root(&step.s);
        if !self.entries.contains(&root) {
            let Some(decision) = step.decision_root(data.target.epoch) else {
                return Err(Invalid("the committees aren't known"));
            };
            let mut count = 0usize;
            for (_, entry) in self.entries.entries() {
                if entry.data.slot == data.slot {
                    count = count.saturating_add(1);
                }
            }
            if count >= MOST_DATA_PER_SLOT {
                return Ok(None);
            }
            let entry = Entry {
                data: *data,
                decision,
                committees: Vec::new(),
            };
            self.entries.insert(root, entry);
        }
        let Some(entry) = self.entries.get_mut(&root) else {
            return Ok(None);
        };
        let mut place = entry.committees.len();
        let mut i = 0usize;
        for (known, _) in &entry.committees {
            if *known == index {
                place = i;
            }
            i = i.saturating_add(1);
        }
        if place == entry.committees.len() {
            entry.committees.push((index, Group::new(length)));
        }
        match entry.committees.get_mut(place) {
            Some((_, group)) => Ok(Some(group)),
            None => Ok(None),
        }
    }

    /// Adds the vote of one validator, from Electra on. The state is one after
    /// the block that it votes for, and has to know the committees of its epoch.
    /// `known` is its signature if it is decoded already. Says whether the vote is new.
    pub fn add_single(
        &mut self,
        step: &mut Step,
        vote: &SingleAttestation,
        known: Option<Signature>,
    ) -> Outcome<bool> {
        let members = step.committee(vote.data.slot, vote.committee_index)?;
        let mut place = members.len();
        let mut i = 0usize;
        for member in &members {
            if *member == vote.attester_index {
                place = i;
            }
            i = i.saturating_add(1);
        }
        ensure(place < members.len(), "an attester isn't in the committee")?;
        let signature = decoded(&vote.signature, known)?;
        match self.group(step, &vote.data, vote.committee_index, members.len())? {
            Some(group) => Ok(group.add_single(place, signature)),
            None => Ok(false),
        }
    }

    /// The same for votes of one committee that are put together, or before
    /// Electra for a single one, too.
    pub fn add(
        &mut self,
        step: &mut Step,
        attestation: &Attestation,
        known: Option<Signature>,
    ) -> Outcome<bool> {
        let data = &attestation.data;
        let index = committee_of(attestation)?;
        let count = step.committee(data.slot, index)?.len();
        ensure(
            attestation.aggregation_bits.len() == count,
            "an attestation's bits don't fit its committee",
        )?;
        let signature = decoded(&attestation.signature, known)?;
        match self.group(step, data, index, count)? {
            Some(group) => Ok(group.add_aggregate(&attestation.aggregation_bits, signature)),
            None => Ok(false),
        }
    }

    /// All votes of a committee that can be put together, for a validator whose
    /// turn it is to do that. `step` has the rules of the slot.
    pub fn aggregate(&self, step: &Step, data_root: &Root, index: u64) -> Option<Attestation> {
        let entry = self.entries.get(data_root)?;
        for (known, group) in &entry.committees {
            if *known == index {
                return together(&step.s, &entry.data, index, group);
            }
        }
        None
    }

    /// The same for all committees and all data, or only for those of a slot or with one
    /// index. For whoever wants to look at the votes.
    pub fn list(&self, s: &Spec, slot: Option<u64>, committee: Option<u64>) -> Vec<Attestation> {
        let mut found = Vec::new();
        for (_, entry) in self.entries.entries() {
            if slot.is_some_and(|slot| slot != entry.data.slot) {
                continue;
            }
            for (index, group) in &entry.committees {
                if committee.is_none_or(|committee| committee == *index)
                    && let Some(attestation) = together(s, &entry.data, *index, group)
                {
                    found.push(attestation);
                }
            }
        }
        found
    }

    /// The attestations that give a block for the state's slot the most. The
    /// state is the one before the block.
    ///
    /// It takes the best one again and again, and only counts what isn't in the
    /// chain or in those before it. That is a good choice but not always the best
    /// one, which would take too long to find.
    pub fn choose(&self, step: &mut Step) -> Outcome<Vec<Attestation>> {
        let is_joint = step.s.has(Fork::Electra);
        let most = if is_joint {
            step.s.max_attestations_electra
        } else {
            step.s.max_attestations
        };
        let mut credited = credited(step)?;
        let mut candidates: Vec<Candidate> = Vec::new();
        for (_, entry) in self.entries.entries() {
            let Some(flags) = flags_for(step, &entry.data, &entry.decision) else {
                continue;
            };
            // From Electra on one attestation has the votes of all committees.
            let count = if is_joint { 1 } else { entry.committees.len() };
            for place in 0..count {
                let mut candidate = Candidate {
                    entry,
                    only: if is_joint { None } else { Some(place) },
                    flags,
                    parts: Vec::new(),
                    worth: 0,
                    round: 0,
                };
                candidate.look(step, &mut credited, 0);
                if candidate.worth > 0 {
                    candidates.push(candidate);
                }
            }
        }
        let mut chosen = Vec::new();
        // In the worst case, each is looked at again after each choice.
        let tries = candidates.len().saturating_add(1);
        for _ in 0..tries.saturating_mul(most as usize) {
            if chosen.len() as u64 >= most {
                break;
            }
            let mut best = 0;
            let mut place = 0;
            let mut i = 0usize;
            for candidate in &candidates {
                if candidate.worth > best {
                    best = candidate.worth;
                    place = i;
                }
                i = i.saturating_add(1);
            }
            let Some(candidate) = candidates.get_mut(place) else {
                break;
            };
            if best == 0 {
                break;
            }
            let round = chosen.len();
            if candidate.round == round {
                match candidate.take(step, &mut credited)? {
                    Some(attestation) => chosen.push(attestation),
                    None => candidate.worth = 0,
                }
            } else {
                candidate.look(step, &mut credited, round);
            }
        }
        Ok(chosen)
    }

    /// Forgets the votes that no block from a slot on can have.
    pub fn prune(&mut self, slot: u64, slots_per_epoch: u64) {
        let start = slot.saturating_sub(remainder(slot, slots_per_epoch));
        let earliest = start.saturating_sub(slots_per_epoch);
        self.entries.retain(|_, entry| entry.data.slot >= earliest);
    }
}
