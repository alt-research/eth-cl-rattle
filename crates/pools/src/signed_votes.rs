// Votes from Izar on. Each has a signature of its own, also in a block (EIP-8530), and only the
// core and the orbit of an epoch vote (EIP-8558). So nothing is added up here: what matters is
// which votes to take, since a block only has room for so many signatures.

use crate::attestations::{MOST_DATA_PER_SLOT, credited, flags_for};
use table::Table;
use transition::math::{remainder, square_root};
use transition::{Invalid, Outcome, Step, ensure};
use types::network::SingleAttestation;
use types::{Attestation, AttestationData, Bits, PqSignature, Root, Seq, Spec, Ssz};

#[derive(Clone)]
struct Vote {
    committee: u64,
    /// Where the validator is in its committee.
    place: usize,
    /// The key that the signature was checked with. A state in which the validator has another
    /// one can't use it.
    key: [u8; 40],
    signature: PqSignature,
}

/// The votes for the same data.
#[derive(Clone)]
struct Entry {
    data: AttestationData,
    /// The block that decided who is in which committee.
    decision: Root,
    /// How many members the committees have that someone voted in.
    sizes: Vec<(u64, usize)>,
    /// By the validator. A slot has a few hundred at most.
    votes: Vec<(u64, Vote)>,
}

/// Votes for a while, by the root of their data.
pub struct SignedVotes {
    entries: Table<Root, Entry>,
}

/// Which data comes first in a block, by the specification: that of the slot before, then what
/// is still in time for the source, then what is for the last epoch. The oldest of each comes
/// first, since its time ends first, and of a slot what most voted for.
type Rank = (u64, u64, usize);

fn rank(step: &Step, entry: &Entry) -> Rank {
    let slot = entry.data.slot;
    let delay = step.state.slot.saturating_sub(slot);
    let class = if delay <= step.s.min_attestation_inclusion_delay {
        0
    } else if delay <= square_root(step.s.slots_per_epoch) {
        1
    } else if entry.data.target.epoch < step.current_epoch() {
        2
    } else {
        3
    };
    (class, slot, usize::MAX.saturating_sub(entry.votes.len()))
}

impl Entry {
    /// Some of the votes as one attestation.
    fn together(&self, s: &Spec, mut votes: Vec<(u64, Vote)>) -> Attestation {
        // The bits of the committees come in their order, and the signatures in that of the
        // validators.
        votes.sort_by_key(|(attester, _)| *attester);
        let mut sizes = self.sizes.clone();
        sizes.sort();
        let mut attestation = Attestation::zero(s);
        let mut places = Vec::new();
        let mut length = 0usize;
        for (index, size) in &sizes {
            let mut is_there = false;
            for (_, vote) in &votes {
                if vote.committee == *index {
                    is_there = true;
                    places.push(length.saturating_add(vote.place));
                }
            }
            if is_there {
                attestation.committee_bits.set(*index as usize, true);
                length = length.saturating_add(*size);
            }
        }
        let mut bits = Bits::zeros(length);
        for place in places {
            bits.set(place, true);
        }
        let mut signatures = Vec::with_capacity(votes.len());
        for (_, vote) in votes {
            signatures.push(vote.signature);
        }
        attestation.aggregation_bits = bits;
        attestation.data = self.data;
        attestation.pq_signatures = Seq::new(signatures);
        attestation
    }
}

impl Default for SignedVotes {
    fn default() -> SignedVotes {
        SignedVotes::new()
    }
}

impl SignedVotes {
    pub fn new() -> SignedVotes {
        SignedVotes {
            entries: Table::new(),
        }
    }

    /// How many different things were voted for.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Adds the vote of one validator. The state is one of Izar after the block that it votes
    /// for, and has to know the committees of its epoch. Says whether the vote is new.
    pub fn add(&mut self, step: &mut Step, vote: &SingleAttestation) -> Outcome<bool> {
        let data = &vote.data;
        let members = step.committee(data.slot, vote.committee_index)?;
        let mut place = members.len();
        let mut i = 0usize;
        for member in &members {
            if *member == vote.attester_index {
                place = i;
            }
            i = i.saturating_add(1);
        }
        ensure(place < members.len(), "an attester isn't in the committee")?;
        let key = step.validator(vote.attester_index)?.pq_pubkey();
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
                return Ok(false);
            }
            let entry = Entry {
                data: *data,
                decision,
                sizes: Vec::new(),
                votes: Vec::new(),
            };
            self.entries.insert(root, entry);
        }
        let Some(entry) = self.entries.get_mut(&root) else {
            return Ok(false);
        };
        for (attester, _) in &entry.votes {
            if *attester == vote.attester_index {
                return Ok(false);
            }
        }
        let mut is_known = false;
        for (index, _) in &entry.sizes {
            is_known = is_known || *index == vote.committee_index;
        }
        if !is_known {
            entry.sizes.push((vote.committee_index, members.len()));
        }
        let new = Vote {
            committee: vote.committee_index,
            place,
            key,
            signature: vote.pq_signature.clone(),
        };
        entry.votes.push((vote.attester_index, new));
        Ok(true)
    }

    /// The votes as attestations, for all data or only for those of a slot or a committee. For
    /// whoever wants to look at them.
    pub fn list(&self, s: &Spec, slot: Option<u64>, committee: Option<u64>) -> Vec<Attestation> {
        let mut found = Vec::new();
        for (_, entry) in self.entries.entries() {
            if slot.is_some_and(|slot| slot != entry.data.slot) {
                continue;
            }
            let mut votes = Vec::new();
            for (attester, vote) in &entry.votes {
                if committee.is_none_or(|committee| committee == vote.committee) {
                    votes.push((*attester, vote.clone()));
                }
            }
            if !votes.is_empty() {
                found.push(entry.together(s, votes));
            }
        }
        found
    }

    /// The attestations for a block for the state's slot, with at most `room` signatures. The
    /// state is the one before the block. A vote is only taken if it brings its validator
    /// something that no vote before it did.
    pub fn choose(&self, step: &mut Step, room: u64) -> Outcome<Vec<Attestation>> {
        let mut credited = credited(step)?;
        let mut ranked = Vec::new();
        for (_, entry) in self.entries.entries() {
            if let Some(flags) = flags_for(step, &entry.data, &entry.decision) {
                ranked.push((rank(step, entry), flags, entry));
            }
        }
        ranked.sort_by_key(|(rank, _, _)| *rank);
        let mut room = room;
        let mut orbit_room = step.s.max_orbit_attestation_signatures_per_block;
        let mut chosen = Vec::new();
        for (_, flags, entry) in ranked {
            if chosen.len() as u64 >= step.s.max_attestations_izar {
                break;
            }
            let data = &entry.data;
            let mut committees = Vec::new();
            for (index, _) in &entry.sizes {
                committees.push((*index, step.committee(data.slot, *index)?));
            }
            let mut votes = Vec::new();
            for (attester, vote) in &entry.votes {
                if room == 0 {
                    break;
                }
                let known = credited.of(data.target.epoch);
                let Some(known) = known.get_mut(*attester as usize) else {
                    continue;
                };
                if flags & !*known == 0 || !is_member(&committees, *attester, vote) {
                    continue;
                }
                if step.validator(*attester)?.pq_pubkey() != vote.key {
                    continue;
                }
                if step.is_in_orbit(data.target.epoch, *attester)? {
                    if orbit_room == 0 {
                        continue;
                    }
                    orbit_room = orbit_room.saturating_sub(1);
                }
                room = room.saturating_sub(1);
                *known |= flags;
                votes.push((*attester, vote.clone()));
            }
            if !votes.is_empty() {
                chosen.push(entry.together(&step.s, votes));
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

/// Whether a validator is where it was in its committee when it voted.
fn is_member(committees: &[(u64, Vec<u64>)], attester: u64, vote: &Vote) -> bool {
    for (index, members) in committees {
        if *index == vote.committee {
            return members.get(vote.place) == Some(&attester);
        }
    }
    false
}
