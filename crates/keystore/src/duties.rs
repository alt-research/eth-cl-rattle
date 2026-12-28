// Who of some validators has to do what in an epoch, worked out from a state.
//
// The answers are the same as those of `/eth/v1/validator/duties` in the Beacon
// API. They hold as long as the block named by `dependent_root` stays in the
// chain.

use transition::{Outcome, Step, ensure};
use types::{Fork, Pubkey, Root};

/// Vote once, as part of a committee.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct AttesterDuty {
    pub pubkey: Pubkey,
    pub validator_index: u64,
    pub slot: u64,
    pub committee_index: u64,
    pub committee_length: u64,
    pub committees_at_slot: u64,
    /// Its place in the committee.
    pub position: u64,
}

/// Make the block of a slot.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ProposerDuty {
    pub pubkey: Pubkey,
    pub validator_index: u64,
    pub slot: u64,
}

/// Sign the head in every slot of a period.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct SyncDuty {
    pub pubkey: Pubkey,
    pub validator_index: u64,
    /// Its places in the committee, which can be more than one.
    pub positions: Vec<u64>,
}

/// Say whether the payload of a slot came in time, from Gloas on.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct PtcDuty {
    pub pubkey: Pubkey,
    pub validator_index: u64,
    pub slot: u64,
}

/// The validators to look for, by their index.
struct Wanted {
    marks: Vec<bool>,
}

impl Wanted {
    /// There has to be a validator for each index.
    fn new(step: &Step, indices: &[u64]) -> Outcome<Wanted> {
        let mut marks = vec![false; step.state.validators.len()];
        for index in indices {
            step.validator(*index)?;
            if let Some(mark) = marks.get_mut(*index as usize) {
                *mark = true;
            }
        }
        Ok(Wanted { marks })
    }

    fn has(&self, index: u64) -> bool {
        match self.marks.get(index as usize) {
            Some(mark) => *mark,
            None => false,
        }
    }
}

/// The votes that validators have to give in an epoch, by slot and committee. It
/// is the previous, the current or the next one. Those that aren't active have
/// none.
pub fn attester_duties(step: &mut Step, epoch: u64, indices: &[u64]) -> Outcome<Vec<AttesterDuty>> {
    ensure_near(step, epoch)?;
    let wanted = Wanted::new(step, indices)?;
    let s = step.s.clone();
    let start = step.start_of(epoch)?;
    let mut duties = Vec::new();
    let committees = step.committees(epoch)?;
    for i in 0..s.slots_per_epoch {
        let slot = start.saturating_add(i);
        for index in 0..committees.per_slot {
            let members = committees.get(&s, slot, index);
            let mut position = 0;
            for member in members {
                let member = *member as u64;
                if wanted.has(member) {
                    duties.push(AttesterDuty {
                        pubkey: [0; 48],
                        validator_index: member,
                        slot,
                        committee_index: index,
                        committee_length: members.len() as u64,
                        committees_at_slot: committees.per_slot,
                        position,
                    });
                }
                position = position.saturating_add(1);
            }
        }
    }
    for duty in duties.iter_mut() {
        duty.pubkey = step.validator(duty.validator_index)?.any_key(&s);
    }
    Ok(duties)
}

/// The proposers of all slots of an epoch. It is the current one, or from Fulu
/// on also the next one.
pub fn proposer_duties(step: &Step, epoch: u64) -> Outcome<Vec<ProposerDuty>> {
    let start = step.start_of(epoch)?;
    let mut duties = Vec::new();
    for i in 0..step.s.slots_per_epoch {
        let slot = start.saturating_add(i);
        let index = step.proposer_at(slot)?;
        duties.push(ProposerDuty {
            pubkey: step.validator(index)?.any_key(&step.s),
            validator_index: index,
            slot,
        });
    }
    Ok(duties)
}

/// Which of the validators are in the sync committee of an epoch, in the order
/// of `indices`. The epoch is in the state's period or the next one. From Izar on, there are no
/// such committees.
pub fn sync_duties(step: &Step, epoch: u64, indices: &[u64]) -> Outcome<Vec<SyncDuty>> {
    ensure(
        step.s.has(Fork::Altair),
        "there are no sync committees before Altair",
    )?;
    if step.s.has(Fork::Izar) || step.s.fork_at(epoch) >= Fork::Izar {
        return Ok(Vec::new());
    }
    let length = step.s.epochs_per_sync_committee_period;
    let period = transition::math::divide(epoch, length);
    let now = transition::math::divide(step.current_epoch(), length);
    let committee = if period == now {
        &step.state.current_sync_committee
    } else {
        ensure(
            period == now.saturating_add(1),
            "the sync committee isn't known",
        )?;
        &step.state.next_sync_committee
    };
    // Going through the whole committee for each validator would take long if there are many.
    let mut places: Vec<(Pubkey, u64)> = Vec::new();
    let mut position: u64 = 0;
    for member in committee.pubkeys.iter() {
        places.push((*member, position));
        position = position.saturating_add(1);
    }
    places.sort_unstable();
    let mut duties = Vec::new();
    for index in indices {
        let pubkey = step.validator(*index)?.pubkey;
        let first = places.partition_point(|(member, _)| *member < pubkey);
        let mut positions = Vec::new();
        for (member, position) in places.get(first..).unwrap_or(&[]) {
            if *member != pubkey {
                break;
            }
            positions.push(*position);
        }
        if !positions.is_empty() {
            duties.push(SyncDuty {
                pubkey,
                validator_index: *index,
                positions,
            });
        }
    }
    Ok(duties)
}

/// The payload attestations that validators have to give in an epoch, by slot.
/// It is the previous, the current or the next one. A state before Gloas has
/// none, not even for the first epoch of Gloas. Someone can be in a committee
/// more than once, but has to sign only one message.
pub fn ptc_duties(step: &Step, epoch: u64, indices: &[u64]) -> Outcome<Vec<PtcDuty>> {
    let mut wanted = Wanted::new(step, indices)?;
    let start = step.start_of(epoch)?;
    let mut duties = Vec::new();
    for i in 0..step.s.slots_per_epoch {
        let slot = start.saturating_add(i);
        for member in step.ptc(slot)?.iter() {
            if wanted.has(*member) {
                // Nobody is in the committees of two slots.
                if let Some(mark) = wanted.marks.get_mut(*member as usize) {
                    *mark = false;
                }
                duties.push(PtcDuty {
                    pubkey: step.validator(*member)?.any_key(&step.s),
                    validator_index: *member,
                    slot,
                });
            }
        }
    }
    Ok(duties)
}

/// Upcoming slots whose block one of the validators makes, for which it can tell
/// builders its preferences (Gloas).
pub fn upcoming_proposals(step: &Step, indices: &[u64]) -> Outcome<Vec<ProposerDuty>> {
    let wanted = Wanted::new(step, indices)?;
    let mut slot = step.start_of(step.current_epoch())?;
    let mut duties = Vec::new();
    for index in step.state.proposer_lookahead.iter() {
        if slot > step.state.slot && wanted.has(*index) {
            duties.push(ProposerDuty {
                pubkey: step.validator(*index)?.any_key(&step.s),
                validator_index: *index,
                slot,
            });
        }
        slot = slot.saturating_add(1);
    }
    Ok(duties)
}

/// The block that fixed the committees of attesters of an epoch: the last one
/// before the epoch ahead of it. `None` stands for the genesis block, which the
/// state may have forgotten.
pub fn dependent_root(step: &Step, epoch: u64) -> Outcome<Option<Root>> {
    root_before(step, epoch.saturating_sub(step.s.min_seed_lookahead))
}

/// The block that fixed the proposers of an epoch. Since Fulu, it's the same as
/// for attesters. Until then, and in Fulu's first epoch, whose proposers were
/// worked out at the fork, it's the last one before the epoch.
pub fn proposer_dependent_root(step: &Step, epoch: u64) -> Outcome<Option<Root>> {
    if epoch > step.s.start_of(Fork::Fulu) {
        dependent_root(step, epoch)
    } else {
        root_before(step, epoch)
    }
}

/// The block that fixed the payload committees of an epoch, with the same
/// exception for the first epoch of Gloas.
pub fn ptc_dependent_root(step: &Step, epoch: u64) -> Outcome<Option<Root>> {
    if epoch > step.s.start_of(Fork::Gloas) {
        dependent_root(step, epoch)
    } else {
        root_before(step, epoch)
    }
}

/// The last block before an epoch.
fn root_before(step: &Step, epoch: u64) -> Outcome<Option<Root>> {
    match step.start_of(epoch)?.checked_sub(1) {
        Some(slot) => Ok(Some(step.block_root_at(slot)?)),
        None => Ok(None),
    }
}

fn ensure_near(step: &Step, epoch: u64) -> Outcome {
    let now = step.current_epoch();
    ensure(
        epoch.saturating_add(1) >= now && epoch <= now.saturating_add(1),
        "the committees of an epoch aren't known",
    )
}
