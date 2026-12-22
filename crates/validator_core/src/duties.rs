// What our validators have to do, as far as it is known.

use crate::answers::{BlockDuty, PayloadDuty, SyncDuty, VoteDuty};
use crate::events::NewHead;
use crate::signing::is_aggregator;
use slashing_protection::Root;
use types::Signature;

/// A vote to give, and the proof that its validator also aggregates, if it does.
#[derive(Clone, Copy, PartialEq, Debug)]
pub struct Vote {
    pub duty: VoteDuty,
    pub aggregates: Option<Signature>,
}

/// The votes of an epoch.
#[derive(Clone, PartialEq, Debug)]
struct Votes {
    epoch: u64,
    /// The block that fixed them.
    root: Root,
    /// For how many of our validators they were asked.
    asked: usize,
    votes: Vec<Vote>,
    /// The chain has changed since, or so a new head says.
    is_stale: bool,
}

struct Blocks {
    epoch: u64,
    blocks: Vec<BlockDuty>,
}

/// Who is in the payload committees of an epoch.
struct Payloads {
    epoch: u64,
    /// The block that fixed them.
    root: Root,
    asked: usize,
    duties: Vec<PayloadDuty>,
}

struct Period {
    period: u64,
    asked: usize,
    duties: Vec<SyncDuty>,
}

/// All that is known. It is for this epoch and the next, and for two periods.
#[derive(Default)]
pub struct Duties {
    votes: Vec<Votes>,
    blocks: Vec<Blocks>,
    payloads: Vec<Payloads>,
    periods: Vec<Period>,
}

impl Duties {
    pub fn new() -> Duties {
        Duties::default()
    }

    fn votes_of(&self, epoch: u64) -> Option<&Votes> {
        for votes in &self.votes {
            if votes.epoch == epoch {
                return Some(votes);
            }
        }
        None
    }

    /// Whether the votes of an epoch have to be asked for, for so many validators. `root` is
    /// what the node says now about the block that fixes them, if it was asked.
    pub fn needs_votes(&self, epoch: u64, asked: usize, root: Option<&Root>) -> bool {
        match self.votes_of(epoch) {
            Some(votes) => {
                votes.is_stale
                    || votes.asked != asked
                    || matches!(root, Some(root) if *root != votes.root)
            }
            None => true,
        }
    }

    /// Takes the votes of an epoch in place of those before.
    pub fn set_votes(&mut self, epoch: u64, root: Root, asked: usize, votes: Vec<Vote>) {
        self.votes.retain(|old| old.epoch != epoch);
        self.votes.push(Votes {
            epoch,
            root,
            asked,
            votes,
            is_stale: false,
        });
    }

    /// Compares the duties with a new head in an epoch. Gives whether some have to be asked
    /// for again.
    pub fn take_head(&mut self, head: &NewHead, epoch: u64) -> bool {
        let mut has_changed = false;
        for votes in self.votes.iter_mut() {
            let root = if votes.epoch == epoch {
                &head.this_epoch
            } else if votes.epoch == epoch.saturating_add(1) {
                &head.next_epoch
            } else {
                continue;
            };
            // Some nodes don't know the root and give zeros.
            if *root != [0; 32] && *root != votes.root && !votes.is_stale {
                votes.is_stale = true;
                has_changed = true;
            }
        }
        has_changed
    }

    /// The votes to give in a slot, which can come from duties that are stale: most likely
    /// they are still right, and if not then the vote just doesn't count.
    pub fn votes_at(&self, slot: u64) -> Vec<Vote> {
        let mut found = Vec::new();
        for votes in &self.votes {
            for vote in &votes.votes {
                if vote.duty.slot == slot {
                    found.push(*vote);
                }
            }
        }
        found
    }

    /// Makes a validator the aggregator of its vote in a slot, if a combined proof from the
    /// middleware of distributed validators chooses it. Gives the duty if it is new.
    pub fn choose(
        &mut self,
        validator_index: u64,
        slot: u64,
        proof: &Signature,
    ) -> Option<VoteDuty> {
        for votes in self.votes.iter_mut() {
            for vote in votes.votes.iter_mut() {
                let duty = vote.duty;
                if duty.validator_index == validator_index
                    && duty.slot == slot
                    && vote.aggregates.is_none()
                    && is_aggregator(duty.committee_length, proof)
                {
                    vote.aggregates = Some(*proof);
                    return Some(duty);
                }
            }
        }
        None
    }

    /// The votes of an epoch from a slot on, and who aggregates.
    pub fn subscriptions(&self, epoch: u64, from: u64) -> Vec<(VoteDuty, bool)> {
        let mut found = Vec::new();
        if let Some(votes) = self.votes_of(epoch) {
            for vote in &votes.votes {
                if vote.duty.slot >= from {
                    found.push((vote.duty, vote.aggregates.is_some()));
                }
            }
        }
        found
    }

    pub fn has_blocks(&self, epoch: u64) -> bool {
        for blocks in &self.blocks {
            if blocks.epoch == epoch {
                return true;
            }
        }
        false
    }

    pub fn set_blocks(&mut self, epoch: u64, blocks: Vec<BlockDuty>) {
        self.blocks.retain(|old| old.epoch != epoch);
        self.blocks.push(Blocks { epoch, blocks });
    }

    pub fn block_at(&self, slot: u64) -> Option<BlockDuty> {
        for blocks in &self.blocks {
            for block in &blocks.blocks {
                if block.slot == slot {
                    return Some(*block);
                }
            }
        }
        None
    }

    /// Whether the payload committees of an epoch have to be asked for, as in `needs_votes`.
    pub fn needs_payloads(&self, epoch: u64, asked: usize, root: Option<&Root>) -> bool {
        for known in &self.payloads {
            if known.epoch == epoch {
                return known.asked != asked || matches!(root, Some(root) if *root != known.root);
            }
        }
        true
    }

    pub fn set_payloads(&mut self, epoch: u64, root: Root, asked: usize, duties: Vec<PayloadDuty>) {
        self.payloads.retain(|old| old.epoch != epoch);
        self.payloads.push(Payloads {
            epoch,
            root,
            asked,
            duties,
        });
    }

    /// Who of ours is in the payload committee of a slot. Someone can have more than one place
    /// in it, but signs once.
    pub fn payloads_at(&self, slot: u64) -> Vec<PayloadDuty> {
        let mut found: Vec<PayloadDuty> = Vec::new();
        for known in &self.payloads {
            for duty in &known.duties {
                if duty.slot == slot && !found.contains(duty) {
                    found.push(*duty);
                }
            }
        }
        found
    }

    pub fn needs_period(&self, period: u64, asked: usize) -> bool {
        for known in &self.periods {
            if known.period == period {
                return known.asked != asked;
            }
        }
        true
    }

    pub fn set_period(&mut self, period: u64, asked: usize, duties: Vec<SyncDuty>) {
        self.periods.retain(|old| old.period != period);
        self.periods.push(Period {
            period,
            asked,
            duties,
        });
    }

    pub fn sync_duties(&self, period: u64) -> &[SyncDuty] {
        for known in &self.periods {
            if known.period == period {
                return &known.duties;
            }
        }
        &[]
    }

    /// Forgets what is over.
    pub fn forget_before(&mut self, epoch: u64, period: u64) {
        self.votes.retain(|old| old.epoch >= epoch);
        self.blocks.retain(|old| old.epoch >= epoch);
        self.payloads.retain(|old| old.epoch >= epoch);
        self.periods.retain(|old| old.period >= period);
    }
}
