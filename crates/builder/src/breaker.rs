// When a node stops asking builders. If the chain misses slots or doesn't finalize, a builder
// that keeps the payload of a signed block could be the cause, and the node's own payloads
// are safer. The defaults are those of Lighthouse and Grandine.

/// What happened in a slot of the chain.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Slot {
    /// No block.
    Missed,
    /// A block with its payload.
    Filled,
    /// From Gloas on, a block whose builder didn't publish the payload.
    Withheld,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Breaker {
    /// More slots than these in a row, right before the block, without a payload.
    pub most_in_a_row: u64,
    /// More than these in the epoch before the block.
    pub most_per_epoch: u64,
    /// More epochs than these since the last final one.
    pub most_unfinalized: u64,
}

impl Breaker {
    pub fn new() -> Breaker {
        Breaker {
            most_in_a_row: 3,
            most_per_epoch: 8,
            most_unfinalized: 3,
        }
    }

    /// Why builders may not be asked, if they may not. `recent` has the slots before the
    /// block's, the latest first, for at least an epoch. `unfinalized` is how many epochs
    /// lie between the block's and the last final one.
    pub fn trips(
        &self,
        recent: &[Slot],
        slots_per_epoch: u64,
        unfinalized: u64,
    ) -> Option<&'static str> {
        if unfinalized > self.most_unfinalized {
            return Some("the chain hasn't finalized for too long");
        }
        let mut in_a_row = 0u64;
        let mut is_in_a_row = true;
        let mut in_epoch = 0u64;
        let mut seen = 0u64;
        for slot in recent {
            if seen >= slots_per_epoch {
                break;
            }
            seen = seen.saturating_add(1);
            if *slot == Slot::Filled {
                is_in_a_row = false;
                continue;
            }
            in_epoch = in_epoch.saturating_add(1);
            if is_in_a_row {
                in_a_row = in_a_row.saturating_add(1);
            }
        }
        if in_a_row > self.most_in_a_row {
            return Some("the chain has missed too many payloads in a row");
        }
        if in_epoch > self.most_per_epoch {
            return Some("the chain has missed too many payloads in the last epoch");
        }
        None
    }
}

impl Default for Breaker {
    fn default() -> Breaker {
        Breaker::new()
    }
}
