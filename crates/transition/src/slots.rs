// Time: slots, the epochs that they end, and the forks that start with one.

use crate::edit::Edit;
use crate::math::{Outcome, ensure, remainder};
use crate::rooted::Rooted;
use crate::step::{Step, Unchecked};
use types::{FORKS, Root, SignedBeaconBlock, Ssz};

impl<'a> Step<'a> {
    /// The root of the state. Remembers all parts that don't change.
    pub fn state_root(&mut self) -> Root {
        self.state.refresh(&self.s);
        self.state.root(&self.s)
    }

    /// Notes the roots of the state and of the last block for this slot.
    pub fn process_slot(&mut self) -> Outcome {
        let length = self.s.slots_per_historical_root;
        let place = remainder(self.state.slot, length) as usize;
        let root = self.state_root();
        self.state.state_roots.set(place, root)?;
        if self.state.latest_block_header.state_root == [0; 32] {
            self.state.latest_block_header.state_root = root;
        }
        let block = self.state.latest_block_header.root(&self.s);
        self.state.block_roots.set(place, block)?;
        if self.s.has(types::Fork::Gloas) {
            let next = remainder(self.state.slot.saturating_add(1), length) as usize;
            self.state.execution_payload_availability.set(next, false);
        }
        Ok(())
    }

    /// Moves the state on to a later slot, without blocks.
    pub fn process_slots(&mut self, slot: u64) -> Outcome {
        ensure(self.state.slot < slot, "a state can't go back in time")?;
        let mut now = self.state.slot;
        while now < slot {
            let next = now + 1;
            if remainder(next, self.s.slots_per_epoch) == 0 {
                self.close_epoch()?;
                self.open_epoch()?;
            } else {
                self.process_slot()?;
                self.state.slot = next;
                self.forget_slot();
            }
            now = next;
        }
        Ok(())
    }

    /// The first part of what `process_slots` does in an epoch's last slot: all before the next
    /// duties are fixed. Meanwhile, another thread can find `next_committees`.
    pub fn close_epoch(&mut self) -> Outcome {
        self.process_slot()?;
        let place = remainder(self.state.slot, self.s.slots_per_historical_root);
        self.last_block = Some(*self.state.block_roots.at(place as usize)?);
        self.settle_epoch()
    }

    /// The second part, after which the state is in the next epoch.
    pub fn open_epoch(&mut self) -> Outcome {
        self.fix_duties()?;
        self.state.slot = self.state.slot.saturating_add(1);
        self.forget();
        self.upgrade_if_due()
    }

    /// Changes to the rules of all forks that start with the current epoch.
    fn upgrade_if_due(&mut self) -> Outcome {
        let epoch = self.current_epoch();
        let now = self.s.fork;
        for fork in FORKS {
            if fork > now {
                if self.s.start_of(fork) != epoch {
                    break;
                }
                self.upgrade(fork)?;
                self.forget();
            }
        }
        Ok(())
    }

    /// Applies a block with all checks but that of its payload, which is left
    /// in `payload_request`.
    pub fn apply(&mut self, signed: &SignedBeaconBlock) -> Outcome {
        let mut unchecked = self.apply_unchecked(signed)?;
        unchecked.check_signatures(&self.s, self.shared, &self.state.validators)?;
        unchecked.check_root(&self.s, self.state)
    }

    /// The same without the checks of its signatures and of the state's root, which take about
    /// half of the time and don't depend on each other. The block counts for nothing until
    /// both were done, on whatever threads.
    pub fn apply_unchecked(&mut self, signed: &SignedBeaconBlock) -> Outcome<Unchecked> {
        self.go_to(signed)?;
        self.apply_here(&Rooted::new(&self.s, signed))
    }

    /// The same for a block whose root is known already.
    pub fn apply_rooted(&mut self, block: &Rooted) -> Outcome<Unchecked> {
        self.go_to(block.signed())?;
        if block.fork() != self.s.fork {
            // Its root is another one here.
            return self.apply_here(&Rooted::new(&self.s, block.signed()));
        }
        self.apply_here(block)
    }

    /// Goes on to a block's slot.
    fn go_to(&mut self, signed: &SignedBeaconBlock) -> Outcome {
        if self.state.slot < signed.message.slot {
            self.process_slots(signed.message.slot)?;
        }
        Ok(())
    }

    fn apply_here(&mut self, rooted: &Rooted) -> Outcome<Unchecked> {
        self.expect_block_signature(rooted)?;
        self.leaves_votes = true;
        self.voters.clear();
        let block = &rooted.signed().message;
        self.process_block_with(block, &rooted.header().body_root)?;
        self.leaves_votes = false;
        let mut unchecked = Unchecked::new(
            self.take_signatures(),
            std::mem::take(&mut self.votes),
            self.take_pq_checks(),
            block.state_root,
        );
        unchecked.voters = std::mem::take(&mut self.voters);
        Ok(unchecked)
    }
}
