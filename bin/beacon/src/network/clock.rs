// Which fork it is now by the clock, and what that means on the network.

use enr::ForkId;
use transition::signing::{fork_digest, fork_of_digest};
use types::{FAR_FUTURE, Fork, Root, Spec};

/// In milliseconds.
const NEAR: u64 = 10_000;

pub struct Clock {
    pub spec: Spec,
    /// In seconds since 1970.
    pub genesis_time: u64,
    pub genesis_validators_root: Root,
}

impl Clock {
    /// `now` is in milliseconds since 1970.
    pub fn slot(&self, now: u64) -> u64 {
        let since = now.saturating_sub(self.genesis_time.saturating_mul(1000));
        since.checked_div(self.spec.slot_duration_ms).unwrap_or(0)
    }

    pub fn epoch(&self, now: u64) -> u64 {
        self.slot(now)
            .checked_div(self.spec.slots_per_epoch)
            .unwrap_or(0)
    }

    /// When the next epoch starts, in milliseconds since 1970.
    pub fn next_epoch(&self, now: u64) -> u64 {
        let slots = self
            .epoch(now)
            .saturating_add(1)
            .saturating_mul(self.spec.slots_per_epoch);
        self.genesis_time
            .saturating_mul(1000)
            .saturating_add(slots.saturating_mul(self.spec.slot_duration_ms))
    }

    /// The rules of now.
    pub fn rules(&self, now: u64) -> Spec {
        self.spec.at(self.spec.fork_at(self.epoch(now)))
    }

    pub fn digest(&self, epoch: u64) -> [u8; 4] {
        fork_digest(&self.spec, epoch, self.genesis_validators_root)
    }

    /// Whether a digest is that of now, of a moment ago or of soon. At a fork, a message can
    /// be on its way, and clocks differ.
    pub fn is_near(&self, digest: [u8; 4], now: u64) -> bool {
        digest == self.digest(self.epoch(now))
            || digest == self.digest(self.epoch(now.saturating_sub(NEAR)))
            || digest == self.digest(self.epoch(now.saturating_add(NEAR)))
    }

    /// The fork that a digest stands for.
    pub fn fork_of(&self, digest: [u8; 4]) -> Option<Fork> {
        fork_of_digest(&self.spec, digest, self.genesis_validators_root)
    }

    /// The epochs in which the rules change, which can also be the number of blobs.
    fn changes(&self) -> Vec<u64> {
        let mut changes = self.spec.epochs.to_vec();
        changes.push(self.spec.proof_epoch);
        for (start, _) in &self.spec.blob_schedule {
            if *start >= self.spec.start_of(Fork::Fulu) {
                changes.push(*start);
            }
        }
        changes
    }

    /// The next epoch with other rules.
    pub fn next_change(&self, epoch: u64) -> Option<u64> {
        let mut next = FAR_FUTURE;
        for start in self.changes() {
            if start > epoch {
                next = next.min(start);
            }
        }
        (next != FAR_FUTURE).then_some(next)
    }

    /// The last epoch before the rules of an epoch began.
    pub fn last_change(&self, epoch: u64) -> Option<u64> {
        let mut last = 0;
        for start in self.changes() {
            if start <= epoch {
                last = last.max(start);
            }
        }
        last.checked_sub(1)
    }

    /// For the node's record: its fork, and the digest after the next change.
    pub fn fork_id(&self, epoch: u64) -> (ForkId, [u8; 4]) {
        let next = self.next_change(epoch);
        let next_epoch = next.unwrap_or(FAR_FUTURE);
        let (version_at, next_digest) = match next {
            Some(next) => (next, self.digest(next)),
            None => (epoch, [0; 4]),
        };
        let fork = ForkId {
            digest: self.digest(epoch),
            next_version: self.spec.version_of(self.spec.fork_at(version_at)),
            next_epoch,
        };
        (fork, next_digest)
    }
}
