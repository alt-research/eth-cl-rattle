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

    /// The next epoch with other rules, which can also be other numbers of blobs.
    fn next_change(&self, epoch: u64) -> u64 {
        let mut next = FAR_FUTURE;
        for start in self.spec.epochs {
            if start > epoch {
                next = next.min(start);
            }
        }
        for (start, _) in &self.spec.blob_schedule {
            if *start > epoch && *start >= self.spec.start_of(Fork::Fulu) {
                next = next.min(*start);
            }
        }
        next
    }

    /// For the node's record: its fork, and the digest after the next change.
    pub fn fork_id(&self, epoch: u64) -> (ForkId, [u8; 4]) {
        let next_epoch = self.next_change(epoch);
        let (version_at, next_digest) = if next_epoch == FAR_FUTURE {
            (epoch, [0; 4])
        } else {
            (next_epoch, self.digest(next_epoch))
        };
        let fork = ForkId {
            digest: self.digest(epoch),
            next_version: self.spec.version_of(self.spec.fork_at(version_at)),
            next_epoch,
        };
        (fork, next_digest)
    }
}
