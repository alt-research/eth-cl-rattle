// Looking out for a second program that signs with the same keys.
//
// Started in epoch N, nothing is signed before the network was silent for all of N + 1, for
// which it is asked near the end of N + 2, and up to then. What was seen in N can be our own, from before a restart.
// An answer that is missing or incomplete doesn't count as silence.

/// Whether the validators may sign.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Verdict {
    /// Until near the end of this epoch, if nobody is seen before.
    Wait(u64),
    Free,
    /// Someone else signs with this validator's key.
    Seen(u64),
}

pub struct Lookout {
    started: u64,
    verdict: Verdict,
}

impl Lookout {
    /// Without a lookout, anyone may sign.
    pub fn off() -> Lookout {
        Lookout {
            started: 0,
            verdict: Verdict::Free,
        }
    }

    /// Before the genesis, there is nothing to look out for.
    pub fn new(epoch: Option<u64>) -> Lookout {
        match epoch {
            Some(epoch) => Lookout {
                started: epoch,
                verdict: Verdict::Wait(epoch.saturating_add(2)),
            },
            None => Lookout::off(),
        }
    }

    pub fn verdict(&self) -> Verdict {
        self.verdict
    }

    pub fn may_sign(&self) -> bool {
        self.verdict == Verdict::Free
    }

    /// Takes the answer about an epoch, near the end of `now`. `seen` says who was live. The
    /// epoch `now` itself has to come first, since the one before can end the lookout.
    pub fn take(&mut self, now: u64, epoch: u64, indices: &[u64], seen: &[(u64, bool)]) {
        if !matches!(self.verdict, Verdict::Wait(_)) || epoch <= self.started {
            return;
        }
        let mut is_complete = !indices.is_empty();
        for index in indices {
            let mut is_known = false;
            for (other, is_live) in seen {
                if other == index {
                    is_known = true;
                    if *is_live {
                        self.verdict = Verdict::Seen(*index);
                        return;
                    }
                }
            }
            is_complete = is_complete && is_known;
        }
        if is_complete && epoch < now {
            self.verdict = Verdict::Free;
        }
    }
}
