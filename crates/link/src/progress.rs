// Whether the other node takes what is sent to it. How fast it does so is its own affair, but
// what waits for it is in this node's memory.

/// How many bytes a node has to take each time, if so many wait.
pub const LEAST: u64 = 64 * 1024;

/// How long it may take for that, in milliseconds. Lighthouse, Teku and Lodestar give a chunk of
/// an answer ten seconds. But yamux only tells what was taken once half of a stream's window is
/// used, which is 512 KiB for a node like this one. A node on a slow line that gets six answers at
/// once needs longer for that. How much waits meanwhile has limits of its own.
pub const PATIENCE: u64 = 30_000;

#[derive(Clone, Copy)]
pub struct Progress {
    /// How many bytes have to be taken, counted from the first one, and until when. There is no
    /// such time while nothing waits.
    goal: u64,
    until: Option<u64>,
}

impl Progress {
    pub const NONE: Progress = Progress {
        goal: 0,
        until: None,
    };

    /// Looks at it at `now`, when `given` bytes were sent since the first one, and `waiting` of
    /// them aren't taken yet. Gives whether the other node has taken less than `LEAST` in
    /// `PATIENCE`, and less than what waited when that began.
    pub fn is_stuck(&mut self, given: u64, waiting: usize, now: u64) -> bool {
        let taken = given.saturating_sub(waiting as u64);
        if let Some(until) = self.until
            && waiting > 0
            && taken < self.goal
        {
            return now >= until;
        }
        self.goal = given.min(taken.saturating_add(LEAST));
        self.until = if waiting > 0 {
            Some(now.saturating_add(PATIENCE))
        } else {
            None
        };
        false
    }
}
