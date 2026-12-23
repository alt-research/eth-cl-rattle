// How much nodes ask of each other. Nobody is refused for asking too much: by the
// specification the answer just has to wait. All times are in nanoseconds, on a clock
// that never goes back.
//
// Each method has a quota: so much in so much time. It works like a bucket that a request
// drains and that fills up steadily. All that has to be kept of it is when it will be full.

use crate::protocol::{COUNT, PROTOCOLS, Protocol};

const SECOND: u64 = 1_000_000_000;

/// How long to leave a node alone that says that it was asked too much.
const PAUSE: u64 = 5 * SECOND;

/// The most requests of a kind that may be open at a time.
const MOST_OPEN: u64 = 2;

/// How many chunks a node may ask for, and in how many nanoseconds.
pub fn quota(protocol: Protocol) -> (u64, u64) {
    match protocol {
        Protocol::StatusV1 | Protocol::StatusV2 => (5, 15 * SECOND),
        Protocol::Goodbye => (1, 10 * SECOND),
        Protocol::Ping => (2, 10 * SECOND),
        Protocol::MetaDataV2 | Protocol::MetaDataV3 | Protocol::MetaDataV4 => (2, 5 * SECOND),
        Protocol::BlocksByRange | Protocol::BlocksByRoot | Protocol::BlocksByHead => {
            (128, 10 * SECOND)
        }
        Protocol::BlobsByRange | Protocol::BlobsByRoot => (896, 10 * SECOND),
        Protocol::ColumnsByRange | Protocol::ColumnsByRoot => (16_384, 10 * SECOND),
        Protocol::PayloadsByRange | Protocol::PayloadsByRoot => (128, 10 * SECOND),
        // As in Lodestar. A light client asks for one of these at a time.
        Protocol::LightBootstrap => (5, 15 * SECOND),
        Protocol::LightUpdates => (128, 10 * SECOND),
        Protocol::LightFinality | Protocol::LightOptimistic => (2, 12 * SECOND),
    }
}

/// Keeps to the quotas, for one node or for all together, in one direction.
///
/// To answer a node, `open` a request when it comes in, wait until the time that this
/// gives, and send the first chunk. Before each further chunk, wait for `chunk`. To ask a
/// node, `open` a request with all the chunks that may come. `close` it in the end.
pub struct Limiter {
    /// How many times the quotas there is room for.
    share: u64,
    /// When each bucket will be full, in the order of `PROTOCOLS`.
    full_at: [u64; COUNT],
    open: [u64; COUNT],
}

impl Limiter {
    /// For one other node.
    pub fn new() -> Limiter {
        Limiter::shared(1)
    }

    /// For several nodes together, that may ask for as much as `share` of them could.
    pub fn shared(share: u64) -> Limiter {
        Limiter {
            share: share.max(1),
            full_at: [0; COUNT],
            open: [0; COUNT],
        }
    }

    /// Whether another request may be opened, or there are too many already.
    pub fn may_open(&self, protocol: Protocol) -> bool {
        match self.open.get(protocol.index()) {
            Some(open) => *open < MOST_OPEN.saturating_mul(self.share),
            None => false,
        }
    }

    /// Counts a request with its first `chunks`, also if it turns out to be invalid. Gives
    /// the time from which to go on, or `None` if too many are open.
    pub fn open(&mut self, protocol: Protocol, chunks: u64, now: u64) -> Option<u64> {
        if !self.may_open(protocol) {
            return None;
        }
        if let Some(open) = self.open.get_mut(protocol.index()) {
            *open = open.saturating_add(1);
        }
        Some(self.spend(protocol, chunks.max(1), now))
    }

    /// Counts one more chunk, and gives the time from which it may be sent.
    pub fn chunk(&mut self, protocol: Protocol, now: u64) -> u64 {
        self.spend(protocol, 1, now)
    }

    /// Counts a request as done.
    pub fn close(&mut self, protocol: Protocol) {
        if let Some(open) = self.open.get_mut(protocol.index()) {
            *open = open.saturating_sub(1);
        }
    }

    fn spend(&mut self, protocol: Protocol, chunks: u64, now: u64) -> u64 {
        let (count, period) = quota(protocol);
        let count = count.saturating_mul(self.share).max(1);
        let Some(full_at) = self.full_at.get_mut(protocol.index()) else {
            return now;
        };
        // Rounded down, so that the whole quota fits.
        let cost = chunks.saturating_mul((period / count).max(1));
        *full_at = (*full_at).max(now).saturating_add(cost);
        full_at.saturating_sub(period).max(now)
    }

    /// The node has said that it was asked too much, so that its bucket is empty after all.
    pub fn refused(&mut self, protocol: Protocol, now: u64) {
        let (_, period) = quota(protocol);
        if let Some(full_at) = self.full_at.get_mut(protocol.index()) {
            let later = now.saturating_add(PAUSE).saturating_add(period);
            *full_at = (*full_at).max(later);
        }
    }

    /// Whether nothing is left to remember. A node that leaves should only be forgotten
    /// then, or it could come back at once for more.
    pub fn is_idle(&self, now: u64) -> bool {
        for protocol in PROTOCOLS {
            let i = protocol.index();
            let is_full = self.full_at.get(i).is_none_or(|full_at| *full_at <= now);
            let is_closed = self.open.get(i).is_none_or(|open| *open == 0);
            if !is_full || !is_closed {
                return false;
            }
        }
        true
    }
}

impl Default for Limiter {
    fn default() -> Limiter {
        Limiter::new()
    }
}
