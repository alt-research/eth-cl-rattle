// When to ask an execution client for a payload, and when to stop waiting for it. All
// times are in milliseconds since any one moment.

use engine::{PayloadAttributes, PayloadId};
use types::{Root, Spec};

/// How long an execution client gets to put transactions into a payload, if it was asked
/// late. The first one that it makes is mostly empty.
const BUILDING_MS: u64 = 500;

/// How long to wait after the first failure. After each further one it's twice as long.
const PAUSE_MS: u64 = 25;
const MOST_PAUSES: u32 = 4;

/// After so many failures in a row, the payload is ordered anew.
const PATIENCE: u32 = 2;

/// What to do next.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Next {
    /// Nothing for so long, unless the head changes.
    Wait(u64),
    /// Send `engine_forkchoiceUpdated` with the attributes, and tell `ordered` or
    /// `failed`.
    Order,
    /// Send `engine_getPayload`, and tell `failed` if there is no payload.
    Fetch(PayloadId),
    /// It's too late: a block that comes now would hardly get votes.
    GiveUp,
}

/// Getting the payload for one block.
#[derive(Clone)]
pub struct Errand {
    pub parent_hash: Root,
    pub attributes: PayloadAttributes,
    order_from: u64,
    fetch_from: u64,
    give_up_at: u64,
    /// The payload that is being built.
    id: Option<PayloadId>,
    failures: u32,
    /// Until when to leave the execution client alone.
    pause_until: u64,
}

impl Errand {
    /// For a payload that builds on `parent_hash`, in a block whose slot starts at
    /// `start` and lasts `duration`.
    pub fn new(
        parent_hash: Root,
        attributes: PayloadAttributes,
        start: u64,
        duration: u64,
    ) -> Errand {
        Errand {
            parent_hash,
            attributes,
            order_from: start.saturating_sub(duration / 3),
            fetch_from: start,
            give_up_at: start.saturating_add(duration / 6),
            id: None,
            failures: 0,
            pause_until: 0,
        }
    }

    /// On proof networks leave the EL two thirds of a slot for aggregation.
    /// A change of head can still require a fresh order. Fetch and expiry stay
    /// at the same instants even when the proof is still being built.
    pub fn lead_ms(s: &Spec) -> u64 {
        let third = s.slot_duration_ms / 3;
        if s.has_8288() {
            third.saturating_mul(2)
        } else {
            third
        }
    }

    pub fn for_slot(s: &Spec, parent: Root, attributes: PayloadAttributes, start: u64) -> Errand {
        let mut errand = Self::new(parent, attributes, start, s.slot_duration_ms);
        errand.order_from = start.saturating_sub(Self::lead_ms(s));
        errand
    }

    /// Whether the payload would still be right. If not, a new errand has to start.
    pub fn is_for(&self, parent_hash: &Root, attributes: &PayloadAttributes) -> bool {
        self.parent_hash == *parent_hash && self.attributes == *attributes
    }

    /// From when on it's too late, also for an answer that is on its way.
    pub fn gives_up_at(&self) -> u64 {
        self.give_up_at
    }

    pub fn next(&self, now: u64) -> Next {
        if now >= self.give_up_at {
            return Next::GiveUp;
        }
        let from = match self.id {
            Some(_) => self.fetch_from,
            None => self.order_from,
        };
        let from = from.max(self.pause_until);
        if now < from {
            return Next::Wait(from.saturating_sub(now));
        }
        match self.id {
            Some(id) => Next::Fetch(id),
            None => Next::Order,
        }
    }

    /// The execution client builds the payload.
    pub fn ordered(&mut self, now: u64, id: PayloadId) {
        self.id = Some(id);
        self.failures = 0;
        self.pause_until = 0;
        self.fetch_from = self.fetch_from.max(now.saturating_add(BUILDING_MS));
    }

    /// An order gave no payload, or the payload didn't come. `is_unknown` says that the
    /// execution client knows no such payload, so that it's useless to ask again.
    pub fn failed(&mut self, now: u64, is_unknown: bool) {
        let doublings = self.failures.min(MOST_PAUSES);
        let mut pause = PAUSE_MS;
        for _ in 0..doublings {
            pause = pause.saturating_mul(2);
        }
        self.pause_until = now.saturating_add(pause);
        self.failures = self.failures.saturating_add(1);
        if is_unknown || self.failures >= PATIENCE {
            self.id = None;
        }
    }
}
