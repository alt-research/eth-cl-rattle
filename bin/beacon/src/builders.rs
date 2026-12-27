// Builders of payloads, up to Fulu, through the builder API that MEV-Boost and relays speak.
//
// A courier on a thread of its own talks to the builder, so the chain goes on while it waits.
// The node asks for a bid as the block is asked for, while its own execution client finishes
// the payload. Whatever looks wrong about a bid means the node's own payload.
//
// Once a proposer has signed a blinded block, only the builder has the payload. If the builder
// takes the block and gives nothing back, the slot is lost: the proposer may not sign another
// block for it, which would be slashable. This node then refuses any other block of the slot.

use crate::clock::milliseconds;
use crate::connection::Connection;
use crate::node::log;
use crate::queue::{Bell, Queue};
use builder::{Answer, Breaker, Registry, Relay, Slot, read_registered, read_status};
use http::{Address, Tls};
use types::builder::{SignedBlindedBeaconBlock, SignedBuilderBid, SignedValidatorRegistration};
use types::{Pubkey, Root, Spec};

/// How long a builder may take for a bid, as MEV-Boost has it.
pub const HEADER_MS: u64 = 950;

/// How late into the slot a bid is still asked for. After that the block would come too late
/// for the votes.
pub const LATEST_HEADER_MS: u64 = 2000;

/// How long a builder may take to give the payload of a signed block.
const SUBMIT_MS: u64 = 4000;

/// How long a builder may take to take registrations, or to say how it is.
const SLOW_MS: u64 = 3000;

/// How long the courier sleeps at most when it has nothing to do. A job, or the chain's end
/// going away, wakes it sooner.
const REST_MS: u64 = 1000;

/// Longer answers than this are refused. A payload with all its blobs and their proofs fits.
const MOST_BODY: usize = 1 << 26;

/// How many signed blinded blocks are remembered, by their slots.
const MOST_SIGNED: usize = 64;

/// How many answers are kept that nobody has waited for yet.
const MOST_REPLIES: usize = 16;

/// What the courier is asked. Bids and blocks have numbers, so that a late answer isn't
/// taken for that of a later question.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    Status,
    Register,
    Header(u64),
    Submit(u64),
}

pub struct Job {
    kind: Kind,
    request: Vec<u8>,
    /// In milliseconds since 1970: when the whole answer has to be there. A builder that
    /// sends a byte now and then would otherwise hold up all the questions after it.
    until_ms: u64,
}

impl Job {
    /// A question whose answer may take so long from now.
    fn new(kind: Kind, request: Vec<u8>, wait_ms: u64) -> Job {
        Job {
            kind,
            request,
            until_ms: milliseconds().saturating_add(wait_ms),
        }
    }
}

pub struct Reply {
    kind: Kind,
    answer: Result<Answer, String>,
}

/// Talks to the builder on a thread of its own.
pub struct Courier {
    connection: Connection,
    jobs: Queue<Job>,
    replies: Queue<Reply>,
}

impl Courier {
    /// Goes on until nobody gives it jobs any more.
    pub fn run(mut self) {
        while !self.jobs.is_alone() {
            let jobs = self.jobs.take();
            if jobs.is_empty() {
                self.jobs.wait(REST_MS);
                continue;
            }
            for job in jobs {
                let answer = self
                    .connection
                    .ask_by(&job.request, job.until_ms)
                    .map(|(status, body)| Answer { status, body });
                self.replies.put(Reply {
                    kind: job.kind,
                    answer,
                });
            }
        }
    }
}

/// What the chain knows of the builder.
pub struct Builders {
    pub relay: Relay,
    /// For bids and blocks, which can't wait for the others.
    fast: Queue<Job>,
    /// For registrations and the builder's status.
    slow: Queue<Job>,
    replies: Queue<Reply>,
    /// Answers that came, but that nobody has waited for yet.
    kept: Vec<Reply>,
    pub registry: Registry,
    pub breaker: Breaker,
    /// Whether the builder said lately that it can bid.
    is_up: bool,
    /// The last slot whose status was asked.
    asked_status: Option<u64>,
    /// The slots whose blinded blocks were signed, with the blocks' roots.
    signed: Vec<(u64, Root)>,
    /// The number of the last question that has one.
    asked: u64,
}

/// Where the couriers ask, with the roots of TLS in the file `roots` for https://.
fn address_of(relay: &Relay, roots: Option<&str>) -> Address {
    let tls = if relay.is_tls {
        Some(Tls::of(&relay.host))
    } else {
        None
    };
    Address {
        host: relay.host.clone(),
        path: relay.base.clone(),
        tls,
    }
    .with_roots(roots)
}

impl Builders {
    /// The answers ring the bell of the chain's thread from now on, which then wakes for them.
    pub fn ring(&self, bell: &Bell) {
        self.replies.ring(bell);
    }

    /// Reads the files of TLS now, so that a missing one is found at the start.
    pub fn check(&self, roots: Option<&str>) -> Result<(), String> {
        crate::secure::check(&address_of(&self.relay, roots))
    }

    /// For a builder at `url`, with the couriers for its two queues. `None` if the address
    /// can't be read.
    pub fn new(url: &str, roots: Option<&str>) -> Option<(Builders, Courier, Courier)> {
        let relay = Relay::parse(url)?;
        let address = || address_of(&relay, roots);
        let (fast, slow, replies) = (Queue::new(), Queue::new(), Queue::new());
        let courier = |jobs: &Queue<Job>| Courier {
            connection: Connection::new(address(), MOST_BODY),
            jobs: jobs.other_end(),
            replies: replies.other_end(),
        };
        let couriers = (courier(&fast), courier(&slow));
        let builders = Builders {
            relay,
            fast,
            slow,
            replies,
            kept: Vec::new(),
            registry: Registry::new(),
            breaker: Breaker::new(),
            is_up: false,
            asked_status: None,
            signed: Vec::new(),
            asked: 0,
        };
        Some((builders, couriers.0, couriers.1))
    }

    /// Asks how the builder is, once in each slot, and notes what it said.
    pub fn on_slot(&mut self, slot: u64) {
        self.hear();
        if self.asked_status != Some(slot) {
            self.asked_status = Some(slot);
            self.slow
                .put(Job::new(Kind::Status, self.relay.status(), SLOW_MS));
        }
    }

    /// Takes the answers that came, notes those that nobody waits for, and keeps the others.
    fn hear(&mut self) {
        for reply in self.replies.take() {
            match reply.kind {
                Kind::Status => {
                    let answer = reply.answer.and_then(|answer| read_status(&answer));
                    let is_up = answer.is_ok();
                    if is_up != self.is_up {
                        match answer {
                            Ok(()) => log("The builder can bid"),
                            Err(reason) => log(&format!("The builder can't bid: {reason}")),
                        }
                    }
                    self.is_up = is_up;
                }
                Kind::Register => {
                    let answer = reply.answer.and_then(|answer| read_registered(&answer));
                    if let Err(reason) = answer {
                        log(&format!("The builder didn't take registrations: {reason}"));
                    }
                }
                Kind::Header(_) | Kind::Submit(_) => {
                    if self.kept.len() >= MOST_REPLIES {
                        self.kept.remove(0);
                    }
                    self.kept.push(reply);
                }
            }
        }
    }

    /// Waits for the answer to a job until a time, in milliseconds since 1970.
    fn wait_for(&mut self, kind: Kind, until_ms: u64) -> Result<Answer, String> {
        loop {
            self.hear();
            let mut found = None;
            let mut place = 0usize;
            for reply in &self.kept {
                if reply.kind == kind {
                    found = Some(place);
                }
                place = place.saturating_add(1);
            }
            if let Some(place) = found
                && place < self.kept.len()
            {
                return self.kept.remove(place).answer;
            }
            let now = milliseconds();
            if now > until_ms {
                return Err("it took too long".to_string());
            }
            // An answer wakes it.
            self.replies
                .wait(until_ms.saturating_sub(now).clamp(1, REST_MS));
        }
    }

    /// Hands registrations to the builder.
    pub fn register(&mut self, s: &Spec, due: &[SignedValidatorRegistration]) {
        if !due.is_empty() {
            let request = self.relay.register(s, due);
            self.slow.put(Job::new(Kind::Register, request, SLOW_MS));
        }
    }

    /// Whether bids can be asked for. Says why not.
    pub fn can_bid(
        &mut self,
        recent: &[Slot],
        slots_per_epoch: u64,
        unfinalized: u64,
    ) -> Result<(), &'static str> {
        self.hear();
        if !self.is_up {
            return Err("the builder hasn't said that it can bid");
        }
        match self.breaker.trips(recent, slots_per_epoch, unfinalized) {
            Some(reason) => Err(reason),
            None => Ok(()),
        }
    }

    /// A number for a new question.
    fn number(&mut self) -> u64 {
        self.asked = self.asked.wrapping_add(1);
        self.asked
    }

    /// Asks for a bid, and gives until when it may come, and the question's number. `start_ms` is when the slot starts.
    pub fn ask_header(
        &mut self,
        slot: u64,
        parent_hash: &Root,
        proposer: &Pubkey,
        start_ms: u64,
    ) -> Result<(u64, u64), &'static str> {
        let now = milliseconds();
        let latest = start_ms.saturating_add(LATEST_HEADER_MS);
        if now >= latest {
            return Err("it's too late in the slot");
        }
        let wait = HEADER_MS.min(latest.saturating_sub(now));
        let number = self.number();
        let request = self.relay.header(slot, parent_hash, proposer, now, wait);
        self.fast.put(Job::new(Kind::Header(number), request, wait));
        Ok((now.saturating_add(wait), number))
    }

    /// The bid that was asked for, if one came in time.
    pub fn bid(
        &mut self,
        s: &Spec,
        number: u64,
        until_ms: u64,
    ) -> Result<Option<SignedBuilderBid>, String> {
        let answer = self.wait_for(Kind::Header(number), until_ms)?;
        builder::read_bid(s, &answer)
    }

    /// Hands a signed block to the builder, and gives its answer.
    pub fn submit(
        &mut self,
        s: &Spec,
        signed: &SignedBlindedBeaconBlock,
        is_second: bool,
    ) -> Result<Answer, String> {
        let kind = Kind::Submit(self.number());
        let request = self.relay.submit(s, signed, is_second);
        self.fast.put(Job::new(kind, request, SUBMIT_MS));
        // A little longer than the courier waits, so that its answer is here.
        let until = milliseconds().saturating_add(SUBMIT_MS).saturating_add(500);
        self.wait_for(kind, until)
    }

    /// Notes that a validator signed the blinded block of a slot.
    pub fn note_signed(&mut self, slot: u64, root: &Root) {
        if self.signed.contains(&(slot, *root)) {
            return;
        }
        if self.signed.len() >= MOST_SIGNED {
            self.signed.remove(0);
        }
        self.signed.push((slot, *root));
    }

    /// Whether a blinded block other than this one was signed for its slot. `None` stands for
    /// any block.
    pub fn has_signed_other(&self, slot: u64, root: Option<&Root>) -> bool {
        self.signed
            .iter()
            .any(|(signed, signed_root)| *signed == slot && root != Some(signed_root))
    }
}
