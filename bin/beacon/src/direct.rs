// Builders that this node asks itself, from Gloas on, at the addresses that its validator
// client names, as the builder API of `ethereum/builder-specs` has it: proposers' preferences
// ahead of their slots, bids when a block is made, and the signed block for the builder
// whose bid is in it.
//
// Couriers on threads of their own talk to the builders, so the chain never waits for one: it
// hands them errands, goes on, and looks for the answers in a later round. A builder and its
// address are untrusted. Each errand has a deadline and a limit on its answer, and goes only
// to addresses of the internet, unless --allow-private-builder-urls.

use crate::clock::milliseconds;
use crate::connection::{Connection, Reach};
use crate::node::log;
use crate::queue::{Bell, Queue};
use beacon_api::Refusal;
use builder::{Answer, BuilderUrl, read_taken};
use http::{Address, Tls};
use table::Table;

/// How many couriers carry bids and blocks. Up to so many builders are asked for bids at
/// once, and none of them may hold up the others.
pub const FAST_COURIERS: usize = 16;

/// How many carry preferences, which can wait a little. A validator client hands in those of
/// two epochs' proposers at once, for each of their builders.
pub const SLOW_COURIERS: usize = 16;

/// How long a courier sleeps at most when it has nothing to do. An errand, or the chain's end
/// going away, wakes it sooner.
const REST_MS: u64 = 1000;

/// How long a builder may take for preferences, or to take a block.
pub const SUBMIT_MS: u64 = 2000;

/// How long a submission of preferences may take in all. What isn't asked by then fails.
const BATCH_MS: u64 = 10_000;

/// How long a submission that nobody asks for any more is kept, after its deadline.
const FORGET_MS: u64 = 30_000;

/// How many submissions can be under way at once.
const MOST_BATCHES: usize = 4;

/// Longer answers are refused. A bid with all its blobs' commitments is a few kilobytes, and
/// the other answers only say whether the builder took something.
const MOST_BID: usize = 1 << 20;
const MOST_ANSWER: usize = 1 << 16;

/// How many errands can wait for couriers, and so how many answers can be awaited.
const MOST_ERRANDS: usize = 8192;

/// How many connections a courier keeps open, to the builders that keep them.
const MOST_OPEN: usize = 8;

/// What a courier is asked to do.
pub struct Errand {
    number: u64,
    url: BuilderUrl,
    request: Vec<u8>,
    /// How long the builder may take, from when the courier starts.
    wait_ms: u64,
    /// In milliseconds since 1970: when it is too late, however long the errand waited.
    deadline_ms: u64,
}

pub struct Reply {
    number: u64,
    answer: Result<Answer, String>,
}

/// Carries errands to builders, one after the other, on a thread of its own.
pub struct Courier {
    errands: Queue<Errand>,
    replies: Queue<Reply>,
    reach: Reach,
    /// The roots of TLS for https://, instead of the system's.
    roots: Option<String>,
    most_body: usize,
    /// Connections that builders have kept open, the latest last.
    open: Vec<Connection>,
}

impl Courier {
    /// Goes on until nobody gives it errands any more.
    pub fn run(mut self) {
        while !self.errands.is_alone() {
            match self.errands.take_one() {
                Some(errand) => {
                    let answer = self.carry(&errand);
                    self.replies.put(Reply {
                        number: errand.number,
                        answer,
                    });
                }
                None => self.errands.wait(REST_MS),
            }
        }
    }

    fn carry(&mut self, errand: &Errand) -> Result<Answer, String> {
        let now = milliseconds();
        let deadline = errand.deadline_ms.min(now.saturating_add(errand.wait_ms));
        if deadline <= now {
            return Err("it was too late to ask".to_string());
        }
        let url = &errand.url;
        let host = url.host();
        let place = self
            .open
            .iter()
            .position(|open| open.address.host == host && open.address.tls.is_some() == url.is_tls);
        let mut connection = match place {
            Some(place) => self.open.remove(place),
            None => {
                let tls = if url.is_tls {
                    Some(Tls::of(&host))
                } else {
                    None
                };
                let address = Address {
                    host,
                    path: url.base.clone(),
                    tls,
                }
                .with_roots(self.roots.as_deref());
                Connection::reaching(address, self.most_body, self.reach)
            }
        };
        let answer = connection.ask_by(&errand.request, deadline);
        if answer.is_ok() {
            if self.open.len() >= MOST_OPEN {
                self.open.remove(0);
            }
            self.open.push(connection);
        }
        answer.map(|(status, body)| Answer { status, body })
    }
}

/// Who waits for an errand's answer.
#[derive(Clone)]
enum Awaited {
    /// Someone, who hasn't got it yet.
    Asked,
    Answered(Result<Answer, String>),
    /// Nobody, but the answer is logged after what this says.
    Noted(String),
}

/// The builder of an entry and the request for it, or why the entry isn't asked for.
pub type Prepared = Result<(BuilderUrl, Vec<u8>), String>;

/// A submission of preferences, for one request of the validator client.
struct Batch {
    ticket: u64,
    /// For each entry, its place in the list and its errand, or why it wasn't asked.
    entries: Vec<(u64, Result<u64, String>)>,
    deadline_ms: u64,
}

/// What the chain knows of the builders that it asks itself.
pub struct Direct {
    /// For bids and blocks, which can't wait for preferences.
    fast: Queue<Errand>,
    slow: Queue<Errand>,
    replies: Queue<Reply>,
    /// The number of the last errand.
    asked: u64,
    awaited: Table<u64, Awaited>,
    batches: Vec<Batch>,
    /// The last ticket of a request that is answered later.
    tickets: u64,
}

impl Direct {
    /// The answers ring the bell of the chain's thread from now on, which then wakes for them.
    pub fn ring(&self, bell: &Bell) {
        self.replies.ring(bell);
    }

    /// With couriers for both kinds of errands, which go only to addresses that may be
    /// reached.
    pub fn new(reach: Reach, roots: Option<&str>) -> (Direct, Vec<Courier>) {
        let (fast, slow, replies) = (Queue::new(), Queue::new(), Queue::new());
        let mut couriers = Vec::new();
        for i in 0..FAST_COURIERS.saturating_add(SLOW_COURIERS) {
            let (errands, most_body) = if i < FAST_COURIERS {
                (&fast, MOST_BID)
            } else {
                (&slow, MOST_ANSWER)
            };
            couriers.push(Courier {
                errands: errands.other_end(),
                replies: replies.other_end(),
                reach,
                roots: roots.map(str::to_string),
                most_body,
                open: Vec::new(),
            });
        }
        let direct = Direct {
            fast,
            slow,
            replies,
            asked: 0,
            awaited: Table::new(),
            batches: Vec::new(),
            tickets: 0,
        };
        (direct, couriers)
    }

    /// A number for a request that is answered later.
    pub fn ticket(&mut self) -> u64 {
        self.tickets = self.tickets.wrapping_add(1);
        self.tickets
    }

    /// Hands an errand to the couriers. Gives its number, or `None` if too many wait.
    fn hand(
        &mut self,
        is_fast: bool,
        url: &BuilderUrl,
        request: Vec<u8>,
        wait_ms: u64,
        deadline_ms: u64,
        awaited: Awaited,
    ) -> Option<u64> {
        if self.awaited.len() >= MOST_ERRANDS {
            return None;
        }
        self.asked = self.asked.wrapping_add(1);
        let number = self.asked;
        self.awaited.insert(number, awaited);
        let errand = Errand {
            number,
            url: url.clone(),
            request,
            wait_ms,
            deadline_ms,
        };
        if is_fast {
            self.fast.put(errand);
        } else {
            self.slow.put(errand);
        }
        Some(number)
    }

    /// Asks a builder something fast, such as a bid, whose answer someone waits for.
    pub fn ask(&mut self, url: &BuilderUrl, request: Vec<u8>, deadline_ms: u64) -> Option<u64> {
        let wait_ms = deadline_ms.saturating_sub(milliseconds());
        self.hand(true, url, request, wait_ms, deadline_ms, Awaited::Asked)
    }

    /// Tells a builder something, such as a block, and only notes what it says to that.
    pub fn tell(&mut self, url: &BuilderUrl, request: Vec<u8>, what: String) {
        let deadline = milliseconds().saturating_add(SUBMIT_MS);
        let awaited = Awaited::Noted(what);
        if self
            .hand(true, url, request, SUBMIT_MS, deadline, awaited)
            .is_none()
        {
            log(&format!(
                "{} isn't told anything: too many errands wait",
                url.text
            ));
        }
    }

    /// Whether all these errands are answered.
    pub fn has_answers(&mut self, numbers: &[u64]) -> bool {
        self.hear();
        numbers
            .iter()
            .all(|number| !matches!(self.awaited.get(number), Some(Awaited::Asked)))
    }

    /// Takes the answers that came.
    pub fn hear(&mut self) {
        for reply in self.replies.take() {
            match self.awaited.get(&reply.number) {
                Some(Awaited::Asked) => {
                    self.awaited
                        .insert(reply.number, Awaited::Answered(reply.answer));
                }
                Some(Awaited::Noted(what)) => {
                    match reply.answer.and_then(|answer| read_taken(&answer)) {
                        Ok(()) => log(&format!("{what}: it took it")),
                        Err(reason) => log(&format!("{what}: {reason}")),
                    }
                    self.forget(reply.number);
                }
                // Too late: nobody waits any more.
                Some(Awaited::Answered(_)) | None => {}
            }
        }
        let now = milliseconds();
        let mut forgotten = Vec::new();
        self.batches.retain(|batch| {
            let is_kept = now < batch.deadline_ms.saturating_add(FORGET_MS);
            if !is_kept {
                forgotten.push((batch.ticket, batch.entries.clone()));
            }
            is_kept
        });
        for (ticket, entries) in forgotten {
            for (_, errand) in entries {
                if let Ok(number) = errand {
                    self.forget(number);
                }
            }
            log(&format!(
                "A submission of preferences ({ticket}) was never asked for again"
            ));
        }
    }

    /// The answer to an errand, once it is here. Then nobody waits for it any more.
    pub fn answer(&mut self, number: u64) -> Option<Result<Answer, String>> {
        let Some(Awaited::Answered(answer)) = self.awaited.get(&number).cloned() else {
            return None;
        };
        self.forget(number);
        Some(answer)
    }

    /// Nobody waits for an errand's answer any more.
    pub fn forget(&mut self, number: u64) {
        self.awaited.retain(|key, _| *key != number);
    }

    /// Submits preferences, each to its builder, or notes why it can't. Gives the ticket for
    /// `submitted`, or the failures if there is nothing to wait for.
    pub fn submit(
        &mut self,
        entries: Vec<(u64, Prepared)>,
    ) -> Result<Result<u64, Vec<(u64, String)>>, Refusal> {
        if self.batches.len() >= MOST_BATCHES {
            return Err(Refusal::Failed(
                "too many submissions of preferences are under way".to_string(),
            ));
        }
        let now = milliseconds();
        let deadline = now.saturating_add(BATCH_MS);
        let mut batch = Batch {
            ticket: 0,
            entries: Vec::new(),
            deadline_ms: deadline,
        };
        let mut is_waiting = false;
        for (at, entry) in entries {
            let errand = match entry {
                Ok((url, request)) => {
                    let handed =
                        self.hand(false, &url, request, SUBMIT_MS, deadline, Awaited::Asked);
                    is_waiting |= handed.is_some();
                    handed.ok_or_else(|| "too many errands wait for the builders".to_string())
                }
                Err(reason) => Err(reason),
            };
            batch.entries.push((at, errand));
        }
        if !is_waiting {
            return Ok(Err(failures(&mut batch, self)));
        }
        batch.ticket = self.ticket();
        let ticket = batch.ticket;
        self.batches.push(batch);
        Ok(Ok(ticket))
    }

    /// What became of a submission: `None` while builders are still answering.
    pub fn submitted(&mut self, ticket: u64) -> Result<Option<Vec<(u64, String)>>, Refusal> {
        self.hear();
        let Some(place) = self.batches.iter().position(|batch| batch.ticket == ticket) else {
            return Err(Refusal::Failed(
                "this submission of preferences is unknown".to_string(),
            ));
        };
        let Some(batch) = self.batches.get(place) else {
            return Ok(None);
        };
        // A courier gives up by the deadline, and its answer follows soon after.
        let is_late = milliseconds() > batch.deadline_ms.saturating_add(SUBMIT_MS);
        let is_done = batch.entries.iter().all(|(_, errand)| match errand {
            Ok(number) => !matches!(self.awaited.get(number), Some(Awaited::Asked)),
            Err(_) => true,
        });
        if !is_done && !is_late {
            return Ok(None);
        }
        let mut batch = self.batches.remove(place);
        Ok(Some(failures(&mut batch, self)))
    }
}

/// The entries of a submission that failed, and why. Their errands are done with.
fn failures(batch: &mut Batch, direct: &mut Direct) -> Vec<(u64, String)> {
    let mut failed = Vec::new();
    for (at, errand) in std::mem::take(&mut batch.entries) {
        let reason = match errand {
            Ok(number) => match direct.answer(number) {
                Some(answer) => answer.and_then(|answer| read_taken(&answer)).err(),
                None => {
                    direct.forget(number);
                    Some("the builder didn't answer in time".to_string())
                }
            },
            Err(reason) => Some(reason),
        };
        if let Some(reason) = reason {
            failed.push((at, reason));
        }
    }
    failed
}
