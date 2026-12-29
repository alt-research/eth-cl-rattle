// Keeps old payloads without what the execution client keeps of them too: their transactions
// and withdrawals. Those are nearly all of a payload. When another node or the Beacon API asks for
// such a payload, this asks the execution client for them, puts them back, and gives the envelope
// out only if it has the SHA-256 of the one that came, so byte for byte as it came. It does the
// same for the blocks from before Gloas that `bodies.rs` took them out of.
//
// It works on a thread of its own, 32 envelopes at a time, the oldest first, and the chain's
// thread goes on meanwhile. So a folder of an older version gets smaller while the node
// follows the chain. An envelope is blinded only once the execution client gave its body, and
// that body made the same bytes again. The blinded one is written and synced, the database
// learns of it, and only then does the whole one go. Only the envelopes from before the oldest
// anchor that the pointers keep are blinded, so a restart never needs a body, and none without
// an execution client that has `engine_getPayloadBodiesByHashV2`.
//
// This learns from Lodestar, which keeps final payloads without their bodies and asks the
// execution client for them when another node wants them, and from Lighthouse, Prysm and
// Grandine, which did that with the payloads in the blocks of Bellatrix to Fulu.

use crate::bodies::{Old, empty, spec_at};
use crate::clock::milliseconds;
use crate::execution::{Engine, Trouble};
use crate::network::Order;
use crate::node::{Journal, Node, log};
use crate::queue::{Bell, Queue};
use crate::serve::{Piece, unavailable};
use database::Files;
use engine::{GET_BODIES, MOST_BODIES};
use hashes::sha256;
use json::to_hex;
use peers::About;
use reqresp::write_answer;
use store::{Name, Record};
use types::{Root, SignedExecutionPayloadEnvelope, Spec, Ssz, encode};

/// How long the thread sleeps at most while it has nothing to do, in milliseconds. A job, or
/// the chain's end going away, wakes it sooner.
const REST: u64 = 1000;

/// After a round of envelopes, the next one waits so long, in milliseconds, so that the disk
/// and the execution client have time for others.
const PAUSE_MS: u64 = 100;

/// Once no envelope is left to blind, or the execution client is away, the chain looks again
/// after so long: more payloads are final then, and the execution client may have bodies that
/// it didn't have.
const LOOK_AGAIN_MS: u64 = 600_000;

/// It looks again so soon while older blocks are fetched, which come with whole payloads, many of
/// them each second. They would take a few GB before the next look.
const LOOK_SOON_MS: u64 = 5_000;

/// Envelopes that couldn't be blinded are tried again after so long, a day. Each has to be read
/// and asked for, and an execution client without old bodies seldom gets them.
const TRY_AGAIN_MS: u64 = 86_400_000;
const AWAY_MS: u64 = 10_000;

/// After so many rounds in which the execution client gave what it was asked for, it is asked
/// for twice as many again, up to `MOST_BODIES`.
const GROW_AFTER: u32 = 8;

/// An answer to another node asks the execution client for no more after so long, in
/// milliseconds, since the other node waits only 10 s in all.
const ANSWER_MS: u64 = 5_000;

/// How many envelopes and blocks that were filled again the Beacon API's answers keep, and how
/// long.
const MOST_KEPT: usize = 16;
const KEPT_MS: u64 = 60_000;

enum Job {
    /// Whole envelopes to blind.
    Blind(Vec<Name>),
    /// Whole envelopes whose blinded ones the database knows now.
    Remove(Vec<Name>),
    /// An answer to another node with blinded envelopes or blocks among its chunks.
    Answer {
        peer: u64,
        stream: u32,
        pieces: Vec<Piece>,
        /// With so many bytes it ends.
        most: usize,
    },
    /// A blinded envelope or block for the Beacon API.
    One { root: Root, piece: Piece },
}

enum Done {
    /// The blinded envelopes that were written, and up to where the whole ones were looked
    /// at. `None` there if the execution client didn't answer, and the same ones are left.
    Blinded {
        records: Vec<Record>,
        wholes: Vec<Name>,
        last: Option<Name>,
        /// How many of them stay whole.
        refused: usize,
    },
    /// The execution client didn't give the bodies of so many in time, or its answer was too
    /// large. The last of them is given.
    Slow { last: Option<Name>, reason: String },
    /// The execution client doesn't have the method, so nothing is blinded.
    Unable,
    Answer {
        peer: u64,
        stream: u32,
        chunks: Vec<Vec<u8>>,
    },
    /// The whole one in SSZ, if it could be had.
    One { root: Root, ssz: Option<Vec<u8>> },
}

/// The chunks of an answer, as far as it goes.
struct Chunks {
    all: Vec<Vec<u8>>,
    length: usize,
    /// With so many bytes it ends.
    most: usize,
    /// Whether nothing more comes.
    is_over: bool,
}

impl Chunks {
    fn new(most: usize) -> Chunks {
        Chunks {
            all: Vec::new(),
            length: 0,
            most,
            is_over: false,
        }
    }

    fn push(&mut self, chunk: Vec<u8>) {
        self.length = self.length.saturating_add(chunk.len());
        self.is_over = self.length >= self.most;
        self.all.push(chunk);
    }

    /// One can't be filled. Those of a range have to follow on each other, so there the answer
    /// ends with the one before. Without any, it says that they can't be had, and not that there
    /// are none.
    fn lacks_one(&mut self, is_in_range: bool) {
        if is_in_range {
            self.is_over = true;
            if self.all.is_empty() {
                self.all.push(unavailable());
            }
        }
    }
}

/// The chain's side of the thread.
pub struct Blinding {
    jobs: Queue<Job>,
    done: Queue<Done>,
    /// Whether there are envelopes with the thread that it is blinding.
    is_blinding: bool,
    /// Whether the execution client has the method. Then envelopes are blinded.
    is_able: bool,
    /// The last whole envelope that was looked at, so that one whose body the execution
    /// client doesn't have isn't asked for again and again.
    after: Option<(u64, Root)>,
    /// When to look for envelopes to blind again.
    next_ms: u64,
    /// How many envelopes stay whole since the last look from the start, and when to try them
    /// again. Until then, only newer ones are looked at.
    refused: usize,
    try_again_ms: u64,
    /// How many envelopes go to the execution client at once: fewer after it was too slow
    /// for so many, and more again once it answers.
    most: usize,
    /// The rounds since `most` changed.
    good: u32,
    /// Envelopes and blocks for the Beacon API, the newest last, with when they came. `None` if
    /// the execution client couldn't fill one. No block has both: envelopes come with the blocks
    /// since Gloas, and only older ones are blinded.
    kept: Vec<(Root, Option<Vec<u8>>, u64)>,
    /// Those that the Beacon API waits for and that are with the thread.
    asked: Vec<Root>,
    /// Those that the Beacon API wants, for `run` to hand to the thread.
    wanted: Queue<(Root, Piece)>,
}

impl Blinding {
    /// The answers and what the Beacon API wants ring the bell of the chain's thread from now on,
    /// which then wakes for them.
    pub fn ring(&self, bell: &Bell) {
        self.done.ring(bell);
        self.wanted.ring(bell);
    }

    /// Takes what the thread did, and hands it more. `orders` go to the network. While the node
    /// fetches older blocks, it looks for more payloads sooner.
    pub fn run(&mut self, node: &mut Node, orders: &Queue<Order>, is_fetching: bool) {
        self.run_at(milliseconds(), node, orders, is_fetching);
    }

    /// The same at some time.
    pub fn run_at(&mut self, now: u64, node: &mut Node, orders: &Queue<Order>, is_fetching: bool) {
        // The Beacon API had a round for those that came last time.
        while self.kept.len() > MOST_KEPT {
            self.kept.remove(0);
        }
        for done in self.done.take() {
            match done {
                Done::Blinded {
                    records,
                    wholes,
                    last,
                    refused,
                } => {
                    self.is_blinding = false;
                    self.refused = self.refused.saturating_add(refused);
                    match last {
                        Some(last) => {
                            self.after = Some((last.slot, last.root));
                            self.next_ms = now.saturating_add(PAUSE_MS);
                            self.good = self.good.saturating_add(1);
                            if self.good >= GROW_AFTER {
                                self.good = 0;
                                self.most = self.most.saturating_mul(2).min(MOST_BODIES);
                            }
                        }
                        None => self.next_ms = now.saturating_add(AWAY_MS),
                    }
                    if !records.is_empty() {
                        node.database.learn_records(&records);
                        node.database.forget(&wholes);
                        self.jobs.put(Job::Remove(wholes));
                    }
                }
                Done::Slow { last, reason } => {
                    self.is_blinding = false;
                    self.good = 0;
                    let most = self.most;
                    if most > 1 {
                        self.most = most / 2;
                        self.next_ms = now.saturating_add(PAUSE_MS);
                    } else {
                        // That one stays whole until the next round.
                        if let Some(last) = last {
                            self.after = Some((last.slot, last.root));
                            self.refused = self.refused.saturating_add(1);
                        }
                        self.next_ms = now.saturating_add(AWAY_MS);
                    }
                    log(&format!(
                        "The execution client didn't give the bodies of {most} old payloads: {reason}"
                    ));
                }
                Done::Unable => {
                    self.is_blinding = false;
                    self.is_able = false;
                    log("The execution client doesn't give old payloads, which stay whole");
                }
                Done::Answer {
                    peer,
                    stream,
                    chunks,
                } => orders.put(Order::Answer {
                    peer,
                    stream,
                    chunks,
                }),
                Done::One { root, ssz } => {
                    self.asked.retain(|other| *other != root);
                    self.kept.push((root, ssz, now));
                }
            }
        }
        self.kept
            .retain(|(_, _, made)| now.saturating_sub(*made) < KEPT_MS);
        for (root, piece) in self.wanted.take() {
            if !self.asked.contains(&root) && !self.kept.iter().any(|kept| kept.0 == root) {
                self.asked.push(root);
                self.jobs.put(Job::One { root, piece });
            }
        }
        if self.is_able && !self.is_blinding && now >= self.next_ms {
            let names = node.database.index().blindable(self.after, self.most);
            if names.is_empty() {
                let wait = if is_fetching {
                    LOOK_SOON_MS
                } else {
                    LOOK_AGAIN_MS
                };
                self.next_ms = now.saturating_add(wait);
                self.end_look(now);
            } else {
                self.is_blinding = true;
                self.jobs.put(Job::Blind(names));
            }
        }
    }

    /// All envelopes were looked at. The next look begins at the start again, where backfill may
    /// have put older ones, unless some stay whole: those would be read each time for nothing.
    fn end_look(&mut self, now: u64) {
        if self.refused == 0 {
            self.after = None;
        } else if self.try_again_ms == 0 {
            self.try_again_ms = now.saturating_add(TRY_AGAIN_MS);
            log(&format!(
                "{} old payloads stay whole, as the execution client doesn't give them back",
                self.refused
            ));
        } else if now >= self.try_again_ms {
            self.after = None;
            self.refused = 0;
            self.try_again_ms = 0;
        }
    }

    /// The slot before which all whole envelopes stay so for now, as the execution client doesn't
    /// give their bodies. Those may go into packs as they are.
    pub fn stay_before(&self) -> u64 {
        if !self.is_able {
            return u64::MAX;
        }
        match self.after {
            // The last look went that far, and the next one is tomorrow.
            Some((slot, _)) if self.try_again_ms != 0 => slot.saturating_add(1),
            _ => 0,
        }
    }

    /// Sends the answer to another node, or hands it to the thread if something blinded in it
    /// has to be filled first. Without the thread, none of that can be had.
    pub fn answer(
        blinding: Option<&Blinding>,
        orders: &Queue<Order>,
        peer: u64,
        stream: u32,
        pieces: Vec<Piece>,
        most: usize,
    ) {
        let is_ready = pieces.iter().all(|piece| matches!(piece, Piece::Ready(_)));
        match blinding {
            Some(blinding) if !is_ready => blinding.jobs.put(Job::Answer {
                peer,
                stream,
                pieces,
                most,
            }),
            _ => {
                let mut chunks = Chunks::new(most);
                for piece in pieces {
                    if chunks.is_over {
                        break;
                    }
                    match piece {
                        Piece::Ready(chunk) => chunks.push(chunk),
                        other => chunks.lacks_one(other.is_in_range()),
                    }
                }
                orders.put(Order::Answer {
                    peer,
                    stream,
                    chunks: chunks.all,
                });
            }
        }
    }

    /// The whole envelope or block of a blinded one, in SSZ, once the thread has filled it. `None`
    /// while it doesn't have it, or if the execution client couldn't give its body.
    pub fn filled(&self, root: &Root) -> Option<Vec<u8>> {
        let (_, ssz, _) = self.kept.iter().find(|kept| kept.0 == *root)?;
        ssz.clone()
    }

    /// Whether the Beacon API's answer for a blinded envelope or block has to wait for the thread.
    /// It asks the thread for it, if nobody did yet.
    pub fn is_coming(&self, root: &Root, piece: Piece) -> bool {
        if self.kept.iter().any(|kept| kept.0 == *root) {
            return false;
        }
        // This wakes the chain's thread, which looks here again and again while it waits.
        if !self.asked.contains(root) {
            self.wanted.put((*root, piece));
        }
        true
    }
}

pub struct Blinder {
    engine: Engine,
    files: Files,
    /// The rules of the network, of which those of each fork follow.
    spec: Spec,
    /// The root of the genesis validators, for the answers to other nodes.
    validators_root: Root,
    jobs: Queue<Job>,
    done: Queue<Done>,
    journal: Journal,
}

impl Blinder {
    pub fn new(
        engine: Engine,
        files: Files,
        spec: Spec,
        validators_root: Root,
    ) -> (Blinder, Blinding) {
        let blinding = Blinding {
            jobs: Queue::new(),
            done: Queue::new(),
            is_blinding: false,
            is_able: true,
            after: None,
            next_ms: 0,
            refused: 0,
            try_again_ms: 0,
            most: MOST_BODIES,
            good: 0,
            kept: Vec::new(),
            asked: Vec::new(),
            wanted: Queue::new(),
        };
        let blinder = Blinder {
            engine,
            files,
            spec,
            validators_root,
            jobs: blinding.jobs.other_end(),
            done: blinding.done.other_end(),
            journal: Journal::new(),
        };
        (blinder, blinding)
    }

    /// Goes on until nobody listens any more. Answers come first, since someone waits for
    /// them.
    pub fn run(mut self) {
        while !self.jobs.is_alone() {
            self.journal.renew(milliseconds());
            let mut later = Vec::new();
            for job in self.jobs.take() {
                match job {
                    Job::Answer {
                        peer,
                        stream,
                        pieces,
                        most,
                    } => {
                        let chunks = self.fill_answer(pieces, most);
                        self.done.put(Done::Answer {
                            peer,
                            stream,
                            chunks,
                        });
                    }
                    Job::One { root, piece } => {
                        let ssz = self.fill_one(&piece);
                        self.done.put(Done::One { root, ssz });
                    }
                    other => later.push(other),
                }
            }
            for job in later {
                match job {
                    Job::Blind(names) => {
                        let done = self.blind(&names);
                        self.done.put(done);
                    }
                    Job::Remove(names) => {
                        // A whole one that stays is removed by the next start.
                        if let Err(reason) = self.files.remove(&names) {
                            log(&format!("An old payload isn't removed: {reason}"));
                        }
                    }
                    _ => {}
                }
            }
            self.jobs.wait(REST);
        }
    }

    /// The rules of the fork of a slot.
    fn spec_at(&self, slot: u64) -> Spec {
        spec_at(&self.spec, slot)
    }

    /// Blinds envelopes whose bodies the execution client gives, and which these make whole
    /// again. Those for which it has no body stay whole.
    fn blind(&mut self, names: &[Name]) -> Done {
        let last = names.last().copied();
        let mut wholes = Vec::new();
        let mut hashes = Vec::new();
        for name in names {
            // One that can't be read, or that was pruned meanwhile, stays as it is.
            if let Ok(Some(record)) = self.files.read(name) {
                let s = self.spec_at(name.slot);
                if let Ok(signed) = SignedExecutionPayloadEnvelope::read(&s, &record.content) {
                    hashes.push(signed.message.payload.block_hash);
                    wholes.push((*name, s, record.content, signed));
                }
            }
        }
        if wholes.is_empty() {
            return Done::Blinded {
                records: Vec::new(),
                wholes: Vec::new(),
                last,
                refused: 0,
            };
        }
        match self.engine.has(GET_BODIES) {
            Ok(true) => {}
            Ok(false) => return Done::Unable,
            Err(_) => {
                return Done::Blinded {
                    records: Vec::new(),
                    wholes: Vec::new(),
                    last: None,
                    refused: 0,
                };
            }
        }
        let s = self.spec_at(names.first().map_or(0, |name| name.slot));
        let bodies = match self.engine.bodies(&s, GET_BODIES, &hashes) {
            Ok(bodies) => bodies,
            Err(Trouble::Away(reason)) => return Done::Slow { last, reason },
            Err(Trouble::Call(reason)) => {
                log(&format!(
                    "The execution client gave no old payloads: {reason}"
                ));
                return Done::Blinded {
                    records: Vec::new(),
                    wholes: Vec::new(),
                    last,
                    refused: hashes.len(),
                };
            }
        };
        let mut records = Vec::new();
        let mut blinded_wholes = Vec::new();
        let count = wholes.len();
        for ((name, s, whole, signed), body) in wholes.into_iter().zip(bodies) {
            let Some(body) = body else {
                continue;
            };
            let mut blinded = signed;
            empty(&mut blinded.message.payload);
            let ssz = encode(&s, &blinded);
            let mut again = blinded;
            body.fill(&mut again.message.payload);
            if encode(&s, &again) == whole {
                records.push(Record::blinded(name.slot, name.root, &whole, &ssz));
                blinded_wholes.push(name);
            }
        }
        if !records.is_empty()
            && let Err(reason) = self.files.write(&records)
        {
            log(&format!("Old payloads aren't blinded: {reason}"));
            records.clear();
            blinded_wholes.clear();
        }
        Done::Blinded {
            refused: count.saturating_sub(blinded_wholes.len()),
            records,
            wholes: blinded_wholes,
            last,
        }
    }

    /// The chunks of an answer, with what is blinded filled again. Envelopes that can't be are
    /// left out, and so is what comes after the most bytes of an answer.
    fn fill_answer(&mut self, pieces: Vec<Piece>, most: usize) -> Vec<Vec<u8>> {
        let mut blinded = Vec::new();
        for piece in &pieces {
            if !matches!(piece, Piece::Ready(_)) {
                blinded.push(piece);
            }
        }
        let mut filled = self.fill(&blinded).into_iter();
        let mut chunks = Chunks::new(most);
        for piece in pieces {
            if chunks.is_over {
                break;
            }
            let is_in_range = piece.is_in_range();
            let chunk = match piece {
                Piece::Ready(chunk) => Some(chunk),
                _ => match filled.next().flatten() {
                    Some(old) => {
                        let answer = old.answer();
                        Some(write_answer(&self.spec, self.validators_root, &answer))
                    }
                    None => None,
                },
            };
            match chunk {
                Some(chunk) => chunks.push(chunk),
                None => chunks.lacks_one(is_in_range),
            }
        }
        chunks.all
    }

    /// A blinded envelope or block filled again, in SSZ.
    fn fill_one(&mut self, piece: &Piece) -> Option<Vec<u8>> {
        let filled = self.fill(&[piece]).pop()??;
        Some(filled.ssz(&self.spec_at(piece.slot())))
    }

    /// Blinded envelopes or blocks, filled again by the execution client, in their order. `None`
    /// for one whose body it doesn't give, or which doesn't make the same bytes. If it doesn't
    /// answer for so many, it is asked for fewer. No more is asked once `ANSWER_MS` are over, as
    /// the one who waits gives up then, and the rest are `None`.
    fn fill(&mut self, blinded: &[&Piece]) -> Vec<Option<Old>> {
        let until = milliseconds().saturating_add(ANSWER_MS);
        let mut filled = Vec::with_capacity(blinded.len());
        let mut most = MOST_BODIES;
        let mut start = 0;
        loop {
            let rest = blinded.get(start..).unwrap_or(&[]);
            let batch = rest.get(..most).unwrap_or(rest);
            if batch.is_empty() || milliseconds() >= until {
                break;
            }
            match self.fill_batch(batch) {
                Ok(some) => {
                    for old in some {
                        filled.push(old);
                    }
                }
                Err(trouble) => {
                    let is_away = matches!(trouble, Trouble::Away(_));
                    if is_away && most > 1 {
                        most /= 2;
                        continue;
                    }
                    let line = format!("Old payloads can't be filled: {}", trouble.reason());
                    self.journal.say(About::Blocks, &line);
                    if is_away {
                        break;
                    }
                    for _ in batch {
                        filled.push(None);
                    }
                }
            }
            start = start.saturating_add(batch.len());
        }
        while filled.len() < blinded.len() {
            filled.push(None);
        }
        filled
    }

    /// The same for at most `MOST_BODIES`, in one call, with one for each of them. An answer has
    /// only envelopes or only blocks, so they all go by the same method.
    fn fill_batch(&mut self, batch: &[&Piece]) -> Result<Vec<Option<Old>>, Trouble> {
        let mut read = Vec::with_capacity(batch.len());
        let mut hashes = Vec::new();
        let mut method = GET_BODIES;
        let mut newest = 0;
        for piece in batch {
            let s = self.spec_at(piece.slot());
            let mut old = Old::read(&s, piece);
            if let Some((_, old)) = &mut old {
                hashes.push(old.payload().block_hash);
                method = old.method();
                newest = newest.max(piece.slot());
            }
            read.push((s, old));
        }
        let mut bodies = if hashes.is_empty() {
            Vec::new().into_iter()
        } else {
            // The rules of the newest one know all that a body from before may have.
            self.engine
                .bodies(&self.spec_at(newest), method, &hashes)?
                .into_iter()
        };
        let mut filled = Vec::with_capacity(batch.len());
        for (s, old) in read {
            let Some((sum, mut old)) = old else {
                filled.push(None);
                continue;
            };
            let hash = to_hex(&old.payload().block_hash);
            filled.push(match bodies.next().flatten() {
                Some(body) => {
                    body.fill(old.payload());
                    let is_same = sha256(&old.ssz(&s)) == sum;
                    if !is_same {
                        let line = format!("The body of the old payload {hash} isn't its own");
                        self.journal.say(About::Blocks, &line);
                    }
                    is_same.then_some(old)
                }
                None => {
                    let line =
                        format!("The execution client has no body of the old payload {hash}");
                    self.journal.say(About::Blocks, &line);
                    None
                }
            });
        }
        Ok(filled)
    }
}
