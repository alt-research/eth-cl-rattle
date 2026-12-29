// What has come from the network and waits for the chain. A payload counts only if it's here
// early in its slot, so blocks and payloads go first, then columns, and then votes, of which
// there are many, in turns with all else. Within each of the four, the oldest goes first, but what
// other nodes ask for is answered in turns, one request of each node.
//
// Votes wait for others for a moment, since many signatures take little longer to check than one.
// This learns from Nimbus and Lodestar, which gather them as well.

use crate::network::Event;
use crate::votes::Vote;
use gossip::Topic;
use peers::Turns;

/// How many signatures of votes are checked together at most, or two more. If the validators
/// signed the same, each of them takes about a tenth of the time that it takes alone.
pub const MOST_SIGNATURES: usize = 32;

/// How long a vote waits for others at most, in milliseconds.
pub const GATHER: u64 = 10;

/// Things in the order in which they came.
struct Line<T> {
    /// The first ones, backwards, so that taking one moves no others.
    front: Vec<T>,
    back: Vec<T>,
}

impl<T> Line<T> {
    fn new() -> Line<T> {
        Line {
            front: Vec::new(),
            back: Vec::new(),
        }
    }

    fn put(&mut self, item: T) {
        self.back.push(item);
    }

    fn next(&mut self) -> Option<T> {
        if self.front.is_empty() {
            self.front = std::mem::take(&mut self.back);
            self.front.reverse();
        }
        self.front.pop()
    }

    fn is_empty(&self) -> bool {
        self.front.is_empty() && self.back.is_empty()
    }
}

pub struct News {
    urgent: Line<Event>,
    columns: Line<Event>,
    votes: Line<Event>,
    /// How many signatures they have.
    signatures: usize,
    /// When the votes are checked, however few there are.
    votes_due: u64,
    rest: Line<Event>,
    /// What other nodes ask for. They take turns.
    asked: Turns<Event>,
    /// Whether `asked` had the last turn of these two.
    was_asked: bool,
}

/// How many signatures a vote has.
fn signatures_in(event: &Event) -> usize {
    match event {
        Event::Message { topic, .. } => Vote::signatures_in(*topic),
        _ => 0,
    }
}

impl News {
    pub fn new() -> News {
        News {
            urgent: Line::new(),
            columns: Line::new(),
            votes: Line::new(),
            signatures: 0,
            votes_due: 0,
            rest: Line::new(),
            asked: Turns::new(),
            was_asked: false,
        }
    }

    /// Takes in what came by `now`, in milliseconds.
    pub fn add(&mut self, events: Vec<Event>, now: u64) {
        for event in events {
            if let Event::Asked { peer, .. } = &event {
                let peer = *peer;
                self.asked.put(peer, event);
                continue;
            }
            if let Event::Gone(peer) = &event {
                self.asked.forget(*peer);
            }
            let line = match &event {
                Event::Message { topic, .. } => match topic {
                    Topic::Block | Topic::Payload => &mut self.urgent,
                    Topic::Column(_) => &mut self.columns,
                    topic if Vote::has_topic(*topic) => {
                        if self.votes.is_empty() {
                            self.votes_due = now.saturating_add(GATHER);
                        }
                        self.signatures = self.signatures.saturating_add(signatures_in(&event));
                        &mut self.votes
                    }
                    _ => &mut self.rest,
                },
                _ => &mut self.rest,
            };
            line.put(event);
        }
    }

    pub fn is_empty(&self) -> bool {
        self.urgent.is_empty()
            && self.columns.is_empty()
            && self.votes.is_empty()
            && self.rest.is_empty()
            && self.asked.is_empty()
    }

    /// Whether there is nothing to do at `now` but to wait for more votes.
    pub fn can_wait(&self, now: u64) -> bool {
        self.urgent.is_empty() && self.columns.is_empty() && self.has_only_urgent(now)
    }

    /// Lets the votes wait no longer.
    pub fn hurry(&mut self) {
        self.votes_due = 0;
    }

    /// When the votes are checked at the latest, if there are any.
    pub fn votes_due(&self) -> Option<u64> {
        if self.votes.is_empty() {
            None
        } else {
            Some(self.votes_due)
        }
    }

    fn are_votes_due(&self, now: u64) -> bool {
        // If the clock was set back, they would wait for long.
        let is_set_back = now.saturating_add(GATHER) < self.votes_due;
        !self.votes.is_empty()
            && (self.signatures >= MOST_SIGNATURES || now >= self.votes_due || is_set_back)
    }

    /// Whether there is a block or a payload.
    pub fn has_urgent(&self) -> bool {
        !self.urgent.is_empty()
    }

    /// The next block or payload.
    pub fn next_urgent(&mut self) -> Option<Event> {
        self.urgent.next()
    }

    /// The next columns, but not more than `most`.
    pub fn next_columns(&mut self, most: usize) -> Vec<Event> {
        let mut out = Vec::new();
        while out.len() < most {
            let Some(event) = self.columns.next() else {
                break;
            };
            out.push(event);
        }
        out
    }

    /// The next votes, with not many more than `MOST_SIGNATURES`, if they are due.
    pub fn next_votes(&mut self, now: u64) -> Vec<Event> {
        let mut out = Vec::new();
        if !self.are_votes_due(now) {
            return out;
        }
        let mut count = 0usize;
        while count < MOST_SIGNATURES {
            let Some(event) = self.votes.next() else {
                break;
            };
            count = count.saturating_add(signatures_in(&event));
            out.push(event);
        }
        self.signatures = self.signatures.saturating_sub(count);
        out
    }

    /// Whether no votes are due, and there is nothing else that isn't urgent.
    pub fn has_only_urgent(&self, now: u64) -> bool {
        !self.are_votes_due(now) && self.rest.is_empty() && self.asked.is_empty()
    }

    /// The next of all others. What nodes ask for takes turns with the rest.
    pub fn next_other(&mut self) -> Option<Event> {
        self.was_asked = !self.was_asked;
        let first = if self.was_asked {
            self.asked.take()
        } else {
            self.rest.next()
        };
        if first.is_some() {
            return first;
        }
        if self.was_asked {
            self.rest.next()
        } else {
            self.asked.take()
        }
    }
}
