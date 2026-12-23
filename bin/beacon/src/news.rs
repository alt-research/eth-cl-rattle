// What has come from the network and waits for the chain. A payload counts only if it's here
// early in its slot, so blocks and payloads go first, then columns, and then votes, of which
// there are many, in turns with all else. Within each of the four, the oldest goes first.

use crate::network::Event;
use crate::votes::Vote;
use gossip::Topic;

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
    rest: Line<Event>,
}

impl News {
    pub fn new() -> News {
        News {
            urgent: Line::new(),
            columns: Line::new(),
            votes: Line::new(),
            rest: Line::new(),
        }
    }

    pub fn add(&mut self, events: Vec<Event>) {
        for event in events {
            let line = match &event {
                Event::Message { topic, .. } => match topic {
                    Topic::Block | Topic::Payload => &mut self.urgent,
                    Topic::Column(_) => &mut self.columns,
                    topic if Vote::has_topic(*topic) => &mut self.votes,
                    _ => &mut self.rest,
                },
                _ => &mut self.rest,
            };
            line.put(event);
        }
    }

    pub fn is_empty(&self) -> bool {
        self.urgent.is_empty() && self.columns.is_empty() && self.has_only_urgent()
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

    /// The next votes, with not many more than `most` signatures.
    pub fn next_votes(&mut self, most: usize) -> Vec<Event> {
        let mut out = Vec::new();
        let mut count = 0usize;
        while count < most {
            let Some(event) = self.votes.next() else {
                break;
            };
            if let Event::Message { topic, .. } = &event {
                count = count.saturating_add(Vote::signatures_in(*topic));
            }
            out.push(event);
        }
        out
    }

    /// Whether there are no votes and nothing else that can wait.
    pub fn has_only_urgent(&self) -> bool {
        self.votes.is_empty() && self.rest.is_empty()
    }

    /// The next of all others.
    pub fn next_other(&mut self) -> Option<Event> {
        self.rest.next()
    }
}
