// What has come from the network and waits for the chain. A payload counts only if it's here
// early in its slot, so blocks and payloads go first, then columns, and then all else, such
// as votes, of which there are many. Within each of the three, the oldest goes first.

use crate::network::Event;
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
    rest: Line<Event>,
}

impl News {
    pub fn new() -> News {
        News {
            urgent: Line::new(),
            columns: Line::new(),
            rest: Line::new(),
        }
    }

    pub fn add(&mut self, events: Vec<Event>) {
        for event in events {
            let line = match &event {
                Event::Message { topic, .. } => match topic {
                    Topic::Block | Topic::Payload => &mut self.urgent,
                    Topic::Column(_) => &mut self.columns,
                    _ => &mut self.rest,
                },
                _ => &mut self.rest,
            };
            line.put(event);
        }
    }

    pub fn is_empty(&self) -> bool {
        self.urgent.is_empty() && self.columns.is_empty() && self.rest.is_empty()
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

    /// The next of all others.
    pub fn next_other(&mut self) -> Option<Event> {
        self.rest.next()
    }
}
