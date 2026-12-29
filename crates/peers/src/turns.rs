// Things of several nodes that wait for the same worker. The nodes take turns, one thing each, so
// that nobody waits for all that another one has asked for, and a new thing waits for one of each
// other node at most. The things of one node go in the order in which they came.

pub struct Turns<T> {
    /// The nodes that have something here, the next one first, with what they have.
    nodes: Vec<(u64, Vec<T>)>,
}

impl<T> Turns<T> {
    pub fn new() -> Turns<T> {
        Turns { nodes: Vec::new() }
    }

    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    pub fn put(&mut self, node: u64, thing: T) {
        for (other, things) in self.nodes.iter_mut() {
            if *other == node {
                things.push(thing);
                return;
            }
        }
        self.nodes.push((node, vec![thing]));
    }

    /// The first thing of the node whose turn it is. If it has more, it is the last one then.
    pub fn take(&mut self) -> Option<T> {
        let all = std::mem::take(&mut self.nodes);
        let mut found = None;
        let mut rest = Vec::new();
        let mut last = 0;
        for (place, (node, things)) in all.into_iter().enumerate() {
            if place > 0 {
                self.nodes.push((node, things));
                continue;
            }
            last = node;
            for (number, thing) in things.into_iter().enumerate() {
                if number == 0 {
                    found = Some(thing);
                } else {
                    rest.push(thing);
                }
            }
        }
        if !rest.is_empty() {
            self.nodes.push((last, rest));
        }
        found
    }

    /// A node is gone, and wants nothing more.
    pub fn forget(&mut self, node: u64) {
        let all = std::mem::take(&mut self.nodes);
        for (other, things) in all {
            if other != node {
                self.nodes.push((other, things));
            }
        }
    }
}

impl<T> Default for Turns<T> {
    fn default() -> Turns<T> {
        Turns::new()
    }
}
