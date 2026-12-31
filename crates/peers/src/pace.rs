// How quickly a node answers. The time that it takes differs by a factor of thirty between a
// node nearby and a busy one far away, so whoever is quick is asked first, as in Nimbus.

/// What a request is for. The specs allow `MAX_CONCURRENT_REQUESTS` for each protocol.
#[derive(Clone, Copy, PartialEq)]
pub enum Kind {
    Blocks,
    Columns,
    Payloads,
}

/// A node's requests of one kind.
#[derive(Clone, Copy, Default)]
pub struct Line {
    /// How many aren't answered yet.
    pub open: u64,
    /// How long an answer takes, in milliseconds, and 0 before the first one.
    pub time: u64,
    /// A timeout must not make this node look faster than an untried one.
    pub failed: bool,
}

impl Line {
    /// An answer took so long. The newest counts for half.
    pub fn end(&mut self, took: u64, good: bool) {
        self.open = self.open.saturating_sub(1);
        self.failed = !good;
        if !good {
            return;
        }
        let took = took.max(1);
        self.time = if self.time == 0 {
            took
        } else {
            (self.time.saturating_add(took) / 2).max(1)
        };
    }

    /// How long one more request would take, with those before it. `typical` is the time of
    /// the quickest node, and a new one is taken for half as quick, so that it gets a turn
    /// once the quickest has enough to do.
    pub fn cost(&self, typical: u64) -> u64 {
        let time = if self.time == 0 {
            typical.saturating_mul(2)
        } else {
            self.time
        };
        time.saturating_mul(self.open.saturating_add(1))
    }
}

#[derive(Clone, Copy, Default)]
pub struct Pace {
    blocks: Line,
    columns: Line,
    payloads: Line,
}

impl Pace {
    pub fn line(&self, kind: Kind) -> &Line {
        match kind {
            Kind::Blocks => &self.blocks,
            Kind::Columns => &self.columns,
            Kind::Payloads => &self.payloads,
        }
    }

    pub fn line_mut(&mut self, kind: Kind) -> &mut Line {
        match kind {
            Kind::Blocks => &mut self.blocks,
            Kind::Columns => &mut self.columns,
            Kind::Payloads => &mut self.payloads,
        }
    }

    pub fn is_busy(&self) -> bool {
        self.blocks.open > 0 || self.columns.open > 0 || self.payloads.open > 0
    }
}
