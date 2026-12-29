// What the log says of others. They can give this node a reason to say something again and
// again, and then the log would fill the disk. So of each kind there are some lines in a slot's
// time, and after that only one that says how many more there were.

/// What a line is about.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum About {
    /// Blocks and payloads that are wrong, or that are missing for an answer.
    Blocks,
    /// Nodes that come and go.
    Nodes,
}

/// How long lines are counted together, in milliseconds.
const TIME: u64 = 12_000;

/// How many lines there are of each kind in that time. An honest chain has none about blocks for
/// days, and a node with a hundred others sees a few of them come and go in a minute. All lines
/// together have about 40 MB in a day then.
const MOST_OF_BLOCKS: u64 = 16;
const MOST_OF_NODES: u64 = 32;

/// Counts the lines of each kind.
pub struct Lines {
    blocks: u64,
    nodes: u64,
    /// When it begins to count anew.
    until: u64,
}

impl Lines {
    pub fn new() -> Lines {
        Lines {
            blocks: 0,
            nodes: 0,
            until: 0,
        }
    }

    /// Whether there may be one more line of a kind.
    pub fn takes(&mut self, about: About) -> bool {
        let (count, most) = match about {
            About::Blocks => (&mut self.blocks, MOST_OF_BLOCKS),
            About::Nodes => (&mut self.nodes, MOST_OF_NODES),
        };
        *count = count.saturating_add(1);
        *count <= most
    }

    /// Begins to count anew, if it's time. Gives the lines that say what was left out.
    pub fn renew(&mut self, now: u64) -> Vec<String> {
        let mut lines = Vec::new();
        if now < self.until {
            return lines;
        }
        self.until = now.saturating_add(TIME);
        let blocks = self.blocks.saturating_sub(MOST_OF_BLOCKS);
        if blocks > 0 {
            lines.push(format!("{blocks} more lines about blocks are left out"));
        }
        let nodes = self.nodes.saturating_sub(MOST_OF_NODES);
        if nodes > 0 {
            lines.push(format!("{nodes} more lines about nodes are left out"));
        }
        self.blocks = 0;
        self.nodes = 0;
        lines
    }
}

impl Default for Lines {
    fn default() -> Lines {
        Lines::new()
    }
}
