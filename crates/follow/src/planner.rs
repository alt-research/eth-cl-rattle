// Which block to ask another node for next.
//
// Far behind the other node's head, blocks come slot by slot, so that few are held at
// once. Near it they come by their roots, from the head back to a block that is known,
// which finds the way through any fork. Both only take a block whose root is right, so
// the other node can leave blocks out, but it can't make them up.

use types::{Root, SignedBeaconBlock};

/// A block, by its slot and its root.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Place {
    pub slot: u64,
    pub root: Root,
}

/// A block that came from another node.
pub struct Block {
    pub place: Place,
    pub signed: SignedBeaconBlock,
    /// As it came, for the database.
    pub ssz: Vec<u8>,
}

/// What to ask the other node for.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Ask {
    Head,
    BlockAt(u64),
    BlockOf(Root),
}

/// With at most so many slots to go, blocks come by their roots.
const NEAR: u64 = 32;

/// How many blocks may wait for one that is known. A chain that isn't final for this long
/// has other problems.
const MOST_WAITING: usize = 4096;

pub struct Planner {
    /// The other node's head, until it is reached.
    head: Option<Place>,
    /// The slot after the last block that was given on, or after the empty ones since.
    next_slot: u64,
    /// The slot after the last block that was given on. The other node may have said that
    /// slots after it were empty although they weren't, so they are asked for again when
    /// something goes wrong.
    given_slot: u64,
    /// Blocks whose parents aren't known. Each is the parent of the one before.
    waiting: Vec<Block>,
}

impl Planner {
    /// Starts after a block that is known.
    pub fn new(slot: u64) -> Planner {
        Planner {
            head: None,
            next_slot: slot.saturating_add(1),
            given_slot: slot.saturating_add(1),
            waiting: Vec::new(),
        }
    }

    /// The other node's head, if it isn't known yet.
    pub fn go_to(&mut self, head: Place) {
        self.head = Some(head);
        self.waiting.clear();
    }

    pub fn next(&self) -> Ask {
        if let Some(block) = self.waiting.last() {
            return Ask::BlockOf(block.signed.message.parent_root);
        }
        match &self.head {
            None => Ask::Head,
            Some(head) if head.slot > self.next_slot.saturating_add(NEAR) => {
                Ask::BlockAt(self.next_slot)
            }
            Some(head) => Ask::BlockOf(head.root),
        }
    }

    /// Takes the answer to `next`, which is nothing if the other node has no such block.
    /// Gives the blocks that can be added now, in their order. `final_slot` is that of
    /// the last final block.
    pub fn take(
        &mut self,
        block: Option<Block>,
        is_parent_known: bool,
        final_slot: u64,
    ) -> Result<Vec<Block>, &'static str> {
        let ask = self.next();
        let Some(block) = block else {
            match ask {
                // The slot is empty.
                Ask::BlockAt(slot) => self.next_slot = slot.saturating_add(1),
                // It was dropped in the meantime, so there is another head.
                _ => self.forget(),
            }
            return Ok(Vec::new());
        };
        let slot = block.place.slot;
        let is_right = match ask {
            Ask::Head => false,
            Ask::BlockAt(asked) => slot == asked,
            Ask::BlockOf(root) => block.place.root == root,
        };
        let is_older = match self.waiting.last() {
            Some(child) => slot < child.place.slot,
            None => true,
        };
        if !is_right || !is_older {
            self.forget();
            return Err("the node gave another block than the one asked for");
        }
        if let Some(head) = &self.head
            && head.root == block.place.root
        {
            self.head = None;
        }
        self.waiting.push(block);
        if is_parent_known {
            // The newest came first.
            if let Some(newest) = self.waiting.first() {
                let after = newest.place.slot.saturating_add(1);
                self.next_slot = self.next_slot.max(after);
                self.given_slot = self.given_slot.max(after);
            }
            let mut blocks = std::mem::take(&mut self.waiting);
            blocks.reverse();
            return Ok(blocks);
        }
        if slot <= final_slot {
            self.forget();
            return Err("the node's chain doesn't have the last final block");
        }
        if self.waiting.len() > MOST_WAITING {
            self.forget();
            return Err("the node's chain has too many blocks that aren't final");
        }
        Ok(Vec::new())
    }

    /// Asks for the head again, and for the slots after the last block that was given on.
    pub fn forget(&mut self) {
        self.head = None;
        self.waiting.clear();
        self.next_slot = self.given_slot;
    }
}
