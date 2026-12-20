// The tree of all deposits. Once a deposit is final and processed, only the
// roots of the subtrees that hold it are kept. They fit in a snapshot, from
// which another node can go on (EIP-4881).

use hashes::sha256_pair;
use ssz::merkle::{Root, mix_in_length, zero_root};

/// The tree's depth. A branch has one more root, for the number of deposits.
pub const DEPTH: usize = 32;
const LIMIT: u64 = 1 << DEPTH;

/// The deposits that are final, at a block of the execution layer.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Snapshot {
    /// The roots of the largest subtrees that are whole, from the left.
    pub finalized: Vec<Root>,
    pub deposit_root: Root,
    pub deposit_count: u64,
    pub execution_block_hash: Root,
    pub execution_block_height: u64,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct DepositTree {
    /// For each height, the roots of the subtrees that are whole, without
    /// those on the left that aren't needed any more.
    levels: Vec<Vec<Root>>,
    count: u64,
    pub(crate) finalized_count: u64,
    execution_block_hash: Root,
    execution_block_height: u64,
}

/// How many subtrees of a height some deposits fill. The height is at most `DEPTH`.
fn whole(count: u64, height: usize) -> u64 {
    count.checked_shr(height as u32).unwrap_or(0)
}

/// The first subtree of a height that is kept when some deposits are final.
fn first_kept(finalized_count: u64, height: usize) -> u64 {
    whole(finalized_count, height) & !1
}

impl Default for DepositTree {
    fn default() -> DepositTree {
        DepositTree::new()
    }
}

impl DepositTree {
    pub fn new() -> DepositTree {
        let mut levels = Vec::new();
        while levels.len() <= DEPTH {
            levels.push(Vec::new());
        }
        DepositTree {
            levels,
            count: 0,
            finalized_count: 0,
            execution_block_hash: [0; 32],
            execution_block_height: 0,
        }
    }

    pub fn count(&self) -> u64 {
        self.count
    }

    /// The subtree of a height with a number, if it's whole and kept.
    fn node(&self, height: usize, index: u64) -> Option<Root> {
        let place = index.checked_sub(first_kept(self.finalized_count, height))?;
        self.levels.get(height)?.get(place as usize).copied()
    }

    /// Adds the root of a deposit's data. Gives false if the tree is full.
    pub fn push(&mut self, leaf: Root) -> bool {
        if self.count >= LIMIT {
            return false;
        }
        let mut index = self.count;
        let mut root = leaf;
        let mut height = 0;
        while height <= DEPTH {
            let left = if index % 2 == 1 {
                self.node(height, index - 1)
            } else {
                None
            };
            if let Some(level) = self.levels.get_mut(height) {
                level.push(root);
            }
            match left {
                Some(left) => root = sha256_pair(&left, &root),
                None => break,
            }
            index /= 2;
            height += 1;
        }
        self.count = self.count.saturating_add(1);
        true
    }

    /// The root of the subtree of a height that has the last deposits, if that
    /// one isn't whole. All zeros are after them.
    fn last_root(&self, height: usize) -> Root {
        let mut root = zero_root(0);
        let mut below = 0;
        while below < height {
            let whole = whole(self.count, below);
            root = if whole % 2 == 1 {
                match self.node(below, whole - 1) {
                    Some(left) => sha256_pair(&left, &root),
                    None => root,
                }
            } else {
                sha256_pair(&root, &zero_root(below))
            };
            below += 1;
        }
        root
    }

    /// The root that the deposit contract has after these deposits.
    pub fn root(&self) -> Root {
        let top = match self.node(DEPTH, 0) {
            Some(root) => root,
            None => self.last_root(DEPTH),
        };
        mix_in_length(&top, self.count)
    }

    /// The branch that proves a deposit which isn't final yet.
    pub fn branch(&self, index: u64) -> Option<Vec<Root>> {
        if index >= self.count || index < self.finalized_count {
            return None;
        }
        let mut branch = Vec::new();
        let mut height = 0;
        while height < DEPTH {
            let sibling = whole(index, height) ^ 1;
            let whole = whole(self.count, height);
            branch.push(if sibling < whole {
                self.node(height, sibling)?
            } else if sibling == whole {
                self.last_root(height)
            } else {
                zero_root(height)
            });
            height += 1;
        }
        branch.push(ssz::merkle::number_chunk(self.count));
        Some(branch)
    }

    /// Notes that the first `count` deposits are final and have been processed,
    /// as of a block. Gives false if that can't be.
    pub fn finalize(&mut self, count: u64, block_hash: Root, block_height: u64) -> bool {
        if count > self.count || count < self.finalized_count {
            return false;
        }
        let mut height = 0;
        while height <= DEPTH {
            let before = first_kept(self.finalized_count, height);
            let gone = first_kept(count, height).saturating_sub(before) as usize;
            if let Some(level) = self.levels.get_mut(height)
                && let Some(kept) = level.get(gone..)
                && gone > 0
            {
                *level = kept.to_vec();
            }
            height += 1;
        }
        self.finalized_count = count;
        self.execution_block_hash = block_hash;
        self.execution_block_height = block_height;
        true
    }

    /// What is final, without the deposits after that.
    pub fn snapshot(&self) -> Snapshot {
        let mut finalized = Vec::new();
        let mut root = zero_root(0);
        let mut height = 0;
        while height <= DEPTH {
            let whole = whole(self.finalized_count, height);
            let mut is_filled = false;
            if whole % 2 == 1
                && let Some(left) = self.node(height, whole - 1)
            {
                finalized.push(left);
                if height < DEPTH {
                    root = sha256_pair(&left, &root);
                } else {
                    root = left;
                }
                is_filled = true;
            }
            if !is_filled && height < DEPTH {
                root = sha256_pair(&root, &zero_root(height));
            }
            height += 1;
        }
        finalized.reverse();
        Snapshot {
            finalized,
            deposit_root: mix_in_length(&root, self.finalized_count),
            deposit_count: self.finalized_count,
            execution_block_hash: self.execution_block_hash,
            execution_block_height: self.execution_block_height,
        }
    }

    /// The tree that a snapshot describes, if its roots fit together.
    pub fn from_snapshot(snapshot: &Snapshot) -> Option<DepositTree> {
        let count = snapshot.deposit_count;
        if count > LIMIT || count.count_ones() as usize != snapshot.finalized.len() {
            return None;
        }
        let mut tree = DepositTree::new();
        let mut next = 0;
        let mut height = DEPTH + 1;
        while height > 0 {
            height -= 1;
            if whole(count, height) % 2 == 1
                && let Some(level) = tree.levels.get_mut(height)
                && let Some(root) = snapshot.finalized.get(next)
            {
                level.push(*root);
                next = next.saturating_add(1);
            }
        }
        tree.count = count;
        tree.finalized_count = count;
        tree.execution_block_hash = snapshot.execution_block_hash;
        tree.execution_block_height = snapshot.execution_block_height;
        if tree.root() == snapshot.deposit_root {
            Some(tree)
        } else {
            None
        }
    }
}
