// A block together with its root. That takes in all votes in the block, each of them with two
// kilobytes of a signature from Izar on, so it is worked out once: the root of a block is that of
// its header, which the state keeps, and what the proposer signs.

use types::{BeaconBlockHeader, Fork, Root, SignedBeaconBlock, Spec, Ssz};

pub struct Rooted<'a> {
    signed: &'a SignedBeaconBlock,
    header: BeaconBlockHeader,
    root: Root,
    /// The fork whose rules gave the root.
    fork: Fork,
}

impl<'a> Rooted<'a> {
    /// `s` has the rules of the block's fork.
    pub fn new(s: &Spec, signed: &'a SignedBeaconBlock) -> Rooted<'a> {
        let block = &signed.message;
        let header = BeaconBlockHeader {
            slot: block.slot,
            proposer_index: block.proposer_index,
            parent_root: block.parent_root,
            state_root: block.state_root,
            body_root: block.body.root(s),
        };
        Rooted {
            signed,
            header,
            root: header.root(s),
            fork: s.fork,
        }
    }

    pub fn signed(&self) -> &'a SignedBeaconBlock {
        self.signed
    }

    pub fn root(&self) -> Root {
        self.root
    }

    pub fn header(&self) -> &BeaconBlockHeader {
        &self.header
    }

    pub fn fork(&self) -> Fork {
        self.fork
    }
}
