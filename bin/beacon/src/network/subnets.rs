// The subnets of single votes, of the sync committee and of columns: which ones this node is
// in, and which ones others are in.

use gossip::Topic;
use hashes::sha256;
use transition::shuffle::Shuffle;
use types::{Root, Spec};

/// With fewer nodes than this in a subnet, others are looked for. Lighthouse wants 3 as
/// well, and Prysm 6.
pub const FEW: usize = 3;

/// One bit for each subnet. There are 128 subnets of columns on all networks so far, and
/// those above aren't noted.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Subnets {
    pub votes: u64,
    pub sync: u8,
    pub columns: u128,
}

impl Subnets {
    pub const NONE: Subnets = Subnets {
        votes: 0,
        sync: 0,
        columns: 0,
    };

    /// The subnet of a topic, if it is one of these three kinds.
    pub fn of(topic: Topic) -> Subnets {
        let mut subnets = Subnets::NONE;
        match topic {
            Topic::Vote(subnet) if subnet < 64 => subnets.votes = 1 << subnet,
            Topic::SyncMessage(subnet) if subnet < 4 => subnets.sync = 1 << subnet,
            Topic::Column(subnet) if subnet < 128 => subnets.columns = 1 << subnet,
            _ => {}
        }
        subnets
    }

    /// The subnets of these columns.
    pub fn of_columns(columns: &[u64], count: u64) -> Subnets {
        let mut subnets = Subnets::NONE;
        for column in columns {
            let subnet = column.checked_rem(count).unwrap_or(0);
            subnets = subnets.with(Subnets::of(Topic::Column(subnet)));
        }
        subnets
    }

    pub fn is_empty(self) -> bool {
        self == Subnets::NONE
    }

    pub fn with(self, other: Subnets) -> Subnets {
        Subnets {
            votes: self.votes | other.votes,
            sync: self.sync | other.sync,
            columns: self.columns | other.columns,
        }
    }

    pub fn without(self, other: Subnets) -> Subnets {
        Subnets {
            votes: self.votes & !other.votes,
            sync: self.sync & !other.sync,
            columns: self.columns & !other.columns,
        }
    }

    pub fn shares(self, other: Subnets) -> bool {
        self.votes & other.votes != 0
            || self.sync & other.sync != 0
            || self.columns & other.columns != 0
    }

    /// Only the subnets of votes and of the sync committee.
    pub fn without_columns(self) -> Subnets {
        Subnets { columns: 0, ..self }
    }

    pub fn only_columns(self) -> Subnets {
        Subnets {
            columns: self.columns,
            ..Subnets::NONE
        }
    }

    pub fn topics(self) -> Vec<Topic> {
        let mut topics = Vec::new();
        for subnet in 0..64 {
            topics.push(Topic::Vote(subnet));
        }
        for subnet in 0..4 {
            topics.push(Topic::SyncMessage(subnet));
        }
        for subnet in 0..128 {
            topics.push(Topic::Column(subnet));
        }
        let mut chosen = Vec::new();
        for topic in topics {
            if self.shares(Subnets::of(topic)) {
                chosen.push(topic);
            }
        }
        chosen
    }

    /// Those that fewer than `FEW` others are in.
    pub fn lacking(self, others: &[Subnets]) -> Subnets {
        let mut lacking = Subnets::NONE;
        for topic in self.topics() {
            let one = Subnets::of(topic);
            let mut count = 0usize;
            for other in others {
                if other.shares(one) {
                    count = count.saturating_add(1);
                }
            }
            if count < FEW {
                lacking = lacking.with(one);
            }
        }
        lacking
    }
}

/// The subnets of votes that a node stays in for `EPOCHS_PER_SUBNET_SUBSCRIPTION`, so that
/// each has some nodes at any time: `compute_subscribed_subnets` of the consensus specs. Its
/// name decides, so others can tell which ones they are.
pub fn long_lived(s: &Spec, name: &Root, epoch: u64) -> u64 {
    let count = s.attestation_subnets();
    let period = s.epochs_per_subnet_subscription;
    // The name is a large number, the first byte first.
    let mut offset = 0u64;
    for byte in name {
        let more = offset.saturating_mul(256).saturating_add(*byte as u64);
        offset = more.checked_rem(period).unwrap_or(0);
    }
    let turn = epoch.saturating_add(offset).checked_div(period);
    let seed = sha256(&turn.unwrap_or(0).to_le_bytes());

    // So many bits number all subnets.
    let mut bits = s.attestation_subnet_extra_bits;
    let mut groups = 1u64;
    while groups < count {
        groups = groups.saturating_mul(2);
        bits = bits.saturating_add(1);
    }
    let mut prefix = 0u64;
    let mut prefixes = 1u64;
    for place in 0..bits.min(63) {
        let byte = name.get((place / 8) as usize).copied().unwrap_or(0);
        let bit = byte >> (7 - place % 8) & 1;
        prefix = prefix.saturating_mul(2).saturating_add(bit as u64);
        prefixes = prefixes.saturating_mul(2);
    }
    let first = Shuffle::new(seed, prefixes, s.shuffle_round_count).at(prefix);
    let mut votes = 0;
    for index in 0..s.subnets_of_node().min(count) {
        let subnet = first.saturating_add(index).checked_rem(count);
        votes |= Subnets::of(Topic::Vote(subnet.unwrap_or(0))).votes;
    }
    votes
}

/// The subnets that another node is in, under the rules of each digest.
pub struct Joined(Vec<([u8; 4], Subnets)>);

impl Joined {
    pub fn new() -> Joined {
        Joined(Vec::new())
    }

    /// The node has joined a topic or has left it. The digest has to be one of the chain's,
    /// so that the list stays short.
    pub fn note(&mut self, digest: [u8; 4], topic: Topic, is_in: bool) {
        let one = Subnets::of(topic);
        if one.is_empty() {
            return;
        }
        for (known, subnets) in self.0.iter_mut() {
            if *known == digest {
                *subnets = if is_in {
                    subnets.with(one)
                } else {
                    subnets.without(one)
                };
                return;
            }
        }
        if is_in {
            self.0.push((digest, one));
        }
    }

    pub fn at(&self, digest: [u8; 4]) -> Subnets {
        for (known, subnets) in &self.0 {
            if *known == digest {
                return *subnets;
            }
        }
        Subnets::NONE
    }
}
