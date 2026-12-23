// What this node says of itself: to those who look for nodes, in its record, and to those
// that it is connected with, as metadata.

use crate::network::clock::Clock;
use crate::network::discover::Card;
use crate::network::mapping::Outside;
use crate::network::subnets::Subnets;
use beacon_api::MetaData;
use gossip::Topic;
use reqresp::{MetaDataV2, MetaDataV3, MetaDataV4};
use std::net::{Ipv4Addr, Ipv6Addr};
use types::{Bits, Fork};

/// How many subnets for votes there are, and how many for the sync committee.
const ATTNETS: usize = 64;
const SYNCNETS: usize = 4;

/// What this node says of itself, but for the fork.
pub struct Place {
    /// The number of its metadata. The specs count from zero, but then other nodes wouldn't
    /// ask again after a restart. It starts from the time, and changes come so seldom that
    /// a later run always has a higher number.
    pub sequence: u64,
    /// The long-lived subnets of votes, and all those of sync committees.
    pub subnets: Subnets,
    pub groups: u64,
    pub ip: Option<Ipv4Addr>,
    pub ip6: Option<Ipv6Addr>,
    /// Whether it listens over IPv4, and over IPv6.
    pub v4: bool,
    pub v6: bool,
    pub tcp: u16,
    pub udp: u16,
    pub quic: Option<u16>,
    /// What the router passes on to this node, if it maps ports.
    pub outside: Option<Outside>,
}

impl Place {
    pub fn card(&self, clock: &Clock, epoch: u64) -> Card {
        let (fork, next_digest) = clock.fork_id(epoch);
        Card {
            fork,
            next_digest,
            subnets: self.subnets,
            has_sync: clock.spec.fork_at(epoch) < Fork::Izar,
            groups: self.groups,
            ip: self.ip,
            ip6: self.ip6,
            v4: self.v4,
            v6: self.v6,
            tcp: self.tcp,
            udp: self.udp,
            quic: self.quic,
            outside: self.outside,
        }
    }

    /// Notes the subnets of now. Gives whether others have to hear of them.
    pub fn change(&mut self, subnets: Subnets) -> bool {
        if subnets == self.subnets {
            return false;
        }
        self.subnets = subnets;
        self.sequence = self.sequence.saturating_add(1);
        true
    }

    pub fn metadata(&self) -> MetaData {
        MetaData {
            sequence_number: self.sequence,
            attestation_subnets: self.subnets.votes.to_le_bytes(),
            sync_subnets: self.subnets.sync,
            custody_group_count: self.groups,
        }
    }

    /// The same as an answer to other nodes, in the version from Fulu until Izar.
    pub fn answer(&self) -> MetaDataV3 {
        let mut attnets = Bits::zeros(ATTNETS);
        let mut syncnets = Bits::zeros(SYNCNETS);
        for topic in self.subnets.topics() {
            match topic {
                Topic::Vote(subnet) => attnets.set(subnet as usize, true),
                Topic::SyncMessage(subnet) => syncnets.set(subnet as usize, true),
                _ => {}
            }
        }
        MetaDataV3 {
            seq_number: self.sequence,
            attnets,
            syncnets,
            custody_group_count: self.groups,
        }
    }

    /// The version before.
    pub fn old_answer(&self) -> MetaDataV2 {
        let answer = self.answer();
        MetaDataV2 {
            seq_number: answer.seq_number,
            attnets: answer.attnets,
            syncnets: answer.syncnets,
        }
    }

    /// The version from Izar on.
    pub fn new_answer(&self) -> MetaDataV4 {
        let answer = self.answer();
        MetaDataV4 {
            seq_number: answer.seq_number,
            attnets: answer.attnets,
            custody_group_count: answer.custody_group_count,
        }
    }
}
