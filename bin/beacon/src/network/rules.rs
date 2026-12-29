// The beacon chain's rules for gossip messages.

use crate::network::clock::Clock as Chain;
use crate::network::subnets::Subnets;
use gossip::Topic;
use gossipsub::{Clock, MessageId, Rules, TopicConfig};
use hashes::sha256;
use snappy::{compress, decompress, decompressed_length};
use types::{Fork, Spec};

/// `MAX_PAYLOAD_SIZE` of the consensus specs. The types of most messages have a much lower limit.
const MOST: usize = 10 * 1024 * 1024;

/// A message of this node: its bytes on the network, and its id.
pub fn pack(topic: &[u8], data: &[u8]) -> (Vec<u8>, MessageId) {
    (compress(data), name_of(topic, 1, data))
}

/// The id of a message. The domain is 1 if it could be unpacked, and 0 if not.
fn name_of(topic: &[u8], domain: u8, text: &[u8]) -> MessageId {
    let mut input = vec![domain, 0, 0, 0];
    input.extend_from_slice(&(topic.len() as u64).to_le_bytes());
    input.extend_from_slice(topic);
    input.extend_from_slice(text);
    let mut id = [0; 20];
    for (place, byte) in id.iter_mut().zip(sha256(&input)) {
        *place = byte;
    }
    id
}

/// The router has room for 1024 topics, and only forgets those that nobody follows. So names
/// that a hostile node makes up must not count. There are some 200 topics for each digest.
pub struct Beacon {
    /// Those before the last change of the rules, of now, and after the next change, and the rules
    /// themselves, with room for no more blobs than there ever are.
    digests: Vec<([u8; 4], Spec)>,
    /// How many subnets for columns there are.
    columns: u64,
}

impl Beacon {
    pub fn new(clock: &Chain, epoch: u64) -> Beacon {
        let mut epochs = vec![epoch];
        if let Some(before) = clock.last_change(epoch) {
            epochs.push(before);
        }
        if let Some(next) = clock.next_change(epoch) {
            epochs.push(next);
        }
        // No block ever has more blobs than this, though the types have room for thousands.
        let mut blobs = clock
            .spec
            .max_blobs_per_block
            .max(clock.spec.max_blobs_per_block_electra);
        for (_, most) in &clock.spec.blob_schedule {
            blobs = blobs.max(*most);
        }
        let mut digests = Vec::new();
        for epoch in epochs {
            let mut s = clock.spec.at(clock.spec.fork_at(epoch));
            s.max_blob_commitments_per_block = s.max_blob_commitments_per_block.min(blobs);
            digests.push((clock.digest(epoch), s));
        }
        Beacon {
            digests,
            columns: clock.spec.data_column_sidecar_subnet_count,
        }
    }

    /// The most bytes of SSZ that a message can have. What is longer than its type allows can't be
    /// read, and breaks the rules.
    fn most_bytes(&self, name: &[u8]) -> usize {
        if let Some((digest, topic)) = Topic::read(name) {
            for (own, s) in &self.digests {
                if *own == digest {
                    return topic.most_bytes(s).unwrap_or(MOST).min(MOST);
                }
            }
        }
        MOST
    }

    /// The SSZ of a message, unless it says that it has more bytes than it can have.
    pub fn unpack(&self, topic: &[u8], data: &[u8]) -> Option<Vec<u8>> {
        decompress(data, self.most_bytes(topic)).ok()
    }
}

impl Rules for Beacon {
    fn message_id(&self, topic: &[u8], data: &[u8]) -> MessageId {
        match self.unpack(topic, data) {
            Some(text) => name_of(topic, 1, &text),
            None => name_of(topic, 0, data),
        }
    }

    fn is_topic(&self, topic: &[u8]) -> bool {
        // Also those that this node doesn't join, since it may have a message for them.
        let Some((digest, found)) = Topic::read(topic) else {
            return false;
        };
        let is_there = match found {
            Topic::Vote(_) | Topic::SyncMessage(_) => !Subnets::of(found).is_empty(),
            Topic::Column(subnet) => subnet < self.columns,
            _ => true,
        };
        // Numbers can be written with zeros in front, too.
        is_there
            && self.digests.iter().any(|(own, _)| *own == digest)
            && found.name(digest) == topic
    }

    /// The router keeps the message as it came, and the chain gets it unpacked. One that is too long
    /// isn't unpacked at all.
    fn size(&self, topic: &[u8], data: &[u8]) -> usize {
        let mut unpacked = decompressed_length(data).unwrap_or(0);
        if unpacked > self.most_bytes(topic) {
            unpacked = 0;
        }
        unpacked.saturating_add(data.len())
    }
}

/// The topics that this node joins under the rules of an epoch, for its columns and the
/// subnets that it is in.
pub fn topics(fork: Fork, columns: &[u64], count: u64, subnets: Subnets) -> Vec<Topic> {
    let mut topics = vec![
        Topic::Block,
        Topic::ProposerSlashing,
        Topic::AttesterSlashing,
    ];
    if fork < Fork::Izar {
        topics.push(Topic::Aggregate);
        topics.push(Topic::Exit);
        topics.push(Topic::CredentialsChange);
        topics.push(Topic::Contribution);
        for topic in subnets.topics() {
            topics.push(topic);
        }
    } else {
        // Every node gets all votes. There are no sync committees and no light clients.
        topics.push(Topic::Vote(0));
    }
    if fork >= Fork::Altair && fork < Fork::Izar {
        topics.push(Topic::LightFinality);
        topics.push(Topic::LightOptimistic);
    }
    if fork >= Fork::Gloas {
        topics.push(Topic::Payload);
        topics.push(Topic::PayloadVote);
        topics.push(Topic::Bid);
        topics.push(Topic::Preferences);
    }
    if fork >= Fork::Fulu {
        for column in columns {
            let topic = Topic::Column(column.checked_rem(count).unwrap_or(0));
            if !topics.contains(&topic) {
                topics.push(topic);
            }
        }
    }
    topics
}

/// What the messages on a topic are worth. Those that break the rules cost the same
/// everywhere, whatever the weight. `s` has the rules that the topic is for.
pub fn rating(s: &Spec, topic: Topic, clock: &Clock) -> TopicConfig {
    match topic {
        Topic::Block => TopicConfig::beacon_block(clock),
        // All 64 subnets together have the weight 1, as in Lighthouse, Teku and Prysm. Once
        // there are enough validators, each has a committee of 128 or more in every slot.
        // With fewer, its messages come in bursts, so they count for some epochs.
        Topic::Vote(_) if !s.has(Fork::Izar) => {
            TopicConfig::ethereum(clock, 1.0 / 64.0, 128.0, 4.0)
        }
        // The one subnet has as many votes in every slot, from the core and the orbit.
        Topic::Vote(_) => {
            let voters = s.core_size.saturating_add(s.orbit_size);
            let per_slot = voters.checked_div(s.slots_per_epoch).unwrap_or(0);
            TopicConfig::ethereum(clock, 1.0, per_slot as f64, 1.0)
        }
        // A quarter of the sync committee, in every slot. Prysm gives all four 0.4.
        Topic::SyncMessage(_) => TopicConfig::ethereum(clock, 0.1, 128.0, 1.0),
        // A block isn't complete before these have come, so slow peers are swapped and other
        // messages leave room for them, as for blocks. They have little influence on scores,
        // as the rest has.
        Topic::Payload | Topic::Column(_) => TopicConfig::ethereum(clock, 0.05, 1.0, 20.0)
            .timed()
            .vital(),
        // These have little influence but for messages that break the rules.
        _ => TopicConfig::ethereum(clock, 0.05, 1.0, 20.0),
    }
}
