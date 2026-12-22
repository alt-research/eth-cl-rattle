// The beacon chain's rules for gossip messages.

use crate::network::clock::Clock as Chain;
use crate::network::subnets::Subnets;
use gossip::Topic;
use gossipsub::{Clock, MessageId, Rules, TopicConfig};
use hashes::sha256;
use snappy::{compress, decompress};
use types::Fork;

/// `MAX_PAYLOAD_SIZE` of the consensus specs.
const MOST: usize = 10 * 1024 * 1024;

/// The SSZ of a message.
pub fn unpack(data: &[u8]) -> Option<Vec<u8>> {
    decompress(data, MOST).ok()
}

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

/// The router never forgets a topic, and has room for 1024. So names that a hostile node
/// makes up must not count. There are some 200 topics for each digest.
pub struct Beacon {
    /// Those before the last change of the rules, of now, and after the next change.
    digests: Vec<[u8; 4]>,
    /// How many subnets for columns there are.
    columns: u64,
}

impl Beacon {
    pub fn new(clock: &Chain, epoch: u64) -> Beacon {
        let mut digests = vec![clock.digest(epoch)];
        if let Some(before) = clock.last_change(epoch) {
            digests.push(clock.digest(before));
        }
        if let Some(next) = clock.next_change(epoch) {
            digests.push(clock.digest(next));
        }
        Beacon {
            digests,
            columns: clock.spec.data_column_sidecar_subnet_count,
        }
    }
}

impl Rules for Beacon {
    fn message_id(&self, topic: &[u8], data: &[u8]) -> MessageId {
        match unpack(data) {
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
        is_there && self.digests.contains(&digest) && found.name(digest) == topic
    }
}

/// The topics that this node joins under the rules of an epoch.
pub fn topics(fork: Fork, columns: &[u64], subnets: u64) -> Vec<Topic> {
    let mut topics = vec![
        Topic::Block,
        Topic::Aggregate,
        Topic::Exit,
        Topic::ProposerSlashing,
        Topic::AttesterSlashing,
        Topic::CredentialsChange,
        Topic::Contribution,
    ];
    if fork >= Fork::Altair {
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
            let topic = Topic::Column(column.checked_rem(subnets).unwrap_or(0));
            if !topics.contains(&topic) {
                topics.push(topic);
            }
        }
    }
    topics
}

/// What the messages on a topic are worth. Those that break the rules cost the same
/// everywhere, whatever the weight.
pub fn rating(topic: Topic, clock: &Clock) -> TopicConfig {
    match topic {
        Topic::Block => TopicConfig::beacon_block(clock),
        // All 64 subnets together have the weight 1, as in Lighthouse, Teku and Prysm. Once
        // there are enough validators, each has a committee of 128 or more in every slot.
        // With fewer, its messages come in bursts, so they count for some epochs.
        Topic::Vote(_) => TopicConfig::ethereum(clock, 1.0 / 64.0, 128.0, 4.0),
        // A quarter of the sync committee, in every slot. Prysm gives all four 0.4.
        Topic::SyncMessage(_) => TopicConfig::ethereum(clock, 0.1, 128.0, 1.0),
        // These have little influence but for messages that break the rules.
        _ => TopicConfig::ethereum(clock, 0.05, 1.0, 20.0),
    }
}
