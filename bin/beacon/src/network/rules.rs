// The beacon chain's rules for gossip messages.

use gossip::Topic;
use gossipsub::{MessageId, Rules};
use hashes::sha256;
use snappy::decompress;

/// `MAX_PAYLOAD_SIZE` of the consensus specs.
const MOST: usize = 10 * 1024 * 1024;

/// The SSZ of a message.
pub fn unpack(data: &[u8]) -> Option<Vec<u8>> {
    decompress(data, MOST).ok()
}

pub struct Beacon;

impl Rules for Beacon {
    fn message_id(&self, topic: &[u8], data: &[u8]) -> MessageId {
        let unpacked = unpack(data);
        let (domain, text) = match &unpacked {
            Some(text) => (1, text.as_slice()),
            None => (0, data),
        };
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

    fn is_topic(&self, topic: &[u8]) -> bool {
        // Also those that this node doesn't join.
        topic.len() < 100 && topic.starts_with(b"/eth2/") && topic.ends_with(b"/ssz_snappy")
    }
}

/// The topics that this node joins under the rules of an epoch.
pub fn topics(has_columns: bool, columns: &[u64], subnets: u64) -> Vec<Topic> {
    let mut topics = vec![
        Topic::Block,
        Topic::Aggregate,
        Topic::Exit,
        Topic::ProposerSlashing,
        Topic::AttesterSlashing,
        Topic::CredentialsChange,
        Topic::Contribution,
    ];
    if has_columns {
        for column in columns {
            let topic = Topic::Column(column.checked_rem(subnets).unwrap_or(0));
            if !topics.contains(&topic) {
                topics.push(topic);
            }
        }
    }
    topics
}
