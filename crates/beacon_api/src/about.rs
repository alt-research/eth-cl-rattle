// Which questions need a state, and how long their answers take. With that, a node can make
// them beside its chain: all validators of a large network take seconds to write down.

use crate::ids::{Id, number};
use crate::node::Node;
use crate::request::Request;
use crate::response::Response;
use crate::uri::Target;

/// What has to be at hand for an answer.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum About {
    /// A state.
    State(Id),
    /// The state that says what the attestations of an epoch bring.
    Epoch(u64),
    /// A block and the state before it, for what its proposer gets.
    Proposer(Id),
    /// A block and the state after it, for what its sync committee gets.
    SyncCommittee(Id),
}

/// How long an answer takes, once that is at hand.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Length {
    /// It only copies something small.
    Instant,
    /// It goes through all validators at most, and tells of a few.
    Short,
    /// It can tell of all validators, or has to draw committees.
    Long,
}

/// What a node does with a question that it takes over.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Taken {
    /// It has the answer already.
    Answer(Response),
    /// It makes the answer beside its chain, under this number.
    Number(u64),
}

/// What a request needs, and how long its answer takes. `None` if it needs no state, or can't
/// be read, which the answer then says.
fn about(parts: &[&str], target: &Target, request: &Request) -> Option<(About, Length)> {
    match parts {
        ["eth", "v2", "debug", "beacon", "states", id] => {
            Some((About::State(Id::of_state(id)?), Length::Long))
        }
        ["eth", "v1", "beacon", "states", id, "validators", _] => {
            Some((About::State(Id::of_state(id)?), Length::Short))
        }
        ["eth", "v1", "beacon", "states", id, part] => {
            let length = match *part {
                "root" | "fork" | "finality_checkpoints" | "randao" => Length::Instant,
                "validators" | "validator_balances" | "validator_identities" => {
                    // Whoever sends a body names validators in it, as a rule.
                    if target.value("id").is_some() || !request.body.is_empty() {
                        Length::Short
                    } else {
                        Length::Long
                    }
                }
                "builders" | "sync_committees" | "ptc" | "proposer_lookahead" => Length::Short,
                _ => Length::Long,
            };
            Some((About::State(Id::of_state(id)?), length))
        }
        ["eth", "v1", "beacon", "rewards", "attestations", epoch] => {
            Some((About::Epoch(number(epoch)?), Length::Long))
        }
        ["eth", "v1", "beacon", "rewards", "blocks", id] => {
            Some((About::Proposer(Id::of_block(id)?), Length::Long))
        }
        ["eth", "v1", "beacon", "rewards", "sync_committee", id] => {
            Some((About::SyncCommittee(Id::of_block(id)?), Length::Short))
        }
        _ => None,
    }
}

/// Whether an answer needs nothing but what a node says of itself and of its network, and the
/// block that is its head.
fn is_simple(parts: &[&str]) -> bool {
    matches!(
        parts,
        ["eth", "v1", "node", _]
            | ["eth", "v1", "node", "peers", _]
            | ["eth", "v2", "node", "version"]
            | ["eth", "v1", "config", _]
            | ["eth", "v1", "beacon", "genesis"]
            | ["eth", "v1", "beacon", "headers", "head"]
            | ["eth", "v1", "beacon", "blocks", "head", "root"]
    )
}

/// The answer to a question that the node takes over, or that it comes later. `None` if it is
/// answered here.
pub(crate) fn taken<N: Node>(
    node: &mut N,
    parts: &[&str],
    target: &Target,
    request: &Request,
) -> Option<Response> {
    if let Some(number) = request.number {
        if let Some(answer) = node.taken_over(number) {
            return Some(answer);
        }
        return Some(if node.is_soon(number) {
            Response::soon(number)
        } else {
            Response::later_beside(number)
        });
    }
    if let ["eth", "v1", "events"] = parts {
        return None;
    }
    if !(is_simple(parts) && node.is_fresh())
        && let Some(number) = node.pass_on(request)
    {
        return Some(Response::soon(number));
    }
    let (about, length) = about(parts, target, request)?;
    Some(match node.take_over(request, &about, length)? {
        Taken::Answer(response) => response,
        Taken::Number(number) => Response::later_beside(number),
    })
}
