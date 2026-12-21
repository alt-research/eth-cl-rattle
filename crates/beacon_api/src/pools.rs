// The operations that wait for a block.

use crate::answers::{data, spec_at};
use crate::duties::{Answered, asked, bad, put_list, refused};
use crate::exploring::{Exploring, Operation};
use crate::node::Node;
use crate::posts::{done, hand_in, misread, read_list, version};
use crate::reading::FromJson;
use crate::request::Request;
use crate::response::Response;
use crate::text::Object;
use crate::uri::Target;
use crate::values::ToJson;
use json::Json;
use types::{Fork, Spec};

/// The settings with the fork of the clock's slot.
fn spec_now<N: Node>(node: &N) -> Spec {
    let syncing = node.syncing();
    spec_at(node, syncing.head_slot.saturating_add(syncing.distance))
}

fn list<T: ToJson>(s: &Spec, items: &[T]) -> Response {
    data(|out| put_list(out, items, |item, out| item.put_json(s, out)))
}

/// The same with the fork before it.
fn versioned_list<T: ToJson>(s: &Spec, fork: Fork, items: &[T]) -> Response {
    let mut body = Vec::new();
    let mut object = Object::open(&mut body);
    object.text(&mut body, "version", fork.name());
    object.name(&mut body, "data");
    put_list(&mut body, items, |item, out| item.put_json(s, out));
    object.close(&mut body);
    Response {
        version: Some(fork),
        ..Response::json(body)
    }
}

pub(crate) fn get<N: Node + Exploring>(
    node: &mut N,
    version: &str,
    pool: &str,
    target: &Target,
) -> Answered {
    let s = spec_now(node);
    Ok(match pool {
        "attestations" => {
            let slot = asked(target, "slot")?;
            let committee = asked(target, "committee_index")?;
            let (fork, votes) = node.pooled_votes(slot, committee).map_err(refused)?;
            versioned_list(&s.at(fork), fork, &votes)
        }
        "attester_slashings" => {
            let slashings = node.pooled_attester_slashings().map_err(refused)?;
            if version == "v1" {
                list(&s, &slashings)
            } else {
                versioned_list(&s, s.fork, &slashings)
            }
        }
        "proposer_slashings" => list(&s, &node.pooled_proposer_slashings().map_err(refused)?),
        "voluntary_exits" => list(&s, &node.pooled_exits().map_err(refused)?),
        "bls_to_execution_changes" => {
            list(&s, &node.pooled_credentials_changes().map_err(refused)?)
        }
        _ => return Err(Response::error(404, "there is no such endpoint")),
    })
}

pub(crate) fn post<N: Node + Exploring>(
    node: &mut N,
    api_version: &str,
    pool: &str,
    request: &Request,
    body: &Json,
) -> Answered {
    let mut s = spec_now(node);
    match pool {
        "attester_slashings" => {
            // How many can sign one attestation depends on the fork.
            if api_version != "v1" || request.version.is_some() {
                let fork = version(request)?;
                if fork != s.fork {
                    let now = s.fork.name();
                    return Err(bad(&format!("the fork is {now}, not that of the header")));
                }
                s = s.at(fork);
            }
            let slashing = FromJson::from_json(&s, body).map_err(misread)?;
            done(node.take_operation(Operation::AttesterSlashing(slashing)))
        }
        "proposer_slashings" => {
            let slashing = FromJson::from_json(&s, body).map_err(misread)?;
            done(node.take_operation(Operation::ProposerSlashing(slashing)))
        }
        "bls_to_execution_changes" => hand_in(node, read_list(&s, body)?, |node, change| {
            node.take_operation(Operation::CredentialsChange(change))
        }),
        _ => Err(Response::error(404, "there is no such endpoint")),
    }
}
