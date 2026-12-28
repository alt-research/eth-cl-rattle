// Which of the endpoints for explorers a request is for. `answers` has the older ones.

use crate::accept::choose;
use crate::answers::{data, find_block, missing_block, open_data, spec_at, versioned};
use crate::duties::{Answered, asked_numbers, asked_roots, put_list, refused};
use crate::exploring::Exploring;
use crate::node::{Node, Stored};
use crate::posts::{form, no_json, unsupported};
use crate::request::Request;
use crate::response::{Kind, Response};
use crate::text::{Object, put_hex};
use crate::uri::Target;
use crate::values::ToJson;
use crate::{choice, light, pools, rewards, state_parts};
use json::Json;
use types::Shape::List;
use types::network::DataColumnSidecar;
use types::{FAR_FUTURE, FORKS, Fork, ForkRecord, Seq, SignedBeaconBlock, Spec, Ssz, shapes};

shapes! {
    /// The columns of a block.
    Columns(s) = List(s.number_of_columns);
}

/// Whether an endpoint gives something.
pub(crate) fn is_path(parts: &[&str]) -> bool {
    match parts {
        ["eth", "v1", "config", "fork_schedule" | "deposit_contract"] => true,
        ["eth", "v2", "debug", "beacon", "heads"] => true,
        ["eth", "v1", "beacon", "rewards", "blocks", _] => true,
        ["eth", "v2", "beacon", "blocks", _, "attestations"] => true,
        ["eth", "v2", "beacon", "pool", "attestations"] => true,
        ["eth", "v1" | "v2", "beacon", "pool", "attester_slashings"] => true,
        [
            "eth",
            "v1",
            "beacon",
            "pool",
            "proposer_slashings" | "voluntary_exits" | "bls_to_execution_changes",
        ] => true,
        [
            "eth",
            "v1",
            "beacon",
            "states",
            _,
            "root" | "committees" | "sync_committees" | "randao",
        ] => true,
        _ => has_ssz(parts) || choice::is_path(parts),
    }
}

/// Whether an endpoint offers its data as SSZ, too.
pub(crate) fn has_ssz(parts: &[&str]) -> bool {
    match parts {
        ["eth", "v1", "beacon", "blobs", _] => true,
        ["eth", "v1", "debug", "beacon", "data_column_sidecars", _] => true,
        [
            "eth",
            "v1",
            "beacon",
            "states",
            _,
            "validator_balances" | "ptc",
        ] => true,
        ["eth", "v1", "beacon", "states", _, part] => state_parts::is_list(part),
        _ => light::is_path(parts),
    }
}

/// Whether an endpoint takes a body.
pub(crate) fn is_post(parts: &[&str]) -> bool {
    is_question(parts)
        || matches!(
            parts,
            ["eth", "v1" | "v2", "beacon", "pool", "attester_slashings"]
                | [
                    "eth",
                    "v1",
                    "beacon",
                    "pool",
                    "proposer_slashings" | "bls_to_execution_changes"
                ]
        )
}

/// Whether the body only says what the answer should have. It may be missing then.
fn is_question(parts: &[&str]) -> bool {
    matches!(
        parts,
        [
            "eth",
            "v1",
            "beacon",
            "rewards",
            "attestations" | "sync_committee",
            _
        ] | [
            "eth",
            "v1",
            "beacon",
            "states",
            _,
            "validator_balances" | "validator_identities" | "builders"
        ]
    )
}

/// Answers a request to one of the endpoints of `is_path`.
pub(crate) fn get<N: Node + Exploring>(
    node: &mut N,
    parts: &[&str],
    target: &Target,
    kind: Kind,
) -> Answered {
    match parts {
        ["eth", "v1", "config", "fork_schedule"] => Ok(fork_schedule(node.spec())),
        ["eth", "v1", "config", "deposit_contract"] => Ok(deposit_contract(node.spec())),
        ["eth", "v2", "debug", "beacon", "heads"] => heads(node),
        ["eth", "v1", "beacon", "rewards", "blocks", id] => rewards::of_block(node, id),
        ["eth", "v2", "beacon", "blocks", id, "attestations"] => attestations(node, id),
        ["eth", "v1", "beacon", "blobs", id] => blobs(node, id, target, kind),
        ["eth", "v1", "debug", "beacon", "data_column_sidecars", id] => {
            columns(node, id, target, kind)
        }
        ["eth", version, "beacon", "pool", pool] => pools::get(node, version, pool, target),
        ["eth", _, "beacon", "light_client", ..] => light::get(node, parts, target, kind),
        ["eth", version, "debug", "fork_choice"] => choice::get(node, version),
        ["eth", "v1", "beacon", "states", id, part] => {
            state_parts::get(node, id, part, target, kind)
        }
        _ => Err(Response::error(404, "there is no such endpoint")),
    }
}

/// Answers a request with a body, at one of the endpoints of `is_post`.
pub(crate) fn post<N: Node + Exploring>(
    node: &mut N,
    parts: &[&str],
    request: &Request,
) -> Answered {
    let is_empty = is_question(parts) && request.body.is_empty();
    if !is_empty && form(request, false).is_none() {
        return Err(unsupported());
    }
    let body = if is_empty {
        Json::Null
    } else {
        json::parse(&request.body).map_err(no_json)?
    };
    if is_question(parts) {
        let on_offer: &[Kind] = match parts.last() {
            Some(&"validator_balances" | &"validator_identities") => &[Kind::Json, Kind::Ssz],
            _ => &[Kind::Json],
        };
        let Some(kind) = choose(request.accept.as_deref(), on_offer) else {
            return Err(Response::error(406, "Accepted media type not supported"));
        };
        return match parts {
            [_, _, _, "rewards", "attestations", epoch] => {
                rewards::of_attestations(node, epoch, &body)
            }
            [_, _, _, "rewards", _, id] => rewards::of_sync_committee(node, id, &body),
            [_, _, _, _, id, part] => state_parts::post(node, id, part, &body, kind),
            _ => Err(Response::error(404, "there is no such endpoint")),
        };
    }
    match parts {
        [_, version, _, _, pool] => pools::post(node, version, pool, request, &body),
        _ => Err(Response::error(404, "there is no such endpoint")),
    }
}

/// The forks that have a date, with the versions before and after them.
fn fork_schedule(s: &Spec) -> Response {
    let mut forks = Vec::new();
    let mut previous = s.version_of(Fork::Phase0);
    for fork in FORKS {
        let epoch = s.start_of(fork);
        if epoch == FAR_FUTURE {
            continue;
        }
        let current = s.version_of(fork);
        forks.push((previous, current, epoch));
        previous = current;
    }
    data(|out| {
        put_list(out, &forks, |(previous, current, epoch), out| {
            let record = ForkRecord {
                previous_version: *previous,
                current_version: *current,
                epoch: *epoch,
            };
            record.put_json(s, out);
        });
    })
}

fn deposit_contract(s: &Spec) -> Response {
    data(|out| {
        let mut object = Object::open(out);
        object.number(out, "chain_id", s.deposit_chain_id);
        object.hex(out, "address", &s.deposit_contract_address);
        object.close(out);
    })
}

fn heads<N: Exploring>(node: &mut N) -> Answered {
    let leaves = node.leaves().map_err(refused)?;
    Ok(data(|out| {
        put_list(out, &leaves, |leaf, out| {
            let mut object = Object::open(out);
            object.hex(out, "root", &leaf.root);
            object.number(out, "slot", leaf.slot);
            object.bool(out, "execution_optimistic", leaf.is_optimistic);
            let status = if leaf.is_full { "full" } else { "empty" };
            object.text(out, "payload_status", status);
            object.close(out);
        });
    }))
}

fn attestations<N: Node>(node: &N, id: &str) -> Answered {
    let place = find_block(node, id)?;
    let s = spec_at(node, place.slot);
    let block = read_block(node, &place.root, &s)?;
    let list = Stored::Value(&block.message.body.attestations);
    let (is_optimistic, is_finalized) = (place.is_optimistic, place.is_finalized);
    Ok(versioned(&s, list, is_optimistic, is_finalized, Kind::Json))
}

fn read_block<N: Node>(
    node: &N,
    root: &types::Root,
    s: &Spec,
) -> Result<SignedBeaconBlock, Response> {
    match node.block(root) {
        Some(Stored::Value(block)) => Ok(block.clone()),
        Some(Stored::Made(block)) => Ok(*block),
        Some(Stored::Encoded(bytes)) => SignedBeaconBlock::read(s, &bytes)
            .map_err(|_| Response::error(500, "the stored data can't be read")),
        None => Err(missing_block(node, root)),
    }
}

fn blobs<N: Node + Exploring>(node: &N, id: &str, target: &Target, kind: Kind) -> Answered {
    let place = find_block(node, id)?;
    let hashes = asked_roots(target, "versioned_hashes")?;
    let blobs = node.blobs(&place, hashes.as_deref()).map_err(refused)?;
    let mut body = Vec::new();
    if kind == Kind::Ssz {
        // All blobs have the same size, so their list is just one after the other.
        for blob in &blobs {
            body.extend_from_slice(blob);
        }
    } else {
        let object = open_data(&mut body, None, place.is_optimistic, place.is_finalized);
        put_list(&mut body, &blobs, |blob, out| put_hex(out, blob));
        object.close(&mut body);
    }
    Ok(Response {
        kind: Some(kind),
        ..Response::json(body)
    })
}

fn columns<N: Node + Exploring>(node: &N, id: &str, target: &Target, kind: Kind) -> Answered {
    let place = find_block(node, id)?;
    let indices = asked_numbers(target, "indices")?;
    let columns = node.columns(&place, indices.as_deref()).map_err(refused)?;
    let columns: Seq<DataColumnSidecar, Columns> = Seq::new(columns);
    let s = spec_at(node, place.slot);
    let (is_optimistic, is_finalized) = (place.is_optimistic, place.is_finalized);
    let columns = Stored::Value(&columns);
    Ok(versioned(&s, columns, is_optimistic, is_finalized, kind))
}
