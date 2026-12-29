// The endpoints for light clients: where they can start, the best update of each period
// of the sync committee, and the latest updates. Each comes with the fork of its header.

use crate::duties::{Answered, put_list, refused};
use crate::exploring::{Exploring, LightUpdate};
use crate::ids::{number, root};
use crate::node::Node;
use crate::response::{Kind, Response};
use crate::text::Object;
use crate::uri::Target;
use crate::values::ToJson;
use types::{Fork, Spec, Ssz};

/// Whether an endpoint is one of these. All of them offer SSZ, too.
pub(crate) fn is_path(parts: &[&str]) -> bool {
    matches!(
        parts,
        ["eth", "v1", "beacon", "light_client", "bootstrap", _]
            | [
                "eth",
                "v1",
                "beacon",
                "light_client",
                "updates" | "finality_update" | "optimistic_update"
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
    let s = node.spec().clone();
    match parts {
        [.., "bootstrap", id] => {
            let Some(block) = root(id) else {
                return Err(Response::error(400, &format!("Invalid block root: {id}")));
            };
            let (fork, bootstrap) = node.light_bootstrap(&block).map_err(refused)?;
            Ok(one(&s, fork, &bootstrap, kind))
        }
        [.., "updates"] => {
            let start = asked(target, "start_period")?;
            let count = asked(target, "count")?;
            let updates = node.light_updates(start, count).map_err(refused)?;
            Ok(many(&s, &updates, kind))
        }
        [.., "finality_update"] => {
            let (fork, update) = node.light_finality_update().map_err(refused)?;
            Ok(one(&s, fork, &update, kind))
        }
        [.., "optimistic_update"] => {
            let (fork, update) = node.light_optimistic_update().map_err(refused)?;
            Ok(one(&s, fork, &update, kind))
        }
        _ => Err(Response::error(404, "there is no such endpoint")),
    }
}

/// A number that the query must have.
fn asked(target: &Target, name: &str) -> Result<u64, Response> {
    match target.value(name) {
        Some(text) => {
            number(text).ok_or_else(|| Response::error(400, &format!("Invalid {name}: {text}")))
        }
        None => Err(Response::error(400, &format!("{name} is missing"))),
    }
}

/// `{"version":…,"data":…}`.
fn put_versioned<T: ToJson>(s: &Spec, value: &T, out: &mut Vec<u8>) {
    let mut object = Object::open(out);
    object.text(out, "version", s.fork.name());
    object.name(out, "data");
    value.put_json(s, out);
    object.close(out);
}

fn one<T: Ssz + ToJson>(s: &Spec, fork: Fork, value: &T, kind: Kind) -> Response {
    let s = s.at(fork);
    let mut body = Vec::new();
    if kind == Kind::Ssz {
        value.write(&s, &mut body);
    } else {
        put_versioned(&s, value, &mut body);
    }
    Response {
        status: 200,
        kind: Some(kind),
        version: Some(fork),
        fields: Vec::new(),
        body,
        parts: None,
    }
}

/// In SSZ, each update follows its length and the digest of its fork: the length in 8
/// bytes counts the digest's 4, too. In JSON, a list of versioned updates.
fn many(s: &Spec, updates: &[LightUpdate], kind: Kind) -> Response {
    let mut body = Vec::new();
    if kind == Kind::Ssz {
        for update in updates {
            let mut ssz = Vec::new();
            update.update.write(&s.at(update.fork), &mut ssz);
            let length = (ssz.len() as u64).saturating_add(4);
            body.extend_from_slice(&length.to_le_bytes());
            body.extend_from_slice(&update.digest);
            body.extend(ssz);
        }
    } else {
        put_list(&mut body, updates, |update, out| {
            put_versioned(&s.at(update.fork), &update.update, out);
        });
    }
    Response {
        status: 200,
        kind: Some(kind),
        version: None,
        fields: Vec::new(),
        body,
        parts: None,
    }
}
