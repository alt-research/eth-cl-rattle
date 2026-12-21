// Requests with a body: longer questions, and what validators hand in.

use crate::accept::choose;
use crate::answers::{spec_at, validators};
use crate::contents::{
    contents_from_json, contents_from_ssz, envelope_from_json, envelope_from_ssz, slot_in_json,
    slot_in_ssz,
};
use crate::duties::{self, Answered, bad, either, epoch, put_list, reason, refused};
use crate::explorer;
use crate::exploring::Exploring;
use crate::node::Node;
use crate::reading::{FromJson, Misread, fixed, number};
use crate::registry::Wanted;
use crate::request::Request;
use crate::response::{Kind, Response};
use crate::text::{Object, put_digits};
use crate::uri::Target;
use crate::validating::{CommitteeWish, Handed, Refusal, SyncWish, Validating};
use json::Json;
use types::Shape::List;
use types::{Fork, Seq, Spec, Ssz, shapes};

shapes! {
    /// What one node hands in at a time: at most one for each vote of a slot.
    Handful(s) = List(s.max_validators_per_committee.saturating_mul(s.max_committees_per_slot));
}

/// Whether an endpoint takes a body.
pub(crate) fn is_post(parts: &[&str]) -> bool {
    matches!(
        parts,
        ["eth", "v1", "beacon", "states", _, "validators"]
            | [
                "eth",
                "v1",
                "validator",
                "duties",
                "attester" | "sync" | "ptc",
                _
            ]
            | ["eth", "v1", "validator", "liveness", _]
            | [
                "eth",
                "v1",
                "beacon",
                "pool",
                "sync_committees" | "voluntary_exits"
            ]
            | [
                "eth",
                "v1",
                "validator",
                "contribution_and_proofs"
                    | "beacon_committee_subscriptions"
                    | "sync_committee_subscriptions"
                    | "prepare_beacon_proposer"
            ]
    ) || takes_ssz(parts)
        || explorer::is_post(parts)
}

/// Whether the body may be SSZ, too.
fn takes_ssz(parts: &[&str]) -> bool {
    matches!(
        parts,
        ["eth", "v1" | "v2", "beacon", "blocks"]
            | ["eth", "v1", "beacon", "execution_payload_envelopes"]
            | ["eth", "v1", "beacon", "pool", "payload_attestations"]
            | ["eth", "v1", "validator", "proposer_preferences"]
            | ["eth", "v4", "validator", "blocks", _]
            | ["eth", "v2", "beacon", "pool", "attestations"]
            | ["eth", "v2", "validator", "aggregate_and_proofs"]
            | ["eth", "v1", "validator", "register_validator"]
    )
}

/// Whether the answer has data.
fn has_data(parts: &[&str]) -> bool {
    matches!(
        parts,
        ["eth", "v1", "beacon", "states", _, "validators"]
            | ["eth", "v1", "validator", "duties" | "liveness", ..]
    )
}

/// The form of the body. Web pages can send some types without asking first, and none, so
/// one that isn't named doesn't count as JSON.
pub(crate) fn form(request: &Request, takes_ssz: bool) -> Option<Kind> {
    let named = request.content_type.as_deref()?;
    let name = match named.split_once(';') {
        Some((name, _)) => name.trim(),
        None => named,
    };
    if name.eq_ignore_ascii_case(Kind::Json.name()) {
        Some(Kind::Json)
    } else if takes_ssz && name.eq_ignore_ascii_case(Kind::Ssz.name()) {
        Some(Kind::Ssz)
    } else {
        None
    }
}

/// Answers a request with a body, at one of the endpoints of `is_post`.
pub(crate) fn post<N: Node + Validating + Exploring>(
    node: &mut N,
    parts: &[&str],
    target: &Target,
    request: &Request,
) -> Response {
    if explorer::is_post(parts) {
        return either(explorer::post(node, parts, request));
    }
    let Some(form) = form(request, takes_ssz(parts)) else {
        return unsupported();
    };
    if let ["eth", "v4", "validator", "blocks", slot] = parts {
        return either(late_block(node, slot, target, request, form));
    }
    if has_data(parts) && choose(request.accept.as_deref(), &[Kind::Json]).is_none() {
        return Response::error(406, "Accepted media type not supported");
    }
    either(match parts {
        // There are no builders here who would want to know.
        ["eth", "v1", "validator", "register_validator"] => Ok(Response::empty(200)),
        ["eth", version, "beacon", "blocks"] => {
            publish(node, target, request, form, *version == "v2")
        }
        ["eth", "v1", "beacon", "execution_payload_envelopes"] => {
            publish_envelope(node, target, request, form)
        }
        ["eth", "v1", "beacon", "pool", "payload_attestations"] => {
            payload_votes(node, request, form)
        }
        ["eth", "v1", "validator", "proposer_preferences"] => preferences(node, request, form),
        ["eth", "v2", "beacon", "pool", "attestations"] => votes(node, request, form),
        ["eth", "v2", "validator", "aggregate_and_proofs"] => aggregates(node, request, form),
        _ => match json::parse(&request.body) {
            Ok(body) => post_json(node, parts, &body),
            Err(error) => Err(no_json(error)),
        },
    })
}

pub(crate) fn unsupported() -> Response {
    Response::error(415, "Cannot read the supplied content type.")
}

pub(crate) fn no_json(error: json::JsonError) -> Response {
    bad(&format!("the body is no JSON at byte {}", error.0))
}

pub(crate) fn misread(Misread(place): Misread) -> Response {
    bad(&format!("the body{place} can't be read"))
}

/// The same for endpoints that only take JSON. What they take looks the same in all forks.
fn post_json<N: Node + Validating>(node: &mut N, parts: &[&str], body: &Json) -> Answered {
    match parts {
        ["eth", "v1", "beacon", "states", id, "validators"] => {
            let wanted = Wanted::from_json(body).map_err(|reason| bad(&reason))?;
            Ok(validators(node, id, &wanted))
        }
        ["eth", "v1", "validator", "duties", "attester", text] => {
            duties::votes(node, epoch(text)?, &indices(body)?)
        }
        ["eth", "v1", "validator", "duties", "sync", text] => {
            duties::sync(node, epoch(text)?, &indices(body)?)
        }
        ["eth", "v1", "validator", "duties", "ptc", text] => {
            duties::payloads(node, epoch(text)?, &indices(body)?)
        }
        ["eth", "v1", "validator", "liveness", text] => {
            liveness(node, epoch(text)?, &indices(body)?)
        }
        ["eth", "v1", "beacon", "pool", "sync_committees"] => {
            let s = node.spec().clone();
            hand_in(node, read_list(&s, body)?, |node, message| {
                node.take(Handed::SyncMessage(message))
            })
        }
        ["eth", "v1", "validator", "contribution_and_proofs"] => {
            let s = node.spec().clone();
            hand_in(node, read_list(&s, body)?, |node, signed| {
                node.take(Handed::Contribution(signed))
            })
        }
        ["eth", "v1", "beacon", "pool", "voluntary_exits"] => {
            let exit = FromJson::from_json(node.spec(), body).map_err(misread)?;
            done(node.take(Handed::Exit(exit)))
        }
        ["eth", "v1", "validator", "beacon_committee_subscriptions"] => {
            done(node.join_committees(&read_all(body, committee_wish)?))
        }
        ["eth", "v1", "validator", "sync_committee_subscriptions"] => {
            done(node.join_sync_committees(&read_all(body, sync_wish)?))
        }
        ["eth", "v1", "validator", "prepare_beacon_proposer"] => {
            done(node.prepare(&read_all(body, |entry| {
                let recipient = fixed(entry.get("fee_recipient")?)?;
                Some((number(entry.get("validator_index")?)?, recipient))
            })?))
        }
        _ => Err(Response::error(404, "there is no such endpoint")),
    }
}

pub(crate) fn done(result: Result<(), Refusal>) -> Answered {
    match result {
        Ok(()) => Ok(Response::empty(200)),
        Err(refusal) => Err(refused(refusal)),
    }
}

fn list(body: &Json) -> Result<&[Json], Response> {
    match body {
        Json::List(items) => Ok(items),
        _ => Err(bad("the body is no list")),
    }
}

/// Reads a list all of whose items have to be good.
fn read_all<T>(body: &Json, read: impl Fn(&Json) -> Option<T>) -> Result<Vec<T>, Response> {
    let mut found = Vec::new();
    for item in list(body)? {
        match read(item) {
            Some(item) => found.push(item),
            None => return Err(misread(Misread(format!("[{}]", found.len())))),
        }
    }
    Ok(found)
}

fn indices(body: &Json) -> Result<Vec<u64>, Response> {
    read_all(body, number)
}

fn committee_wish(entry: &Json) -> Option<CommitteeWish> {
    let Json::Bool(is_aggregator) = entry.get("is_aggregator")? else {
        return None;
    };
    Some(CommitteeWish {
        validator_index: number(entry.get("validator_index")?)?,
        committee_index: number(entry.get("committee_index")?)?,
        committees_at_slot: number(entry.get("committees_at_slot")?)?,
        slot: number(entry.get("slot")?)?,
        is_aggregator: *is_aggregator,
    })
}

fn sync_wish(entry: &Json) -> Option<SyncWish> {
    let Json::List(places) = entry.get("sync_committee_indices")? else {
        return None;
    };
    let mut positions = Vec::with_capacity(places.len());
    for place in places {
        positions.push(number(place)?);
    }
    Some(SyncWish {
        validator_index: number(entry.get("validator_index")?)?,
        positions,
        until_epoch: number(entry.get("until_epoch")?)?,
    })
}

fn liveness<N: Validating>(node: &mut N, epoch: u64, indices: &[u64]) -> Answered {
    let live = node.liveness(epoch, indices).map_err(refused)?;
    if live.len() != indices.len() {
        return Err(Response::error(500, "some validators are missing"));
    }
    let mut seen = Vec::with_capacity(live.len());
    for (index, is_live) in indices.iter().zip(&live) {
        seen.push((*index, *is_live));
    }
    let mut body = Vec::new();
    let mut object = Object::open(&mut body);
    object.name(&mut body, "data");
    put_list(&mut body, &seen, |(index, is_live), out| {
        let mut object = Object::open(out);
        object.number(out, "index", *index);
        object.bool(out, "is_live", *is_live);
        object.close(out);
    });
    object.close(&mut body);
    Ok(Response::json(body))
}

/// The items of a list, or why one of them can't be read. One bad item doesn't keep the
/// others from being used.
type Items<T> = Vec<Result<T, String>>;

pub(crate) fn read_list<T: FromJson>(s: &Spec, body: &Json) -> Result<Items<T>, Response> {
    let items = list(body)?;
    let mut found = Vec::with_capacity(items.len());
    for item in items {
        found.push(match T::from_json(s, item) {
            Ok(item) => Ok(item),
            Err(Misread(place)) => Err(format!("it can't be read{}", at_place(&place))),
        });
    }
    Ok(found)
}

fn at_place(place: &str) -> String {
    match place.strip_prefix('.') {
        Some(place) => format!(": {place} is wrong or missing"),
        None => String::new(),
    }
}

/// Reads a list whose items look different in each fork, in either form.
fn read_versioned<T: FromJson + Ssz>(
    s: &Spec,
    request: &Request,
    form: Kind,
) -> Result<Items<T>, Response> {
    if form != Kind::Ssz {
        return read_list(s, &json::parse(&request.body).map_err(no_json)?);
    }
    match Seq::<T, Handful>::read(s, &request.body) {
        Ok(items) => {
            let mut found = Vec::with_capacity(items.len());
            for item in items.into_vec() {
                found.push(Ok(item));
            }
            Ok(found)
        }
        Err(fault) => Err(bad(&format!("the body can't be read: {}", fault.name()))),
    }
}

/// The fork that a request names in a header, which some endpoints ask for.
pub(crate) fn version(request: &Request) -> Result<Fork, Response> {
    let Some(name) = &request.version else {
        return Err(bad("the header Eth-Consensus-Version is missing"));
    };
    let fork = Fork::from_name(&name.to_ascii_lowercase());
    fork.ok_or_else(|| bad("the header Eth-Consensus-Version names no fork"))
}

fn votes<N: Node + Validating>(node: &mut N, request: &Request, form: Kind) -> Answered {
    let fork = version(request)?;
    if fork < Fork::Electra {
        return Err(bad("votes are only taken as they are since Electra"));
    }
    let s = node.spec().at(fork);
    hand_in(node, read_versioned(&s, request, form)?, |node, vote| {
        node.take(Handed::Vote(vote))
    })
}

fn aggregates<N: Node + Validating>(node: &mut N, request: &Request, form: Kind) -> Answered {
    let s = node.spec().at(version(request)?);
    hand_in(node, read_versioned(&s, request, form)?, |node, signed| {
        node.take(Handed::Aggregate(signed))
    })
}

fn payload_votes<N: Node + Validating>(node: &mut N, request: &Request, form: Kind) -> Answered {
    let s = late_spec(node, request)?;
    hand_in(node, read_versioned(&s, request, form)?, |node, message| {
        node.take(Handed::PayloadVote(message))
    })
}

/// They are published in the epoch before Gloas already, when nothing else has its form yet.
fn preferences<N: Node + Validating>(node: &mut N, request: &Request, form: Kind) -> Answered {
    let s = node.spec().at(version(request)?.max(Fork::Gloas));
    hand_in(node, read_versioned(&s, request, form)?, |node, signed| {
        node.take(Handed::Preferences(signed))
    })
}

/// Hands in one item after the other, and names those that fail. If the node can't take
/// any at the moment, the rest isn't tried.
pub(crate) fn hand_in<N, T>(
    node: &mut N,
    items: Items<T>,
    take: impl Fn(&mut N, T) -> Result<(), Refusal>,
) -> Answered {
    let mut failures = Vec::new();
    let mut code = 400;
    let mut at = 0u64;
    for item in items {
        let failure = match item {
            Ok(item) => match take(node, item) {
                Ok(()) => None,
                Err(Refusal::Missing) => return Err(refused(Refusal::Missing)),
                Err(Refusal::Behind) => return Err(refused(Refusal::Behind)),
                Err(refusal) => {
                    let (status, reason) = reason(refusal);
                    // The client may try again if the fault isn't its own.
                    if status == 500 {
                        code = 500;
                    }
                    Some(reason)
                }
            },
            Err(reason) => Some(reason),
        };
        if let Some(reason) = failure {
            failures.push((at, reason));
        }
        at = at.saturating_add(1);
    }
    if failures.is_empty() {
        return Ok(Response::empty(200));
    }
    let mut body = Vec::new();
    let mut object = Object::open(&mut body);
    object.name(&mut body, "code");
    put_digits(&mut body, code as u64);
    object.text(&mut body, "message", "some failures");
    object.name(&mut body, "failures");
    put_list(&mut body, &failures, |(at, reason), out| {
        let mut object = Object::open(out);
        // Unlike other numbers, this one has no quotes.
        object.name(out, "index");
        put_digits(out, *at);
        object.text(out, "message", reason);
        object.close(out);
    });
    object.close(&mut body);
    Err(Response {
        status: code,
        ..Response::json(body)
    })
}

/// The settings of the fork that a request names, for what there is since Gloas.
fn late_spec<N: Node>(node: &N, request: &Request) -> Result<Spec, Response> {
    let fork = version(request)?;
    if fork < Fork::Gloas {
        return Err(bad(
            "payloads only come apart from their blocks since Gloas",
        ));
    }
    Ok(node.spec().at(fork))
}

/// The node decides how much it checks before it publishes.
fn check_level(target: &Target) -> Result<(), Response> {
    if let Some(level) = target.value("broadcast_validation") {
        if !matches!(level, "gossip" | "consensus" | "consensus_and_equivocation") {
            return Err(bad(&format!("Invalid broadcast validation: {level}")));
        }
    }
    Ok(())
}

/// Whether a body says which builders to ask, as it has to. The bytes are two numbers and a
/// list.
fn names_builders(request: &Request, form: Kind) -> bool {
    if form == Kind::Ssz {
        return request.body.get(16..20) == Some(&[20, 0, 0, 0]);
    }
    let Ok(body) = json::parse(&request.body) else {
        return false;
    };
    body.get("min_bid").and_then(number).is_some()
        && body.get("builder_boost_factor").and_then(number).is_some()
        && matches!(body.get("builders"), Some(Json::List(_)))
}

/// A block to sign, from Gloas on. This is only asked with a body since builders need one.
fn late_block<N: Node + Validating>(
    node: &mut N,
    slot: &str,
    target: &Target,
    request: &Request,
    form: Kind,
) -> Answered {
    let Some(kind) = choose(request.accept.as_deref(), &[Kind::Json, Kind::Ssz]) else {
        return Err(Response::error(406, "Accepted media type not supported"));
    };
    if !names_builders(request, form) {
        return Err(bad("the body doesn't say which builders to ask"));
    }
    let s = late_spec(node, request)?;
    duties::late_block(node, &s, slot, target, kind)
}

/// Publishes the payload of a block.
fn publish_envelope<N: Node + Validating>(
    node: &mut N,
    target: &Target,
    request: &Request,
    form: Kind,
) -> Answered {
    check_level(target)?;
    let s = late_spec(node, request)?;
    let Some(has_blobs) = request.has_blobs else {
        return Err(bad("the header Eth-Blob-Data-Included is missing"));
    };
    let envelope = if form == Kind::Ssz {
        envelope_from_ssz(&s, &request.body, has_blobs)
            .ok_or_else(|| bad("the body is no signed envelope"))?
    } else {
        let body = json::parse(&request.body).map_err(no_json)?;
        envelope_from_json(&s, &body, has_blobs).map_err(misread)?
    };
    let slot = envelope.signed.message.payload.slot_number;
    if spec_at(node, slot).fork != s.fork {
        return Err(bad("the payload's slot isn't in the fork of the header"));
    }
    match node.take_envelope(envelope) {
        Ok(is_used) => Ok(Response::empty(if is_used { 200 } else { 202 })),
        Err(refusal) => Err(refused(refusal)),
    }
}

/// Publishes a block. Its slot says of which fork it is, and since version 2 a header has
/// to say the same.
fn publish<N: Node + Validating>(
    node: &mut N,
    target: &Target,
    request: &Request,
    form: Kind,
    is_second: bool,
) -> Answered {
    check_level(target)?;
    let named = if is_second || request.version.is_some() {
        Some(version(request)?)
    } else {
        None
    };
    let no_block = || bad("the body is no signed block");
    let (contents, fork) = if form == Kind::Ssz {
        let slot = slot_in_ssz(&request.body).ok_or_else(no_block)?;
        let s = spec_at(node, slot);
        (contents_from_ssz(&s, &request.body), s.fork)
    } else {
        let body = json::parse(&request.body).map_err(no_json)?;
        let slot = slot_in_json(&body).ok_or_else(no_block)?;
        let s = spec_at(node, slot);
        (
            Some(contents_from_json(&s, &body).map_err(misread)?),
            s.fork,
        )
    };
    if named.is_some_and(|named| named != fork) {
        let fork = fork.name();
        return Err(bad(&format!(
            "the block's slot is in {fork}, not in the fork of the header"
        )));
    }
    match node.take_block(contents.ok_or_else(no_block)?) {
        Ok(is_used) => Ok(Response::empty(if is_used { 200 } else { 202 })),
        Err(refusal) => Err(refused(refusal)),
    }
}
