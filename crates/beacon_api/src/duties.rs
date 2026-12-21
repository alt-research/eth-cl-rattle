// What validators ask for: their duties, what to sign, and new blocks.

use crate::contents::{BlockContents, has_blobs};
use crate::ids::{number, root};
use crate::response::{Kind, Response};
use crate::text::{Object, put_number, put_wide_digits, put_wide_number};
use crate::uri::Target;
use crate::validating::{Duties, Refusal, Validating};
use crate::values::ToJson;
use types::{Fork, Pubkey, Root, Signature, Spec, Ssz};

/// An answer, or the error to answer with. Both are sent in the same way.
pub(crate) type Answered = Result<Response, Response>;

pub(crate) fn either(answered: Answered) -> Response {
    match answered {
        Ok(response) => response,
        Err(response) => response,
    }
}

/// The status and the text for a refusal.
pub(crate) fn reason(refusal: Refusal) -> (u16, String) {
    match refusal {
        Refusal::Bad(reason) => (400, reason),
        Refusal::Unknown(reason) => (404, reason),
        Refusal::Failed(reason) => (500, reason),
        Refusal::Missing => (501, "this node doesn't do that".to_string()),
        Refusal::Behind => (
            503,
            "Beacon node is currently syncing and not serving request on that endpoint".to_string(),
        ),
    }
}

pub(crate) fn refused(refusal: Refusal) -> Response {
    let (status, reason) = reason(refusal);
    Response::error(status, &reason)
}

pub(crate) fn bad(message: &str) -> Response {
    Response::error(400, message)
}

/// The epoch in a path.
pub(crate) fn epoch(text: &str) -> Result<u64, Response> {
    number(text).ok_or_else(|| bad(&format!("Invalid epoch: {text}")))
}

/// A number in the query, which may be missing.
pub(crate) fn asked(target: &Target, name: &str) -> Result<Option<u64>, Response> {
    match target.value(name) {
        Some(text) => match number(text) {
            Some(value) => Ok(Some(value)),
            None => Err(bad(&format!("Invalid {name}: {text}"))),
        },
        None => Ok(None),
    }
}

/// Some numbers in the query, or `None` if it has none.
pub(crate) fn asked_numbers(target: &Target, name: &str) -> Result<Option<Vec<u64>>, Response> {
    asked_list(target, name, number)
}

pub(crate) fn asked_roots(target: &Target, name: &str) -> Result<Option<Vec<Root>>, Response> {
    asked_list(target, name, root)
}

fn asked_list<T>(
    target: &Target,
    name: &str,
    read: impl Fn(&str) -> Option<T>,
) -> Result<Option<Vec<T>>, Response> {
    let mut found = Vec::new();
    for text in target.values(name) {
        match read(text) {
            Some(value) => found.push(value),
            None => return Err(bad(&format!("Invalid {name}: {text}"))),
        }
    }
    Ok(if found.is_empty() { None } else { Some(found) })
}

fn missing(name: &str) -> Response {
    bad(&format!("{name} is missing"))
}

/// A number that the query has to have.
fn asked_number(target: &Target, name: &str) -> Result<u64, Response> {
    asked(target, name)?.ok_or_else(|| missing(name))
}

fn asked_root(target: &Target, name: &str) -> Result<Root, Response> {
    match target.value(name) {
        Some(text) => root(text).ok_or_else(|| bad(&format!("Invalid {name}: {text}"))),
        None => Err(missing(name)),
    }
}

/// Adds a list with commas between what `put` adds for each item.
pub(crate) fn put_list<T>(out: &mut Vec<u8>, items: &[T], put: impl Fn(&T, &mut Vec<u8>)) {
    out.push(b'[');
    let mut is_first = true;
    for item in items {
        if !is_first {
            out.push(b',');
        }
        is_first = false;
        put(item, out);
    }
    out.push(b']');
}

/// An answer with some duties. `has_root` says whether it names the block that they
/// depend on.
fn duties<T>(duties: &Duties<T>, has_root: bool, put: impl Fn(&T, &mut Vec<u8>)) -> Response {
    let mut body = Vec::new();
    let mut object = Object::open(&mut body);
    if has_root {
        object.hex(&mut body, "dependent_root", &duties.dependent_root);
    }
    object.bool(&mut body, "execution_optimistic", duties.is_optimistic);
    object.name(&mut body, "data");
    put_list(&mut body, &duties.list, put);
    object.close(&mut body);
    Response::json(body)
}

/// Starts a duty with who has it.
fn open_duty(out: &mut Vec<u8>, pubkey: &Pubkey, index: u64) -> Object {
    let mut object = Object::open(out);
    object.hex(out, "pubkey", pubkey);
    object.number(out, "validator_index", index);
    object
}

pub(crate) fn votes<N: Validating>(node: &mut N, epoch: u64, indices: &[u64]) -> Answered {
    let found = node.vote_duties(epoch, indices).map_err(refused)?;
    Ok(duties(&found, true, |duty, out| {
        let mut object = open_duty(out, &duty.pubkey, duty.validator_index);
        object.number(out, "committee_index", duty.committee_index);
        object.number(out, "committee_length", duty.committee_length);
        object.number(out, "committees_at_slot", duty.committees_at_slot);
        object.number(out, "validator_committee_index", duty.position);
        object.number(out, "slot", duty.slot);
        object.close(out);
    }))
}

pub(crate) fn blocks<N: Validating>(node: &mut N, text: &str, version: u8) -> Answered {
    let found = node.block_duties(epoch(text)?, version).map_err(refused)?;
    Ok(duties(&found, true, |duty, out| {
        let mut object = open_duty(out, &duty.pubkey, duty.validator_index);
        object.number(out, "slot", duty.slot);
        object.close(out);
    }))
}

pub(crate) fn sync<N: Validating>(node: &mut N, epoch: u64, indices: &[u64]) -> Answered {
    let found = node.sync_duties(epoch, indices).map_err(refused)?;
    Ok(duties(&found, false, |duty, out| {
        let mut object = open_duty(out, &duty.pubkey, duty.validator_index);
        object.name(out, "validator_sync_committee_indices");
        put_list(out, &duty.positions, |position, out| {
            put_number(out, *position);
        });
        object.close(out);
    }))
}

/// `{"data":` with a value and, if it is given, the fork before it. Or its SSZ.
fn value<T: Ssz + ToJson>(s: &Spec, value: &T, version: Option<Fork>, kind: Kind) -> Response {
    let mut body = Vec::new();
    if kind == Kind::Ssz {
        value.write(s, &mut body);
    } else {
        let mut object = Object::open(&mut body);
        if let Some(fork) = version {
            object.text(&mut body, "version", fork.name());
        }
        object.name(&mut body, "data");
        value.put_json(s, &mut body);
        object.close(&mut body);
    }
    Response {
        kind: Some(kind),
        version,
        ..Response::json(body)
    }
}

pub(crate) fn vote_data<N: Validating>(
    node: &mut N,
    s: &Spec,
    target: &Target,
    kind: Kind,
) -> Answered {
    let slot = asked_number(target, "slot")?;
    // From Electra on, all committees vote for the same.
    let committee = asked(target, "committee_index")?.unwrap_or(0);
    let data = node.vote_data(slot, committee).map_err(refused)?;
    Ok(value(s, &data, None, kind))
}

pub(crate) fn aggregate<N: Validating>(
    node: &mut N,
    s: &Spec,
    target: &Target,
    kind: Kind,
) -> Answered {
    let data_root = asked_root(target, "attestation_data_root")?;
    let slot = asked_number(target, "slot")?;
    let committee = asked_number(target, "committee_index")?;
    let found = node.aggregate(&data_root, slot, committee);
    let (fork, aggregate) = found.map_err(refused)?;
    Ok(value(&s.at(fork), &aggregate, Some(fork), kind))
}

pub(crate) fn contribution<N: Validating>(node: &mut N, s: &Spec, target: &Target) -> Answered {
    let slot = asked_number(target, "slot")?;
    let subcommittee = asked_number(target, "subcommittee_index")?;
    let block_root = asked_root(target, "beacon_block_root")?;
    let found = node.contribution(slot, subcommittee, &block_root);
    let contribution = found.map_err(refused)?;
    Ok(value(s, &contribution, None, Kind::Json))
}

/// The randao reveal in the query, which isn't checked here.
fn randao(target: &Target) -> Result<Signature, Response> {
    let Some(text) = target.value("randao_reveal") else {
        return Err(missing("randao_reveal"));
    };
    if text.len() == 194 && text.starts_with("0x") {
        let bytes = json::hex(text).unwrap_or_default();
        if let Ok(signature) = <Signature>::try_from(bytes.as_slice()) {
            return Ok(signature);
        }
    }
    Err(bad("Invalid randao_reveal"))
}

/// A block to sign. Its payload always comes from the node's own execution client, so what
/// the request says of builders changes nothing.
pub(crate) fn new_block<N: Validating>(
    node: &mut N,
    s: &Spec,
    slot: &str,
    target: &Target,
    kind: Kind,
) -> Answered {
    let Some(slot) = number(slot) else {
        return Err(bad(&format!("Invalid slot: {slot}")));
    };
    let randao = randao(target)?;
    let graffiti = match target.value("graffiti") {
        Some(_) => asked_root(target, "graffiti")?,
        None => [0; 32],
    };
    asked(target, "builder_boost_factor")?;
    let new = node.new_block(slot, &randao, &graffiti).map_err(refused)?;
    let fork = new.fork;
    let s = s.at(fork);
    // Other numbers here are little-endian.
    let mut payload_value = new.payload_value;
    payload_value.reverse();

    let mut body = Vec::new();
    if kind == Kind::Ssz {
        if has_blobs(fork) {
            BlockContents::of(new).write(&s, &mut body);
        } else {
            new.block.write(&s, &mut body);
        }
    } else {
        let mut object = Object::open(&mut body);
        object.text(&mut body, "version", fork.name());
        object.bool(&mut body, "execution_payload_blinded", false);
        object.name(&mut body, "execution_payload_value");
        put_wide_number(&mut body, &payload_value);
        object.number(&mut body, "consensus_block_value", 0);
        object.name(&mut body, "data");
        if has_blobs(fork) {
            BlockContents::of(new).put_json(&s, &mut body);
        } else {
            new.block.put_json(&s, &mut body);
        }
        object.close(&mut body);
    }
    let mut digits = Vec::new();
    put_wide_digits(&mut digits, &payload_value);
    let digits = String::from_utf8(digits).unwrap_or_default();
    Ok(Response {
        kind: Some(kind),
        version: Some(fork),
        fields: vec![
            ("Eth-Execution-Payload-Blinded", "false".to_string()),
            ("Eth-Execution-Payload-Value", digits),
            ("Eth-Consensus-Block-Value", "0".to_string()),
        ],
        ..Response::json(body)
    })
}
