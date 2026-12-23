// What validators ask for: their duties, what to sign, and new blocks.

use crate::contents::{BlockContents, LateBlockContents, has_blobs};
use crate::ids::{number, root};
use crate::response::{Kind, Response};
use crate::text::{Object, put_number, put_wide_digits};
use crate::uri::Target;
use crate::validating::{Duties, NewBlock, Refusal, Validating, Wishes};
use crate::values::ToJson;
use types::{Fork, Pubkey, Reveal, Root, Signature, Spec, Ssz, VrfProof};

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
        // Only where the answer can't wait.
        Refusal::Later(_) => (503, "the node is still at it".to_string()),
    }
}

pub(crate) fn refused(refusal: Refusal) -> Response {
    if let Refusal::Later(ticket) = refusal {
        return Response::later_with(ticket);
    }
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

pub(crate) fn payloads<N: Validating>(node: &mut N, epoch: u64, indices: &[u64]) -> Answered {
    let found = node.payload_duties(epoch, indices).map_err(refused)?;
    Ok(duties(&found, true, |duty, out| {
        let mut object = open_duty(out, &duty.pubkey, duty.validator_index);
        object.number(out, "slot", duty.slot);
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

/// The settings at a slot, which has to be in Gloas or later.
fn late_spec(s: &Spec, slot: u64) -> Result<Spec, Response> {
    let s = s.at(s.fork_at(slot.checked_div(s.slots_per_epoch).unwrap_or(0)));
    if !s.has(Fork::Gloas) {
        return Err(bad(
            "payloads only come apart from their blocks since Gloas",
        ));
    }
    Ok(s)
}

pub(crate) fn payload_data<N: Validating>(
    node: &mut N,
    s: &Spec,
    target: &Target,
    kind: Kind,
) -> Answered {
    let slot = asked_number(target, "slot")?;
    let s = late_spec(s, slot)?;
    match node.payload_data(slot).map_err(refused)? {
        Some(data) => Ok(value(&s, &data, Some(s.fork), kind)),
        None => Ok(Response::empty(204)),
    }
}

pub(crate) fn new_envelope<N: Validating>(
    node: &mut N,
    s: &Spec,
    slot: &str,
    block_root: &str,
    kind: Kind,
) -> Answered {
    let Some(slot) = number(slot) else {
        return Err(bad(&format!("Invalid slot: {slot}")));
    };
    let Some(block_root) = root(block_root) else {
        return Err(bad(&format!("Invalid block root: {block_root}")));
    };
    let s = late_spec(s, slot)?;
    let envelope = node.new_envelope(slot, &block_root).map_err(refused)?;
    Ok(value(&s, &envelope, Some(s.fork), kind))
}

/// A list whose items all have the same length, so that their SSZ is simply put together.
fn values<T: Ssz + ToJson>(s: &Spec, items: &[T], kind: Kind) -> Response {
    let mut body = Vec::new();
    if kind == Kind::Ssz {
        for item in items {
            item.write(s, &mut body);
        }
    } else {
        let mut object = Object::open(&mut body);
        object.text(&mut body, "version", s.fork.name());
        object.name(&mut body, "data");
        put_list(&mut body, items, |item, out| item.put_json(s, out));
        object.close(&mut body);
    }
    Response {
        kind: Some(kind),
        version: Some(s.fork),
        ..Response::json(body)
    }
}

/// Without a slot, the answer has the form of Gloas, which all later forks share.
fn spec_of(s: &Spec, slot: Option<u64>) -> Result<Spec, Response> {
    match slot {
        Some(slot) => late_spec(s, slot),
        None => Ok(s.at(Fork::Gloas)),
    }
}

pub(crate) fn payload_votes<N: Validating>(
    node: &mut N,
    s: &Spec,
    target: &Target,
    kind: Kind,
) -> Answered {
    let slot = asked(target, "slot")?;
    let s = spec_of(s, slot)?;
    let found = node.payload_votes(slot).map_err(refused)?;
    Ok(values(&s, &found, kind))
}

pub(crate) fn preferences<N: Validating>(
    node: &mut N,
    s: &Spec,
    target: &Target,
    kind: Kind,
) -> Answered {
    let slot = asked(target, "slot")?;
    let dependent = match target.value("dependent_root") {
        Some(_) => Some(asked_root(target, "dependent_root")?),
        None => None,
    };
    let s = spec_of(s, slot)?;
    let found = node.preferences(slot, dependent.as_ref());
    Ok(values(&s, &found.map_err(refused)?, kind))
}

/// The signature that nobody made: the point at infinity.
const NO_SIGNATURE: Signature = {
    let mut bytes = [0; 96];
    bytes[0] = 0xc0;
    bytes
};

/// The randao reveal in the query. Whether it's the proposer's isn't checked here. The signature
/// at infinity says that there is none, which the client has to mean. From Izar on, the reveal
/// is a proof, which is longer.
fn randao(s: &Spec, target: &Target) -> Result<Reveal, Response> {
    let Some(text) = target.value("randao_reveal") else {
        return Err(missing("randao_reveal"));
    };
    if text.len() == 194 && text.starts_with("0x") {
        let bytes = json::hex(text).unwrap_or_default();
        if let Ok(signature) = <Signature>::try_from(bytes.as_slice()) {
            let is_none = signature == NO_SIGNATURE;
            return match target.value("skip_randao_verification") {
                None if is_none => Err(bad(
                    "randao_reveal is no signature, and skip_randao_verification isn't set",
                )),
                Some(_) if !is_none => Err(bad(
                    "With skip_randao_verification, randao_reveal has to be the point at infinity",
                )),
                _ => Ok(Reveal::Signature(signature)),
            };
        }
    }
    let proof = json::hex(text).and_then(|bytes| {
        let s = s.at(Fork::Izar);
        VrfProof::read(&s, &bytes).ok()
    });
    if let Some(proof) = proof {
        return match target.value("skip_randao_verification") {
            None => Ok(Reveal::Secret(proof)),
            Some(_) => Err(bad("randao_reveal can't be skipped from Izar on")),
        };
    }
    Err(bad("Invalid randao_reveal"))
}

/// What a request for a block says, whatever its version. From Gloas on, the wishes are in
/// its body.
fn ask_block<N: Validating>(
    node: &mut N,
    s: &Spec,
    slot: u64,
    target: &Target,
    wishes: Option<Wishes>,
) -> Result<NewBlock, Response> {
    let reveal = randao(s, target)?;
    let graffiti = match target.value("graffiti") {
        Some(_) => asked_root(target, "graffiti")?,
        None => [0; 32],
    };
    let wishes = match wishes {
        Some(wishes) => wishes,
        None => Wishes {
            boost_factor: asked(target, "builder_boost_factor")?.unwrap_or(100),
            ..Wishes::none()
        },
    };
    node.new_block(slot, reveal, &graffiti, &wishes)
        .map_err(refused)
}

fn write<T: Ssz + ToJson>(s: &Spec, value: &T, kind: Kind, out: &mut Vec<u8>) {
    if kind == Kind::Ssz {
        value.write(s, out);
    } else {
        value.put_json(s, out);
    }
}

/// A number of wei, which has its highest byte first, in digits. Other numbers here are
/// little-endian.
fn wei_digits(value: &[u8; 32]) -> String {
    let mut value = *value;
    value.reverse();
    let mut digits = Vec::new();
    put_wide_digits(&mut digits, &value);
    String::from_utf8(digits).unwrap_or_default()
}

/// A block to sign from Gloas on, with its payload if that is asked for and it was built here.
/// The payload is a builder's if the node took a bid that builders published. It doesn't ask
/// the builders that the request's body names.
pub(crate) fn late_block<N: Validating>(
    node: &mut N,
    s: &Spec,
    slot: &str,
    target: &Target,
    kind: Kind,
    wishes: Wishes,
) -> Answered {
    let Some(slot) = number(slot) else {
        return Err(bad(&format!("Invalid slot: {slot}")));
    };
    let wants_payload = match target.value("include_payload") {
        Some("true") => true,
        Some("false") => false,
        Some(text) => return Err(bad(&format!("Invalid include_payload: {text}"))),
        None => return Err(missing("include_payload")),
    };
    let s = late_spec(s, slot)?;
    let new = ask_block(node, &s, slot, target, Some(wishes))?;
    let digits = wei_digits(&new.payload_value);
    let builder_url = new.builder_url.clone();
    // A builder's payload is the builder's to publish.
    let wants_payload = wants_payload && new.envelope.is_some();
    let mut data = Vec::new();
    if wants_payload {
        let Some(contents) = LateBlockContents::of(new) else {
            return Err(Response::error(500, "the block has no payload"));
        };
        write(&s, &contents, kind, &mut data);
    } else {
        write(&s, &new.block, kind, &mut data);
    }
    let mut body = Vec::new();
    if kind == Kind::Ssz {
        body = data;
    } else {
        let mut object = Object::open(&mut body);
        object.text(&mut body, "version", s.fork.name());
        object.number(&mut body, "consensus_block_value", 0);
        object.text(&mut body, "execution_payload_value", &digits);
        object.bool(&mut body, "execution_payload_included", wants_payload);
        object.name(&mut body, "data");
        body.extend_from_slice(&data);
        object.close(&mut body);
    }
    Ok(Response {
        kind: Some(kind),
        version: Some(s.fork),
        fields: late_fields(wants_payload, digits, builder_url),
        ..Response::json(body)
    })
}

/// The fields of the head of a block's answer, from Gloas on. A builder's address went through
/// `BuilderUrl::parse`, so it has neither spaces nor line ends.
fn late_fields(
    wants_payload: bool,
    digits: String,
    builder_url: Option<String>,
) -> Vec<(&'static str, String)> {
    let mut fields = vec![
        ("Eth-Execution-Payload-Included", wants_payload.to_string()),
        ("Eth-Execution-Payload-Value", digits),
        ("Eth-Consensus-Block-Value", "0".to_string()),
    ];
    if let Some(url) = builder_url
        && url.bytes().all(|byte| (0x21..0x7f).contains(&byte))
    {
        fields.push(("Eth-Builder-Url", url));
    }
    fields
}

/// A block to sign, before Gloas. If a builder's payload is better, it is blinded: it has only
/// the payload's header, and no blobs.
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
    if late_spec(s, slot).is_ok() {
        return Err(bad("blocks since Gloas are made with version 4"));
    }
    let new = ask_block(node, s, slot, target, None)?;
    let fork = new.fork;
    let s = s.at(fork);
    let digits = wei_digits(&new.payload_value);
    let is_blinded = new.blinded.is_some();
    let mut body = Vec::new();
    if let Some(blinded) = &new.blinded {
        if kind == Kind::Ssz {
            blinded.write(&s, &mut body);
        } else {
            let mut object = Object::open(&mut body);
            object.text(&mut body, "version", fork.name());
            object.bool(&mut body, "execution_payload_blinded", true);
            object.text(&mut body, "execution_payload_value", &digits);
            object.number(&mut body, "consensus_block_value", 0);
            object.name(&mut body, "data");
            blinded.put_json(&s, &mut body);
            object.close(&mut body);
        }
    } else if kind == Kind::Ssz {
        if has_blobs(fork) {
            BlockContents::of(new).write(&s, &mut body);
        } else {
            new.block.write(&s, &mut body);
        }
    } else {
        let mut object = Object::open(&mut body);
        object.text(&mut body, "version", fork.name());
        object.bool(&mut body, "execution_payload_blinded", false);
        object.text(&mut body, "execution_payload_value", &digits);
        object.number(&mut body, "consensus_block_value", 0);
        object.name(&mut body, "data");
        if has_blobs(fork) {
            BlockContents::of(new).put_json(&s, &mut body);
        } else {
            new.block.put_json(&s, &mut body);
        }
        object.close(&mut body);
    }
    Ok(Response {
        kind: Some(kind),
        version: Some(fork),
        fields: vec![
            ("Eth-Execution-Payload-Blinded", is_blinded.to_string()),
            ("Eth-Execution-Payload-Value", digits),
            ("Eth-Consensus-Block-Value", "0".to_string()),
        ],
        ..Response::json(body)
    })
}
