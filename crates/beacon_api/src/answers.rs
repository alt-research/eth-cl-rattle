// What the server answers to each request.

use crate::about::taken;
use crate::accept::choose;
use crate::duties::{self, Answered, either};
use crate::events::Topics;
use crate::explorer;
use crate::exploring::Exploring;
use crate::ids::{Id, number, root};
use crate::node::{Absence, BlockPlace, ClientVersion, Identity, Node, Peer, StatePlace, Stored};
use crate::parts::{Parts, Shown};
use crate::posts::{is_post, post};
use crate::registry::{Entry, Wanted, Who, places, put_validator, status};
use crate::request::Request;
use crate::response::{Kind, Response};
use crate::settings::put_settings;
use crate::state_parts::of_validators;
use crate::text::{Object, put_text};
use crate::uri::Target;
use crate::validating::Validating;
use crate::values::{InSteps, ToJson};
use types::builder::blind_signed;
use types::{BeaconState, Fork, SignedBeaconBlock, Spec, Ssz};

/// An answer, and the topics if events follow it.
pub(crate) struct Answer {
    pub response: Response,
    pub topics: Option<Topics>,
}

impl From<Response> for Answer {
    fn from(response: Response) -> Answer {
        Answer {
            response,
            topics: None,
        }
    }
}

const JSON: &[Kind] = &[Kind::Json];
const JSON_OR_SSZ: &[Kind] = &[Kind::Json, Kind::Ssz];

/// Answers a request about a state, with a node that has just that state. This is for nodes
/// that take such questions over, see `Node::take_over`.
pub fn respond<N: Node + Validating + Exploring>(node: &mut N, request: &Request) -> Response {
    answer(node, request).response
}

/// Answers a request.
pub(crate) fn answer<N: Node + Validating + Exploring>(node: &mut N, request: &Request) -> Answer {
    let Some(target) = Target::parse(&request.target) else {
        return Response::error(400, "the address can't be read").into();
    };
    let mut parts = Vec::new();
    for part in &target.parts {
        parts.push(part.as_str());
    }
    let is_get = request.method == "GET" || request.method == "HEAD";
    match (is_path(&parts), is_post(&parts)) {
        (false, false) => return Response::error(404, "there is no such endpoint").into(),
        (true, _) if is_get => {}
        (_, true) if request.method == "POST" => {
            if let Some(answer) = taken(node, &parts, &target, request) {
                return answer.into();
            }
            return post(node, &parts, &target, request).into();
        }
        (true, false) => return Response::wrong_method("GET, HEAD").into(),
        (false, true) => return Response::wrong_method("POST").into(),
        (true, true) => return Response::wrong_method("GET, HEAD, POST").into(),
    }
    if let Some(answer) = taken(node, &parts, &target, request) {
        return answer.into();
    }
    if let ["eth", "v1", "node", "health"] = parts.as_slice() {
        return health(node, &target).into();
    }
    if let ["eth", "v1", "events"] = parts.as_slice() {
        let answer = events(request, &target);
        if let Some(topics) = answer.topics
            && request.method != "HEAD"
        {
            node.has_listener(topics);
        }
        return answer;
    }
    let on_offer = if has_ssz(&parts) { JSON_OR_SSZ } else { JSON };
    let Some(kind) = choose(request.accept.as_deref(), on_offer) else {
        return Response::error(406, "Accepted media type not supported").into();
    };
    match parts.as_slice() {
        ["eth", "v1", "node", "version"] => version(node),
        ["eth", "v2", "node", "version"] => version_v2(node),
        ["eth", "v1", "node", "syncing"] => syncing(node),
        ["eth", "v1", "node", "identity"] => identity(&node.identity()),
        ["eth", "v1", "node", "peers"] => peers(node, &target),
        ["eth", "v1", "node", "peers", id] => peer(node, id),
        ["eth", "v1", "node", "peer_count"] => peer_count(node),
        ["eth", "v1", "config", "spec"] => spec(node),
        ["eth", "v1", "beacon", "genesis"] => genesis(node),
        ["eth", "v1", "beacon", "headers"] => headers(node, &target),
        ["eth", "v1", "beacon", "headers", id] => header(node, id),
        ["eth", "v1", "beacon", "blocks", id, "root"] => block_root(node, id),
        ["eth", "v2", "beacon", "blocks", id] => block(node, id, kind),
        ["eth", "v1", "beacon", "blinded_blocks", id] => blinded_block(node, id, kind),
        ["eth", "v1", "beacon", "execution_payload_envelopes", id] => envelope(node, id, kind),
        ["eth", "v1", "beacon", "states", id, "finality_checkpoints"] => checkpoints(node, id),
        ["eth", "v1", "beacon", "states", id, "fork"] => fork(node, id),
        ["eth", "v1", "beacon", "states", id, "validators"] => {
            let (ids, statuses) = (target.values("id"), target.values("status"));
            match Wanted::new(&ids, &statuses) {
                Ok(wanted) => either(validators(node, id, wanted)),
                Err(reason) => Response::error(400, &reason),
            }
        }
        ["eth", "v1", "beacon", "states", id, "validators", who] => validator(node, id, who),
        ["eth", "v2", "debug", "beacon", "states", id] => state(node, id, kind),
        ["eth", "v1", "validator", "duties", "proposer", epoch] => {
            either(duties::blocks(node, epoch, 1))
        }
        ["eth", "v2", "validator", "duties", "proposer", epoch] => {
            either(duties::blocks(node, epoch, 2))
        }
        ["eth", "v1", "validator", "payload_attestation_data"] => {
            let s = node.spec().clone();
            either(duties::payload_data(node, &s, &target, kind))
        }
        [
            "eth",
            "v1",
            "validator",
            "execution_payload_envelopes",
            slot,
            root,
        ] => {
            let s = node.spec().clone();
            either(duties::new_envelope(node, &s, slot, root, kind))
        }
        ["eth", "v1", "beacon", "pool", "payload_attestations"] => {
            let s = node.spec().clone();
            either(duties::payload_votes(node, &s, &target, kind))
        }
        ["eth", "v1", "beacon", "proposer_preferences"] => {
            let s = node.spec().clone();
            either(duties::preferences(node, &s, &target, kind))
        }
        ["eth", "v1", "validator", "attestation_data"] => {
            let s = node.spec().clone();
            either(duties::vote_data(node, &s, &target, kind))
        }
        ["eth", "v2", "validator", "aggregate_attestation"] => {
            let s = node.spec().clone();
            either(duties::aggregate(node, &s, &target, kind))
        }
        ["eth", "v1", "validator", "sync_committee_contribution"] => {
            let s = node.spec().clone();
            either(duties::contribution(node, &s, &target))
        }
        ["eth", "v3", "validator", "blocks", slot] => {
            let s = node.spec().clone();
            either(duties::new_block(node, &s, slot, &target, kind))
        }
        _ => either(explorer::get(node, &parts, &target, kind)),
    }
    .into()
}

fn is_path(parts: &[&str]) -> bool {
    match parts {
        [
            "eth",
            "v1",
            "node",
            "health" | "version" | "syncing" | "identity" | "peers" | "peer_count",
        ] => true,
        ["eth", "v1", "node", "peers", _] => true,
        ["eth", "v2", "node", "version"] => true,
        ["eth", "v1", "config", "spec"] => true,
        ["eth", "v1", "events"] => true,
        ["eth", "v1", "beacon", "genesis" | "headers"] => true,
        ["eth", "v1", "beacon", "headers", _] => true,
        ["eth", "v1", "beacon", "blocks", _, "root"] => true,
        [
            "eth",
            "v1",
            "beacon",
            "states",
            _,
            "finality_checkpoints" | "fork" | "validators",
        ] => true,
        ["eth", "v1", "beacon", "states", _, "validators", _] => true,
        ["eth", "v1" | "v2", "validator", "duties", "proposer", _] => true,
        ["eth", "v1", "validator", "sync_committee_contribution"] => true,
        _ => has_ssz(parts) || explorer::is_path(parts),
    }
}

/// Whether an endpoint offers its data as SSZ, too.
fn has_ssz(parts: &[&str]) -> bool {
    matches!(
        parts,
        ["eth", "v2", "beacon", "blocks", _]
            | [
                "eth",
                "v1",
                "beacon",
                "blinded_blocks" | "execution_payload_envelopes",
                _
            ]
            | ["eth", "v2", "debug", "beacon", "states", _]
            | [
                "eth",
                "v1",
                "validator",
                "attestation_data" | "payload_attestation_data"
            ]
            | [
                "eth",
                "v1",
                "validator",
                "execution_payload_envelopes",
                _,
                _
            ]
            | ["eth", "v1", "beacon", "pool", "payload_attestations"]
            | ["eth", "v1", "beacon", "proposer_preferences"]
            | ["eth", "v2", "validator", "aggregate_attestation"]
            | ["eth", "v3", "validator", "blocks", _]
    ) || explorer::has_ssz(parts)
}

/// Only a status, for load balancers and for what starts networks.
fn health<N: Node>(node: &N, target: &Target) -> Response {
    let mut when_behind = 206;
    if let Some(wish) = target.value("syncing_status") {
        match number(wish) {
            Some(status) if status >= 100 && status <= 599 => when_behind = status as u16,
            _ => return Response::error(400, "Invalid syncing status code"),
        }
    }
    if node.genesis().is_none() {
        return Response::empty(503);
    }
    let syncing = node.syncing();
    if syncing.is_syncing || syncing.is_optimistic || syncing.is_execution_offline {
        return Response::empty(when_behind);
    }
    Response::empty(200)
}

fn events(request: &Request, target: &Target) -> Answer {
    let Some(kind) = choose(request.accept.as_deref(), &[Kind::Events]) else {
        return Response::error(406, "Accepted media type not supported").into();
    };
    match Topics::parse(&target.values("topics")) {
        Ok(topics) => Answer {
            response: Response {
                status: 200,
                kind: Some(kind),
                version: None,
                fields: Vec::new(),
                body: Vec::new(),
                parts: None,
            },
            topics: Some(topics),
        },
        Err(name) if name.is_empty() => Response::error(400, "there are no topics").into(),
        Err(name) => Response::error(400, &format!("Invalid topic: {name}")).into(),
    }
}

/// `{"data":` with what `put` adds, and `}`.
pub(crate) fn data(put: impl FnOnce(&mut Vec<u8>)) -> Response {
    let mut body = Vec::new();
    let mut object = Object::open(&mut body);
    object.name(&mut body, "data");
    put(&mut body);
    object.close(&mut body);
    Response::json(body)
}

fn version<N: Node>(node: &N) -> Response {
    let version = node.version();
    data(|out| {
        let mut object = Object::open(out);
        object.text(out, "version", version);
        object.close(out);
    })
}

fn put_client(out: &mut Vec<u8>, client: &ClientVersion) {
    let mut object = Object::open(out);
    object.text(out, "code", &client.code);
    object.text(out, "name", &client.name);
    object.text(out, "version", &client.version);
    object.text(out, "commit", &client.commit);
    object.close(out);
}

/// The names and versions of this node and its execution client, as the Engine API has them.
/// Its code isn't taken by another client. Without the commit, that is zeros.
fn version_v2<N: Node>(node: &N) -> Response {
    let text = node.version();
    let mut parts = text.split('/');
    let own = ClientVersion {
        code: "RC".to_string(),
        name: parts.next().unwrap_or(text).to_string(),
        version: parts.next().unwrap_or("").to_string(),
        commit: "0x00000000".to_string(),
    };
    let client = node.execution_client();
    data(|out| {
        let mut object = Object::open(out);
        object.name(out, "beacon_node");
        put_client(out, &own);
        if let Some(client) = &client {
            object.name(out, "execution_client");
            put_client(out, client);
        }
        object.close(out);
    })
}

fn syncing<N: Node>(node: &N) -> Response {
    let syncing = node.syncing();
    data(|out| {
        let mut object = Object::open(out);
        object.number(out, "head_slot", syncing.head_slot);
        object.number(out, "sync_distance", syncing.distance);
        object.bool(out, "is_syncing", syncing.is_syncing);
        object.bool(out, "is_optimistic", syncing.is_optimistic);
        object.bool(out, "el_offline", syncing.is_execution_offline);
        object.close(out);
    })
}

fn put_texts(out: &mut Vec<u8>, texts: &[String]) {
    out.push(b'[');
    let mut is_first = true;
    for text in texts {
        if !is_first {
            out.push(b',');
        }
        is_first = false;
        put_text(out, text);
    }
    out.push(b']');
}

fn identity(identity: &Identity) -> Response {
    data(|out| {
        let mut object = Object::open(out);
        object.text(out, "peer_id", &identity.peer_id);
        object.text(out, "enr", &identity.enr);
        object.name(out, "p2p_addresses");
        put_texts(out, &identity.p2p_addresses);
        object.name(out, "discovery_addresses");
        put_texts(out, &identity.discovery_addresses);
        object.name(out, "metadata");
        let metadata = &identity.metadata;
        let mut inner = Object::open(out);
        inner.number(out, "seq_number", metadata.sequence_number);
        inner.hex(out, "attnets", &metadata.attestation_subnets);
        inner.hex(out, "syncnets", &[metadata.sync_subnets]);
        inner.number(out, "custody_group_count", metadata.custody_group_count);
        inner.close(out);
        object.close(out);
    })
}

fn put_peer(peer: &Peer, out: &mut Vec<u8>) {
    let mut object = Object::open(out);
    object.text(out, "peer_id", &peer.peer_id);
    match &peer.enr {
        Some(enr) => object.text(out, "enr", enr),
        None => {
            object.name(out, "enr");
            out.extend_from_slice(b"null");
        }
    }
    object.text(out, "last_seen_p2p_address", &peer.address);
    object.text(out, "state", "connected");
    object.text(out, "direction", direction(peer));
    object.close(out);
}

fn direction(peer: &Peer) -> &'static str {
    if peer.is_inbound {
        "inbound"
    } else {
        "outbound"
    }
}

/// The nodes in the states and with the directions that a request names, or all.
fn peers<N: Node>(node: &N, target: &Target) -> Response {
    let states = target.values("state");
    for state in &states {
        if !matches!(
            *state,
            "connected" | "connecting" | "disconnected" | "disconnecting"
        ) {
            return Response::error(400, &format!("Invalid peer state: {state}"));
        }
    }
    let directions = target.values("direction");
    for name in &directions {
        if !matches!(*name, "inbound" | "outbound") {
            return Response::error(400, &format!("Invalid peer direction: {name}"));
        }
    }
    let fits_state = states.is_empty() || states.contains(&"connected");
    let mut body = Vec::new();
    let mut object = Object::open(&mut body);
    object.name(&mut body, "data");
    body.push(b'[');
    let mut count = 0_u64;
    for peer in node.peers() {
        if !fits_state || !(directions.is_empty() || directions.contains(&direction(peer))) {
            continue;
        }
        if count > 0 {
            body.push(b',');
        }
        count = count.saturating_add(1);
        put_peer(peer, &mut body);
    }
    body.push(b']');
    object.name(&mut body, "meta");
    let mut meta = Object::open(&mut body);
    // Unlike other numbers, this one has no quotes.
    meta.name(&mut body, "count");
    body.extend_from_slice(count.to_string().as_bytes());
    meta.close(&mut body);
    object.close(&mut body);
    Response::json(body)
}

fn peer<N: Node>(node: &N, id: &str) -> Response {
    for peer in node.peers() {
        if peer.peer_id == id {
            return data(|out| put_peer(peer, out));
        }
    }
    if !node.is_peer_id(id) {
        return Response::error(400, &format!("Invalid peer ID: {id}"));
    }
    Response::error(404, "Peer not found")
}

/// Only nodes that this one is connected with are known here.
fn peer_count<N: Node>(node: &N) -> Response {
    let count = node.peers().len() as u64;
    data(|out| {
        let mut object = Object::open(out);
        object.number(out, "disconnected", 0);
        object.number(out, "connecting", 0);
        object.number(out, "connected", count);
        object.number(out, "disconnecting", 0);
        object.close(out);
    })
}

fn spec<N: Node>(node: &N) -> Response {
    let (s, config) = (node.spec(), node.config());
    data(|out| put_settings(s, config, out))
}

fn genesis<N: Node>(node: &N) -> Response {
    let Some(genesis) = node.genesis() else {
        return Response::error(404, "Chain genesis info is not yet known");
    };
    let version = node.spec().version_of(Fork::Phase0);
    data(|out| {
        let mut object = Object::open(out);
        object.number(out, "genesis_time", genesis.time);
        object.hex(out, "genesis_validators_root", &genesis.validators_root);
        object.hex(out, "genesis_fork_version", &version);
        object.close(out);
    })
}

/// The settings with the fork that is active at a slot.
pub(crate) fn spec_at<N: Node>(node: &N, slot: u64) -> Spec {
    let s = node.spec();
    s.at(s.fork_at(slot.checked_div(s.slots_per_epoch).unwrap_or(0)))
}

/// Starts an answer about a block or a state.
pub(crate) fn open_data(
    out: &mut Vec<u8>,
    version: Option<Fork>,
    is_optimistic: bool,
    is_finalized: bool,
) -> Object {
    let mut object = Object::open(out);
    if let Some(fork) = version {
        object.text(out, "version", fork.name());
    }
    object.bool(out, "execution_optimistic", is_optimistic);
    object.bool(out, "finalized", is_finalized);
    object.name(out, "data");
    object
}

/// What a request for a value gets.
pub(crate) fn versioned<T: Ssz + ToJson>(
    s: &Spec,
    stored: Stored<'_, T>,
    is_optimistic: bool,
    is_finalized: bool,
    kind: Kind,
) -> Response {
    let mut body = Vec::new();
    if kind == Kind::Ssz {
        match stored {
            Stored::Value(value) => value.write(s, &mut body),
            Stored::Made(value) => value.write(s, &mut body),
            Stored::Encoded(bytes) => body = bytes,
        }
    } else {
        let object = open_data(&mut body, Some(s.fork), is_optimistic, is_finalized);
        match stored {
            Stored::Value(value) => value.put_json(s, &mut body),
            Stored::Made(value) => value.put_json(s, &mut body),
            Stored::Encoded(bytes) => match T::read(s, &bytes) {
                Ok(value) => value.put_json(s, &mut body),
                Err(_) => return Response::error(500, "the stored data can't be read"),
            },
        }
        object.close(&mut body);
    }
    Response {
        status: 200,
        kind: Some(kind),
        version: Some(s.fork),
        fields: Vec::new(),
        body,
        parts: None,
    }
}

fn no_block() -> Response {
    Response::error(404, "Block not found")
}

fn bad_block_id(id: &str) -> Response {
    Response::error(400, &format!("Invalid block ID: {id}"))
}

/// The answer for a block that `find_block` finds, but `block` doesn't give. It isn't that there is
/// none, since a client would take the slot for an empty one.
pub(crate) fn missing_block<N: Node>(node: &N, root: &types::Root) -> Response {
    match node.why_no_block(root) {
        Absence::Unknown => no_block(),
        Absence::Coming => Response::later(),
        Absence::Unavailable => Response::error(
            503,
            "The execution client doesn't give the transactions of this block",
        ),
    }
}

fn block_root<N: Node>(node: &N, id: &str) -> Response {
    let Some(id) = Id::of_block(id) else {
        return bad_block_id(id);
    };
    let Some(place) = node.find_block(&id) else {
        return no_block();
    };
    let mut body = Vec::new();
    let outer = open_data(&mut body, None, place.is_optimistic, place.is_finalized);
    let mut object = Object::open(&mut body);
    object.hex(&mut body, "root", &place.root);
    object.close(&mut body);
    outer.close(&mut body);
    Response::json(body)
}

fn block<N: Node>(node: &N, id: &str, kind: Kind) -> Response {
    let Some(id) = Id::of_block(id) else {
        return bad_block_id(id);
    };
    let Some(place) = node.find_block(&id) else {
        return no_block();
    };
    let Some(block) = node.block(&place.root) else {
        return missing_block(node, &place.root);
    };
    let s = spec_at(node, place.slot);
    versioned(&s, block, place.is_optimistic, place.is_finalized, kind)
}

/// A block with the header of its payload instead of the payload, up to Fulu.
fn blinded_block<N: Node>(node: &N, id: &str, kind: Kind) -> Response {
    let Some(id) = Id::of_block(id) else {
        return bad_block_id(id);
    };
    let Some(place) = node.find_block(&id) else {
        return no_block();
    };
    let s = spec_at(node, place.slot);
    if s.has(Fork::Gloas) {
        return Response::error(400, "Blocks since Gloas have no blinded form");
    }
    let blinded = match node.block(&place.root) {
        None => return missing_block(node, &place.root),
        Some(Stored::Value(signed)) => blind_signed(&s, signed),
        Some(Stored::Made(signed)) => blind_signed(&s, &signed),
        Some(Stored::Encoded(bytes)) => match SignedBeaconBlock::read(&s, &bytes) {
            Ok(signed) => blind_signed(&s, &signed),
            Err(_) => return Response::error(500, "the stored data can't be read"),
        },
    };
    let blinded = Stored::Value(&blinded);
    versioned(&s, blinded, place.is_optimistic, place.is_finalized, kind)
}

fn envelope<N: Node>(node: &N, id: &str, kind: Kind) -> Response {
    let Some(id) = Id::of_block(id) else {
        return bad_block_id(id);
    };
    let Some(place) = node.find_block(&id) else {
        return no_block();
    };
    let Some((envelope, is_optimistic)) = node.envelope(&place.root) else {
        if node.is_envelope_coming(&place.root) {
            return Response::later();
        }
        return Response::error(404, "Execution payload envelope not found");
    };
    let s = spec_at(node, place.slot);
    versioned(&s, envelope, is_optimistic, place.is_finalized, kind)
}

/// The signed header of a block.
pub fn header_of(s: &Spec, block: &types::SignedBeaconBlock) -> types::SignedBeaconBlockHeader {
    let message = &block.message;
    types::SignedBeaconBlockHeader {
        message: types::BeaconBlockHeader {
            slot: message.slot,
            proposer_index: message.proposer_index,
            parent_root: message.parent_root,
            state_root: message.state_root,
            body_root: message.body.root(s),
        },
        signature: block.signature,
        pq_signature: block.pq_signature.clone(),
    }
}

/// Adds the signed header of a block. `None` if the node doesn't have the block.
fn put_header<N: Node>(node: &N, place: &BlockPlace, out: &mut Vec<u8>) -> Option<()> {
    let s = spec_at(node, place.slot);
    if let Some(header) = node.header(&place.root) {
        put_signed(&s, place, header, out);
        return Some(());
    }
    let stored = node.block(&place.root)?;
    let read;
    let block = match &stored {
        Stored::Value(block) => *block,
        Stored::Made(block) => block.as_ref(),
        Stored::Encoded(bytes) => {
            read = types::SignedBeaconBlock::read(&s, bytes).ok()?;
            &read
        }
    };
    put_signed(&s, place, &header_of(&s, block), out);
    Some(())
}

fn put_signed(
    s: &Spec,
    place: &BlockPlace,
    header: &types::SignedBeaconBlockHeader,
    out: &mut Vec<u8>,
) {
    let mut object = Object::open(out);
    object.hex(out, "root", &place.root);
    object.bool(out, "canonical", place.is_canonical);
    object.name(out, "header");
    header.put_json(s, out);
    object.close(out);
}

fn header<N: Node>(node: &N, id: &str) -> Response {
    let Some(id) = Id::of_block(id) else {
        return bad_block_id(id);
    };
    let Some(place) = node.find_block(&id) else {
        return no_block();
    };
    let mut body = Vec::new();
    let object = open_data(&mut body, None, place.is_optimistic, place.is_finalized);
    if put_header(node, &place, &mut body).is_none() {
        return missing_block(node, &place.root);
    }
    object.close(&mut body);
    Response::json(body)
}

/// The headers of a slot or with a parent. Without either, it is the head's.
fn headers<N: Node>(node: &N, target: &Target) -> Response {
    let slot = match target.value("slot") {
        Some(text) => match number(text) {
            Some(slot) => Some(slot),
            None => return Response::error(400, &format!("Invalid slot: {text}")),
        },
        None => None,
    };
    let parent = match target.value("parent_root") {
        Some(text) => match root(text) {
            Some(root) => Some(root),
            None => return Response::error(400, &format!("Invalid parent root: {text}")),
        },
        None => None,
    };
    let places = if slot.is_none() && parent.is_none() {
        match node.find_block(&Id::Head) {
            Some(place) => vec![place],
            None => Vec::new(),
        }
    } else {
        node.find_blocks(slot, parent.as_ref())
    };
    let mut is_optimistic = false;
    let mut is_finalized = !places.is_empty();
    for place in &places {
        is_optimistic |= place.is_optimistic;
        is_finalized &= place.is_finalized;
    }
    let mut body = Vec::new();
    let object = open_data(&mut body, None, is_optimistic, is_finalized);
    body.push(b'[');
    let mut is_first = true;
    for place in &places {
        if !is_first {
            body.push(b',');
        }
        is_first = false;
        if put_header(node, place, &mut body).is_none() {
            return missing_block(node, &place.root);
        }
    }
    body.push(b']');
    object.close(&mut body);
    Response::json(body)
}

fn no_state() -> Response {
    Response::error(404, "State not found")
}

/// The answer for a state that isn't here: later, if it is being made.
fn missing_state<N: Node>(node: &N, id: &Id) -> Response {
    if node.is_coming(id) {
        Response::later()
    } else {
        no_state()
    }
}

fn bad_state_id(id: &str) -> Response {
    Response::error(400, &format!("Invalid state ID: {id}"))
}

fn state<N: Node>(node: &N, id: &str, kind: Kind) -> Response {
    let Some(id) = Id::of_state(id) else {
        return bad_state_id(id);
    };
    let Some(place) = node.find_state(&id) else {
        return missing_state(node, &id);
    };
    let Some(stored) = node.state(&place) else {
        return no_state();
    };
    let s = spec_at(node, place.slot);
    let (is_optimistic, is_finalized) = (place.is_optimistic, place.is_finalized);
    let state = match stored {
        Stored::Value(state) => state.clone(),
        Stored::Made(state) => *state,
        Stored::Encoded(_) => return versioned(&s, stored, is_optimistic, is_finalized, kind),
    };
    let fork = s.fork;
    let (mut open, mut close) = (Vec::new(), Vec::new());
    let shown = if kind == Kind::Ssz {
        Shown::Ssz
    } else {
        let object = open_data(&mut open, Some(fork), is_optimistic, is_finalized);
        close.push(b'}');
        object.close(&mut close);
        Shown::Json(state.steps(&s))
    };
    let parts = Parts::of_state(s, state, &place, shown, None, open, close);
    Response {
        version: Some(fork),
        ..Response::in_parts(kind, parts)
    }
}

/// An answer with something from a state. `put` adds it, or says why not.
fn of_state<N: Node>(
    node: &N,
    id: &str,
    put: impl FnOnce(&Spec, &BeaconState, &mut Vec<u8>) -> Result<(), Response>,
) -> Response {
    let place = match find_state(node, id) {
        Ok(place) => place,
        Err(response) => return response,
    };
    either(look_at(node, &place, |s, state| {
        let mut body = Vec::new();
        let object = open_data(&mut body, None, place.is_optimistic, place.is_finalized);
        put(s, state, &mut body)?;
        object.close(&mut body);
        Ok(Response::json(body))
    }))
}

/// Where the state is that a path names.
pub(crate) fn find_state<N: Node>(node: &N, id: &str) -> Result<StatePlace, Response> {
    let Some(id) = Id::of_state(id) else {
        return Err(bad_state_id(id));
    };
    node.find_state(&id).ok_or_else(|| missing_state(node, &id))
}

/// Where the block is that a path names.
pub(crate) fn find_block<N: Node>(node: &N, id: &str) -> Result<BlockPlace, Response> {
    let Some(id) = Id::of_block(id) else {
        return Err(bad_block_id(id));
    };
    node.find_block(&id).ok_or_else(no_block)
}

/// A copy of a state that shares its pages, with the settings of its fork.
pub(crate) fn take_state<N: Node>(
    node: &N,
    place: &StatePlace,
) -> Result<(Spec, BeaconState), Response> {
    let s = spec_at(node, place.slot);
    let state = match node.state(place).ok_or_else(no_state)? {
        Stored::Value(state) => state.clone(),
        Stored::Made(state) => *state,
        Stored::Encoded(bytes) => match BeaconState::read(&s, &bytes) {
            Ok(state) => state,
            Err(_) => return Err(Response::error(500, "the stored data can't be read")),
        },
    };
    Ok((s, state))
}

/// Looks at a state, whichever way the node has it.
pub(crate) fn look_at<N: Node, T>(
    node: &N,
    place: &StatePlace,
    look: impl FnOnce(&Spec, &BeaconState) -> Result<T, Response>,
) -> Result<T, Response> {
    let s = spec_at(node, place.slot);
    let stored = node.state(place).ok_or_else(no_state)?;
    let read;
    let state = match &stored {
        Stored::Value(state) => *state,
        Stored::Made(state) => state.as_ref(),
        Stored::Encoded(bytes) => match BeaconState::read(&s, bytes) {
            Ok(value) => {
                read = value;
                &read
            }
            Err(_) => return Err(Response::error(500, "the stored data can't be read")),
        },
    };
    look(&s, state)
}

fn checkpoints<N: Node>(node: &N, id: &str) -> Response {
    of_state(node, id, |s, state, out| {
        let mut object = Object::open(out);
        object.name(out, "previous_justified");
        state.previous_justified_checkpoint.put_json(s, out);
        object.name(out, "current_justified");
        state.current_justified_checkpoint.put_json(s, out);
        object.name(out, "finalized");
        state.finalized_checkpoint.put_json(s, out);
        object.close(out);
        Ok(())
    })
}

fn fork<N: Node>(node: &N, id: &str) -> Response {
    of_state(node, id, |s, state, out| {
        state.fork.put_json(s, out);
        Ok(())
    })
}

pub(crate) fn validators<N: Node>(node: &N, id: &str, wanted: Wanted) -> Answered {
    let place = find_state(node, id)?;
    let who = wanted.who.clone();
    of_validators(node, &place, &who, Kind::Json, Shown::Validators(wanted))
}

fn validator<N: Node>(node: &N, id: &str, who: &str) -> Response {
    let Some(who) = Who::read(who) else {
        return Response::error(400, &format!("Invalid validator ID: {who}"));
    };
    of_state(node, id, |s, state, out| {
        let found = places(s, state, &[who]);
        let index = found.first().copied().unwrap_or(usize::MAX);
        let Some(validator) = state.validators.get(index) else {
            return Err(Response::error(404, "Validator not found"));
        };
        let balance = state.balances.get(index).copied().unwrap_or(0);
        let epoch = state.slot.checked_div(s.slots_per_epoch).unwrap_or(0);
        let entry = Entry {
            index: index as u64,
            validator,
            balance,
            status: status(validator, balance, epoch),
        };
        put_validator(s, &entry, true, out);
        Ok(())
    })
}
