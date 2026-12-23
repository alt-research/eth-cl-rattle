// Single parts of a state, for those who don't want all of it.

use crate::answers::{find_state, look_at, open_data, versioned};
use crate::duties::{Answered, asked, bad, put_list, refused};
use crate::exploring::Exploring;
use crate::node::{Node, StatePlace, Stored};
use crate::registry::{Names, Wanted, Who, places, read_who, who_list};
use crate::response::{Kind, Response};
use crate::text::{Object, put_number};
use crate::uri::Target;
use crate::values::ToJson;
use json::Json;
use types::{BeaconState, FAR_FUTURE, Fork, Spec, Ssz, Validator};

/// Whether a part is a list of the state that is shown as it is.
pub(crate) fn is_list(part: &str) -> bool {
    first_fork(part).is_some()
}

/// The fork that brought such a list.
fn first_fork(part: &str) -> Option<Fork> {
    match part {
        "pending_deposits" | "pending_partial_withdrawals" | "pending_consolidations" => {
            Some(Fork::Electra)
        }
        "proposer_lookahead" => Some(Fork::Fulu),
        "builder_pending_withdrawals" | "builder_pending_payments" => Some(Fork::Gloas),
        _ => None,
    }
}

fn epoch_of(s: &Spec, slot: u64) -> u64 {
    slot.checked_div(s.slots_per_epoch).unwrap_or(0)
}

pub(crate) fn get<N: Node + Exploring>(
    node: &mut N,
    id: &str,
    part: &str,
    target: &Target,
    kind: Kind,
) -> Answered {
    let place = find_state(node, id)?;
    match part {
        "root" => Ok(of_place(&place, |out| {
            let mut object = Object::open(out);
            object.hex(out, "root", &place.root);
            object.close(out);
        })),
        "validator_balances" => {
            let who = read_who(&target.values("id")).map_err(|reason| bad(&reason))?;
            of_validators(node, &place, &who, kind, put_balance)
        }
        "randao" => randao(node, &place, target),
        "committees" => committees(node, &place, target),
        "sync_committees" => sync_committees(node, &place, target),
        "ptc" => payload_committee(node, &place, target, kind),
        _ => list(node, &place, part, kind),
    }
}

pub(crate) fn post<N: Node>(
    node: &mut N,
    id: &str,
    part: &str,
    body: &Json,
    kind: Kind,
) -> Answered {
    let place = find_state(node, id)?;
    if part == "builders" {
        return builders(node, &place, body);
    }
    let who = who_list(body).map_err(|reason| bad(&reason))?;
    if part == "validator_balances" {
        of_validators(node, &place, &who, kind, put_balance)
    } else {
        of_validators(node, &place, &who, kind, put_identity)
    }
}

/// An answer about a state, whose data `put` adds.
fn of_place(place: &StatePlace, put: impl FnOnce(&mut Vec<u8>)) -> Response {
    let mut body = Vec::new();
    let object = open_data(&mut body, None, place.is_optimistic, place.is_finalized);
    put(&mut body);
    object.close(&mut body);
    Response::json(body)
}

fn list<N: Node>(node: &N, place: &StatePlace, part: &str, kind: Kind) -> Answered {
    look_at(node, place, |s, state| {
        let Some(first) = first_fork(part) else {
            return Err(Response::error(404, "there is no such endpoint"));
        };
        if !s.has(first) {
            return Err(bad(&format!("the state is from before {}", first.name())));
        }
        Ok(match part {
            "pending_deposits" => whole(s, place, &state.pending_deposits, kind),
            "pending_partial_withdrawals" => {
                whole(s, place, &state.pending_partial_withdrawals, kind)
            }
            "pending_consolidations" => whole(s, place, &state.pending_consolidations, kind),
            "proposer_lookahead" => whole(s, place, &state.proposer_lookahead, kind),
            "builder_pending_payments" => whole(s, place, &state.builder_pending_payments, kind),
            _ => whole(s, place, &state.builder_pending_withdrawals, kind),
        })
    })
}

fn whole<T: Ssz + ToJson>(s: &Spec, place: &StatePlace, value: &T, kind: Kind) -> Response {
    let value = Stored::Value(value);
    versioned(s, value, place.is_optimistic, place.is_finalized, kind)
}

fn put_balance(
    _s: &Spec,
    index: u64,
    _validator: &Validator,
    balance: u64,
    kind: Kind,
    out: &mut Vec<u8>,
) {
    if kind == Kind::Ssz {
        out.extend_from_slice(&index.to_le_bytes());
        out.extend_from_slice(&balance.to_le_bytes());
        return;
    }
    let mut object = Object::open(out);
    object.number(out, "index", index);
    object.number(out, "balance", balance);
    object.close(out);
}

fn put_identity(
    s: &Spec,
    index: u64,
    validator: &Validator,
    _balance: u64,
    kind: Kind,
    out: &mut Vec<u8>,
) {
    let key: &[u8] = if s.has(Fork::Izar) {
        &validator.pq_pubkey()
    } else {
        &validator.pubkey
    };
    if kind == Kind::Ssz {
        out.extend_from_slice(&index.to_le_bytes());
        out.extend_from_slice(key);
        out.extend_from_slice(&validator.activation_epoch.to_le_bytes());
        return;
    }
    let mut object = Object::open(out);
    object.number(out, "index", index);
    object.hex(out, "pubkey", key);
    object.number(out, "activation_epoch", validator.activation_epoch);
    object.close(out);
}

/// What `put` adds for each validator that a request names, or for all if it names none. It
/// gets the index, the validator and its balance.
fn of_validators<N: Node>(
    node: &N,
    place: &StatePlace,
    who: &[Who],
    kind: Kind,
    put: impl Fn(&Spec, u64, &Validator, u64, Kind, &mut Vec<u8>),
) -> Answered {
    look_at(node, place, |s, state| {
        let wanted = if who.is_empty() {
            None
        } else {
            Some(places(s, state, who))
        };
        let mut body = Vec::new();
        if kind == Kind::Ssz {
            // The items all have the same size, so their list is just one after the other.
            put_each(s, state, wanted.as_deref(), kind, &put, &mut body);
            return Ok(Response {
                kind: Some(kind),
                ..Response::json(body)
            });
        }
        Ok(of_place(place, |out| {
            out.push(b'[');
            put_each(s, state, wanted.as_deref(), kind, &put, out);
            out.push(b']');
        }))
    })
}

fn put_each(
    s: &Spec,
    state: &BeaconState,
    wanted: Option<&[usize]>,
    kind: Kind,
    put: &impl Fn(&Spec, u64, &Validator, u64, Kind, &mut Vec<u8>),
    out: &mut Vec<u8>,
) {
    let count = match wanted {
        Some(places) => places.len(),
        None => state.validators.len(),
    };
    let mut is_first = true;
    for i in 0..count {
        let place = match wanted {
            Some(places) => places.get(i).copied(),
            None => Some(i),
        };
        let Some(place) = place else {
            continue;
        };
        let Some(validator) = state.validators.get(place) else {
            continue;
        };
        if !is_first && kind != Kind::Ssz {
            out.push(b',');
        }
        is_first = false;
        let balance = state.balances.get(place).copied().unwrap_or(0);
        put(s, place as u64, validator, balance, kind, out);
    }
}

fn randao<N: Node>(node: &N, place: &StatePlace, target: &Target) -> Answered {
    let asked = asked(target, "epoch")?;
    look_at(node, place, |s, state| {
        let now = epoch_of(s, state.slot);
        let epoch = asked.unwrap_or(now);
        let length = s.epochs_per_historical_vector;
        let entry = epoch.checked_rem(length).unwrap_or(0);
        let mix = state.randao_mixes.get(entry as usize);
        match mix {
            // The entry for the next epoch is the oldest one, until that starts.
            Some(mix) if epoch <= now && now.saturating_sub(epoch) < length => {
                Ok(of_place(place, |out| {
                    let mut object = Object::open(out);
                    object.hex(out, "randao", mix);
                    object.close(out);
                }))
            }
            _ => Err(bad(
                "Epoch is out of range for the `randao_mixes` of the state",
            )),
        }
    })
}

fn committees<N: Node + Exploring>(node: &mut N, place: &StatePlace, target: &Target) -> Answered {
    let slot = asked(target, "slot")?;
    let index = asked(target, "index")?;
    let asked_epoch = asked(target, "epoch")?;
    let now = epoch_of(node.spec(), place.slot);
    let epoch = asked_epoch.unwrap_or(now);
    if let Some(slot) = slot
        && epoch_of(node.spec(), slot) != epoch
    {
        return Err(bad("Slot does not belong in epoch"));
    }
    let mut found = node.committees(place, epoch).map_err(refused)?;
    found.retain(|committee| {
        slot.is_none_or(|slot| slot == committee.slot)
            && index.is_none_or(|index| index == committee.index)
    });
    if found.is_empty() {
        return Err(bad("There is no such committee"));
    }
    Ok(of_place(place, |out| {
        put_list(out, &found, |committee, out| {
            let mut object = Object::open(out);
            object.number(out, "index", committee.index);
            object.number(out, "slot", committee.slot);
            object.name(out, "validators");
            put_numbers(out, &committee.validators);
            object.close(out);
        });
    }))
}

fn put_numbers(out: &mut Vec<u8>, numbers: &[u64]) {
    put_list(out, numbers, |number, out| put_number(out, *number));
}

/// The sync committee, and its four parts, each of which has a subnet.
fn sync_committees<N: Node + Exploring>(
    node: &mut N,
    place: &StatePlace,
    target: &Target,
) -> Answered {
    let asked = asked(target, "epoch")?;
    let epoch = asked.unwrap_or(epoch_of(node.spec(), place.slot));
    let members = node.sync_committee(place, epoch).map_err(refused)?;
    let size = members.len().div_ceil(4).max(1);
    let mut parts = Vec::new();
    for part in members.chunks(size) {
        parts.push(part);
    }
    Ok(of_place(place, |out| {
        let mut object = Object::open(out);
        object.name(out, "validators");
        put_numbers(out, &members);
        object.name(out, "validator_aggregates");
        put_list(out, &parts, |part, out| put_numbers(out, part));
        object.close(out);
    }))
}

fn payload_committee<N: Node + Exploring>(
    node: &mut N,
    place: &StatePlace,
    target: &Target,
    kind: Kind,
) -> Answered {
    let slot = asked(target, "slot")?.unwrap_or(place.slot);
    let members = node.payload_committee(place, slot).map_err(refused)?;
    if kind == Kind::Ssz {
        let mut body = slot.to_le_bytes().to_vec();
        for member in &members {
            body.extend_from_slice(&member.to_le_bytes());
        }
        return Ok(Response {
            kind: Some(kind),
            ..Response::json(body)
        });
    }
    Ok(of_place(place, |out| {
        let mut object = Object::open(out);
        object.number(out, "slot", slot);
        object.name(out, "validators");
        put_numbers(out, &members);
        object.close(out);
    }))
}

/// The builders of Gloas, whom a request names as it does validators.
fn builders<N: Node>(node: &N, place: &StatePlace, body: &Json) -> Answered {
    let wanted = Wanted::builders(body).map_err(|reason| bad(&reason))?;
    let names = Names::new(&wanted);
    look_at(node, place, |s, state| {
        if !s.has(Fork::Gloas) {
            return Err(bad("the state is from before gloas"));
        }
        let finalized = state.finalized_checkpoint.epoch;
        let mut found = Vec::new();
        let mut index = 0u64;
        for page in state.builders.pages() {
            for builder in page.iter() {
                let status = if builder.withdrawable_epoch != FAR_FUTURE {
                    "exited"
                } else if builder.deposit_epoch < finalized {
                    "active"
                } else {
                    "pending"
                };
                if names.has(index, &builder.any_key(s)) && wanted.takes(status) {
                    found.push((index, status, builder));
                }
                index = index.saturating_add(1);
            }
        }
        Ok(of_place(place, |out| {
            put_list(out, &found, |(index, status, builder), out| {
                let mut object = Object::open(out);
                object.number(out, "index", *index);
                object.text(out, "status", status);
                object.name(out, "builder");
                builder.put_json(s, out);
                object.close(out);
            });
        }))
    })
}
