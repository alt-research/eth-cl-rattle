// What validators earn.

use crate::answers::{find_block, find_state, look_at, open_data};
use crate::duties::{Answered, bad, epoch, put_list, refused};
use crate::exploring::{AttestationReward, Exploring};
use crate::node::Node;
use crate::parts::Parts;
use crate::registry::{has_index, places, who_list};
use crate::response::{Kind, Response};
use crate::text::{Object, Out};
use json::Json;

pub(crate) fn of_block<N: Node + Exploring>(node: &mut N, id: &str) -> Answered {
    let place = find_block(node, id)?;
    let rewards = node.block_rewards(&place).map_err(refused)?;
    let mut body = Vec::new();
    let outer = open_data(&mut body, None, place.is_optimistic, place.is_finalized);
    let mut object = Object::open(&mut body);
    for (name, value) in [
        ("proposer_index", rewards.proposer_index),
        ("total", rewards.total),
        ("attestations", rewards.attestations),
        ("sync_aggregate", rewards.sync_aggregate),
        ("proposer_slashings", rewards.proposer_slashings),
        ("attester_slashings", rewards.attester_slashings),
    ] {
        object.number(&mut body, name, value);
    }
    object.close(&mut body);
    outer.close(&mut body);
    Ok(Response::json(body))
}

/// The validators that a body names, in order and each once. `None` if it names nobody.
fn wanted<N: Node>(node: &N, body: &Json) -> Result<Option<Vec<u64>>, Response> {
    let who = who_list(body).map_err(|reason| bad(&reason))?;
    if who.is_empty() {
        return Ok(None);
    }
    // The head knows all validators.
    let place = find_state(node, "head")?;
    let places = look_at(node, &place, |s, state| Ok(places(s, state, &who)))?;
    let mut indices = Vec::with_capacity(places.len());
    for place in places {
        indices.push(place as u64);
    }
    Ok(Some(indices))
}

pub(crate) fn of_sync_committee<N: Node + Exploring>(
    node: &mut N,
    id: &str,
    body: &Json,
) -> Answered {
    let place = find_block(node, id)?;
    let wanted = wanted(node, body)?;
    let mut rewards = node.sync_rewards(&place).map_err(refused)?;
    if let Some(wanted) = &wanted {
        rewards.retain(|(index, _)| has_index(wanted, *index));
    }
    let mut body = Vec::new();
    let outer = open_data(&mut body, None, place.is_optimistic, place.is_finalized);
    put_list(&mut body, &rewards, |(index, reward), out| {
        let mut object = Object::open(out);
        object.number(out, "validator_index", *index);
        object.signed(out, "reward", *reward);
        object.close(out);
    });
    outer.close(&mut body);
    Ok(Response::json(body))
}

pub(crate) fn of_attestations<N: Node + Exploring>(
    node: &mut N,
    text: &str,
    body: &Json,
) -> Answered {
    let epoch = epoch(text)?;
    let wanted = wanted(node, body)?;
    let rewards = node
        .attestation_rewards(epoch, wanted.as_deref())
        .map_err(refused)?;
    let mut body = Vec::new();
    let outer = open_data(&mut body, None, rewards.is_optimistic, rewards.is_finalized);
    let mut inner = Object::open(&mut body);
    inner.name(&mut body, "ideal_rewards");
    put_list(&mut body, &rewards.ideal, |ideal, out| {
        let mut object = Object::open(out);
        object.number(out, "effective_balance", ideal.effective_balance);
        object.number(out, "head", ideal.head);
        object.number(out, "target", ideal.target);
        object.number(out, "source", ideal.source);
        if let Some(reward) = ideal.inclusion_delay {
            object.number(out, "inclusion_delay", reward);
        }
        // Who does everything right isn't inactive.
        object.number(out, "inactivity", 0);
        object.close(out);
    });
    inner.name(&mut body, "total_rewards");
    // The rest is made while it is sent, as it can be long.
    body.push(b'[');
    let mut close = b"]".to_vec();
    inner.close(&mut close);
    outer.close(&mut close);
    let parts = Parts::of_rewards(rewards.each, body, close);
    Ok(Response::in_parts(Kind::Json, parts))
}

/// Adds what a validator got, with a comma before it unless it is the first.
pub(crate) fn put_reward<O: Out>(reward: &AttestationReward, is_first: bool, out: &mut O) {
    out.put(if is_first {
        "{\"validator_index\":\""
    } else {
        ",{\"validator_index\":\""
    });
    out.digits(reward.validator_index);
    out.put("\",\"head\":\"");
    put_signed(reward.head, out);
    out.put("\",\"target\":\"");
    put_signed(reward.target, out);
    out.put("\",\"source\":\"");
    put_signed(reward.source, out);
    if let Some(reward) = reward.inclusion_delay {
        out.put("\",\"inclusion_delay\":\"");
        out.digits(reward);
    }
    out.put("\",\"inactivity\":\"");
    put_signed(reward.inactivity, out);
    out.put("\"}");
}

/// The digits of a number that can be negative.
fn put_signed<O: Out>(value: i64, out: &mut O) {
    if value < 0 {
        out.put("-");
    }
    out.digits(value.unsigned_abs());
}
