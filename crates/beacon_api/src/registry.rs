// The validators in a state.

use crate::ids::number;
use crate::text::Object;
use crate::values::ToJson;
use json::Json;
use types::{BeaconState, FAR_FUTURE, PqPubkey, Pubkey, Spec, Validator, as_pubkey};

/// How a request names a validator.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Who {
    Index(u64),
    /// Of either kind.
    Key(Pubkey),
}

impl Who {
    pub fn read(text: &str) -> Option<Who> {
        if !text.starts_with("0x") {
            return number(text).map(Who::Index);
        }
        if text.len() != 98 && text.len() != 82 {
            return None;
        }
        let bytes = json::hex(text)?;
        if let Ok(key) = <PqPubkey>::try_from(bytes.as_slice()) {
            return Some(Who::Key(as_pubkey(&key)));
        }
        <Pubkey>::try_from(bytes.as_slice()).ok().map(Who::Key)
    }
}

/// What a request wants to know of. Empty lists leave nothing out.
pub(crate) struct Wanted {
    who: Vec<Who>,
    /// None is there twice.
    statuses: Vec<String>,
}

const STATUSES: [&str; 13] = [
    "pending_initialized",
    "pending_queued",
    "active_ongoing",
    "active_exiting",
    "active_slashed",
    "exited_unslashed",
    "exited_slashed",
    "withdrawal_possible",
    "withdrawal_done",
    // Those that start so.
    "pending",
    "active",
    "exited",
    "withdrawal",
];

/// The texts in a member of an object, or none if it is null or missing.
fn texts<'a>(value: &'a Json, name: &str) -> Result<Vec<&'a str>, String> {
    let mut found = Vec::new();
    match value.get(name) {
        None | Some(Json::Null) => {}
        Some(Json::List(items)) => {
            for item in items {
                match item.text() {
                    Some(text) => found.push(text),
                    None => return Err(format!("{name} has something else than texts")),
                }
            }
        }
        Some(_) => return Err(format!("{name} is no list")),
    }
    Ok(found)
}

/// Reads how a request names some validators or builders.
pub(crate) fn read_who(ids: &[&str]) -> Result<Vec<Who>, String> {
    let mut found = Vec::with_capacity(ids.len());
    for id in ids {
        match Who::read(id) {
            Some(who) => found.push(who),
            None => return Err(format!("Invalid validator ID: {}", short(id))),
        }
    }
    Ok(found)
}

/// The same for a body that is a list of them, or missing.
pub(crate) fn who_list(body: &Json) -> Result<Vec<Who>, String> {
    let items = match body {
        Json::Null => return Ok(Vec::new()),
        Json::List(items) => items,
        _ => return Err("the body is no list".to_string()),
    };
    let mut ids = Vec::with_capacity(items.len());
    for item in items {
        match item.text() {
            Some(text) => ids.push(text),
            None => return Err("the body has something else than texts".to_string()),
        }
    }
    read_who(&ids)
}

impl Wanted {
    pub fn new(ids: &[&str], statuses: &[&str]) -> Result<Wanted, String> {
        Wanted::of(ids, statuses, &STATUSES)
    }

    /// `known` are the statuses that there are.
    fn of(ids: &[&str], statuses: &[&str], known: &[&str]) -> Result<Wanted, String> {
        let mut wanted = Wanted {
            who: read_who(ids)?,
            statuses: Vec::new(),
        };
        for status in statuses {
            if !known.contains(status) {
                return Err(format!("Invalid validator status: {}", short(status)));
            }
            if !wanted.has_status(status) {
                wanted.statuses.push(status.to_string());
            }
        }
        Ok(wanted)
    }

    /// Reads `{"ids":[..],"statuses":[..]}`.
    pub fn from_json(value: &Json) -> Result<Wanted, String> {
        if !matches!(value, Json::Object(_)) {
            return Err("the body is no object".to_string());
        }
        Wanted::new(&texts(value, "ids")?, &texts(value, "statuses")?)
    }

    /// The same for builders, where the body may be missing.
    pub fn builders(value: &Json) -> Result<Wanted, String> {
        if !matches!(value, Json::Object(_) | Json::Null) {
            return Err("the body is no object".to_string());
        }
        let (ids, statuses) = (texts(value, "ids")?, texts(value, "statuses")?);
        Wanted::of(&ids, &statuses, &["pending", "active", "exited"])
    }

    fn has_status(&self, status: &str) -> bool {
        for wish in &self.statuses {
            if wish == status {
                return true;
            }
        }
        false
    }

    pub fn takes(&self, status: &str) -> bool {
        let group = match status.split_once('_') {
            Some((group, _)) => group,
            None => status,
        };
        self.statuses.is_empty() || self.has_status(status) || self.has_status(group)
    }
}

/// Those whom a request names, in order, to look someone up.
pub(crate) struct Names {
    indices: Vec<u64>,
    keys: Vec<Pubkey>,
    is_everyone: bool,
}

impl Names {
    pub fn new(wanted: &Wanted) -> Names {
        let mut names = Names {
            indices: Vec::new(),
            keys: Vec::new(),
            is_everyone: wanted.who.is_empty(),
        };
        for who in &wanted.who {
            match who {
                Who::Index(index) => names.indices.push(*index),
                Who::Key(key) => names.keys.push(*key),
            }
        }
        names.indices.sort_unstable();
        names.keys.sort_unstable();
        names
    }

    pub fn has(&self, index: u64, key: &Pubkey) -> bool {
        self.is_everyone || has_index(&self.indices, index) || has_key(&self.keys, key)
    }
}

/// The start of a text, for an error.
fn short(text: &str) -> &str {
    text.get(..100).unwrap_or(text)
}

/// How a validator is doing in the epoch of a state.
fn status(validator: &Validator, balance: u64, epoch: u64) -> &'static str {
    if validator.activation_epoch > epoch {
        if validator.activation_eligibility_epoch == FAR_FUTURE {
            "pending_initialized"
        } else {
            "pending_queued"
        }
    } else if validator.exit_epoch > epoch {
        if validator.exit_epoch == FAR_FUTURE {
            "active_ongoing"
        } else if validator.slashed() {
            "active_slashed"
        } else {
            "active_exiting"
        }
    } else if validator.withdrawable_epoch > epoch {
        if validator.slashed() {
            "exited_slashed"
        } else {
            "exited_unslashed"
        }
    } else if balance != 0 {
        "withdrawal_possible"
    } else {
        "withdrawal_done"
    }
}

/// Whether a sorted list has a key.
fn has_key(sorted: &[Pubkey], key: &Pubkey) -> bool {
    let mut rest = sorted;
    // Each turn halves what is left, and no list has more than 2 to the 64 keys.
    for _ in 0..=64 {
        let Some((low, high)) = rest.split_at_checked(rest.len() / 2) else {
            return false;
        };
        let Some((middle, high)) = high.split_first() else {
            return false;
        };
        if key == middle {
            return true;
        }
        rest = if key < middle { low } else { high };
    }
    false
}

/// The same for indices.
pub(crate) fn has_index(sorted: &[u64], index: u64) -> bool {
    let mut rest = sorted;
    for _ in 0..=64 {
        let Some((low, high)) = rest.split_at_checked(rest.len() / 2) else {
            return false;
        };
        let Some((middle, high)) = high.split_first() else {
            return false;
        };
        if index == *middle {
            return true;
        }
        rest = if index < *middle { low } else { high };
    }
    false
}

/// The places in the registry of the validators that a request names, in order and each
/// once. Those that the state doesn't know are left out.
pub(crate) fn places(s: &Spec, state: &BeaconState, who: &[Who]) -> Vec<usize> {
    let count = state.validators.len();
    let mut places = Vec::new();
    let mut keys = Vec::new();
    for who in who {
        match who {
            Who::Index(index) if *index < count as u64 => places.push(*index as usize),
            Who::Index(_) => {}
            Who::Key(key) => keys.push(*key),
        }
    }
    keys.sort_unstable();
    // Looking for each key alone would take a walk through all validators each time.
    let mut place = 0usize;
    if !keys.is_empty() {
        for page in state.validators.pages() {
            for validator in page.iter() {
                if has_key(&keys, &validator.any_key(s)) {
                    places.push(place);
                }
                place = place.saturating_add(1);
            }
        }
    }
    places.sort_unstable();
    let mut once = Vec::with_capacity(places.len());
    for place in places {
        if once.last() != Some(&place) {
            once.push(place);
        }
    }
    once
}

/// Adds a validator, if the state has it and its status is wanted. Says whether it did.
fn put_validator(
    s: &Spec,
    state: &BeaconState,
    place: usize,
    wanted: &Wanted,
    is_first: bool,
    out: &mut Vec<u8>,
) -> bool {
    let Some(validator) = state.validators.get(place) else {
        return false;
    };
    let balance = state.balances.get(place).copied().unwrap_or(0);
    let epoch = state.slot.checked_div(s.slots_per_epoch).unwrap_or(0);
    let status = status(validator, balance, epoch);
    if !wanted.takes(status) {
        return false;
    }
    if !is_first {
        out.push(b',');
    }
    let mut object = Object::open(out);
    object.number(out, "index", place as u64);
    object.number(out, "balance", balance);
    object.text(out, "status", status);
    object.name(out, "validator");
    validator.put_json(s, out);
    object.close(out);
    true
}

/// Adds the list of the validators that are wanted.
pub(crate) fn put_validators(s: &Spec, state: &BeaconState, wanted: &Wanted, out: &mut Vec<u8>) {
    out.push(b'[');
    let mut is_first = true;
    if wanted.who.is_empty() {
        for place in 0..state.validators.len() {
            is_first &= !put_validator(s, state, place, wanted, is_first, out);
        }
    } else {
        for place in places(s, state, &wanted.who) {
            is_first &= !put_validator(s, state, place, wanted, is_first, out);
        }
    }
    out.push(b']');
}

/// Adds one validator, and says whether the state has it.
pub(crate) fn put_one(s: &Spec, state: &BeaconState, who: Who, out: &mut Vec<u8>) -> bool {
    let all = Wanted {
        who: Vec::new(),
        statuses: Vec::new(),
    };
    match places(s, state, &[who]).first() {
        Some(place) => put_validator(s, state, *place, &all, true, out),
        None => false,
    }
}
