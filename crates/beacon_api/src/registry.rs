// The validators in a state.

use crate::ids::number;
use crate::response::Kind;
use crate::text::Out;
use crate::values::ToJson;
use json::Json;
use types::{BeaconState, FAR_FUTURE, Fork, PqPubkey, Pubkey, Spec, Validator, as_pubkey};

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
    pub who: Vec<Who>,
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
        if self.statuses.is_empty() {
            return true;
        }
        let group = match status.split_once('_') {
            Some((group, _)) => group,
            None => status,
        };
        self.has_status(status) || self.has_status(group)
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
pub(crate) fn status(validator: &Validator, balance: u64, epoch: u64) -> &'static str {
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

/// What an answer says of a validator.
pub(crate) struct Entry<'a> {
    pub index: u64,
    pub validator: &'a Validator,
    pub balance: u64,
    pub status: &'static str,
}

/// Adds a validator, with a comma before it unless it is the first. There are more than a
/// million of them, so this writes what doesn't change in long pieces.
pub(crate) fn put_validator<O: Out>(s: &Spec, entry: &Entry, is_first: bool, out: &mut O) {
    let validator = entry.validator;
    put_index(entry.index, is_first, out);
    out.put("\",\"balance\":\"");
    out.digits(entry.balance);
    out.put("\",\"status\":\"");
    out.put(entry.status);
    if s.has(Fork::Izar) {
        out.put("\",\"validator\":");
        out.with(|out| validator.put_json(s, out));
        out.put("}");
        return;
    }
    out.put("\",\"validator\":{\"pubkey\":\"0x");
    out.hex(&validator.pubkey);
    out.put("\",\"withdrawal_credentials\":\"0x");
    out.hex(&validator.withdrawal_credentials);
    out.put("\",\"effective_balance\":\"");
    out.digits(validator.effective_balance);
    out.put(if validator.slashed() {
        "\",\"slashed\":true,\"activation_eligibility_epoch\":\""
    } else {
        "\",\"slashed\":false,\"activation_eligibility_epoch\":\""
    });
    out.digits(validator.activation_eligibility_epoch);
    out.put("\",\"activation_epoch\":\"");
    out.digits(validator.activation_epoch);
    out.put("\",\"exit_epoch\":\"");
    out.digits(validator.exit_epoch);
    out.put("\",\"withdrawable_epoch\":\"");
    out.digits(validator.withdrawable_epoch);
    out.put("\"}}");
}

/// Starts the object of a validator, which has its index first.
fn put_index<O: Out>(index: u64, is_first: bool, out: &mut O) {
    out.put(if is_first {
        "{\"index\":\""
    } else {
        ",{\"index\":\""
    });
    out.digits(index);
}

/// Adds the balance of a validator, in the same way.
pub(crate) fn put_balance<O: Out>(
    index: u64,
    balance: u64,
    kind: Kind,
    is_first: bool,
    out: &mut O,
) {
    if kind == Kind::Ssz {
        out.bytes(&index.to_le_bytes());
        out.bytes(&balance.to_le_bytes());
        return;
    }
    put_index(index, is_first, out);
    out.put("\",\"balance\":\"");
    out.digits(balance);
    out.put("\"}");
}

/// Adds the key of a validator, and when it starts.
pub(crate) fn put_identity<O: Out>(
    s: &Spec,
    index: u64,
    validator: &Validator,
    kind: Kind,
    is_first: bool,
    out: &mut O,
) {
    let new_key;
    let key: &[u8] = if s.has(Fork::Izar) {
        new_key = validator.pq_pubkey();
        &new_key
    } else {
        &validator.pubkey
    };
    if kind == Kind::Ssz {
        out.bytes(&index.to_le_bytes());
        out.bytes(key);
        out.bytes(&validator.activation_epoch.to_le_bytes());
        return;
    }
    put_index(index, is_first, out);
    out.put("\",\"pubkey\":\"0x");
    out.hex(key);
    out.put("\",\"activation_epoch\":\"");
    out.digits(validator.activation_epoch);
    out.put("\"}");
}
