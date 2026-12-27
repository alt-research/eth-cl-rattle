// The builders that our proposers ask for bids themselves, from Gloas on, besides those that
// bid on gossip, and what they want of the bids. They are in `builder_definitions.yml` in the
// program's folder, as Lighthouse keeps them:
//
//     min_bid: 0                    # Gwei: a bid that pays less isn't taken
//     builder_boost_factor: 100     # percent: how much a bid counts against the node's own
//     builders:
//       - enabled: true
//         url: "https://builder.example.com"
//         max_execution_payment: 1000000000   # Gwei that the builder may pay outside the chain
//         min_bid: 500000000                  # instead of the one above, for this builder
//         builder_boost_factor: 120           # the same
//         builder_pubkeys: ["0x…"]            # only bids that these keys sign
//         auth_data: "0x…"                    # what is signed for it, else the URL's host
//     validator_configs:
//       "0x<a validator's key>":
//         min_bid: 0
//         builders: []                        # this one asks no builder itself
//
// A key without `builders` asks those of the file, and its own `min_bid` and
// `builder_boost_factor` come before theirs. A builder in a key's own list can leave out
// `max_execution_payment`. Then it has that of the same builder of the file, or 0. No list has
// one `url` twice, since proposers sign one request for each.
//
// The node connects to each `url`: it hands its builder the proposers' preferences, asks it for
// bids, and hands it the signed block whose payload it bid for.

use crate::read;
use builder::BuilderUrl;
use json::Json;
use slashing_protection::Pubkey;
use types::builder::{
    BuilderConfig, BuilderEntry, BuilderPreferencesEntry, BuilderRequestAuth, MOST_AUTH_DATA,
    MOST_BUILDER_KEYS, MOST_BUILDERS, SignedBuilderRequestAuth,
};
use types::{Seq, Signature};

/// The file's name in the program's folder.
pub const DEFINITIONS: &str = "builder_definitions.yml";

/// One builder.
#[derive(Clone, PartialEq, Debug)]
pub struct Builder {
    pub url: String,
    /// What a proposer signs for it, with the slot.
    pub auth_data: Vec<u8>,
    /// If any, the keys whose bids are taken.
    pub builder_pubkeys: Vec<Pubkey>,
    /// In Gwei: how much of what it pays outside the chain counts.
    pub max_execution_payment: u64,
    /// Instead of the key's, if given.
    pub min_bid: Option<u64>,
    pub builder_boost_factor: Option<u64>,
}

/// What all keys, or one key, want. `None` is what is wanted otherwise.
#[derive(Clone, PartialEq, Debug, Default)]
pub struct Policy {
    pub min_bid: Option<u64>,
    pub builder_boost_factor: Option<u64>,
    pub builders: Option<Vec<Builder>>,
}

/// The whole file.
#[derive(Clone, Default)]
pub struct Definitions {
    pub all: Policy,
    keys: Vec<(Pubkey, Policy)>,
}

/// What one key wants, with all filled in. Each builder has its own `min_bid` and
/// `builder_boost_factor`.
#[derive(Clone, PartialEq, Debug)]
pub struct Wanted {
    pub min_bid: u64,
    pub builder_boost_factor: u64,
    pub builders: Vec<Builder>,
}

/// A number in Gwei or percent, written as YAML or JSON may have it.
fn number_in(value: Option<&Json>, name: &str) -> Result<Option<u64>, String> {
    match value {
        None => Ok(None),
        Some(value) => match read::count(value) {
            Some(number) => Ok(Some(number)),
            None => Err(format!("{name} isn't a whole number")),
        },
    }
}

/// Refuses the members of an object that it can't have, so that a misspelt one isn't missed.
fn only(value: &Json, names: &[&str], what: &str) -> Result<(), String> {
    let Json::Object(members) = value else {
        return Err(format!("{what} isn't a map"));
    };
    for (name, _) in members {
        if !names.contains(&name.as_str()) {
            return Err(format!("{what} has an unknown member {name}"));
        }
    }
    Ok(())
}

/// What the same one of these builders may pay outside the chain, or nothing.
fn payment_of(builders: &[Builder], url: &str, auth_data: &[u8]) -> u64 {
    for builder in builders {
        if builder.url.as_str() == url && builder.auth_data.as_slice() == auth_data {
            return builder.max_execution_payment;
        }
    }
    0
}

/// One builder of a list. `None` if it isn't enabled. `all` has the file's builders if the
/// list is one of a key's own.
fn builder_in(value: &Json, at: usize, all: Option<&[Builder]>) -> Result<Option<Builder>, String> {
    let what = format!("builder {at}");
    let names = [
        "enabled",
        "url",
        "auth_data",
        "builder_pubkeys",
        "max_execution_payment",
        "min_bid",
        "builder_boost_factor",
    ];
    only(value, &names, &what)?;
    match value.get("enabled") {
        None | Some(Json::Bool(true)) => {}
        Some(Json::Bool(false)) => return Ok(None),
        Some(_) => return Err(format!("{what}: enabled is neither true nor false")),
    }
    let Some(text) = value.get("url").and_then(Json::text) else {
        return Err(format!("{what} has no url"));
    };
    let url = BuilderUrl::parse(text).map_err(|reason| format!("{what}: {reason}"))?;
    let auth_data = match value.get("auth_data") {
        None => url.default_auth_data(),
        Some(data) => match data.text().filter(|text| text.starts_with("0x")) {
            Some(text) => match json::hex(text) {
                Some(bytes) => bytes,
                None => return Err(format!("{what}: auth_data isn't hexadecimal")),
            },
            None => return Err(format!("{what}: auth_data isn't hexadecimal after 0x")),
        },
    };
    if auth_data.is_empty() || auth_data.len() as u64 > MOST_AUTH_DATA {
        return Err(format!(
            "{what}: auth_data has to have 1 to {MOST_AUTH_DATA} bytes"
        ));
    }
    let mut builder_pubkeys = Vec::new();
    if let Some(keys) = value.get("builder_pubkeys") {
        let Some(keys) = read::list(Some(keys)) else {
            return Err(format!("{what}: builder_pubkeys isn't a list"));
        };
        if keys.len() as u64 > MOST_BUILDER_KEYS {
            return Err(format!(
                "{what} has more than {MOST_BUILDER_KEYS} builder_pubkeys"
            ));
        }
        for key in keys {
            let Some(key) = read::fixed::<48>(Some(key)) else {
                return Err(format!("{what}: a key of builder_pubkeys isn't 48 bytes"));
            };
            builder_pubkeys.push(key);
        }
    }
    let payment = value.get("max_execution_payment");
    let max_execution_payment = match (number_in(payment, "max_execution_payment")?, all) {
        (Some(payment), _) => payment,
        (None, Some(all)) => payment_of(all, &url.text, &auth_data),
        (None, None) => return Err(format!("{what} has no max_execution_payment")),
    };
    Ok(Some(Builder {
        url: url.text,
        auth_data,
        builder_pubkeys,
        max_execution_payment,
        min_bid: number_in(value.get("min_bid"), "min_bid")?,
        builder_boost_factor: number_in(value.get("builder_boost_factor"), "builder_boost_factor")?,
    }))
}

/// What all keys, or one, want. `all` has the file's builders if it is one key.
fn policy_in(
    value: &Json,
    names: &[&str],
    what: &str,
    all: Option<&[Builder]>,
) -> Result<Policy, String> {
    only(value, names, what)?;
    let builders = match value.get("builders") {
        None | Some(Json::Null) => None,
        Some(list) => {
            let Some(items) = read::list(Some(list)) else {
                return Err(format!("{what}: builders isn't a list"));
            };
            let mut builders: Vec<Builder> = Vec::new();
            for (at, item) in items.iter().enumerate() {
                if let Some(builder) = builder_in(item, at, all)? {
                    if builders.iter().any(|known| known.url == builder.url) {
                        return Err(format!("{what} has {} twice", builder.url));
                    }
                    builders.push(builder);
                }
            }
            if builders.len() as u64 > MOST_BUILDERS {
                return Err(format!("{what} has more than {MOST_BUILDERS} builders"));
            }
            Some(builders)
        }
    };
    Ok(Policy {
        min_bid: number_in(value.get("min_bid"), "min_bid")?,
        builder_boost_factor: number_in(value.get("builder_boost_factor"), "builder_boost_factor")?,
        builders,
    })
}

impl Definitions {
    /// Reads the file, which can be empty.
    pub fn read(text: &[u8]) -> Result<Definitions, String> {
        if text.iter().all(u8::is_ascii_whitespace) {
            return Ok(Definitions::default());
        }
        let value = match yaml::parse(text) {
            Ok(value) => value,
            Err(yaml::YamlError(line)) => return Err(format!("line {line} isn't YAML")),
        };
        if value.is_null() {
            return Ok(Definitions::default());
        }
        let names = [
            "min_bid",
            "builder_boost_factor",
            "builders",
            "validator_configs",
        ];
        let all = policy_in(&value, &names, "the file", None)?;
        let known: &[Builder] = match &all.builders {
            Some(builders) => builders,
            None => &[],
        };
        let mut keys: Vec<(Pubkey, Policy)> = Vec::new();
        if let Some(configs) = value.get("validator_configs")
            && !configs.is_null()
        {
            let Json::Object(members) = configs else {
                return Err("validator_configs isn't a map".to_string());
            };
            for (key, config) in members {
                let Some(pubkey) = read::fixed::<48>(Some(&Json::Text(key.clone()))) else {
                    return Err(format!("{key} of validator_configs isn't a key"));
                };
                let names = ["min_bid", "builder_boost_factor", "builders"];
                let what = format!("validator_configs {key}");
                let policy = policy_in(config, &names, &what, Some(known))?;
                if keys.iter().any(|(known, _)| *known == pubkey) {
                    return Err(format!("{key} is twice in validator_configs"));
                }
                keys.push((pubkey, policy));
            }
        }
        Ok(Definitions { all, keys })
    }

    /// What a key wants: its own, else the file's, else the program's options. What it wants
    /// itself also comes before what the file has for a builder.
    pub fn of(&self, pubkey: &Pubkey, min_bid: u64, boost_factor: u64) -> Wanted {
        let own = self
            .keys
            .iter()
            .find(|(key, _)| key == pubkey)
            .map(|(_, own)| own);
        let own_bid = own.and_then(|own| own.min_bid);
        let own_boost = own.and_then(|own| own.builder_boost_factor);
        let min_bid = own_bid.or(self.all.min_bid).unwrap_or(min_bid);
        let builder_boost_factor = own_boost
            .or(self.all.builder_boost_factor)
            .unwrap_or(boost_factor);
        let (builders, first_bid, first_boost) = match own.and_then(|own| own.builders.as_ref()) {
            Some(builders) => (Some(builders), None, None),
            None => (self.all.builders.as_ref(), own_bid, own_boost),
        };
        let mut filled = Vec::new();
        for builder in builders.into_iter().flatten() {
            let mut builder = builder.clone();
            builder.min_bid = Some(first_bid.or(builder.min_bid).unwrap_or(min_bid));
            let boost = first_boost
                .or(builder.builder_boost_factor)
                .unwrap_or(builder_boost_factor);
            builder.builder_boost_factor = Some(boost);
            filled.push(builder);
        }
        Wanted {
            min_bid,
            builder_boost_factor,
            builders: filled,
        }
    }

    /// Whether any key asks builders itself.
    pub fn has_builders(&self) -> bool {
        let is_any = |policy: &Policy| policy.builders.as_ref().is_some_and(|all| !all.is_empty());
        is_any(&self.all) || self.keys.iter().any(|(_, policy)| is_any(policy))
    }
}

/// What a proposer signs for a builder, for its block in a slot.
pub fn auth(builder: &Builder, slot: u64) -> BuilderRequestAuth {
    BuilderRequestAuth {
        data: Seq::new(builder.auth_data.clone()),
        slot,
    }
}

/// What the node hands a builder ahead of the slot.
pub fn preferences_entry(
    pubkey: &Pubkey,
    builder: &Builder,
    auth: SignedBuilderRequestAuth,
) -> BuilderPreferencesEntry {
    BuilderPreferencesEntry {
        proposer_pubkey: *pubkey,
        url: Seq::new(builder.url.as_bytes().to_vec()),
        auth,
        max_execution_payment: builder.max_execution_payment,
    }
}

/// What a request for a block says of builders: each with what the proposer has signed for
/// it in the block's slot. A builder without a signature isn't asked.
pub fn config(wanted: &Wanted, slot: u64, signed: &[(String, Signature)]) -> BuilderConfig {
    let mut builders = Vec::new();
    for builder in &wanted.builders {
        let Some((_, signature)) = signed.iter().find(|(url, _)| *url == builder.url) else {
            continue;
        };
        builders.push(BuilderEntry {
            url: Seq::new(builder.url.as_bytes().to_vec()),
            auth: SignedBuilderRequestAuth {
                message: auth(builder, slot),
                signature: *signature,
            },
            builder_pubkeys: Seq::new(builder.builder_pubkeys.clone()),
            max_execution_payment: builder.max_execution_payment,
            min_bid: builder.min_bid.unwrap_or(wanted.min_bid),
            builder_boost_factor: builder
                .builder_boost_factor
                .unwrap_or(wanted.builder_boost_factor),
        });
    }
    BuilderConfig {
        min_bid: wanted.min_bid,
        builder_boost_factor: wanted.builder_boost_factor,
        builders: Seq::new(builders),
    }
}
