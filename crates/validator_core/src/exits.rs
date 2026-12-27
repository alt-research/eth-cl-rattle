// Leaving for good: whether a validator's voluntary exit can be valid, and what is signed for it.
//
// An exit can't be taken back, so it is refused here whenever the chain would refuse it, or
// whenever the node that says so may be wrong. The rules are those of `process_voluntary_exit`
// in the consensus specs: the validator is active, isn't leaving yet, has been active for
// `SHARD_COMMITTEE_PERIOD` epochs, and from Electra on waits for no partial withdrawal.
//
// From Deneb on, the signature is for the version of Capella whatever the epoch (EIP-7044), so
// an exit that is signed now stays valid in later forks. Before Deneb it is for the fork of the
// exit's epoch, as the state of the block that takes it names that fork.

use crate::answers::Syncing;
use crate::read::{fixed, list, number, truth};
use crate::signing::{Chain, Message};
use json::Json;
use slashing_protection::Pubkey;
use transition::constants::DOMAIN_VOLUNTARY_EXIT;
use transition::signing::{domain, signing_root};
use types::{FAR_FUTURE, FORKS, Fork, Root, Spec, VoluntaryExit};

/// A validator as the node's state has it, from `/eth/v1/beacon/states/{id}/validators`.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Standing {
    pub pubkey: Pubkey,
    pub index: u64,
    /// Such as `active_ongoing`.
    pub status: String,
    pub slashed: bool,
    pub activation_epoch: u64,
    pub exit_epoch: u64,
    pub withdrawable_epoch: u64,
}

/// Why an exit isn't signed or sent.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Why {
    /// The node is still catching up, so its state may be old.
    Syncing {
        distance: u64,
    },
    /// The node hasn't checked its head's payload.
    Optimistic,
    /// The node has no execution client.
    ExecutionOffline,
    /// The node's network isn't the one that was named.
    OtherNetwork {
        theirs: Root,
        ours: Root,
    },
    /// The node's settings aren't those of the file that was named.
    OtherSettings(String),
    /// The node doesn't know the key: it made no deposit there, or one that doesn't count yet.
    Unknown,
    /// An exit for a later epoch would be refused until then.
    Later {
        epoch: u64,
        current: u64,
    },
    Slashed,
    /// It leaves already.
    Leaving {
        exit_epoch: u64,
    },
    /// It isn't active yet, or not by the epoch of the exit.
    NotActive {
        activation_epoch: u64,
    },
    /// It has to be active for so long first.
    TooYoung {
        eligible_epoch: u64,
    },
    /// From Electra on, a validator with partial withdrawals to come can't leave.
    Withdrawing {
        amount: u64,
    },
    /// Izar takes exits only from the execution layer.
    Requested,
}

impl Why {
    /// The reason in words.
    pub fn explain(&self) -> String {
        match self {
            Why::Syncing { distance } => format!(
                "the node is still syncing, {distance} slots behind, so what it says may be old"
            ),
            Why::Optimistic => "the node hasn't checked the payload of its head yet".to_string(),
            Why::ExecutionOffline => "the node has lost its execution client".to_string(),
            Why::OtherNetwork { theirs, ours } => format!(
                "the node is on another network: its genesis validators root is {}, not {}",
                json::to_hex(theirs),
                json::to_hex(ours)
            ),
            Why::OtherSettings(reason) => {
                format!("the node is on another network: {reason}")
            }
            Why::Unknown => "the node doesn't know this validator: it has no deposit there, or \
                             one that isn't in the chain yet"
                .to_string(),
            Why::Later { epoch, current } => format!(
                "an exit for epoch {epoch} isn't valid before then, and this is epoch {current}: \
                 sign it with --presign and send it later"
            ),
            Why::Slashed => "the validator has been slashed, and leaves already".to_string(),
            Why::Leaving { exit_epoch } => {
                format!("the validator leaves already, in epoch {exit_epoch}")
            }
            Why::NotActive { activation_epoch } if *activation_epoch == FAR_FUTURE => {
                "the validator isn't active yet, and has no epoch for that".to_string()
            }
            Why::NotActive { activation_epoch } => {
                format!("the validator isn't active before epoch {activation_epoch}")
            }
            Why::TooYoung { eligible_epoch } => format!(
                "the validator can't leave before epoch {eligible_epoch}, as it has to be active \
                 for SHARD_COMMITTEE_PERIOD epochs first"
            ),
            Why::Withdrawing { amount } => format!(
                "the validator waits for partial withdrawals of {amount} Gwei, and can't leave \
                 before they are done"
            ),
            Why::Requested => "from Izar on, no block takes a signed exit: the validator's \
                               withdrawal address asks for it on the execution layer (EIP-7002)"
                .to_string(),
        }
    }
}

/// Whether the node may be asked about the chain.
pub fn check_node(syncing: &Syncing) -> Result<(), Why> {
    if syncing.is_syncing {
        return Err(Why::Syncing {
            distance: syncing.sync_distance,
        });
    }
    if syncing.is_optimistic {
        return Err(Why::Optimistic);
    }
    if syncing.is_execution_offline {
        return Err(Why::ExecutionOffline);
    }
    Ok(())
}

/// Whether the node is on the network whose genesis validators root was named.
pub fn check_network(theirs: &Root, ours: Option<&Root>) -> Result<(), Why> {
    match ours {
        Some(ours) if ours != theirs => Err(Why::OtherNetwork {
            theirs: *theirs,
            ours: *ours,
        }),
        _ => Ok(()),
    }
}

/// Whether the node's settings are those of a file, in all that an exit depends on.
pub fn check_settings(theirs: &Spec, ours: &Spec) -> Result<(), Why> {
    if theirs.proof_epoch != ours.proof_epoch
        || (ours.proof_epoch != FAR_FUTURE && theirs.proof_version != ours.proof_version)
    {
        return Err(Why::OtherSettings(
            "different EIP-8288 schedule".to_string(),
        ));
    }
    for fork in FORKS {
        if theirs.version_of(fork) != ours.version_of(fork) {
            return Err(Why::OtherSettings(format!(
                "its version of {} is another",
                fork.name()
            )));
        }
        if theirs.start_of(fork) != ours.start_of(fork) {
            return Err(Why::OtherSettings(format!(
                "its epoch of {} is another",
                fork.name()
            )));
        }
    }
    if theirs.shard_committee_period != ours.shard_committee_period {
        return Err(Why::OtherSettings(
            "its SHARD_COMMITTEE_PERIOD is another".to_string(),
        ));
    }
    Ok(())
}

/// Whether an exit for `epoch` can be valid. `current` is the chain's epoch now, `pending` what
/// the validator waits for in partial withdrawals, and `is_for_later` says that the exit is
/// signed to be kept, so its epoch may be still to come. The checks are those of the block that
/// takes it, in the epoch that is the later of the two.
pub fn check(
    s: &Spec,
    standing: &Standing,
    pending: u64,
    epoch: u64,
    current: u64,
    is_for_later: bool,
) -> Result<(), Why> {
    if epoch > current && !is_for_later {
        return Err(Why::Later { epoch, current });
    }
    let at = epoch.max(current);
    if s.fork_at(at) >= Fork::Izar {
        return Err(Why::Requested);
    }
    if standing.slashed {
        return Err(Why::Slashed);
    }
    if standing.exit_epoch != FAR_FUTURE {
        return Err(Why::Leaving {
            exit_epoch: standing.exit_epoch,
        });
    }
    if standing.activation_epoch > at {
        return Err(Why::NotActive {
            activation_epoch: standing.activation_epoch,
        });
    }
    let eligible_epoch = standing
        .activation_epoch
        .saturating_add(s.shard_committee_period);
    if at < eligible_epoch {
        return Err(Why::TooYoung { eligible_epoch });
    }
    if s.fork_at(at) >= Fork::Electra && pending > 0 {
        return Err(Why::Withdrawing { amount: pending });
    }
    Ok(())
}

/// The version that an exit is signed for. `current` is the chain's epoch now: the exit is
/// taken by a block of that epoch or a later one.
pub fn version(s: &Spec, epoch: u64, current: u64) -> [u8; 4] {
    let fork = s.fork_at(epoch.max(current));
    if fork >= Fork::Deneb {
        return s.version_of(Fork::Capella);
    }
    // The state's fork names its version and the one before it, which an epoch before the
    // fork's start gets.
    if epoch < s.start_of(fork) {
        let before = match fork.index().checked_sub(1) {
            Some(index) => FORKS.get(index).copied().unwrap_or(fork),
            None => fork,
        };
        return s.version_of(before);
    }
    s.version_of(fork)
}

/// The signing root of an exit and the exit itself. Only `leaving` makes one, so nothing else
/// that the program signs can turn into an exit.
#[derive(Clone, PartialEq)]
pub struct Leaving {
    signing_root: Root,
    message: Message,
}

impl Leaving {
    pub fn signing_root(&self) -> &Root {
        &self.signing_root
    }

    pub fn message(&self) -> &Message {
        &self.message
    }
}

/// What a validator signs to leave from `epoch` on, when the chain is at `current`.
pub fn leaving(chain: &Chain, exit: &VoluntaryExit, current: u64) -> Leaving {
    let version = version(&chain.spec, exit.epoch, current);
    let domain = domain(
        &chain.spec,
        DOMAIN_VOLUNTARY_EXIT,
        version,
        chain.genesis_validators_root,
    );
    Leaving {
        signing_root: signing_root(&chain.spec, exit, &domain),
        message: Message::Exit {
            exit: exit.clone(),
            version,
        },
    }
}

fn data(text: &[u8]) -> Option<Json> {
    let answer = json::parse(text).ok()?;
    let Json::Object(members) = answer else {
        return None;
    };
    for (name, value) in members {
        if name == "data" {
            return Some(value);
        }
    }
    None
}

fn standing_of(entry: &Json) -> Option<Standing> {
    let validator = entry.get("validator")?;
    Some(Standing {
        pubkey: fixed(validator.get("pubkey"))?,
        index: number(entry.get("index"))?,
        status: entry.get("status")?.text()?.to_string(),
        slashed: truth(validator.get("slashed"))?,
        activation_epoch: number(validator.get("activation_epoch"))?,
        exit_epoch: number(validator.get("exit_epoch"))?,
        withdrawable_epoch: number(validator.get("withdrawable_epoch"))?,
    })
}

/// `/eth/v1/beacon/states/{id}/validators`, as a list or as one.
pub fn read_standings(text: &[u8]) -> Option<Vec<Standing>> {
    let data = data(text)?;
    if let Json::Object(_) = data {
        return Some(vec![standing_of(&data)?]);
    }
    let mut found = Vec::new();
    for entry in list(Some(&data))? {
        found.push(standing_of(entry)?);
    }
    Some(found)
}

/// What a validator waits for in partial withdrawals, from
/// `/eth/v1/beacon/states/{id}/pending_partial_withdrawals`: the sum of the amounts that are
/// `get_pending_balance_to_withdraw` in the specs.
pub fn read_pending(text: &[u8], index: u64) -> Option<u64> {
    let data = data(text)?;
    let mut sum: u64 = 0;
    for entry in list(Some(&data))? {
        if number(entry.get("validator_index"))? == index {
            sum = sum.saturating_add(number(entry.get("amount"))?);
        }
    }
    Some(sum)
}

/// The epoch from which an exit is asked for, from `?epoch=N` in the key manager's request.
pub fn epoch_in_query(target: &str) -> Result<Option<u64>, String> {
    let Some((_, query)) = target.split_once('?') else {
        return Ok(None);
    };
    let mut found = None;
    for pair in query.split('&') {
        let Some((name, value)) = pair.split_once('=') else {
            continue;
        };
        if name != "epoch" {
            continue;
        }
        let mut is_digits = !value.is_empty();
        for byte in value.bytes() {
            is_digits = is_digits && byte.is_ascii_digit();
        }
        match value.parse::<u64>() {
            Ok(epoch) if is_digits => found = Some(epoch),
            _ => return Err("epoch has to be a whole number".to_string()),
        }
    }
    Ok(found)
}

/// The seconds from a time, in milliseconds since 1970, until an epoch begins.
pub fn seconds_until(s: &Spec, genesis_time: u64, epoch: u64, now_ms: u64) -> u64 {
    let epoch_ms = s.slot_duration_ms.saturating_mul(s.slots_per_epoch);
    let start_ms = genesis_time
        .saturating_mul(1000)
        .saturating_add(epoch.saturating_mul(epoch_ms));
    start_ms.saturating_sub(now_ms) / 1000
}
