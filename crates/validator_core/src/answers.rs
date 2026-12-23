// What a node answers. `None` stands for an answer that can't be understood.

use crate::read::{count, fixed, list, number, truth};
use json::Json;
use slashing_protection::Pubkey;
use types::network::SyncCommitteeContribution;
use types::{
    Attestation, AttestationData, Bits, Capacity, Checkpoint, FAR_FUTURE, PayloadAttestationData,
    Root, Spec, Ssz,
};

/// The start of a network.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Genesis {
    /// In seconds since 1970.
    pub time: u64,
    pub validators_root: Root,
}

/// How a node is.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Syncing {
    pub head_slot: u64,
    pub sync_distance: u64,
    pub is_syncing: bool,
    pub is_optimistic: bool,
    pub is_execution_offline: bool,
}

/// One of our validators, as the chain knows it.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Known {
    pub pubkey: Pubkey,
    pub index: u64,
    /// Such as `active_ongoing`.
    pub status: String,
}

/// One vote that someone has to give.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct VoteDuty {
    pub pubkey: Pubkey,
    pub validator_index: u64,
    pub slot: u64,
    pub committee_index: u64,
    pub committee_length: u64,
    pub committees_at_slot: u64,
}

/// One block that someone has to make.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct BlockDuty {
    pub pubkey: Pubkey,
    pub validator_index: u64,
    pub slot: u64,
}

/// A place in the committee that says whether a block's payload came in time.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct PayloadDuty {
    pub pubkey: Pubkey,
    pub validator_index: u64,
    pub slot: u64,
}

/// A place, or some, in a sync committee.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct SyncDuty {
    pub pubkey: Pubkey,
    pub validator_index: u64,
    pub positions: Vec<u64>,
}

/// The head that a node has.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Head {
    pub root: Root,
    /// Its payload hasn't been checked, so nobody may sign it.
    pub is_optimistic: bool,
}

fn data(text: &[u8]) -> Option<Json> {
    let answer = json::parse(text).ok()?;
    match answer {
        Json::Object(members) => {
            for (name, value) in members {
                if name == "data" {
                    return Some(value);
                }
            }
            None
        }
        _ => None,
    }
}

/// `/eth/v1/beacon/genesis`
pub fn read_genesis(text: &[u8]) -> Option<Genesis> {
    let data = data(text)?;
    Some(Genesis {
        time: number(data.get("genesis_time"))?,
        validators_root: fixed(data.get("genesis_validators_root"))?,
    })
}

/// `/eth/v1/config/spec`. A fork that the node doesn't name never comes.
pub fn read_spec(text: &[u8]) -> Result<Spec, String> {
    let data = data(text).ok_or("the node's settings can't be read")?;
    let mut spec = match data.get("PRESET_BASE") {
        Some(name) if name.text() == Some("minimal") => Spec::minimal(types::Fork::Phase0),
        _ => Spec::mainnet(types::Fork::Phase0),
    };
    for epoch in spec.epochs.iter_mut().skip(1) {
        *epoch = FAR_FUTURE;
    }
    config::configure(&mut spec, &data)?;
    if spec.slot_duration_ms == 0 || spec.slots_per_epoch == 0 {
        return Err("the node's settings have empty slots or epochs".to_string());
    }
    if spec.epochs_per_sync_committee_period == 0 {
        return Err("the node's settings have empty periods".to_string());
    }
    Ok(spec)
}

/// `/eth/v1/node/syncing`
pub fn read_syncing(text: &[u8]) -> Option<Syncing> {
    let data = data(text)?;
    Some(Syncing {
        head_slot: number(data.get("head_slot"))?,
        sync_distance: number(data.get("sync_distance"))?,
        is_syncing: truth(data.get("is_syncing"))?,
        is_optimistic: truth(data.get("is_optimistic")).unwrap_or(false),
        is_execution_offline: truth(data.get("el_offline")).unwrap_or(false),
    })
}

/// `/eth/v1/beacon/states/head/validators`
pub fn read_validators(text: &[u8]) -> Option<Vec<Known>> {
    let data = data(text)?;
    let mut found = Vec::new();
    for entry in list(Some(&data))? {
        found.push(Known {
            pubkey: fixed(entry.get("validator")?.get("pubkey"))?,
            index: number(entry.get("index"))?,
            status: entry.get("status")?.text()?.to_string(),
        });
    }
    Some(found)
}

/// The block that fixed some duties. They change if it isn't in the chain any more.
fn dependent_root(answer: &Json) -> Option<Root> {
    fixed(answer.get("dependent_root"))
}

/// `/eth/v1/validator/duties/attester/{epoch}`
pub fn read_vote_duties(text: &[u8]) -> Option<(Root, Vec<VoteDuty>)> {
    let answer = json::parse(text).ok()?;
    let mut duties = Vec::new();
    for entry in list(answer.get("data"))? {
        duties.push(VoteDuty {
            pubkey: fixed(entry.get("pubkey"))?,
            validator_index: number(entry.get("validator_index"))?,
            slot: number(entry.get("slot"))?,
            committee_index: number(entry.get("committee_index"))?,
            committee_length: number(entry.get("committee_length"))?,
            committees_at_slot: number(entry.get("committees_at_slot"))?,
        });
    }
    Some((dependent_root(&answer)?, duties))
}

/// `/eth/v1/validator/duties/proposer/{epoch}`
pub fn read_block_duties(text: &[u8]) -> Option<(Root, Vec<BlockDuty>)> {
    let answer = json::parse(text).ok()?;
    let mut duties = Vec::new();
    for entry in list(answer.get("data"))? {
        duties.push(BlockDuty {
            pubkey: fixed(entry.get("pubkey"))?,
            validator_index: number(entry.get("validator_index"))?,
            slot: number(entry.get("slot"))?,
        });
    }
    Some((dependent_root(&answer)?, duties))
}

/// `/eth/v1/validator/duties/ptc/{epoch}`
pub fn read_payload_duties(text: &[u8]) -> Option<(Root, Vec<PayloadDuty>)> {
    let answer = json::parse(text).ok()?;
    let mut duties = Vec::new();
    for entry in list(answer.get("data"))? {
        duties.push(PayloadDuty {
            pubkey: fixed(entry.get("pubkey"))?,
            validator_index: number(entry.get("validator_index"))?,
            slot: number(entry.get("slot"))?,
        });
    }
    Some((dependent_root(&answer)?, duties))
}

/// `/eth/v1/validator/payload_attestation_data`
pub fn read_payload_vote(text: &[u8]) -> Option<PayloadAttestationData> {
    let data = data(text)?;
    Some(PayloadAttestationData {
        beacon_block_root: fixed(data.get("beacon_block_root"))?,
        slot: number(data.get("slot"))?,
        payload_present: truth(data.get("payload_present"))?,
        blob_data_available: truth(data.get("blob_data_available"))?,
    })
}

/// `/eth/v1/validator/duties/sync/{epoch}`
pub fn read_sync_duties(text: &[u8]) -> Option<Vec<SyncDuty>> {
    let data = data(text)?;
    let mut duties = Vec::new();
    for entry in list(Some(&data))? {
        let mut positions = Vec::new();
        for place in list(entry.get("validator_sync_committee_indices"))? {
            positions.push(count(place)?);
        }
        duties.push(SyncDuty {
            pubkey: fixed(entry.get("pubkey"))?,
            validator_index: number(entry.get("validator_index"))?,
            positions,
        });
    }
    Some(duties)
}

/// `/eth/v1/validator/liveness/{epoch}`: who was seen, by its index.
pub fn read_liveness(text: &[u8]) -> Option<Vec<(u64, bool)>> {
    let data = data(text)?;
    let mut seen = Vec::new();
    for entry in list(Some(&data))? {
        seen.push((number(entry.get("index"))?, truth(entry.get("is_live"))?));
    }
    Some(seen)
}

/// `/eth/v1/beacon/blocks/head/root`
pub fn read_head(text: &[u8]) -> Option<Head> {
    let answer = json::parse(text).ok()?;
    Some(Head {
        root: fixed(answer.get("data")?.get("root"))?,
        is_optimistic: truth(answer.get("execution_optimistic"))?,
    })
}

fn checkpoint(value: Option<&Json>) -> Option<Checkpoint> {
    let value = value?;
    Some(Checkpoint {
        epoch: number(value.get("epoch"))?,
        root: fixed(value.get("root"))?,
    })
}

fn vote(value: &Json) -> Option<AttestationData> {
    Some(AttestationData {
        slot: number(value.get("slot"))?,
        index: number(value.get("index"))?,
        beacon_block_root: fixed(value.get("beacon_block_root"))?,
        source: checkpoint(value.get("source"))?,
        target: checkpoint(value.get("target"))?,
    })
}

/// `/eth/v1/validator/attestation_data`
pub fn read_vote(text: &[u8]) -> Option<AttestationData> {
    vote(&data(text)?)
}

fn bits<C: Capacity>(s: &Spec, value: Option<&Json>) -> Option<Bits<C>> {
    Bits::read(s, &value?.bytes()?).ok()
}

/// `/eth/v2/validator/aggregate_attestation`
pub fn read_aggregate(s: &Spec, text: &[u8]) -> Option<Attestation> {
    let data = data(text)?;
    Some(Attestation {
        aggregation_bits: bits(s, data.get("aggregation_bits"))?,
        data: vote(data.get("data")?)?,
        signature: fixed(data.get("signature"))?,
        pq_signatures: types::Seq::new(Vec::new()),
        committee_bits: bits(s, data.get("committee_bits"))?,
    })
}

/// `/eth/v1/validator/sync_committee_contribution`
pub fn read_contribution(s: &Spec, text: &[u8]) -> Option<SyncCommitteeContribution> {
    let data = data(text)?;
    Some(SyncCommitteeContribution {
        slot: number(data.get("slot"))?,
        beacon_block_root: fixed(data.get("beacon_block_root"))?,
        subcommittee_index: number(data.get("subcommittee_index"))?,
        aggregation_bits: bits(s, data.get("aggregation_bits"))?,
        signature: fixed(data.get("signature"))?,
    })
}

/// What an error says, as one line of text without control characters. It can be anything.
pub fn read_error(body: &[u8]) -> String {
    let parsed = json::parse(body);
    let said = match &parsed {
        Ok(answer) => answer.get("message").and_then(|message| message.text()),
        Err(_) => None,
    };
    let bytes = match said {
        Some(said) => said.as_bytes(),
        None => body,
    };
    let mut text = String::new();
    for byte in bytes.iter().take(300) {
        if byte.is_ascii_graphic() || *byte == b' ' {
            text.push(char::from(*byte));
        }
    }
    text
}
