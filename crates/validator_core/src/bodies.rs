// What a node is sent: paths, and bodies in JSON.

use crate::answers::{SyncDuty, VoteDuty};
use beacon_api::to_json;
use json::to_hex;
use slashing_protection::Pubkey;
use types::builder::{BuilderConfig, BuilderPreferencesEntry, SignedValidatorRegistration};
use types::network::{
    PayloadAttestationMessage, SignedAggregateAndProof, SignedContributionAndProof,
    SignedProposerPreferences, SingleAttestation, SyncCommitteeMessage,
};
use types::{Address, Reveal, Root, Seq, Spec, key_in};

pub const GENESIS: &str = "/eth/v1/beacon/genesis";
pub const SPEC: &str = "/eth/v1/config/spec";
pub const SYNCING: &str = "/eth/v1/node/syncing";
pub const HEAD_ROOT: &str = "/eth/v1/beacon/blocks/head/root";
pub const VALIDATORS: &str = "/eth/v1/beacon/states/head/validators";
pub const EVENTS: &str = "/eth/v1/events?topics=head";
/// The same with the news of payloads, which only nodes with Gloas know.
pub const LATE_EVENTS: &str = "/eth/v1/events?topics=head,execution_payload_available";
pub const VOTES: &str = "/eth/v2/beacon/pool/attestations";
pub const AGGREGATES: &str = "/eth/v2/validator/aggregate_and_proofs";
pub const SYNC_MESSAGES: &str = "/eth/v1/beacon/pool/sync_committees";
pub const CONTRIBUTIONS: &str = "/eth/v1/validator/contribution_and_proofs";
pub const BLOCKS: &str = "/eth/v2/beacon/blocks";
pub const PAYLOADS: &str = "/eth/v1/beacon/execution_payload_envelopes";
pub const PAYLOAD_VOTES: &str = "/eth/v1/beacon/pool/payload_attestations";
pub const SUBSCRIPTIONS: &str = "/eth/v1/validator/beacon_committee_subscriptions";
pub const SYNC_SUBSCRIPTIONS: &str = "/eth/v1/validator/sync_committee_subscriptions";
pub const PREPARATIONS: &str = "/eth/v1/validator/prepare_beacon_proposer";
pub const REGISTRATIONS: &str = "/eth/v1/validator/register_validator";
pub const BLINDED_BLOCKS: &str = "/eth/v2/beacon/blinded_blocks";
pub const PREFERENCES: &str = "/eth/v1/validator/proposer_preferences";
/// The same, for each builder that a proposer asks itself, from Gloas on.
pub const BUILDER_PREFERENCES: &str = "/eth/v1/validator/builder_preferences";

pub fn vote_duties(epoch: u64) -> String {
    format!("/eth/v1/validator/duties/attester/{epoch}")
}

pub fn block_duties(epoch: u64) -> String {
    format!("/eth/v1/validator/duties/proposer/{epoch}")
}

/// The same, with the root that the proposers depend on as the gossip of Gloas has it.
pub fn late_block_duties(epoch: u64) -> String {
    format!("/eth/v2/validator/duties/proposer/{epoch}")
}

pub fn payload_duties(epoch: u64) -> String {
    format!("/eth/v1/validator/duties/ptc/{epoch}")
}

pub fn sync_duties(epoch: u64) -> String {
    format!("/eth/v1/validator/duties/sync/{epoch}")
}

pub fn liveness(epoch: u64) -> String {
    format!("/eth/v1/validator/liveness/{epoch}")
}

/// From Electra on, all committees of a slot vote for the same.
pub fn vote_data(slot: u64) -> String {
    format!("/eth/v1/validator/attestation_data?slot={slot}&committee_index=0")
}

pub fn payload_vote_data(slot: u64) -> String {
    format!("/eth/v1/validator/payload_attestation_data?slot={slot}")
}

pub fn aggregate(data: &Root, slot: u64, committee: u64) -> String {
    let root = to_hex(data);
    format!(
        "/eth/v2/validator/aggregate_attestation\
         ?attestation_data_root={root}&slot={slot}&committee_index={committee}"
    )
}

pub fn contribution(slot: u64, subcommittee: u64, head: &Root) -> String {
    let root = to_hex(head);
    format!(
        "/eth/v1/validator/sync_committee_contribution\
         ?slot={slot}&subcommittee_index={subcommittee}&beacon_block_root={root}"
    )
}

/// What a proposer reveals, as a request has it: a signature, or from Izar on a secret and its
/// proof, one after the other.
fn revealed(reveal: &Reveal) -> String {
    match reveal {
        Reveal::Signature(signature) => to_hex(signature),
        Reveal::Secret(proof) => {
            let mut bytes = Vec::new();
            for node in proof.iter() {
                bytes.extend_from_slice(node);
            }
            to_hex(&bytes)
        }
    }
}

/// Asks for a block. A boost of zero means the execution client's own payload, and 100 that
/// of a builder if it pays more.
pub fn new_block(slot: u64, randao: &Reveal, graffiti: &Root, boost: u64) -> String {
    let (randao, graffiti) = (revealed(randao), to_hex(graffiti));
    format!(
        "/eth/v3/validator/blocks/{slot}\
         ?randao_reveal={randao}&graffiti={graffiti}&builder_boost_factor={boost}"
    )
}

/// The same from Gloas on, with the payload and its blobs, so that they can be published
/// through any node.
pub fn new_late_block(slot: u64, randao: &Reveal, graffiti: &Root) -> String {
    let (randao, graffiti) = (revealed(randao), to_hex(graffiti));
    format!(
        "/eth/v4/validator/blocks/{slot}\
         ?randao_reveal={randao}&graffiti={graffiti}&include_payload=true"
    )
}

/// Goes with it: no builder is asked, and the bids of others are only for when there is no
/// payload of the node's own.
pub const NO_BUILDERS: &[u8] =
    b"{\"min_bid\":\"0\",\"builder_boost_factor\":\"0\",\"builders\":[]}";

/// Goes with a late block, if builders may bid: a builder's payload is taken if it pays more
/// than the node's own, in percent of `boost`.
pub fn builders(boost: u64) -> Vec<u8> {
    format!("{{\"min_bid\":\"0\",\"builder_boost_factor\":\"{boost}\",\"builders\":[]}}")
        .into_bytes()
}

/// Joins texts into a list.
fn list(items: &[String]) -> Vec<u8> {
    let mut out = String::from("[");
    let mut is_first = true;
    for item in items {
        if !is_first {
            out.push(',');
        }
        is_first = false;
        out.push_str(item);
    }
    out.push(']');
    out.into_bytes()
}

fn wrapped(before: &[u8], inner: &[u8], after: &[u8]) -> Vec<u8> {
    let mut out = before.to_vec();
    out.extend_from_slice(inner);
    out.extend_from_slice(after);
    out
}

/// Asks who some validators are. An empty list would ask for all there are.
pub fn who(pubkeys: &[Pubkey]) -> Vec<u8> {
    let mut items = Vec::new();
    for pubkey in pubkeys {
        let name = match key_in(pubkey) {
            Some(key) => to_hex(&key),
            None => to_hex(pubkey),
        };
        items.push(format!("\"{name}\""));
    }
    wrapped(b"{\"ids\":", &list(&items), b"}")
}

/// Indices of validators, for their duties or whether they live.
pub fn indices(indices: &[u64]) -> Vec<u8> {
    let mut items = Vec::new();
    for index in indices {
        items.push(format!("\"{index}\""));
    }
    list(&items)
}

/// Tells the node which committees matter, and who aggregates.
pub fn subscriptions(duties: &[(VoteDuty, bool)]) -> Vec<u8> {
    let mut items = Vec::new();
    for (duty, is_aggregator) in duties {
        items.push(format!(
            "{{\"validator_index\":\"{}\",\"committee_index\":\"{}\",\
             \"committees_at_slot\":\"{}\",\"slot\":\"{}\",\"is_aggregator\":{is_aggregator}}}",
            duty.validator_index, duty.committee_index, duty.committees_at_slot, duty.slot
        ));
    }
    list(&items)
}

/// The same for sync committees, up to an epoch, which isn't counted.
pub fn sync_subscriptions(duties: &[SyncDuty], until: u64) -> Vec<u8> {
    let mut items = Vec::new();
    for duty in duties {
        let mut places = Vec::new();
        for position in &duty.positions {
            places.push(format!("\"{position}\""));
        }
        let places = String::from_utf8_lossy(&list(&places)).into_owned();
        items.push(format!(
            "{{\"validator_index\":\"{}\",\"sync_committee_indices\":{places},\
             \"until_epoch\":\"{until}\"}}",
            duty.validator_index
        ));
    }
    list(&items)
}

/// Says who gets the fees of the blocks of some validators.
/// Who gets the fees of each validator's blocks.
pub fn preparations(recipients: &[(u64, Address)]) -> Vec<u8> {
    let mut items = Vec::new();
    for (index, recipient) in recipients {
        let recipient = to_hex(recipient);
        items.push(format!(
            "{{\"validator_index\":\"{index}\",\"fee_recipient\":\"{recipient}\"}}"
        ));
    }
    list(&items)
}

/// Stands for a list without a limit of its own.
#[derive(Clone, Copy, PartialEq)]
pub struct Any;

pub fn votes(s: &Spec, votes: Vec<SingleAttestation>) -> Vec<u8> {
    to_json(s, &Seq::<_, Any>::new(votes))
}

pub fn aggregates(s: &Spec, aggregates: Vec<SignedAggregateAndProof>) -> Vec<u8> {
    to_json(s, &Seq::<_, Any>::new(aggregates))
}

pub fn sync_messages(s: &Spec, messages: Vec<SyncCommitteeMessage>) -> Vec<u8> {
    to_json(s, &Seq::<_, Any>::new(messages))
}

pub fn payload_votes(s: &Spec, messages: Vec<PayloadAttestationMessage>) -> Vec<u8> {
    to_json(s, &Seq::<_, Any>::new(messages))
}

pub fn preferences(s: &Spec, preferences: Vec<SignedProposerPreferences>) -> Vec<u8> {
    to_json(s, &Seq::<_, Any>::new(preferences))
}

/// What a proposer wants of builders, in the body of a request for a block from Gloas on.
pub fn builder_config(s: &Spec, config: &BuilderConfig) -> Vec<u8> {
    to_json(s, config)
}

pub fn builder_preferences(s: &Spec, entries: Vec<BuilderPreferencesEntry>) -> Vec<u8> {
    to_json(s, &Seq::<_, Any>::new(entries))
}

pub fn registrations(s: &Spec, registrations: Vec<SignedValidatorRegistration>) -> Vec<u8> {
    to_json(s, &Seq::<_, Any>::new(registrations))
}

pub fn contributions(s: &Spec, contributions: Vec<SignedContributionAndProof>) -> Vec<u8> {
    to_json(s, &Seq::<_, Any>::new(contributions))
}
