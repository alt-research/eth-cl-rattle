// What a remote signer is asked, and what it answers: the Remote Signing API
// (github.com/ethereum/remote-signing-api, version 1.4.0), which Web3Signer speaks.
//
// The signer is sent the message itself, the fork that it is signed in, and the signing root
// that this program has made. Whatever it answers is checked against that root by the
// program before it is used.

use crate::signing::{Chain, Message};
use beacon_api::to_json;
use json::to_hex;
use slashing_protection::Pubkey;
use types::{FORKS, Root, Signature, Spec};

/// Where a signer lists its keys.
pub const PUBLIC_KEYS: &str = "/api/v1/eth2/publicKeys";

/// Where a signer is asked to sign for a key.
pub fn sign_path(pubkey: &Pubkey) -> String {
    format!("/api/v1/eth2/sign/{}", to_hex(pubkey))
}

/// The fork in an epoch, and the one before it, as a state names them.
fn fork_info(chain: &Chain, epoch: u64) -> String {
    let s = &chain.spec;
    let fork = s.fork_at(epoch);
    let before = match fork.index().checked_sub(1) {
        Some(index) => FORKS.get(index).copied().unwrap_or(fork),
        None => fork,
    };
    format!(
        r#"{{"fork":{{"previous_version":"{}","current_version":"{}","epoch":"{}"}},"genesis_validators_root":"{}"}}"#,
        to_hex(&s.version_of(before)),
        to_hex(&s.version_of(fork)),
        s.start_of(fork),
        to_hex(&chain.genesis_validators_root)
    )
}

/// JSON that is known to be text.
fn text(bytes: Vec<u8>) -> String {
    String::from_utf8(bytes).unwrap_or_default()
}

/// A message that comes with the name of its fork.
fn versioned(s: &Spec, member: &str, json: Vec<u8>) -> String {
    let version = s.fork.name().to_ascii_uppercase();
    format!(r#"{{"version":"{version}","{member}":{}}}"#, text(json))
}

/// The body of a request to sign a message, whose signing root is given.
pub fn request(chain: &Chain, message: &Message, signing_root: &Root) -> Vec<u8> {
    let epoch = chain.epoch_of_message(message);
    let s = chain.spec.at(chain.spec.fork_at(epoch));
    let (kind, member, body) = match message {
        Message::Block(header) => (
            "BLOCK_V2",
            "beacon_block",
            versioned(&s, "block_header", to_json(&s, header)),
        ),
        Message::Vote(data) => ("ATTESTATION", "attestation", text(to_json(&s, data))),
        Message::Randao { epoch } => (
            "RANDAO_REVEAL",
            "randao_reveal",
            format!(r#"{{"epoch":"{epoch}"}}"#),
        ),
        Message::Selection { slot } => (
            "AGGREGATION_SLOT",
            "aggregation_slot",
            format!(r#"{{"slot":"{slot}"}}"#),
        ),
        Message::Aggregate(aggregate) => (
            "AGGREGATE_AND_PROOF_V2",
            "aggregate_and_proof",
            versioned(&s, "data", to_json(&s, aggregate)),
        ),
        Message::SyncMessage { slot, root } => (
            "SYNC_COMMITTEE_MESSAGE",
            "sync_committee_message",
            format!(
                r#"{{"beacon_block_root":"{}","slot":"{slot}"}}"#,
                to_hex(root)
            ),
        ),
        Message::SyncSelection(data) => (
            "SYNC_COMMITTEE_SELECTION_PROOF",
            "sync_aggregator_selection_data",
            format!(
                r#"{{"slot":"{}","subcommittee_index":"{}"}}"#,
                data.slot, data.subcommittee_index
            ),
        ),
        Message::Contribution(contribution) => (
            "SYNC_COMMITTEE_CONTRIBUTION_AND_PROOF",
            "contribution_and_proof",
            text(to_json(&s, contribution)),
        ),
        Message::Payload(envelope) => (
            "EXECUTION_PAYLOAD_ENVELOPE",
            "execution_payload_envelope",
            versioned(&s, "data", to_json(&s, envelope)),
        ),
        Message::PayloadVote(data) => (
            "PAYLOAD_ATTESTATION_MESSAGE",
            "payload_attestation_message",
            versioned(&s, "data", to_json(&s, data)),
        ),
        Message::Preferences(preferences) => (
            "PROPOSER_PREFERENCES",
            "proposer_preferences",
            versioned(&s, "data", to_json(&s, preferences)),
        ),
        Message::RequestAuth(auth) => (
            "BUILDER_REQUEST_AUTH",
            "builder_request_auth",
            versioned(&s, "data", to_json(&s, auth)),
        ),
        Message::Registration(registration) => (
            "VALIDATOR_REGISTRATION",
            "validator_registration",
            text(to_json(&s, registration)),
        ),
        Message::Exit { exit, .. } => ("VOLUNTARY_EXIT", "voluntary_exit", text(to_json(&s, exit))),
    };
    let fork = match message {
        // They are signed for no fork, and the API leaves this out.
        Message::Registration(_) | Message::RequestAuth(_) => String::new(),
        // The signer takes the previous version for an epoch before the fork's, so both are
        // the one that the exit is signed for, as EIP-7044 wants from Deneb on.
        Message::Exit { version, .. } => format!(
            r#""fork_info":{{"fork":{{"previous_version":"{}","current_version":"{}","epoch":"0"}},"genesis_validators_root":"{}"}},"#,
            to_hex(version),
            to_hex(version),
            to_hex(&chain.genesis_validators_root)
        ),
        _ => format!(r#""fork_info":{},"#, fork_info(chain, epoch)),
    };
    format!(
        r#"{{"type":"{kind}",{fork}"signingRoot":"{}","{member}":{body}}}"#,
        to_hex(signing_root)
    )
    .into_bytes()
}

/// Reads a signature in hexadecimal.
fn signature_in(text: &str) -> Option<Signature> {
    let bytes = json::hex(text.trim())?;
    <Signature>::try_from(bytes.as_slice()).ok()
}

/// The signature in an answer: `{"signature": "0x…"}`, or only the text, as Web3Signer
/// answers if JSON isn't asked for.
pub fn read_signature(body: &[u8]) -> Option<Signature> {
    let text = std::str::from_utf8(body).ok()?.trim();
    if !text.starts_with('{') && !text.starts_with('"') {
        return signature_in(text);
    }
    let value = json::parse(body).ok()?;
    match value.text() {
        Some(text) => signature_in(text),
        None => signature_in(value.get("signature")?.text()?),
    }
}

/// The keys that a signer has, as it lists them.
pub fn read_public_keys(body: &[u8]) -> Option<Vec<Pubkey>> {
    let json::Json::List(items) = json::parse(body).ok()? else {
        return None;
    };
    let mut keys = Vec::with_capacity(items.len());
    for item in &items {
        let bytes = json::hex(item.text()?)?;
        keys.push(<Pubkey>::try_from(bytes.as_slice()).ok()?);
    }
    Some(keys)
}
