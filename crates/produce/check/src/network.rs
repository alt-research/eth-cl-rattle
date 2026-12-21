// The two programs that a block's maker works with: an execution client, over the Engine
// API, and another consensus client, over its Beacon API.

use crate::connection::Connection;
use bls::Signature;
use engine::{BuiltPayload, ForkchoiceAnswer, PayloadAttributes, PayloadId};
use json::Json;
use std::time::{SystemTime, UNIX_EPOCH};
use types::network::SyncCommitteeContribution;
use types::*;

/// In milliseconds.
pub fn now() -> u64 {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(time) => time.as_millis() as u64,
        Err(_) => 0,
    }
}

pub struct Engine {
    connection: Connection,
    secret: [u8; 32],
}

impl Engine {
    pub fn new(url: &str, secret: [u8; 32]) -> Result<Engine, String> {
        Ok(Engine {
            connection: Connection::new(url)?,
            secret,
        })
    }

    fn call(&self, body: &str) -> Result<Vec<u8>, String> {
        let token = engine::token(&self.secret, now() / 1000);
        let request = http::post(&self.connection.address, &token, body);
        let (status, answer) = self.connection.ask(&request)?;
        if status == 200 {
            Ok(answer)
        } else {
            Err(format!("the execution client answered {status}"))
        }
    }

    pub fn new_payload(&self, s: &Spec, request: &NewPayloadRequest) -> Result<String, String> {
        let body = engine::new_payload(s, request, 1).ok_or("the fork has no payloads")?;
        let answer = engine::read_payload_status(&self.call(&body)?);
        let status = answer.map_err(|error| format!("{error:?}"))?;
        Ok(format!("{:?}", status.status))
    }

    pub fn forkchoice(
        &self,
        s: &Spec,
        head: &Root,
        finalized: &Root,
        attributes: Option<&PayloadAttributes>,
    ) -> Result<ForkchoiceAnswer, String> {
        let body = match attributes {
            Some(attributes) => {
                engine::forkchoice_updated_with(s, head, finalized, finalized, attributes, 1)
                    .ok_or("the fork has no such attributes")?
            }
            None => engine::forkchoice_updated(s, head, finalized, finalized, 1),
        };
        let answer = engine::read_forkchoice_answer(&self.call(&body)?);
        answer.map_err(|error| format!("{error:?}"))
    }

    /// Also gives the answer as it came.
    pub fn payload(&self, s: &Spec, id: &PayloadId) -> Result<(BuiltPayload, Vec<u8>), String> {
        let body = engine::get_payload(s, id, 1).ok_or("the fork has no payloads")?;
        let answer = self.call(&body)?;
        match engine::read_built_payload(s, &answer) {
            Ok(built) => Ok((built, answer)),
            Err(error) => Err(format!("{error:?}")),
        }
    }
}

fn member<'a>(value: &'a Json, name: &str) -> Result<&'a Json, String> {
    config::member(value, name)
}

fn checkpoint(value: &Json) -> Result<Checkpoint, String> {
    Ok(Checkpoint {
        epoch: config::number(member(value, "epoch")?)?,
        root: config::fixed(member(value, "root")?)?,
    })
}

/// Bits with their length after the last one, as SSZ writes a list of them.
fn bit_list<C>(bytes: &[u8]) -> Result<Bits<C>, String> {
    let last = *bytes.last().ok_or("a list of bits has no end")?;
    if last == 0 {
        return Err("a list of bits has no end".to_string());
    }
    let length = 8 * bytes.len() - 1 - last.leading_zeros() as usize;
    Ok(bits(bytes, length))
}

fn bits<C>(bytes: &[u8], length: usize) -> Bits<C> {
    let mut bits = Bits::zeros(length);
    for i in 0..length {
        if i / 8 < bytes.len() && bytes[i / 8] >> (i % 8) & 1 == 1 {
            bits.set(i, true);
        }
    }
    bits
}

fn bytes(value: &Json) -> Result<Vec<u8>, String> {
    value.bytes().ok_or("it isn't hexadecimal".to_string())
}

fn attestation(s: &Spec, value: &Json) -> Result<Attestation, String> {
    let data = member(value, "data")?;
    let mut attestation = Attestation::zero(s);
    attestation.aggregation_bits = bit_list(&bytes(member(value, "aggregation_bits")?)?)?;
    attestation.committee_bits = bits(
        &bytes(member(value, "committee_bits")?)?,
        attestation.committee_bits.len(),
    );
    attestation.signature = config::fixed(member(value, "signature")?)?;
    attestation.data = AttestationData {
        slot: config::number(member(data, "slot")?)?,
        index: config::number(member(data, "index")?)?,
        beacon_block_root: config::fixed(member(data, "beacon_block_root")?)?,
        source: checkpoint(member(data, "source")?)?,
        target: checkpoint(member(data, "target")?)?,
    };
    Ok(attestation)
}

/// What a client says is at the head of its chain.
pub struct Head {
    pub root: Root,
    pub slot: u64,
}

pub struct Beacon {
    connection: Connection,
}

impl Beacon {
    pub fn new(url: &str) -> Result<Beacon, String> {
        Ok(Beacon {
            connection: Connection::new(url)?,
        })
    }

    pub fn json(&self, path: &str) -> Result<Option<Json>, String> {
        let Some(body) = self.connection.get(path, "application/json")? else {
            return Ok(None);
        };
        match json::parse(&body) {
            Ok(value) => Ok(Some(value)),
            Err(_) => Err(format!("{path} isn't JSON")),
        }
    }

    pub fn head(&self) -> Result<Head, String> {
        let answer = self.json("/eth/v1/beacon/headers/head")?;
        let answer = answer.ok_or("there is no head")?;
        let data = member(&answer, "data")?;
        let message = member(member(data, "header")?, "message")?;
        Ok(Head {
            root: config::fixed(member(data, "root")?)?,
            slot: config::number(member(message, "slot")?)?,
        })
    }

    /// Whether the client has a block, and if so, whether it's in its chain.
    pub fn is_canonical(&self, root: &Root) -> Result<Option<bool>, String> {
        let path = format!("/eth/v1/beacon/headers/{}", json::to_hex(root));
        match self.json(&path)? {
            Some(answer) => {
                let data = member(&answer, "data")?;
                Ok(Some(member(data, "canonical")?.is_true()))
            }
            None => Ok(None),
        }
    }

    pub fn block(&self, root: &Root) -> Result<Vec<u8>, String> {
        let path = format!("/eth/v2/beacon/blocks/{}", json::to_hex(root));
        let answer = self.connection.get(&path, "application/octet-stream")?;
        answer.ok_or("a block isn't there".to_string())
    }

    /// The votes that the client keeps, each from one committee.
    pub fn attestations(&self, s: &Spec) -> Result<Vec<Attestation>, String> {
        let answer = self.json("/eth/v2/beacon/pool/attestations")?;
        let answer = answer.ok_or("there is no pool")?;
        let mut list = Vec::new();
        for value in member(&answer, "data")?.items() {
            list.push(attestation(s, value)?);
        }
        Ok(list)
    }

    /// The best that the client has for a part of the sync committee.
    pub fn contribution(
        &self,
        s: &Spec,
        slot: u64,
        root: &Root,
        index: u64,
    ) -> Result<Option<SyncCommitteeContribution>, String> {
        let path = format!(
            "/eth/v1/validator/sync_committee_contribution?slot={slot}\
             &subcommittee_index={index}&beacon_block_root={}",
            json::to_hex(root)
        );
        let Some(answer) = self.json(&path)? else {
            return Ok(None);
        };
        let data = member(&answer, "data")?;
        let mut contribution = SyncCommitteeContribution::zero(s);
        contribution.slot = slot;
        contribution.beacon_block_root = *root;
        contribution.subcommittee_index = index;
        let set = bytes(member(data, "aggregation_bits")?)?;
        contribution.aggregation_bits = bits(&set, contribution.aggregation_bits.len());
        contribution.signature = config::fixed(member(data, "signature")?)?;
        let signature = Signature::from_bytes(&contribution.signature);
        Ok(signature.map(|_| contribution))
    }

    /// Hands in a signed block with the blobs and their cell proofs, all in SSZ. The
    /// client makes the columns, and only sends them if it finds nothing wrong.
    pub fn publish(
        &self,
        s: &Spec,
        signed: &SignedBeaconBlock,
        bundle: &engine::BlobsBundle,
    ) -> Result<u16, String> {
        let block = encode(s, signed);
        let mut body = Vec::new();
        let proofs_at = 12 + block.len();
        let blobs_at = proofs_at + 48 * bundle.proofs.len();
        for offset in [12, proofs_at, blobs_at] {
            body.extend_from_slice(&(offset as u32).to_le_bytes());
        }
        body.extend_from_slice(&block);
        for proof in &bundle.proofs {
            body.extend_from_slice(proof);
        }
        for blob in &bundle.blobs {
            body.extend_from_slice(blob);
        }
        let mut request = format!(
            "POST /eth/v2/beacon/blocks?broadcast_validation=consensus_and_equivocation \
             HTTP/1.1\r\nHost: {}\r\nEth-Consensus-Version: {}\r\n\
             Content-Type: application/octet-stream\r\nContent-Length: {}\r\n\r\n",
            self.connection.address.host,
            s.fork.name(),
            body.len()
        )
        .into_bytes();
        request.extend_from_slice(&body);
        let (status, answer) = self.connection.ask(&request)?;
        if status == 200 || status == 202 {
            Ok(status)
        } else {
            let text = String::from_utf8_lossy(&answer).to_string();
            Err(format!("the block was refused with {status}: {text}"))
        }
    }

    /// The columns that the client has for a block, in SSZ.
    pub fn columns(&self, root: &Root) -> Result<Option<Vec<u8>>, String> {
        let path = format!(
            "/eth/v1/debug/beacon/data_column_sidecars/{}",
            json::to_hex(root)
        );
        self.connection.get(&path, "application/octet-stream")
    }
}
