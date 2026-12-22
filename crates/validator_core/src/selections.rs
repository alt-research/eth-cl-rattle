// Distributed validators: each operator has a share of a validator's key, and middleware such
// as Obol's Charon, between the validator clients and the node, combines what a threshold of
// the shares sign. Whether a validator aggregates is decided by its selection proof, and a
// share's proof is not the validator's. So the partial proofs go to the middleware, which
// answers with the combined ones, and those decide.

use crate::answers::VoteDuty;
use crate::read::{fixed, list, number};
use crate::signing::is_aggregator;
use json::{Json, to_hex};
use types::Signature;

/// Where the partial proofs of votes go, and those of sync committees.
pub const VOTE_SELECTIONS: &str = "/eth/v1/validator/beacon_committee_selections";
pub const SYNC_SELECTIONS: &str = "/eth/v1/validator/sync_committee_selections";

/// A selection proof: whose, for which slot, and for which part of the sync committee. Votes
/// have no part.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Selection {
    pub validator_index: u64,
    pub slot: u64,
    pub subcommittee: Option<u64>,
    pub proof: Signature,
}

impl Selection {
    /// Whether two are for the same duty, whatever their proofs.
    pub fn is_for(&self, other: &Selection) -> bool {
        self.validator_index == other.validator_index
            && self.slot == other.slot
            && self.subcommittee == other.subcommittee
    }
}

/// The body of a request to either of the two routes. Votes and sync committees have to be
/// asked for apart.
pub fn body(selections: &[Selection]) -> Vec<u8> {
    let mut out = String::from("[");
    for (place, selection) in selections.iter().enumerate() {
        if place > 0 {
            out.push(',');
        }
        out.push_str(&format!(
            "{{\"validator_index\":\"{}\",\"slot\":\"{}\",",
            selection.validator_index, selection.slot
        ));
        if let Some(subcommittee) = selection.subcommittee {
            out.push_str(&format!("\"subcommittee_index\":\"{subcommittee}\","));
        }
        out.push_str(&format!(
            "\"selection_proof\":\"{}\"}}",
            to_hex(&selection.proof)
        ));
    }
    out.push(']');
    out.into_bytes()
}

/// Reads one entry of an answer.
fn entry(value: &Json, is_sync: bool) -> Option<Selection> {
    let subcommittee = if is_sync {
        Some(number(value.get("subcommittee_index"))?)
    } else {
        None
    };
    Some(Selection {
        validator_index: number(value.get("validator_index"))?,
        slot: number(value.get("slot"))?,
        subcommittee,
        proof: fixed(value.get("selection_proof"))?,
    })
}

/// The middleware's answer: the combined proofs.
pub fn read(text: &[u8], is_sync: bool) -> Option<Vec<Selection>> {
    let answer = json::parse(text).ok()?;
    let mut found = Vec::new();
    for value in list(answer.get("data"))? {
        found.push(entry(value, is_sync)?);
    }
    Some(found)
}

/// The combined proof that an answer has for each of the proofs that were asked about, if it
/// has one. What wasn't asked about is left out, and an answer that names a duty twice counts
/// with its first proof. A partial proof that comes back as it went wasn't combined, so it
/// counts as none.
pub fn combined(asked: &[Selection], answer: &[Selection]) -> Vec<Option<Signature>> {
    let mut found = Vec::with_capacity(asked.len());
    for wanted in asked {
        let mut proof = None;
        for given in answer {
            if given.is_for(wanted) {
                if given.proof != wanted.proof {
                    proof = Some(given.proof);
                }
                break;
            }
        }
        found.push(proof);
    }
    found
}

/// A partial proof of a vote, and the combined one once the middleware has given it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct Entry {
    partial: Selection,
    combined: Option<Signature>,
}

/// The selection proofs of our votes, partial and combined. A validator votes once in an
/// epoch, so its index and the slot name a duty.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct Selections {
    entries: Vec<Entry>,
}

impl Selections {
    pub fn new() -> Selections {
        Selections::default()
    }

    /// Notes the partial proof of a vote. The same proof again changes nothing, and a new one
    /// for the same duty, which only another key can give, takes the place of the old.
    pub fn note(&mut self, validator_index: u64, slot: u64, proof: Signature) {
        let partial = Selection {
            validator_index,
            slot,
            subcommittee: None,
            proof,
        };
        for entry in self.entries.iter_mut() {
            if entry.partial.is_for(&partial) {
                if entry.partial.proof != proof {
                    *entry = Entry {
                        partial,
                        combined: None,
                    };
                }
                return;
            }
        }
        self.entries.push(Entry {
            partial,
            combined: None,
        });
    }

    /// The combined proof of a vote, once it is known.
    pub fn combined(&self, validator_index: u64, slot: u64) -> Option<Signature> {
        for entry in &self.entries {
            if entry.partial.validator_index == validator_index && entry.partial.slot == slot {
                return entry.combined;
            }
        }
        None
    }

    /// The partial proofs of the slots from `first` to before `end` that have no combined
    /// proof yet.
    pub fn missing(&self, first: u64, end: u64) -> Vec<Selection> {
        let mut found = Vec::new();
        for entry in &self.entries {
            let slot = entry.partial.slot;
            if entry.combined.is_none() && slot >= first && slot < end {
                found.push(entry.partial);
            }
        }
        found
    }

    /// Takes the combined proofs that came for what was asked. Gives those that are new, with
    /// whose they are and for which slot. A proof for a partial one that has changed since it
    /// was asked about is of no use, and is dropped.
    pub fn take(
        &mut self,
        asked: &[Selection],
        answers: &[Option<Signature>],
    ) -> Vec<(u64, u64, Signature)> {
        let mut new = Vec::new();
        for (wanted, answer) in asked.iter().zip(answers) {
            let Some(proof) = answer else {
                continue;
            };
            for entry in self.entries.iter_mut() {
                if entry.partial == *wanted && entry.combined.is_none() {
                    entry.combined = Some(*proof);
                    new.push((wanted.validator_index, wanted.slot, *proof));
                }
            }
        }
        new
    }

    /// Forgets the slots before one.
    pub fn forget_before(&mut self, slot: u64) {
        self.entries.retain(|entry| entry.partial.slot >= slot);
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// The proof with which a validator aggregates its vote, if it does: the one that its key gave,
/// or with middleware the combined one, once that is known. The partial one is noted then.
pub fn aggregates(
    selections: &mut Selections,
    is_distributed: bool,
    duty: &VoteDuty,
    proof: &Signature,
) -> Option<Signature> {
    let proof = if is_distributed {
        selections.note(duty.validator_index, duty.slot, *proof);
        selections.combined(duty.validator_index, duty.slot)?
    } else {
        *proof
    };
    if is_aggregator(duty.committee_length, &proof) {
        Some(proof)
    } else {
        None
    }
}
