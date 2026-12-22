// What all checks share: the verdicts, and what the node knows when a message comes.

use crate::Seen;
use bls::SignatureSet;
use fork_choice::{Entry, Store};
use transition::{Invalid, Outcome, Step, signing};
use types::{Root, Signature, Ssz};

/// Why a message isn't passed on.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Refusal {
    /// It can be right, but it's too early or too late.
    Ignore(&'static str),
    /// The same or as much has come before. It's ignored, too, but nothing is wrong with it.
    Known(&'static str),
    /// No honest node sends it.
    Reject(&'static str),
}

pub type Verdict<T = ()> = Result<T, Refusal>;

pub(crate) fn or_ignore(holds: bool, reason: &'static str) -> Verdict {
    if holds {
        Ok(())
    } else {
        Err(Refusal::Ignore(reason))
    }
}

pub(crate) fn or_known(is_new: bool, reason: &'static str) -> Verdict {
    if is_new {
        Ok(())
    } else {
        Err(Refusal::Known(reason))
    }
}

pub(crate) fn or_reject(holds: bool, reason: &'static str) -> Verdict {
    if holds {
        Ok(())
    } else {
        Err(Refusal::Reject(reason))
    }
}

/// For what only a wrong message can make fail.
pub(crate) fn must<T>(outcome: Outcome<T>) -> Verdict<T> {
    match outcome {
        Ok(value) => Ok(value),
        Err(Invalid(reason)) => Err(Refusal::Reject(reason)),
    }
}

/// For what fails if the node itself doesn't know enough.
pub(crate) fn should<T>(outcome: Outcome<T>) -> Verdict<T> {
    match outcome {
        Ok(value) => Ok(value),
        Err(Invalid(reason)) => Err(Refusal::Ignore(reason)),
    }
}

/// Checks messages that come at one moment.
pub struct Gate<'a> {
    pub store: &'a mut Store,
    pub seen: &'a mut Seen,
    /// The time, in milliseconds since 1970.
    pub time_ms: u64,
    /// Where the head is, once someone asked.
    head: Option<fork_choice::Node>,
}

impl<'a> Gate<'a> {
    pub fn new(store: &'a mut Store, seen: &'a mut Seen, time_ms: u64) -> Gate<'a> {
        Gate {
            store,
            seen,
            time_ms,
            head: None,
        }
    }

    pub(crate) fn head(&mut self) -> Verdict<fork_choice::Node> {
        if let Some(head) = self.head {
            return Ok(head);
        }
        let head = should(self.store.head())?;
        self.head = Some(head);
        Ok(head)
    }

    /// Looks at the state after the head.
    pub fn at_head<T>(&mut self, look: impl FnOnce(&mut Step) -> Verdict<T>) -> Verdict<T> {
        let head = self.head()?;
        should(self.store.at_block(head.place, look))?
    }

    /// What is signed for an object in some epoch. The fork is the one that is
    /// planned for then, even if the head is from before it.
    pub(crate) fn message<T: Ssz>(&self, object: &T, purpose: [u8; 4], epoch: u64) -> Root {
        let fork = self.store.s.fork_at(epoch);
        let s = self.store.s.at(fork);
        let genesis_root = self.store.genesis_validators_root;
        let domain = signing::domain(&s, purpose, s.version_of(fork), genesis_root);
        signing::signing_root(&s, object, &domain)
    }

    /// Checks that a validator signed all of these messages.
    pub(crate) fn check_signer(&mut self, index: u64, signed: &[(Root, Signature)]) -> Verdict {
        self.at_head(|step| {
            let pubkey = [must(step.validator(index))?.pubkey];
            for (message, signature) in signed.iter() {
                must(step.expect_signature(&pubkey, message, signature))?;
            }
            must(step.settle())
        })
    }

    /// What has to hold for a validator's signature, to be checked later.
    pub(crate) fn signature_of(
        &mut self,
        index: u64,
        message: &Root,
        signature: &Signature,
    ) -> Verdict<Vec<SignatureSet>> {
        self.at_head(|step| {
            let pubkey = [must(step.validator(index))?.pubkey];
            must(step.expect_signature(&pubkey, message, signature))?;
            Ok(step.take_signatures())
        })
    }

    /// The place of a block that has been seen.
    pub(crate) fn known(&self, root: &Root) -> Verdict<usize> {
        match self.store.find(root) {
            Some(place) => Ok(place),
            None if self.seen.failed.contains(root) => {
                Err(Refusal::Reject("a message builds on an invalid block"))
            }
            None => Err(Refusal::Ignore("a message's block isn't known")),
        }
    }

    /// What the node knows about a block.
    pub(crate) fn entry(&self, place: usize) -> Verdict<&Entry> {
        should(self.store.entry(place))
    }

    /// Whether a block builds on what is final, or is the final one.
    pub(crate) fn is_after_finalized(&self, place: usize) -> bool {
        self.store.has_checkpoint(place, &self.store.finalized)
    }

    /// The first slot of the last final epoch.
    pub(crate) fn finalized_slot(&self) -> u64 {
        self.start_of(self.store.finalized.epoch)
    }
}
