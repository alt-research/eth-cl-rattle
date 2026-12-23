// Votes whose signatures are checked together with others'. That takes much less time than one
// after another, above all if the validators signed the same, as most of them do in a slot.

use crate::gate::{Gate, Verdict, or_known, or_reject};
use crate::seen::{Signed, Votes, has_all, note};
use bls::{SignatureSet, verify_batch};
use types::{IndexedAttestation, Root};

/// How many messages are checked again together if one of all is wrong.
const GROUP: usize = 8;

/// What is noted of a message once its signatures are known to be right.
pub(crate) enum Note {
    Vote((u64, u64)),
    PayloadVote((u64, u64)),
    SyncMessage((u64, u64, u64)),
    Aggregate((u64, u64), (u64, Root, u64), Votes),
    Contribution((u64, u64, u64), (u64, Root, u64), Votes),
}

/// A message with which nothing is wrong, except maybe its signatures.
pub struct Unsettled {
    pub(crate) sets: Vec<SignatureSet>,
    pub(crate) note: Note,
    /// The vote as a slasher takes it, if one watches.
    pub(crate) vote: Option<IndexedAttestation>,
}

fn are_signed(messages: &[Unsettled]) -> bool {
    let mut sets = Vec::new();
    for message in messages {
        for set in &message.sets {
            sets.push(*set);
        }
    }
    verify_batch(&sets)
}

/// For each message, whether all of its signatures are right.
pub fn which_are_signed(messages: &[Unsettled]) -> Vec<bool> {
    let mut out = Vec::with_capacity(messages.len());
    let is_all_right = are_signed(messages);
    for group in messages.chunks(GROUP) {
        let is_right = is_all_right || are_signed(group);
        for message in group.chunks(1) {
            out.push(is_right || are_signed(message));
        }
    }
    out
}

impl<'a> Gate<'a> {
    /// The last part of the checks of a vote. Another one like it can have come since the
    /// first part.
    pub fn settle(&mut self, message: Unsettled, is_signed: bool) -> Verdict {
        or_reject(is_signed, "a signature is wrong")?;
        // Also if another vote of its validator came before: the slasher compares them.
        if let Some(vote) = message.vote {
            self.seen.note_signed(Signed::Vote(vote));
        }
        self.expect_new(&message.note)?;
        let seen = &mut *self.seen;
        match message.note {
            Note::Vote(key) => seen.attesters.insert(key, ()),
            Note::PayloadVote(key) => seen.payload_attesters.insert(key, ()),
            Note::SyncMessage(key) => seen.sync_messages.insert(key, ()),
            Note::Aggregate(aggregator, key, votes) => {
                seen.aggregators.insert(aggregator, ());
                note(&mut seen.aggregates, key, votes);
            }
            Note::Contribution(contributor, key, votes) => {
                seen.contributors.insert(contributor, ());
                note(&mut seen.contributions, key, votes);
            }
        }
        Ok(())
    }

    /// Both parts for one message.
    pub(crate) fn settle_alone(&mut self, message: Unsettled) -> Verdict {
        let is_signed = verify_batch(&message.sets);
        self.settle(message, is_signed)
    }

    /// Checks that no message has said the same.
    pub(crate) fn expect_new(&self, note: &Note) -> Verdict {
        match note {
            Note::Vote(key) => or_known(
                !self.seen.attesters.contains(key),
                "a validator has attested already",
            ),
            Note::PayloadVote(key) => or_known(
                !self.seen.payload_attesters.contains(key),
                "a validator has attested to the payload already",
            ),
            Note::SyncMessage(key) => or_known(
                !self.seen.sync_messages.contains(key),
                "a validator has signed the block already",
            ),
            Note::Aggregate(aggregator, key, votes) => {
                or_known(
                    !has_all(self.seen.aggregates.get(key), votes),
                    "an aggregate's votes are known already",
                )?;
                or_known(
                    !self.seen.aggregators.contains(aggregator),
                    "an aggregator has sent another aggregate",
                )
            }
            Note::Contribution(contributor, key, votes) => {
                or_known(
                    !has_all(self.seen.contributions.get(key), votes),
                    "a contribution's signers are known already",
                )?;
                or_known(
                    !self.seen.contributors.contains(contributor),
                    "an aggregator has sent another contribution",
                )
            }
        }
    }
}
