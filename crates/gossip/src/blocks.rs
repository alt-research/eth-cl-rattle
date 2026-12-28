// Blocks, and the headers of blocks that sidecars have with them.

use crate::gate::{
    Claim, Gate, Refusal, Verdict, expect_claim, must, or_ignore, or_reject, should,
};
use crate::seen::{Advanced, Signed};
use fork_choice::PayloadStatus;
use transition::constants::DOMAIN_BEACON_PROPOSER;
use transition::{Step, has_each_signature, has_few_signatures};
use types::{
    BeaconBlock, BeaconBlockHeader, Fork, Root, SignedBeaconBlock, SignedBeaconBlockHeader, Ssz,
};

/// How many more blocks of a slot and a proposer are looked at.
const MOST_MORE_BLOCKS: u64 = 4;

impl<'a> Gate<'a> {
    /// Looks at the state after a block, moved on to a later slot. Keeps the
    /// last such state, since more messages about the slot will come. An epoch takes long to
    /// start, so the head's next one is made as the fork choice keeps it, for the epoch's first
    /// block, or was made already.
    pub fn at_later_slot<T>(
        &mut self,
        place: usize,
        slot: u64,
        look: impl FnOnce(&mut Step) -> Verdict<T>,
    ) -> Verdict<T> {
        let root = should(self.store.entry(place))?.root;
        let kept = match self.seen.advanced.take() {
            Some(kept) if kept.root == root && kept.state.slot <= slot => Some(kept),
            _ => None,
        };
        let advanced = match kept {
            Some(kept) if kept.state.slot == slot => kept,
            kept => {
                let next = self.store.current_epoch().saturating_add(1);
                if self.store.epoch_of(slot) == next && self.head()?.place == place {
                    should(self.store.prepare_epoch())?;
                }
                let (fork, state, totals) = should(self.store.state_before(place, slot))?;
                match kept {
                    Some(kept) if kept.state.slot >= state.slot => kept,
                    _ => Advanced {
                        root,
                        fork,
                        state,
                        totals,
                    },
                }
            }
        };
        let mut state = advanced.state;
        let s = self.store.s.at(advanced.fork);
        let mut step = Step::new(&s, &mut state, &mut self.store.shared);
        step.recall(&advanced.totals);
        if step.state.slot < slot {
            should(step.process_slots(slot))?;
        }
        let answer = look(&mut step);
        let fork = step.s.fork;
        let totals = step.totals();
        self.seen.advanced = Some(Advanced {
            root,
            fork,
            state,
            totals,
        });
        answer
    }

    /// Looks at a state that knows the committees of an epoch that is now or was
    /// not long ago. The head's does, unless blocks have been missing.
    pub fn at_duties<T>(
        &mut self,
        epoch: u64,
        look: impl FnOnce(&mut Step) -> Verdict<T>,
    ) -> Verdict<T> {
        let head = self.head()?.place;
        let is_new = self.is_izar(epoch);
        if self.entry(head)?.fork >= Fork::Izar || !is_new {
            let knows = self
                .store
                .at_block(head, |step| step.knows_committees(epoch));
            if should(knows)? {
                return should(self.store.at_block(head, look))?;
            }
        }
        if is_new {
            return self.at_later_slot(head, self.start_of(epoch), look);
        }
        let now = self.start_of(self.store.epoch_of(self.slot()));
        self.at_later_slot(head, now, look)
    }

    /// Who should propose the block of a slot that builds on this one.
    pub(crate) fn proposer_after(&mut self, parent: usize, slot: u64) -> Verdict<u64> {
        // Izar draws them again when it starts.
        let is_drawn_again =
            self.is_izar(self.store.epoch_of(slot)) && self.entry(parent)?.fork < Fork::Izar;
        if !is_drawn_again {
            let known = self.store.at_block(parent, |step| step.proposer_at(slot));
            if let Ok(Ok(proposer)) = known {
                return Ok(proposer);
            }
        }
        self.at_later_slot(parent, slot, |step| must(step.proposer_at(slot)))
    }

    /// Whether the proposer that a block names has signed it. This can be asked about any
    /// block, also if its parent isn't known.
    pub fn is_signed(&mut self, signed: &SignedBeaconBlock) -> bool {
        let block = &signed.message;
        let epoch = self.store.epoch_of(block.slot);
        let claim = Claim {
            message: self.message(block, DOMAIN_BEACON_PROPOSER, epoch),
            signature: &signed.signature,
            pq_signature: &signed.pq_signature,
        };
        self.check_signer(block.proposer_index, epoch, &claim)
            .is_ok()
    }

    /// Whether a block of a slot can be of use.
    fn check_age(&self, slot: u64) -> Verdict {
        or_ignore(!self.is_future(slot), "a block is from the future")?;
        or_ignore(
            slot > self.finalized_slot(),
            "a block is older than what is final",
        )
    }

    /// Checks what a header alone says about its block. Gives the place of the
    /// block's parent.
    pub(crate) fn check_header(&mut self, signed: &SignedBeaconBlockHeader) -> Verdict<usize> {
        let header = &signed.message;
        self.check_age(header.slot)?;
        let parent = self.known(&header.parent_root)?;
        or_reject(
            header.slot > self.entry(parent)?.slot,
            "a block isn't newer than its parent",
        )?;
        or_reject(
            self.is_after_finalized(parent),
            "a block doesn't build on what is final",
        )?;
        // Many sidecars have the same header.
        let root = header.root(&self.store.s);
        if let Some(known) = self.seen.headers.get(&root)
            && known.signature == signed.signature
            && known.pq_signature == signed.pq_signature
        {
            return Ok(parent);
        }
        let epoch = self.store.epoch_of(header.slot);
        let claim = Claim {
            message: self.message(header, DOMAIN_BEACON_PROPOSER, epoch),
            signature: &signed.signature,
            pq_signature: &signed.pq_signature,
        };
        if self.is_izar_now() && !self.is_izar(epoch) {
            // The head no longer has the keys from before Izar, but the parent does.
            let checked = self.store.at_block(parent, |step| {
                expect_claim(step, header.proposer_index, false, &claim)?;
                must(step.settle())
            });
            should(checked)??;
        } else {
            self.check_signer(header.proposer_index, epoch, &claim)?;
        }
        or_reject(
            self.proposer_after(parent, header.slot)? == header.proposer_index,
            "a block is from the wrong proposer",
        )?;
        self.seen.headers.insert(root, signed.clone());
        self.seen.note_signed(Signed::Header(signed.clone()));
        Ok(parent)
    }

    fn header_of(&self, signed: &SignedBeaconBlock) -> SignedBeaconBlockHeader {
        let block = &signed.message;
        let s = self
            .store
            .s
            .at(self.store.s.fork_at(self.store.epoch_of(block.slot)));
        SignedBeaconBlockHeader {
            message: BeaconBlockHeader {
                slot: block.slot,
                proposer_index: block.proposer_index,
                parent_root: block.parent_root,
                state_root: block.state_root,
                body_root: block.body.root(&s),
            },
            signature: signed.signature,
            pq_signature: signed.pq_signature.clone(),
        }
    }

    /// Notes another block of a proposer and a slot, if the proposer has signed it. Anyone can
    /// send ones that it hasn't signed, or copies of one that is known, and those don't count,
    /// as in Lodestar: one with a wrong signature is refused. A proposer can sign many, so only
    /// a few of those are noted.
    fn note_more(&mut self, signed: &SignedBeaconBlock) -> Verdict {
        let key = (signed.message.slot, signed.message.proposer_index);
        let count = match self.seen.more_blocks.get(&key) {
            Some(count) => *count,
            None => 0,
        };
        if count < MOST_MORE_BLOCKS {
            let header = self.header_of(signed);
            let root = header.message.root(&self.store.s);
            if !self.seen.headers.contains(&root) {
                match self.check_header(&header) {
                    Ok(_) => self.seen.more_blocks.insert(key, count.saturating_add(1)),
                    Err(Refusal::Reject(reason)) => return Err(Refusal::Reject(reason)),
                    Err(_) => {}
                }
            }
        }
        or_ignore(false, "a proposer has made another block")
    }

    /// Whether the proposer of a block has signed another one of the same slot, as far as this
    /// node knows.
    pub fn has_other_block(&self, slot: u64, proposer: u64, root: &Root) -> bool {
        for (other, header) in self.seen.headers.entries() {
            let header = &header.message;
            if header.slot == slot && header.proposer_index == proposer && other != root {
                return true;
            }
        }
        for entry in &self.store.entries {
            if entry.slot == slot && entry.root != *root && entry.proposer_index == proposer {
                return true;
            }
        }
        false
    }

    /// What follows from the parent's payload, until Fulu.
    fn check_parent_payload(&mut self, block: &BeaconBlock, fork: Fork) -> Verdict {
        if fork < Fork::Bellatrix {
            return Ok(());
        }
        if let Some((_, has_checked_payload)) = self.seen.failed.get(&block.parent_root) {
            // Whoever sent it may not have known that the payload is wrong.
            let is_excused = *has_checked_payload
                && (fork > Fork::Bellatrix || {
                    let justified = self.store.find(&self.store.justified.root);
                    self.is_execution_enabled(justified, block)?
                });
            return if is_excused {
                Err(Refusal::Ignore("a block builds on an invalid payload"))
            } else {
                Err(Refusal::Reject("a block builds on an invalid one"))
            };
        }
        let Some(parent) = self.store.find(&block.parent_root) else {
            return Ok(());
        };
        or_ignore(
            !matches!(
                self.store.payload_verdict(parent),
                Some(fork_choice::Verdict::Invalid(_))
            ),
            "a block builds on an invalid payload",
        )
    }

    fn is_execution_enabled(&mut self, place: Option<usize>, block: &BeaconBlock) -> Verdict<bool> {
        match place {
            Some(place) => should(
                self.store
                    .at_block(place, |step| step.is_execution_enabled(&block.body)),
            ),
            None => Ok(true),
        }
    }

    /// `beacon_block`
    pub fn block(&mut self, signed: &SignedBeaconBlock) -> Verdict {
        self.block_with_root(signed, &mut None)
    }

    /// The same. The block's root takes a while to work out, so it is left in `root` if it was
    /// needed.
    pub fn block_with_root(
        &mut self,
        signed: &SignedBeaconBlock,
        root: &mut Option<Root>,
    ) -> Verdict {
        let block = &signed.message;
        let key = (block.slot, block.proposer_index);
        if self.seen.blocks.contains(&key) {
            return self.note_more(signed);
        }
        let epoch = self.store.epoch_of(block.slot);
        let fork = self.store.s.fork_at(epoch);
        or_reject(
            self.store.s.slashes_attesters(epoch) || block.body.attester_slashings.is_empty(),
            "a block slashes attesters, which is turned off",
        )?;
        self.check_age(block.slot)?;
        let s = self.store.s.at(fork);
        or_reject(
            fork < Fork::Izar || has_few_signatures(&s, &block.body),
            "a block has too many signatures",
        )?;
        or_reject(
            fork < Fork::Izar || has_each_signature(&block.body),
            "a block has votes with too few or too many signatures",
        )?;
        let bid = &block.body.signed_execution_payload_bid.message;
        if fork < Fork::Gloas {
            self.check_parent_payload(block, fork)?;
            let count = block.body.blob_kzg_commitments.len() as u64;
            or_reject(
                fork < Fork::Deneb || count <= s.max_blobs(epoch),
                "a block has too many blobs",
            )?;
        } else {
            or_reject(
                bid.blob_kzg_commitments.len() as u64 <= s.max_blobs(epoch),
                "a block has too many blobs",
            )?;
            if let Some(parent) = self.store.find(&block.parent_root) {
                or_reject(
                    bid.parent_block_root == block.parent_root,
                    "a block's bid has another parent",
                )?;
                let status = self.store.status_of_parent(parent, &bid.parent_block_hash);
                or_ignore(
                    status != PayloadStatus::Full || self.store.has_payload(parent),
                    "the payload before a block isn't known",
                )?;
                let is_older = self.entry(parent)?.fork < Fork::Gloas;
                let last_hash = should(self.store.at_block(parent, |step| {
                    let state = &step.state;
                    if is_older {
                        state.latest_execution_payload_header.block_hash
                    } else {
                        state.latest_block_hash
                    }
                }))?;
                or_reject(
                    status == PayloadStatus::Full || bid.parent_block_hash == last_hash,
                    "a block's bid builds on another payload",
                )?;
            }
        }
        let header = self.header_of(signed);
        *root = Some(header.message.root(&self.store.s));
        self.check_header(&header)?;
        if fork >= Fork::Bellatrix && fork < Fork::Gloas {
            let head = Some(self.head()?.place);
            let has_payload = fork > Fork::Bellatrix || self.is_execution_enabled(head, block)?;
            let time = should(self.store.at_block(0, |step| step.time_at(block.slot)))?;
            or_reject(
                !has_payload || time == Ok(block.body.execution_payload.timestamp),
                "a payload has the wrong time",
            )?;
        }
        self.seen.blocks.insert(key, ());
        Ok(())
    }
}
