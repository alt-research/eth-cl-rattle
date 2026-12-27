// Payloads that come apart from their blocks (EIP-7732), and the votes on
// whether they came in time.

use crate::checkpoints::{percent_of, voting_balances};
use crate::execution::{Execution, NO_ANSWER, Payload, Verdict};
use crate::store::{PayloadVote, Store, UNKNOWN};
use crate::tree::{PayloadStatus, Scores, score_of};
use transition::{Invalid, Outcome, Step, ensure, has_whole_transactions, versioned_hash};
use types::network::PayloadAttestationMessage;
use types::{
    BeaconBlock, ExecutionPayloadEnvelope, ExecutionRequests, Fork, NewPayloadRequest, Root,
    SignedExecutionPayloadEnvelope, Ssz,
};

/// Gloas fork choice, verify_execution_payload_envelope. The caller supplies the
/// block's root, parent and slot and its post-state. Its requests take effect only
/// if the next block builds on this payload.
pub fn verify_envelope(
    step: &mut Step,
    signed: &SignedExecutionPayloadEnvelope,
    root: &Root,
    parent_root: &Root,
    slot: u64,
) -> Outcome<NewPayloadRequest> {
    verify(step, signed, root, parent_root, slot, false)
}

/// The same. `is_signed` says that the signature was checked before.
fn verify(
    step: &mut Step,
    signed: &SignedExecutionPayloadEnvelope,
    root: &Root,
    parent_root: &Root,
    slot: u64,
    is_signed: bool,
) -> Outcome<NewPayloadRequest> {
    let envelope = &signed.message;
    ensure(
        envelope.beacon_block_root == *root,
        "a payload belongs to another block",
    )?;
    let state = &step.state;
    let bid = &state.latest_execution_payload_bid;
    let payload = &envelope.payload;
    ensure(
        envelope.builder_index == bid.builder_index
            && payload.gas_limit == bid.gas_limit
            && payload.prev_randao == bid.prev_randao
            && payload.block_hash == bid.block_hash,
        "a payload isn't what its bid says",
    )?;
    ensure(
        payload.slot_number == slot
            && payload.parent_hash == state.latest_block_hash
            && envelope.parent_beacon_block_root == *parent_root,
        "a payload is for another place",
    )?;
    ensure(
        envelope.execution_requests.root(&step.s) == bid.execution_requests_root,
        "a payload's requests aren't those of its bid",
    )?;
    ensure(
        payload.timestamp == step.time_at(slot)?,
        "a payload has the wrong time",
    )?;
    ensure(
        payload.withdrawals.root(&step.s) == state.payload_expected_withdrawals.root(&step.s),
        "a payload has the wrong withdrawals",
    )?;
    let mut request = NewPayloadRequest::zero(&step.s);
    let commitments = &bid.blob_kzg_commitments;
    for commitment in commitments.iter() {
        request.versioned_hashes.push(versioned_hash(commitment));
    }
    request.parent_beacon_block_root = envelope.parent_beacon_block_root;
    request.execution_payload = payload.clone();
    request.execution_requests = envelope.execution_requests.clone();
    if !is_signed {
        step.expect_envelope_signature(signed)?;
        step.settle()?;
    }
    ensure(
        has_whole_transactions(&request.execution_payload),
        "a payload has an empty transaction",
    )?;
    Ok(request)
}

impl Store {
    /// Whether more than half of the payload committee said that the payload
    /// was there in time, or that it wasn't.
    fn has_voted_presence(&self, place: usize, is_present: bool) -> bool {
        if !self.has_payload(place) {
            return !is_present;
        }
        self.count_payload_votes(place, |vote| vote.is_present == is_present)
    }

    /// The same for the payload's blobs.
    fn has_voted_data(&self, place: usize, is_available: bool) -> bool {
        if !self.has_payload(place) {
            return !is_available;
        }
        self.count_payload_votes(place, |vote| vote.is_available == is_available)
    }

    fn count_payload_votes(&self, place: usize, agrees: impl Fn(&PayloadVote) -> bool) -> bool {
        let Some(entry) = self.entries.get(place) else {
            return false;
        };
        let votes = &entry.payload_votes;
        let mut count = 0;
        let mut i = 0;
        while i < votes.len() {
            if let Some(vote) = &votes[i]
                && agrees(vote)
            {
                count += 1;
            }
            i += 1;
        }
        count > votes.len() / 2
    }

    /// Whether so many more of the committee are for something than against it that few who
    /// say one thing and then another can't have made the difference.
    fn has_margin(&self, place: usize, is_for: impl Fn(&PayloadVote) -> bool) -> bool {
        let Some(entry) = self.entries.get(place) else {
            return false;
        };
        let mut count = 0usize;
        let mut against = 0usize;
        for vote in entry.payload_votes.iter().flatten() {
            if is_for(vote) {
                count = count.saturating_add(1);
            } else {
                against = against.saturating_add(1);
            }
        }
        let seats = entry.payload_votes.len() as u64;
        let margin = percent_of(seats, self.s.proposer_score_boost);
        count.saturating_sub(against) as u64 > margin
    }

    /// Whether the payload committee can overrule a proposer that left out a payload. From
    /// Izar on, no block shows its votes, so a narrow majority isn't enough.
    fn has_clear_votes(&self, place: usize) -> bool {
        self.s.fork_at(self.current_epoch()) < Fork::Izar
            || self.has_margin(place, |vote| vote.is_present)
                && self.has_margin(place, |vote| vote.is_available)
    }

    /// The payload committee's votes on a block, by the place in the committee:
    /// whether the payload was there, and whether its blobs were.
    pub fn payload_votes(&self, place: usize) -> Vec<Option<(bool, bool)>> {
        let mut list = Vec::new();
        if let Some(entry) = self.entries.get(place) {
            for vote in entry.payload_votes.iter() {
                let vote = vote.as_ref();
                list.push(vote.map(|vote| (vote.is_present, vote.is_available)));
            }
        }
        list
    }

    /// Whether a proposer should build on the head's payload.
    pub fn should_build_on_full(&self, head: crate::Node, slot: u64) -> bool {
        let Some(entry) = self.entries.get(head.place) else {
            return false;
        };
        if entry.slot.checked_add(1) != Some(slot) {
            return head.status == PayloadStatus::Full;
        }
        head.status == PayloadStatus::Full
            && !self.has_voted_presence(head.place, false)
            && !self.has_voted_data(head.place, false)
    }

    /// Whether the last slot's payload should stay in the chain.
    pub(crate) fn should_extend_payload(&self, place: usize) -> bool {
        if !self.has_payload(place) {
            return false;
        }
        if self.has_voted_presence(place, true)
            && self.has_voted_data(place, true)
            && self.has_clear_votes(place)
        {
            return true;
        }
        match self.boosted {
            Some(boosted) => match self.parent_node(boosted) {
                Some(parent) => parent.place != place || parent.status == PayloadStatus::Full,
                None => true,
            },
            None => true,
        }
    }

    /// Whether a block that came in time counts for more. It doesn't if it
    /// builds on a weak block whose proposer made another one.
    pub(crate) fn should_boost(&mut self, boosted: usize, scores: &Scores) -> Outcome<bool> {
        let entry = self.entry(boosted)?;
        let slot = entry.slot;
        let Some(parent) = entry.parent else {
            return Ok(true);
        };
        if !entry.has_late_payload()
            || self.entry(parent)?.slot.saturating_add(1) < slot
            || !self.is_weak(parent, scores)?
        {
            return Ok(true);
        }
        let proposer = self.entry(parent)?.proposer_index;
        let mut place = 0;
        while place < self.entries.len() {
            let other = &self.entries[place];
            if other.is_timely_for_ptc
                && other.proposer_index == proposer
                && other.slot.checked_add(1) == Some(slot)
                && place != parent
            {
                return Ok(false);
            }
            place += 1;
        }
        Ok(true)
    }

    /// Whether a block has so few votes that its successor may replace it.
    /// Validators who signed two blocks count here.
    pub(crate) fn is_weak(&mut self, place: usize, scores: &Scores) -> Outcome<bool> {
        let (_, per_slot) = self.justified_balances()?;
        let needed = percent_of(per_slot, self.s.reorg_head_weight_threshold);
        let mut weight = score_of(scores, place);
        // They can only add to it. The head is chosen many times in a slot, and looking for them
        // among all who vote in one takes longer than all the rest of that.
        if weight >= needed {
            return Ok(false);
        }
        let slot = self.entry(place)?.slot;
        let committee = self.at_block(place, |step| step.slot_committee(slot))??;
        let mut suspects = Vec::new();
        for member in committee {
            if self.is_equivocating(member as usize) {
                suspects.push(member as usize);
            }
        }
        if !suspects.is_empty() {
            // Most of them are slashed, and count all the same. So do those who weren't active
            // yet at the justified checkpoint: the specs take each one's effective balance there.
            // From Izar on, only the core counts.
            let checkpoint = self.counted(&self.justified);
            let found = self.at_checkpoint(&checkpoint, |step| {
                let is_izar = step.s.has(Fork::Izar);
                let core = if is_izar {
                    voting_balances(step, true)
                } else {
                    Vec::new()
                };
                let mut sum: u64 = 0;
                for suspect in &suspects {
                    let balance = if is_izar {
                        core.get(*suspect).copied()
                    } else {
                        let validator = step.state.validators.get(*suspect);
                        validator.map(|validator| validator.effective_balance)
                    };
                    sum = sum.saturating_add(balance.unwrap_or(0));
                }
                sum
            })?;
            weight = weight.saturating_add(found);
        }
        Ok(weight < needed)
    }

    /// Whether a payload is what its block says, as far as can be said without its blobs and
    /// without an execution client. Gives the block's place, and what to ask such a client.
    pub fn check_envelope(
        &mut self,
        signed: &SignedExecutionPayloadEnvelope,
    ) -> Outcome<(usize, NewPayloadRequest)> {
        self.look_at_envelope(signed, false)
    }

    /// The same for a payload whose signature was checked before, which takes far longer than
    /// all the rest.
    pub fn check_signed_envelope(
        &mut self,
        signed: &SignedExecutionPayloadEnvelope,
    ) -> Outcome<(usize, NewPayloadRequest)> {
        self.look_at_envelope(signed, true)
    }

    fn look_at_envelope(
        &mut self,
        signed: &SignedExecutionPayloadEnvelope,
        is_signed: bool,
    ) -> Outcome<(usize, NewPayloadRequest)> {
        let Some(place) = self.find(&signed.message.beacon_block_root) else {
            return Err(Invalid("a payload's block isn't known"));
        };
        // The state after the first block may have gone through empty slots since.
        let entry = self.entry(place)?;
        let (root, parent_root, slot) = (entry.root, entry.parent_root, entry.slot);
        let request = self.at_block(place, |step| {
            verify(step, signed, &root, &parent_root, slot, is_signed)
        })??;
        Ok((place, request))
    }

    /// Adds the payload of a block that is known. Its blobs have to be there.
    pub fn on_execution_payload_envelope<E: Execution>(
        &mut self,
        signed: &SignedExecutionPayloadEnvelope,
        is_data_available: bool,
        execution: &mut E,
    ) -> Outcome {
        let (place, request) = self.check_envelope(signed)?;
        ensure(is_data_available, "a payload's blobs aren't available")?;
        let Some(entry) = self.entries.get(place) else {
            return Err(UNKNOWN);
        };
        let s = self.s.at(entry.fork);
        let verdict = execution.new_payload(&s, &request).ok_or(NO_ANSWER)?;
        self.on_payload_verdict(place, request.execution_requests, verdict)
    }

    /// The rest of `on_execution_payload_envelope`, for a payload that `check_envelope` has
    /// passed, once the execution layer has judged it, which can be on another thread. Its
    /// blobs have to be there, unless it is invalid. `requests` are those of its envelope.
    pub fn on_payload_verdict(
        &mut self,
        place: usize,
        requests: ExecutionRequests,
        verdict: Verdict,
    ) -> Outcome {
        let Some(entry) = self.entries.get_mut(place) else {
            return Err(UNKNOWN);
        };
        // An invalid payload stays so, whatever the execution layer says later.
        ensure(entry.payload != Payload::Invalid, "a payload is invalid")?;
        entry.requests = Some(requests);
        if verdict != Verdict::Unknown || entry.payload != Payload::Valid {
            entry.payload = Payload::Optimistic;
        }
        match verdict {
            Verdict::Valid => {
                // So are those before it.
                self.mark_valid(place);
                Ok(())
            }
            Verdict::Unknown => Ok(()),
            Verdict::Invalid(last_valid) => {
                self.mark_invalid(place, last_valid);
                Err(Invalid("a payload is invalid"))
            }
        }
    }

    /// The gas limit of a block's payload.
    pub fn gas_limit(&self, place: usize) -> Outcome<u64> {
        let entry = self.entry(place)?;
        Ok(if entry.has_late_payload() {
            entry.state.latest_execution_payload_bid.gas_limit
        } else {
            entry.state.latest_execution_payload_header.gas_limit
        })
    }

    /// The last block before this one whose payload is in this one's chain.
    pub fn last_payload_before(&self, place: usize) -> Option<usize> {
        let mut node = self.parent_node(place)?;
        for _ in 0..self.entries.len() {
            if node.status != PayloadStatus::Empty {
                return Some(node.place);
            }
            node = self.parent_node(node.place)?;
        }
        None
    }

    /// Whether an envelope is for a block that is known and has its payload.
    pub fn is_payload_known(&self, envelope: &ExecutionPayloadEnvelope) -> bool {
        match self.find(&envelope.beacon_block_root) {
            Some(place) => self.has_payload(place),
            None => false,
        }
    }

    /// Counts a vote of a member of the payload committee.
    pub fn on_payload_attestation_message(
        &mut self,
        message: &PayloadAttestationMessage,
    ) -> Outcome {
        self.take_payload_vote(message, false)
    }

    /// The same for a vote whose signature was checked before, which takes far longer than all
    /// the rest.
    pub fn on_checked_payload_vote(&mut self, message: &PayloadAttestationMessage) -> Outcome {
        self.take_payload_vote(message, true)
    }

    fn take_payload_vote(
        &mut self,
        message: &PayloadAttestationMessage,
        is_signed: bool,
    ) -> Outcome {
        let data = &message.data;
        let Some(place) = self.find(&data.beacon_block_root) else {
            return Err(Invalid("a payload attestation's block isn't known"));
        };
        // It can only be about the payload of its own slot's block.
        if data.slot != self.entry(place)?.state.slot {
            return Ok(());
        }
        let is_now = data.slot == self.current_slot();
        let index = message.validator_index;
        self.at_block(place, |step| {
            let is_member = step.ptc(data.slot)?.contains(&index);
            ensure(is_member, "someone isn't in the payload committee")?;
            ensure(is_now, "a payload attestation isn't for this slot")?;
            if is_signed {
                return Ok(());
            }
            step.expect_payload_vote(message)?;
            step.settle()
        })??;
        let vote = PayloadVote {
            is_present: data.payload_present,
            is_available: data.blob_data_available,
        };
        self.count_payload_vote(place, index, vote)
    }

    /// Someone can be in the committee more than once.
    fn count_payload_vote(&mut self, place: usize, index: u64, vote: PayloadVote) -> Outcome {
        let slot = self.entry(place)?.state.slot;
        let ptc = self.at_block(place, |step| match step.ptc(slot) {
            Ok(ptc) => Ok(ptc.to_vec()),
            Err(invalid) => Err(invalid),
        })??;
        let Some(entry) = self.entries.get_mut(place) else {
            return Err(UNKNOWN);
        };
        let votes = &mut entry.payload_votes[..];
        let mut i = 0;
        while i < ptc.len() && i < votes.len() {
            if ptc[i] == index {
                votes[i] = Some(vote);
            }
            i += 1;
        }
        Ok(())
    }

    /// Counts the votes that a block has for its parent's payload. The state
    /// transition has checked them.
    pub(crate) fn count_payload_attestations(&mut self, place: usize, block: &BeaconBlock) {
        for attestation in block.body.payload_attestations.iter() {
            let data = &attestation.data;
            let Some(parent) = self.find(&data.beacon_block_root) else {
                continue;
            };
            match self.entries.get(parent) {
                Some(entry) if entry.state.slot == data.slot => {}
                _ => continue,
            }
            let members = self.at_block(place, |step| step.payload_attesters(attestation));
            let vote = PayloadVote {
                is_present: data.payload_present,
                is_available: data.blob_data_available,
            };
            if let Ok(Ok(members)) = members {
                for member in members {
                    // The parent has the same committee, so this can't fail.
                    let _ = self.count_payload_vote(parent, member, vote);
                }
            }
        }
    }
}
