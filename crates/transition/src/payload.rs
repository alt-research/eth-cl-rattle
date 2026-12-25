// Payloads, the blocks of the execution layer.

use crate::constants::BLOB_HASH_VERSION;
use crate::math::{Outcome, add, ensure, multiply, remainder};
use crate::step::Step;
use hashes::sha256;
use types::builder::header_of;
use types::{
    BeaconBlock, BeaconBlockBody, BuilderPendingWithdrawal, ExecutionPayload,
    ExecutionPayloadHeader, ExecutionRequests, Fork, NewPayloadRequest, Pubkey, Root, Seq, Ssz,
    encode,
};

/// The name of a blob on the execution layer (EIP-4844).
pub fn versioned_hash(commitment: &Pubkey) -> Root {
    let mut hash = sha256(commitment);
    hash[0] = BLOB_HASH_VERSION;
    hash
}

/// Whether a payload has no empty transaction. One that has can't be valid, and
/// doesn't have to be sent to the execution layer.
pub fn has_whole_transactions(payload: &ExecutionPayload) -> bool {
    for transaction in payload.transactions.iter() {
        if transaction.is_empty() {
            return false;
        }
    }
    true
}

impl<'a> Step<'a> {
    /// When a slot starts, in seconds.
    pub fn time_at(&self, slot: u64) -> Outcome<u64> {
        let start = multiply(self.state.genesis_time, 1000)?;
        Ok(add(start, multiply(slot, self.s.slot_duration_ms)?)? / 1000)
    }

    /// Whether the chain of payloads has started (EIP-3675).
    pub fn is_merge_complete(&self) -> bool {
        self.s.has(Fork::Capella)
            || self.state.latest_execution_payload_header != ExecutionPayloadHeader::zero(&self.s)
    }

    /// Whether a block has to have a payload.
    pub fn is_execution_enabled(&self, body: &BeaconBlockBody) -> bool {
        self.is_merge_complete() || body.execution_payload != ExecutionPayload::zero(&self.s)
    }

    /// Checks the payload as far as the consensus layer can, and leaves the
    /// rest for the execution layer in `payload_request`.
    pub fn process_execution_payload(&mut self, body: &BeaconBlockBody) -> Outcome {
        let payload = &body.execution_payload;
        let epoch = self.current_epoch();
        if self.is_merge_complete() {
            ensure(
                payload.parent_hash == self.state.latest_execution_payload_header.block_hash,
                "a payload builds on another one",
            )?;
        }
        ensure(
            payload.prev_randao == self.randao_mix(epoch)?,
            "a payload has the wrong randomness",
        )?;
        ensure(
            payload.timestamp == self.time_at(self.state.slot)?,
            "a payload has the wrong time",
        )?;
        let mut request = NewPayloadRequest::zero(&self.s);
        if self.s.has(Fork::Deneb) {
            let most = if self.s.has(Fork::Fulu) {
                self.s.blob_parameters(epoch).1
            } else if self.s.has(Fork::Electra) {
                self.s.max_blobs_per_block_electra
            } else {
                self.s.max_blobs_per_block
            };
            let commitments = &body.blob_kzg_commitments;
            ensure(
                commitments.len() as u64 <= most,
                "a block has too many blobs",
            )?;
            for commitment in commitments.iter() {
                request.versioned_hashes.push(versioned_hash(commitment));
            }
            request.parent_beacon_block_root = self.state.latest_block_header.parent_root;
        }
        request.execution_requests = body.execution_requests.clone();
        request.execution_payload = payload.clone();
        self.payload_request = Some(request);
        self.state.latest_execution_payload_header = header_of(&self.s, payload);
        Ok(())
    }

    /// Takes over what the parent block's payload did, now that this block says
    /// that it was there (EIP-7732).
    pub fn process_parent_execution_payload(&mut self, block: &BeaconBlock) -> Outcome {
        let bid = &block.body.signed_execution_payload_bid.message;
        let parent = &self.state.latest_execution_payload_bid;
        let requests = &block.body.parent_execution_requests;
        if bid.parent_block_hash != parent.block_hash {
            return ensure(
                *requests == ExecutionRequests::zero(&self.s),
                "a missing payload can't have requests",
            );
        }
        // Heze and Izar added requests, which older payloads don't have.
        let parent_epoch = self.epoch_of(parent.slot);
        let root = if self.s.has(Fork::Izar) {
            if parent_epoch < self.s.start_of(Fork::Izar) {
                ensure(
                    requests.voluntary_exits.is_empty() && requests.sweep_thresholds.is_empty(),
                    "an older payload can't have new requests",
                )?;
                requests.root(&self.s.at(Fork::Heze))
            } else {
                requests.root(&self.s)
            }
        } else if self.s.has(Fork::Heze) && parent_epoch < self.s.start_of(Fork::Heze) {
            ensure(
                requests.validator_pq_registrations.is_empty()
                    && requests.builder_pq_registrations.is_empty(),
                "an older payload can't have new requests",
            )?;
            requests.root(&self.s.at(Fork::Gloas))
        } else {
            requests.root(&self.s)
        };
        ensure(
            root == parent.execution_requests_root,
            "a payload's requests aren't those of its bid",
        )?;
        self.apply_parent_execution_payload(requests)
    }

    /// Pays the parent block's builder, and does what its payload requests.
    pub fn apply_parent_execution_payload(&mut self, requests: &ExecutionRequests) -> Outcome {
        let parent_slot = self.state.latest_block_header.slot;
        let parent_epoch = self.epoch_of(parent_slot);
        let slots = self.s.slots_per_epoch;
        let in_epoch = remainder(parent_slot, slots);
        let bid = &self.state.latest_execution_payload_bid;
        let block_hash = bid.block_hash;
        if parent_epoch == self.current_epoch() {
            self.settle_payment(slots.saturating_add(in_epoch) as usize)?;
        } else if parent_epoch == self.previous_epoch() {
            self.settle_payment(in_epoch as usize)?;
        } else if bid.value > 0 {
            let withdrawal = BuilderPendingWithdrawal {
                fee_recipient: bid.fee_recipient,
                amount: bid.value,
                builder_index: bid.builder_index,
            };
            self.state.builder_pending_withdrawals.push(withdrawal);
        }
        self.process_requests(requests)?;
        let place = remainder(parent_slot, self.s.slots_per_historical_root);
        self.state
            .execution_payload_availability
            .set(place as usize, true);
        self.state.latest_block_hash = block_hash;
        Ok(())
    }

    pub(crate) fn process_requests(&mut self, requests: &ExecutionRequests) -> Outcome {
        for request in requests.deposits.iter() {
            self.process_deposit_request(request);
        }
        if !self.s.has(Fork::Izar) {
            // Each could name a validator that doesn't exist.
            let mut named = Vec::new();
            for request in requests.withdrawals.iter() {
                named.push(request.validator_pubkey);
            }
            for request in requests.consolidations.iter() {
                named.push(request.source_pubkey);
                named.push(request.target_pubkey);
            }
            for request in requests.validator_pq_registrations.iter() {
                named.push(request.validator_pubkey);
            }
            self.look_for(&named);
        }
        for request in requests.withdrawals.iter() {
            self.process_withdrawal_request(request)?;
        }
        for request in requests.consolidations.iter() {
            self.process_consolidation_request(request)?;
        }
        for request in requests.builder_deposits.iter() {
            self.process_builder_deposit_request(request)?;
        }
        for request in requests.builder_exits.iter() {
            self.process_builder_exit_request(request)?;
        }
        if self.s.has(Fork::Izar) {
            for request in requests.voluntary_exits.iter() {
                self.process_voluntary_exit_request(request)?;
            }
            for request in requests.sweep_thresholds.iter() {
                self.process_sweep_threshold_request(request)?;
            }
            return Ok(());
        }
        for request in requests.validator_pq_registrations.iter() {
            self.process_validator_pq_registration(request)?;
        }
        for request in requests.builder_pq_registrations.iter() {
            self.process_builder_pq_registration(request)?;
        }
        Ok(())
    }
}

/// The requests as the execution layer wants them: a byte for the type, and the
/// list, without empty ones (EIP-7685).
pub fn requests_list(s: &types::Spec, requests: &ExecutionRequests) -> Vec<Vec<u8>> {
    let mut list = Vec::new();
    put_requests(s, 0, &requests.deposits, &mut list);
    put_requests(s, 1, &requests.withdrawals, &mut list);
    put_requests(s, 2, &requests.consolidations, &mut list);
    put_requests(s, 3, &requests.builder_deposits, &mut list);
    put_requests(s, 4, &requests.builder_exits, &mut list);
    put_requests(s, 5, &requests.validator_pq_registrations, &mut list);
    put_requests(s, 6, &requests.builder_pq_registrations, &mut list);
    put_requests(s, 7, &requests.voluntary_exits, &mut list);
    put_requests(s, 8, &requests.sweep_thresholds, &mut list);
    list
}

fn put_requests<T: Ssz, C: types::Capacity>(
    s: &types::Spec,
    kind: u8,
    requests: &Seq<T, C>,
    list: &mut Vec<Vec<u8>>,
) {
    if !requests.is_empty() {
        let mut bytes = vec![kind];
        bytes.extend(encode(s, requests));
        list.push(bytes);
    }
}
