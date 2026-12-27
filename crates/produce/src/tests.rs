// The crate's small tests. They are apart from the code, because all of that is proved
// never to panic, and a test that fails has to.

use crate::*;
use bls::SecretKey;
use engine::{BlobsBundle, BuiltPayload, PayloadAttributes};
use hashes::sha256;
use kzg::{CellProver, Setup};
use pools::{Contents, Pools};
use transition::constants::*;
use transition::{Shared, Step, signing};
use types::network::{PayloadAttestationMessage, SingleAttestation, SyncCommitteeMessage};
use types::*;

mod izar;

const COUNT: u64 = 64;
const ETH: u64 = 1_000_000_000;
const FEES_TO: Address = [0xfe; 20];
const GAS_LIMIT: u64 = 60_000_000;

fn key(number: u64) -> SecretKey {
    let mut secret = [0; 32];
    secret[24..].copy_from_slice(&(number + 1).to_be_bytes());
    SecretKey::from_bytes(&secret).unwrap()
}

/// A private network of the minimal preset, which gets a new fork with each epoch.
struct Network {
    s: Spec,
    state: BeaconState,
    shared: Shared,
    keys: Vec<SecretKey>,
    pools: Pools,
    /// How many blocks had something of each kind, by its name.
    seen: Vec<&'static str>,
    /// How many attestations hold all votes until now, and those for the last slot.
    expected: usize,
    last: usize,
    /// The payload of the last block, if it came. From Gloas on.
    envelope: Option<ExecutionPayloadEnvelope>,
}

fn network() -> Network {
    network_until(Fork::Fulu)
}

fn network_until(newest: Fork) -> Network {
    let mut s = Spec::minimal(Fork::Phase0);
    for fork in FORKS {
        s.epochs[fork.index()] = if fork <= newest {
            fork.index() as u64
        } else {
            FAR_FUTURE
        };
    }
    s.shard_committee_period = 0;
    let keys: Vec<SecretKey> = (0..COUNT).map(key).collect();
    let mut state = BeaconState::zero(&s);
    state.genesis_time = 1_800_000_000;
    state.fork.current_version = s.version_of(s.fork);
    state.fork.previous_version = s.version_of(s.fork);
    state.latest_block_header.body_root = BeaconBlockBody::zero(&s).root(&s);
    for key in &keys {
        let pubkey = key.public_key().to_bytes();
        let mut credentials = sha256(&pubkey);
        credentials[0] = BLS_WITHDRAWAL;
        state.validators.push(Validator {
            pubkey,
            withdrawal_credentials: credentials,
            effective_balance: 32 * ETH,
            activation_eligibility_epoch: 0,
            activation_epoch: 0,
            exit_epoch: FAR_FUTURE,
            withdrawable_epoch: FAR_FUTURE,
            aside: Aside::default(),
        });
        state.balances.push(32 * ETH);
    }
    state.genesis_validators_root = state.validators.root(&s);
    Network {
        s,
        state,
        shared: Shared::new(),
        keys,
        pools: Pools::new(),
        seen: Vec::new(),
        expected: 0,
        last: 0,
        envelope: None,
    }
}

/// What an execution client would build. Its hash is only made up.
fn build(s: &Spec, parent: Root, attributes: &PayloadAttributes) -> BuiltPayload {
    let mut payload = ExecutionPayload::zero(s);
    payload.parent_hash = parent;
    payload.fee_recipient = attributes.suggested_fee_recipient;
    payload.prev_randao = attributes.prev_randao;
    payload.timestamp = attributes.timestamp;
    payload.withdrawals = Seq::new(attributes.withdrawals.clone());
    payload.block_hash = sha256(&attributes.timestamp.to_le_bytes());
    payload.slot_number = attributes.slot_number;
    payload.gas_limit = attributes.target_gas_limit;
    BuiltPayload {
        payload,
        value: [0; 32],
        blobs: BlobsBundle::default(),
        requests: ExecutionRequests::zero(s),
        should_override_builder: false,
    }
}

impl Network {
    /// The state of the next block's parent in the block's slot.
    fn at_next(&mut self) -> (Spec, BeaconState) {
        let mut state = self.state.clone();
        let mut step = Step::new(&self.s, &mut state, &mut self.shared);
        step.process_slots(step.state.slot + 1).unwrap();
        let s = step.s.clone();
        (s, state)
    }

    /// What the parent's payload requested, if the next block builds on that. A block from
    /// before Gloas has its payload in it.
    fn parent_requests(&self, s: &Spec) -> Option<ExecutionRequests> {
        if !s.has(Fork::Gloas) {
            None
        } else if self.s.has(Fork::Gloas) {
            let envelope = self.envelope.as_ref();
            envelope.map(|envelope| envelope.execution_requests.clone())
        } else {
            Some(ExecutionRequests::zero(s))
        }
    }

    /// The state of the next block's parent in the block's slot, and what goes into the
    /// block but for the pools.
    fn start(&mut self) -> (Spec, BeaconState, Wish, Option<BuiltPayload>) {
        let (s, state) = self.at_next();
        let parent_requests = self.parent_requests(&s);
        let mut looked_at = state.clone();
        let mut step = Step::new(&s, &mut looked_at, &mut self.shared);
        let epoch = step.current_epoch();
        let message = step.message(&epoch, DOMAIN_RANDAO, epoch);
        let proposer = step.proposer().unwrap() as usize;
        if let Some(requests) = &parent_requests {
            step.apply_parent_execution_payload(requests).unwrap();
        }
        let built = if s.has(Fork::Bellatrix) {
            let attributes = payload_attributes(&step, &FEES_TO, GAS_LIMIT).unwrap();
            Some(build(&s, parent_hash(&step), &attributes))
        } else {
            None
        };
        let wish = Wish {
            reveal: if s.has(Fork::Izar) {
                izar::reveal(proposer as u64, state.slot)
            } else {
                Reveal::Signature(self.keys[proposer].sign(&message).to_bytes())
            },
            graffiti: *b"made by the pools of the network",
            eth1_data: None,
            deposits: Vec::new(),
            parent_requests,
        };
        (s, state, wish, built)
    }

    fn sign(&mut self, s: &Spec, state: &mut BeaconState, block: BeaconBlock) -> SignedBeaconBlock {
        let step = Step::new(s, state, &mut self.shared);
        let epoch = step.current_epoch();
        let message = step.message(&block, DOMAIN_BEACON_PROPOSER, epoch);
        let mut signed = SignedBeaconBlock::zero(s);
        if !s.has(Fork::Izar) {
            let key = &self.keys[block.proposer_index as usize];
            signed.signature = key.sign(&message).to_bytes();
        }
        signed.message = block;
        signed
    }

    /// Makes the next block from the pools, and gives it to a node that knows nothing
    /// but the state before it.
    fn next(&mut self) -> Kept {
        let (s, mut state, wish, built) = self.start();
        let contents = {
            let mut state = state.clone();
            let mut step = Step::new(&s, &mut state, &mut self.shared);
            if let Some(requests) = &wish.parent_requests {
                step.apply_parent_execution_payload(requests).unwrap();
            }
            self.pools.choose(&mut step).unwrap()
        };
        let made = make_block(
            &s,
            &state,
            &mut self.shared,
            &wish,
            contents,
            built.as_ref(),
        );
        let made = made.unwrap();
        let signed = self.sign(&s, &mut state, made.block);
        let mut shared = Shared::new();
        let mut step = Step::new(&self.s, &mut self.state, &mut shared);
        step.apply(&signed).unwrap();
        assert_eq!(step.s.fork, s.fork);
        self.s = s;
        let expected = encode(&self.s, &self.state);
        assert!(encode(&self.s, &made.state) == expected);
        let body = &signed.message.body;
        for (name, count) in [
            ("proposer slashing", body.proposer_slashings.len()),
            ("attester slashing", body.attester_slashings.len()),
            ("attestation", body.attestations.len()),
            ("exit", body.voluntary_exits.len()),
            ("change", body.bls_to_execution_changes.len()),
            ("sync", body.sync_aggregate.sync_committee_bits.count()),
            ("payload attestation", body.payload_attestations.len()),
        ] {
            for _ in 0..count {
                self.seen.push(name);
            }
        }
        self.pools.on_slot(&self.s, self.state.slot + 1);
        assert_eq!(made.envelope.is_some(), self.s.has(Fork::Gloas));
        if let Some(envelope) = &made.envelope {
            self.receive(envelope);
        }
        self.envelope = made.envelope;
        made.kept
    }

    /// What a node looks at when a payload comes: that it's the one that its block has a bid
    /// for, and that the block's proposer has signed it.
    fn receive(&mut self, envelope: &ExecutionPayloadEnvelope) {
        let mut state = self.state.clone();
        let mut step = Step::new(&self.s, &mut state, &mut self.shared);
        let mut header = step.state.latest_block_header;
        header.state_root = step.state_root();
        let epoch = step.current_epoch();
        let bid = step.state.latest_execution_payload_bid.clone();
        assert_eq!(envelope.beacon_block_root, header.root(&step.s));
        assert_eq!(envelope.parent_beacon_block_root, header.parent_root);
        assert_eq!(envelope.builder_index, bid.builder_index);
        assert_eq!(bid.builder_index, SELF_BUILD);
        assert_eq!((bid.value, bid.execution_payment), (0, 0));
        assert_eq!(bid.fee_recipient, FEES_TO);
        assert_eq!(bid.gas_limit, GAS_LIMIT);
        let payload = &envelope.payload;
        assert_eq!(payload.block_hash, bid.block_hash);
        assert_eq!(payload.parent_hash, step.state.latest_block_hash);
        assert_eq!(payload.slot_number, step.state.slot);
        let expected = &step.state.payload_expected_withdrawals;
        assert!(payload.withdrawals.to_vec() == expected.to_vec());
        assert_eq!(
            envelope.execution_requests.root(&step.s),
            bid.execution_requests_root
        );
        let message = step.message(envelope, DOMAIN_BEACON_BUILDER, epoch);
        let signed = SignedExecutionPayloadEnvelope {
            message: envelope.clone(),
            signature: self.keys[header.proposer_index as usize]
                .sign(&message)
                .to_bytes(),
            pq_signature: PqSignature::zero(&self.s),
        };
        step.expect_envelope_signature(&signed).unwrap();
        step.settle().unwrap();
    }

    /// The payload committee says whether the last block's payload is there.
    fn judge(&mut self) {
        let mut state = self.state.clone();
        let mut step = Step::new(&self.s, &mut state, &mut self.shared);
        let slot = step.state.slot;
        let mut header = step.state.latest_block_header;
        header.state_root = step.state_root();
        let is_present = self.envelope.is_some();
        let data = PayloadAttestationData {
            beacon_block_root: header.root(&step.s),
            slot,
            payload_present: is_present,
            blob_data_available: is_present,
        };
        let message = step.message(&data, DOMAIN_PTC_ATTESTER, step.epoch_of(slot));
        let mut members = step.ptc(slot).unwrap().to_vec();
        members.sort();
        members.dedup();
        for member in members {
            let signed = PayloadAttestationMessage {
                validator_index: member,
                data,
                signature: self.keys[member as usize].sign(&message).to_bytes(),
                pq_signature: types::Seq::new(Vec::new()),
            };
            assert_eq!(self.pools.payloads.add(&step, &signed, None), Ok(true));
        }
    }

    /// All validators vote for the last block.
    fn vote(&mut self) {
        let mut state = self.state.clone();
        let mut step = Step::new(&self.s, &mut state, &mut self.shared);
        let slot = step.state.slot;
        let mut header = step.state.latest_block_header;
        header.state_root = step.state_root();
        let head = header.root(&self.s);
        let epoch = step.current_epoch();
        let start = step.start_of(epoch).unwrap();
        let mut data = AttestationData {
            slot,
            index: 0,
            beacon_block_root: head,
            source: step.state.current_justified_checkpoint,
            target: Checkpoint {
                epoch,
                root: if start == slot {
                    head
                } else {
                    step.block_root_at(start).unwrap()
                },
            },
        };
        // One attestation for each committee until Electra, and then one for all.
        let mut committees = 0;
        while let Ok(members) = step.committee(slot, committees) {
            let index = committees;
            committees += 1;
            let has_electra = self.s.has(Fork::Electra);
            data.index = if has_electra { 0 } else { index };
            let message = step.message(&data, DOMAIN_BEACON_ATTESTER, epoch);
            for (place, member) in members.iter().enumerate() {
                let signature = self.keys[*member as usize].sign(&message).to_bytes();
                let is_new = if has_electra {
                    let vote = SingleAttestation {
                        committee_index: index,
                        attester_index: *member,
                        data,
                        signature,
                        pq_signature: PqSignature::zero(&self.s),
                    };
                    self.pools.add_vote(&mut step, &vote, None)
                } else {
                    let mut vote = Attestation::zero(&self.s);
                    vote.aggregation_bits = Bits::zeros(members.len());
                    vote.aggregation_bits.set(place, true);
                    vote.data = data;
                    vote.signature = signature;
                    self.pools.attestations.add(&mut step, &vote, None)
                };
                assert_eq!(is_new, Ok(true));
            }
        }
        self.last = if self.s.has(Fork::Electra) {
            1
        } else {
            committees as usize
        };
        self.expected += self.last;
        if !self.s.has(Fork::Altair) || self.s.has(Fork::Izar) {
            return;
        }
        let message = step.message(&head, DOMAIN_SYNC_COMMITTEE, epoch);
        let committee = step.sync_committee_of(slot).pubkeys.to_vec();
        let part = committee.len() / 4;
        for index in 0..COUNT {
            let pubkey = step.state.validators.get(index as usize).unwrap().pubkey;
            for subnet in 0..4 {
                if committee[subnet * part..][..part].contains(&pubkey) {
                    let signed = SyncCommitteeMessage {
                        slot,
                        beacon_block_root: head,
                        validator_index: index,
                        signature: self.keys[index as usize].sign(&message).to_bytes(),
                    };
                    let sync = &mut self.pools.sync;
                    assert_eq!(
                        sync.add_message(&step, &signed, subnet as u64, None),
                        Ok(true)
                    );
                }
            }
        }
    }

    fn message<T: Ssz>(&mut self, object: &T, purpose: [u8; 4], fork: Fork) -> Root {
        let version = self.s.version_of(fork);
        let domain = signing::domain(
            &self.s,
            purpose,
            version,
            self.state.genesis_validators_root,
        );
        signing::signing_root(&self.s, object, &domain)
    }

    fn exit(&mut self, index: u64, fork: Fork) -> SignedVoluntaryExit {
        let mut signed = SignedVoluntaryExit::zero(&self.s);
        signed.message.epoch = self.s.start_of(fork);
        signed.message.validator_index = index;
        let message = self.message(&signed.message, DOMAIN_VOLUNTARY_EXIT, fork);
        signed.signature = self.keys[index as usize].sign(&message).to_bytes();
        signed
    }

    fn change(&mut self, index: u64) -> SignedBlsToExecutionChange {
        let mut signed = SignedBlsToExecutionChange::zero(&self.s);
        signed.message.validator_index = index;
        signed.message.from_bls_pubkey = self.keys[index as usize].public_key().to_bytes();
        signed.message.to_execution_address = [index as u8; 20];
        let purpose = DOMAIN_BLS_TO_EXECUTION_CHANGE;
        let message = self.message(&signed.message, purpose, Fork::Phase0);
        signed.signature = self.keys[index as usize].sign(&message).to_bytes();
        signed
    }

    fn proposer_slashing(&mut self, index: u64, fork: Fork) -> ProposerSlashing {
        let mut slashing = ProposerSlashing::zero(&self.s);
        slashing.signed_header_2.message.body_root = [1; 32];
        for signed in [&mut slashing.signed_header_1, &mut slashing.signed_header_2] {
            signed.message.slot = self.s.start_of(fork) * self.s.slots_per_epoch;
            signed.message.proposer_index = index;
            let message = self.message(&signed.message, DOMAIN_BEACON_PROPOSER, fork);
            signed.signature = self.keys[index as usize].sign(&message).to_bytes();
        }
        slashing
    }
}

#[test]
fn a_chain_through_all_forks() {
    let mut net = network();
    // One epoch more than the forks need, and two for the last checkpoint.
    while net.state.slot < 9 * net.s.slots_per_epoch {
        let next = net.state.slot + 1;
        let slots = net.s.slots_per_epoch;
        if next == 3 * slots + 1 {
            for index in 0..20 {
                let change = net.change(index);
                assert!(net.pools.operations.add_credentials_change(&change));
            }
            let exit = net.exit(30, Fork::Capella);
            assert!(net.pools.operations.add_exit(&exit));
        }
        if next == 6 * slots + 1 {
            // The proposers of some slots are fixed, and who is slashed can't propose.
            let mut index = 40;
            while net.state.proposer_lookahead.contains(&index) {
                index += 1;
            }
            let slashing = net.proposer_slashing(index, Fork::Fulu);
            assert!(net.pools.operations.add_proposer_slashing(&slashing));
            let exit = net.exit(index, Fork::Capella);
            assert!(net.pools.operations.add_exit(&exit));
        }
        assert_eq!(net.next(), Kept::All, "slot {next}");
        net.vote();
    }
    assert_eq!(net.s.fork, Fork::Fulu);
    let count = |name| net.seen.iter().filter(|seen| **seen == name).count();
    assert_eq!(count("change"), 20);
    // Who is slashed doesn't leave as well.
    assert_eq!(count("exit"), 1);
    assert_eq!(count("proposer slashing"), 1);
    // All votes for a slot come with the next block. Only those of the second committee
    // in the last slot before Electra are lost, whose rules only know the first one.
    let slots = net.s.slots_per_epoch as usize;
    assert_eq!(count("attestation"), net.expected - net.last - 1);
    // The first block with a sync aggregate comes after a slot that had no such rule.
    let size = net.s.sync_committee_size as usize;
    assert_eq!(count("sync"), (8 * slots) * size);
    assert_eq!(net.state.finalized_checkpoint.epoch, 7);
    let flags = net.state.previous_epoch_participation.to_vec();
    let full = flags.iter().filter(|flags| **flags == 7).count() as u64;
    // One validator has left. The slashed one still votes until its turn comes.
    assert_eq!(full, COUNT - 1);

    // What is final has no place in the pools any more.
    let mut state = net.state.clone();
    let step = Step::new(&net.s, &mut state, &mut net.shared);
    net.pools.on_finalized(&step);
    let operations = &net.pools.operations;
    assert!(operations.credentials_changes().is_empty());
    assert!(operations.exits().is_empty());
    assert!(operations.proposer_slashings().is_empty());
}

#[test]
fn bad_contents_cost_no_block() {
    let mut net = network();
    // Straight to Fulu, with no blocks before it.
    let slot = 6 * net.s.slots_per_epoch;
    let mut step = Step::new(&net.s, &mut net.state, &mut net.shared);
    step.process_slots(slot).unwrap();
    net.s = step.s.clone();
    net.next();
    net.vote();
    let good = net.change(3);
    let mut bad = net.change(4);
    bad.message.to_execution_address = [9; 20];
    net.pools.operations.add_credentials_change(&good);
    net.pools.operations.add_credentials_change(&bad);
    let (s, mut state, wish, built) = net.start();
    let mut step = Step::new(&s, &mut state, &mut net.shared);
    let contents = net.pools.choose(&mut step).unwrap();
    assert_eq!(contents.bls_to_execution_changes.len(), 2);

    let mut make = |s: &Spec, wish: &Wish, contents: &Contents, built: Option<&BuiltPayload>| {
        make_block(s, &state, &mut net.shared, wish, contents.clone(), built)
    };
    // One wrong signature: all else stays.
    let made = make(&s, &wish, &contents, built.as_ref()).ok().unwrap();
    assert_eq!(made.kept, Kept::Signed);
    let body = &made.block.body;
    assert_eq!(body.bls_to_execution_changes.len(), 1);
    assert_eq!(body.attestations.len(), 1);
    let bits = &body.sync_aggregate.sync_committee_bits;
    assert_eq!(bits.count() as u64, s.sync_committee_size);
    // The same twice breaks a rule, whoever signed it.
    let mut twice = contents.clone();
    twice.bls_to_execution_changes = vec![good.clone(), good.clone()];
    let made = make(&s, &wish, &twice, built.as_ref()).ok().unwrap();
    assert_eq!(made.kept, Kept::Nothing);
    assert!(made.block.body.attestations.is_empty());
    // A wrong sync aggregate goes alone.
    let mut unsynced = contents.clone();
    unsynced.bls_to_execution_changes.clear();
    unsynced.sync_aggregate.sync_committee_bits.set(0, false);
    let made = make(&s, &wish, &unsynced, built.as_ref()).ok().unwrap();
    assert_eq!(made.kept, Kept::Signed);
    let body = &made.block.body;
    assert_eq!(body.sync_aggregate.sync_committee_bits.count(), 0);
    assert_eq!(body.attestations.len(), 1);

    // Without a good reveal or payload there is no block.
    let mut other = wish.clone();
    other.reveal = Reveal::Signature(good.signature);
    let refused = |made: transition::Outcome<Produced>| made.err().unwrap().0;
    let reason = refused(make(&s, &other, &contents, built.as_ref()));
    assert_eq!(reason, "the RANDAO reveal is wrong");
    // Without any there is, for a client that only wants to see it.
    other.reveal = Reveal::Signature(INFINITY_SIGNATURE);
    let made = make(&s, &other, &contents, built.as_ref()).ok().unwrap();
    assert_eq!(made.block.body.randao_reveal, INFINITY_SIGNATURE);
    assert_eq!(made.block.body.attestations.len(), 1);
    let mut late = built.clone().unwrap();
    late.payload.timestamp += 1;
    let reason = refused(make(&s, &wish, &contents, Some(&late)));
    assert_eq!(reason, "a payload has the wrong time");
    assert!(make(&s, &wish, &contents, None).is_err());
}

/// A chain into Gloas, in which some payloads never come and some request something.
#[test]
fn a_chain_with_late_payloads() {
    late_payloads(Fork::Gloas, 10, 4);
}

/// The same chain into Heze. Its first block has the requests of a payload of Gloas.
#[test]
fn a_chain_into_heze() {
    late_payloads(Fork::Heze, 12, 8);
}

fn late_payloads(newest: Fork, epochs: u64, expected_missing: usize) {
    let mut net = network_until(newest);
    let slots = net.s.slots_per_epoch;
    // The first validators get their addresses in Capella, and more than they need, so that
    // there is something to withdraw.
    for index in 0..20 {
        let change = net.change(index);
        assert!(net.pools.operations.add_credentials_change(&change));
    }
    let mut withdrawn = 0;
    let mut missing = 0;
    while net.state.slot < epochs * slots {
        let next = net.state.slot + 1;
        let was_missing = net.s.has(Fork::Gloas) && net.envelope.is_none();
        let last_hash = net.state.latest_block_hash;
        let owed = net.state.payload_expected_withdrawals.to_vec();
        assert_eq!(net.next(), Kept::All, "slot {next}");
        if !net.s.has(Fork::Gloas) {
            net.vote();
            continue;
        }
        let envelope = net.envelope.as_ref().unwrap();
        withdrawn += envelope.payload.withdrawals.len();
        if was_missing {
            // It builds on the payload before, and pays out what the missing one had to.
            missing += 1;
            assert_eq!(envelope.payload.parent_hash, last_hash);
            assert!(envelope.payload.withdrawals.to_vec() == owed);
        }
        net.vote();
        if next % 5 == 0 {
            net.envelope = None;
        }
        net.judge();
    }
    assert_eq!(net.s.fork, newest);
    assert_eq!(missing, expected_missing);
    assert!(withdrawn > 0);
    // All votes come with the next block, and so does what the payload committee says.
    let count = |name| net.seen.iter().filter(|seen| **seen == name).count();
    assert_eq!(count("payload attestation") as u64, (epochs - 7) * slots);
    let last = net.last + 1;
    assert_eq!(count("attestation"), net.expected - last);
    assert!(net.state.finalized_checkpoint.epoch >= epochs - 3);
}

/// What the parent's payload requests comes before all else in a block, and can make an
/// exit invalid that is right without it.
#[test]
fn requests_of_the_parent_come_first() {
    let mut net = network_until(Fork::Gloas);
    let mut step = Step::new(&net.s, &mut net.state, &mut net.shared);
    let slot = 7 * step.s.slots_per_epoch;
    step.process_slots(slot).unwrap();
    net.s = step.s.clone();
    // Validator 5 can leave with a request from its address.
    let mut credentials = [0; 32];
    credentials[0] = 1;
    credentials[12..].copy_from_slice(&[5; 20]);
    let mut state = net.state.clone();
    state.validators.get_mut(5).unwrap().withdrawal_credentials = credentials;
    net.state = state;
    net.envelope = Some(ExecutionPayloadEnvelope::zero(&net.s));
    net.next();

    let pubkey = net.keys[5].public_key().to_bytes();
    let mut requests = ExecutionRequests::zero(&net.s);
    requests.withdrawals.push(WithdrawalRequest {
        source_address: [5; 20],
        validator_pubkey: pubkey,
        amount: 0,
    });
    // As if the last payload had had this request.
    let root = requests.root(&net.s);
    net.state
        .latest_execution_payload_bid
        .execution_requests_root = root;
    net.envelope.as_mut().unwrap().execution_requests = requests.clone();
    net.vote();
    net.judge();
    let exit = net.exit(5, Fork::Capella);
    assert!(net.pools.operations.add_exit(&exit));
    let (s, state, wish, built) = net.start();
    assert!(wish.parent_requests == Some(requests.clone()));

    let mut choose = |is_applied: bool| {
        let mut state = state.clone();
        let mut step = Step::new(&s, &mut state, &mut net.shared);
        if is_applied {
            step.apply_parent_execution_payload(&requests).unwrap();
        }
        net.pools.choose(&mut step).unwrap()
    };
    let naive = choose(false);
    let contents = choose(true);
    assert_eq!(naive.voluntary_exits.len(), 1);
    assert!(contents.voluntary_exits.is_empty());
    let mut make = |wish: &Wish, contents: &Contents, built: Option<&BuiltPayload>| {
        make_block(&s, &state, &mut net.shared, wish, contents.clone(), built)
    };
    let made = make(&wish, &contents, built.as_ref()).ok().unwrap();
    assert_eq!(made.kept, Kept::All);
    assert!(made.block.body.parent_execution_requests == requests);
    let left = made.state.validators.get(5).unwrap().exit_epoch;
    assert!(left != FAR_FUTURE);
    // It costs no block, since the pool's part is judged again after the requests.
    let made = make(&wish, &naive, built.as_ref()).ok().unwrap();
    assert_eq!(made.kept, Kept::Signed);
    assert!(made.block.body.voluntary_exits.is_empty());
    assert_eq!(made.block.body.payload_attestations.len(), 1);
    // The same for a wrong signature of the payload committee.
    let mut forged = contents.clone();
    forged.payload_attestations[0].data.payload_present = false;
    let made = make(&wish, &forged, built.as_ref()).ok().unwrap();
    assert_eq!(made.kept, Kept::Signed);
    assert!(made.block.body.payload_attestations.is_empty());
    assert_eq!(made.block.body.attestations.len(), 1);

    let refused = |made: transition::Outcome<Produced>| made.err().unwrap().0;
    // Other requests than those of the parent's bid.
    let mut other = wish.clone();
    other.parent_requests = Some(ExecutionRequests::zero(&s));
    let reason = refused(make(&other, &contents, built.as_ref()));
    assert_eq!(reason, "a payload's requests aren't those of its bid");
    // A payload that no other node would take.
    let change = |change: fn(&mut ExecutionPayload)| {
        let mut built = built.clone().unwrap();
        change(&mut built.payload);
        built
    };
    let cases = [
        (
            change(|payload| payload.slot_number += 1),
            "a payload is for another slot",
        ),
        (
            change(|payload| payload.timestamp += 1),
            "a payload has the wrong time",
        ),
        (
            change(|payload| payload.parent_hash = [1; 32]),
            "a missing payload can't have requests",
        ),
        (
            change(|payload| payload.prev_randao = [1; 32]),
            "a bid has the wrong randomness",
        ),
        (
            change(|payload| {
                let withdrawal = Withdrawal::zero(&Spec::minimal(Fork::Gloas));
                payload.withdrawals.push(withdrawal);
            }),
            "a payload has the wrong withdrawals",
        ),
        (
            change(|payload| payload.transactions.push(Transaction::new(Vec::new()))),
            "a payload has an empty transaction",
        ),
    ];
    for (built, expected) in cases {
        assert_eq!(refused(make(&wish, &contents, Some(&built))), expected);
    }
}

/// A blob of small numbers.
fn blob(seed: u8) -> Vec<u8> {
    let mut blob = vec![0; kzg::BYTES_PER_BLOB];
    for i in 0..kzg::FIELD_ELEMENTS_PER_BLOB {
        let hash = sha256(&[seed, i as u8, (i >> 8) as u8]);
        blob[32 * i + 1..32 * i + 32].copy_from_slice(&hash[1..]);
    }
    blob
}

#[test]
fn sidecars_fit_their_block() {
    let text = include_str!("../../kzg/trusted_setup_4096.json");
    let setup = Setup::from_json_text(text, true).unwrap();
    let blobs = vec![blob(1), blob(2), blob(3)];
    let mut commitments = Vec::new();
    for blob in &blobs {
        commitments.push(setup.blob_to_kzg_commitment(blob).unwrap());
    }
    let block = |s: &Spec, bundle: &BlobsBundle| {
        let mut signed = SignedBeaconBlock::zero(s);
        signed.message.slot = 5;
        signed.message.body.blob_kzg_commitments = Seq::new(bundle.commitments.clone());
        signed.signature = [7; 96];
        signed
    };

    for fork in [Fork::Deneb, Fork::Electra] {
        let s = Spec::mainnet(fork);
        let mut bundle = BlobsBundle {
            commitments: commitments.clone(),
            proofs: Vec::new(),
            blobs: blobs.clone(),
        };
        assert!(!is_bundle_proved(&s, &setup, &bundle));
        for (blob, commitment) in blobs.iter().zip(&commitments) {
            let proof = setup.compute_blob_kzg_proof(blob, commitment).unwrap();
            bundle.proofs.push(proof);
        }
        assert!(is_bundle_proved(&s, &setup, &bundle));
        let signed = block(&s, &bundle);
        let sidecars = blob_sidecars(&s, &signed, &bundle).unwrap();
        assert_eq!(sidecars.len(), 3);
        for (i, sidecar) in sidecars.iter().enumerate() {
            assert_eq!(sidecar.index, i as u64);
            assert_eq!(sidecar.signed_block_header.signature, [7; 96]);
            assert!(sidecars::is_blob_included(&s, sidecar));
            assert!(sidecars::is_blob_proved(&setup, sidecar));
        }
        assert!(column_sidecars(&s, &signed, &[], &[]).is_none());
        bundle.commitments.swap(0, 1);
        assert!(blob_sidecars(&s, &signed, &bundle).is_none());
        assert!(!is_bundle_proved(&s, &setup, &bundle));
    }

    let mut s = Spec::mainnet(Fork::Fulu);
    for fork in FORKS {
        s.epochs[fork.index()] = if fork <= Fork::Fulu { 0 } else { FAR_FUTURE };
    }
    let prover = CellProver::new(&setup);
    let mut bundle = BlobsBundle {
        commitments,
        proofs: Vec::new(),
        blobs,
    };
    let mut cells = Vec::new();
    for blob in &bundle.blobs {
        let (of_blob, proofs) = prover.compute_cells_and_kzg_proofs(&setup, blob).unwrap();
        assert!(of_blob == setup.compute_cells(blob).unwrap());
        cells.push(of_blob);
        bundle.proofs.extend(proofs);
    }
    assert!(is_bundle_proved(&s, &setup, &bundle));
    let signed = block(&s, &bundle);
    let columns = column_sidecars(&s, &signed, &cells, &bundle.proofs).unwrap();
    assert_eq!(columns.len(), 128);
    let root = signed.message.root(&s);
    assert!(sidecars::are_columns_available(&s, &setup, &root, &columns));
    for column in &columns {
        assert!(sidecars::is_column_whole(&s, column, &bundle.commitments));
        assert!(sidecars::is_column_included(&s, column));
    }
    assert!(blob_sidecars(&s, &signed, &bundle).is_none());
    assert!(column_sidecars(&s, &signed, &cells[1..], &bundle.proofs).is_none());
    assert!(column_sidecars(&s, &signed, &cells, &bundle.proofs[1..]).is_none());
    cells[2].pop();
    assert!(column_sidecars(&s, &signed, &cells, &bundle.proofs).is_none());
    bundle.proofs.swap(5, 6);
    assert!(!is_bundle_proved(&s, &setup, &bundle));

    // From Gloas on, they only name the block.
    let gloas = s.at(Fork::Gloas);
    assert!(late_column_sidecars(&s, 5, &root, &cells, &bundle.proofs).is_none());
    assert!(late_column_sidecars(&gloas, 5, &root, &cells, &bundle.proofs).is_none());
    cells[2] = setup.compute_cells(&bundle.blobs[2]).unwrap();
    let late = late_column_sidecars(&gloas, 5, &root, &cells, &bundle.proofs).unwrap();
    assert_eq!(late.len(), 128);
    for (column, before) in late.iter().zip(&columns) {
        assert_eq!((column.slot, column.beacon_block_root), (5, root));
        assert_eq!(column.index, before.index);
        assert!(column.column == before.column);
        assert!(column.kzg_commitments.is_empty());
        assert!(sidecars::is_column_whole(
            &gloas,
            column,
            &bundle.commitments
        ));
    }
    assert!(late_column_sidecars(&gloas, 5, &root, &cells, &bundle.proofs[1..]).is_none());
    assert!(late_column_sidecars(&gloas, 5, &root, &[], &[]) == Some(Vec::new()));
    let empty = block(&s, &BlobsBundle::default());
    assert!(column_sidecars(&s, &empty, &[], &[]) == Some(Vec::new()));
}

#[test]
fn errands() {
    let attributes = PayloadAttributes {
        timestamp: 1,
        prev_randao: [1; 32],
        suggested_fee_recipient: FEES_TO,
        withdrawals: Vec::new(),
        parent_beacon_block_root: [2; 32],
        slot_number: 5,
        target_gas_limit: GAS_LIMIT,
    };
    let start = 1_000_000;
    let new = || Errand::new([3; 32], attributes.clone(), start, 12_000);
    let mut s = Spec::mainnet(Fork::Heze);
    assert_eq!(Errand::lead_ms(&s), 4000);
    s.eip8288 = true;
    assert_eq!(Errand::lead_ms(&s.at(Fork::Gloas)), 4000);
    let mut proof = Errand::for_slot(&s, [3; 32], attributes.clone(), start);
    assert_eq!(proof.next(start - 8001), Next::Wait(1));
    assert_eq!(proof.next(start - 8000), Next::Order);
    proof.ordered(start - 7900, [1; 8]);
    assert_eq!(proof.next(start - 1), Next::Wait(1));
    assert_eq!(proof.next(start), Next::Fetch([1; 8]));
    assert_eq!(proof.gives_up_at(), new().gives_up_at());
    // In time: ordered four seconds before the slot, and fetched when it starts.
    let mut errand = new();
    assert_eq!(errand.next(start - 5000), Next::Wait(1000));
    assert_eq!(errand.next(start - 4000), Next::Order);
    errand.ordered(start - 3900, [1; 8]);
    assert_eq!(errand.next(start - 3900), Next::Wait(3900));
    assert_eq!(errand.next(start), Next::Fetch([1; 8]));
    // It doesn't answer, so there is a second try, and then a new order.
    errand.failed(start + 10, false);
    assert_eq!(errand.next(start + 10), Next::Wait(25));
    assert_eq!(errand.next(start + 35), Next::Fetch([1; 8]));
    errand.failed(start + 40, false);
    assert_eq!(errand.next(start + 40), Next::Wait(50));
    assert_eq!(errand.next(start + 90), Next::Order);
    errand.ordered(start + 100, [2; 8]);
    assert_eq!(errand.next(start + 100), Next::Wait(500));
    assert_eq!(errand.next(start + 600), Next::Fetch([2; 8]));
    // It was started again, and doesn't know the payload any more.
    errand.failed(start + 610, true);
    assert_eq!(errand.next(start + 640), Next::Order);
    // It's down, and the pauses get longer until it's too late.
    let mut asked = 0;
    let mut now = start + 640;
    loop {
        match errand.next(now) {
            Next::Order => {
                errand.failed(now, false);
                asked += 1;
            }
            Next::Wait(time) => now += time,
            Next::Fetch(_) => panic!("there is nothing to fetch"),
            Next::GiveUp => break,
        }
    }
    assert!((3..10).contains(&asked), "{asked}");
    assert!(now >= start + 2000 && now < start + 2400, "{now}");
    // An order that comes late gets some time, too.
    let mut errand = new();
    assert_eq!(errand.next(start + 700), Next::Order);
    errand.ordered(start + 710, [4; 8]);
    assert_eq!(errand.next(start + 710), Next::Wait(500));

    assert!(errand.is_for(&[3; 32], &attributes));
    assert!(!errand.is_for(&[4; 32], &attributes));
    let mut other = attributes.clone();
    other
        .withdrawals
        .push(Withdrawal::zero(&Spec::minimal(Fork::Fulu)));
    assert!(!errand.is_for(&[3; 32], &other));
}

impl Network {
    /// Makes the next block twice, once with its payload and once blinded with only the
    /// payload's header, and finds both the same.
    fn blinded_is_the_same(&mut self) {
        let (s, state, wish, built) = self.start();
        let Some(mut built) = built else {
            return;
        };
        // The roots of transactions have to be right too.
        built.payload.transactions = Seq::new(vec![Seq::new(vec![2, 0xf8, 1])]);
        let contents = {
            let mut state = state.clone();
            let mut step = Step::new(&s, &mut state, &mut self.shared);
            self.pools.choose(&mut step).unwrap()
        };
        let full = make_block(
            &s,
            &state,
            &mut self.shared,
            &wish,
            contents.clone(),
            Some(&built),
        );
        let full = full.unwrap();
        let offer = Offer {
            header: types::builder::header_of(&s, &built.payload),
            commitments: built.blobs.commitments.clone(),
            requests: built.requests.clone(),
        };
        let made = make_blinded_block(
            &s,
            &state,
            &mut self.shared,
            &wish,
            contents.clone(),
            &offer,
        );
        let (blinded, made) = made.unwrap();
        assert!(
            blinded.root(&s) == full.block.root(&s),
            "slot {}",
            state.slot
        );
        assert!(blinded.state_root == full.block.state_root);
        assert!(encode(&s, &made.state) == encode(&s, &full.state));
        let signed = builder::SignedBlindedBeaconBlock {
            message: blinded,
            signature: [7; 96],
        };
        let unblinded = unblind(&s, &signed, &built.payload).unwrap();
        assert!(unblinded.message == full.block);
        assert!(unblinded.signature == signed.signature);
        // Another payload isn't the one that was signed.
        let mut other = built.payload.clone();
        other.transactions.push(Seq::new(vec![1]));
        assert!(unblind(&s, &signed, &other).is_none());
        // A builder that pays out other withdrawals gets no block.
        if s.has(Fork::Capella) {
            let mut wrong = offer.clone();
            wrong.header.withdrawals_root = [1; 32];
            let made = make_blinded_block(&s, &state, &mut self.shared, &wish, contents, &wrong);
            assert!(made.is_err());
        }
    }
}

#[test]
fn blinded_blocks_are_the_full_ones() {
    let mut net = network();
    let mut checked = 0;
    while net.state.slot < 7 * net.s.slots_per_epoch {
        let (s, _) = net.at_next();
        if s.has(Fork::Bellatrix) {
            net.blinded_is_the_same();
            checked += 1;
        }
        assert_eq!(net.next(), Kept::All);
        net.vote();
    }
    assert_eq!(net.s.fork, Fork::Fulu);
    assert!(checked > 4 * net.s.slots_per_epoch);
}

/// A block of Gloas can take the bid of a builder, who publishes the payload after it: there
/// is nothing for the proposer to sign but the block, and the builder owes the proposer.
#[test]
fn blocks_take_bids_of_builders() {
    let mut net = network_until(Fork::Gloas);
    while net.state.finalized_checkpoint.epoch < 1 || !net.s.has(Fork::Gloas) {
        net.next();
        net.vote();
        if net.s.has(Fork::Gloas) {
            net.judge();
        }
    }
    let builder_key = key(1000);
    net.state.builders.push(Builder {
        pubkey: builder_key.public_key().to_bytes(),
        version: PAYLOAD_BUILDER_VERSION,
        execution_address: [0xbb; 20],
        balance: 100 * ETH,
        deposit_epoch: 0,
        withdrawable_epoch: FAR_FUTURE,
        pq_pubkey: [0; 40],
    });
    let (s, mut state, wish, built) = net.start();
    let built = built.unwrap();
    let contents = Contents::empty(&s);
    let mut signed = SignedExecutionPayloadBid::zero(&s);
    let bid = &mut signed.message;
    bid.parent_block_hash = built.payload.parent_hash;
    bid.parent_block_root = state.latest_block_header.root(&s);
    bid.block_hash = [0xcc; 32];
    bid.prev_randao = built.payload.prev_randao;
    bid.fee_recipient = FEES_TO;
    bid.gas_limit = GAS_LIMIT;
    bid.builder_index = 0;
    bid.slot = state.slot;
    bid.value = 2 * ETH;
    bid.execution_requests_root = ExecutionRequests::zero(&s).root(&s);
    let epoch = state.slot / s.slots_per_epoch;
    let mut copy = state.clone();
    let step = Step::new(&s, &mut copy, &mut net.shared);
    let root = step.message(&signed.message, DOMAIN_BEACON_BUILDER, epoch);
    signed.signature = builder_key.sign(&root).to_bytes();

    // A bid that isn't a builder's, or is for another slot, makes no block here.
    for change in [
        |bid: &mut ExecutionPayloadBid| bid.builder_index = SELF_BUILD,
        |bid: &mut ExecutionPayloadBid| bid.slot += 1,
    ] {
        let mut wrong = signed.clone();
        change(&mut wrong.message);
        let made =
            make_block_with_bid(&s, &state, &mut net.shared, &wish, contents.clone(), &wrong);
        assert!(made.is_err());
    }
    // Nor one whose builder hasn't signed it.
    let mut unsigned = signed.clone();
    unsigned.signature = INFINITY_SIGNATURE;
    let made = make_block_with_bid(
        &s,
        &state,
        &mut net.shared,
        &wish,
        contents.clone(),
        &unsigned,
    );
    assert!(made.is_err());

    let made = make_block_with_bid(&s, &state, &mut net.shared, &wish, contents, &signed).unwrap();
    assert!(made.envelope.is_none());
    assert!(made.block.body.signed_execution_payload_bid == signed);
    let block = net.sign(&s, &mut state, made.block);
    let mut shared = Shared::new();
    let mut step = Step::new(&s, &mut state, &mut shared);
    step.apply(&block).unwrap();
    assert!(encode(&s, &state) == encode(&s, &made.state));
    // The builder owes the proposer once the block is in.
    let place = (s.slots_per_epoch + state.slot % s.slots_per_epoch) as usize;
    let payment = state.builder_pending_payments.get(place).unwrap();
    assert_eq!(payment.withdrawal.amount, 2 * ETH);
    assert_eq!(payment.withdrawal.fee_recipient, FEES_TO);
}
