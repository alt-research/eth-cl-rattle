// The start of Izar, when the head is still from before it. The official tests start after it.

use crate::gate::{Claim, Gate, Refusal};
use crate::seen::Seen;
use fork_choice::Store;
use types::network::{
    PayloadAttestationMessage, SignedAggregateAndProof, SignedContributionAndProof,
    SignedProposerPreferences, SingleAttestation, SyncCommitteeMessage,
};
use types::{
    Aside, Attestation, AttesterSlashing, BeaconBlock, BeaconState, Bits, FAR_FUTURE, Fork,
    PqSignature, Seq, SignedBeaconBlock, SignedBeaconBlockHeader, SignedBlsToExecutionChange,
    SignedVoluntaryExit, Spec, Ssz, Validator, ValidatorPqRegistration, shape,
};

const COUNT: u64 = 64;
/// Who proposes all blocks as far as the first state knows.
const EARLY_PROPOSER: u64 = 63;

/// A chain with only its first block, and Izar from epoch 1 on.
fn store_before_izar() -> Store {
    let mut s = Spec::minimal(Fork::Heze);
    s.epochs = [0; 10];
    s.epochs[Fork::Izar as usize] = 1;
    s.core_size = 40;
    s.orbit_size = 8;
    s.checks_signatures = false;
    s.fork = Fork::Heze;
    let mut state = BeaconState::zero(&s);
    for index in 0..COUNT {
        state.validators.push(Validator {
            pubkey: [index as u8 + 1; 48],
            withdrawal_credentials: [1; 32],
            effective_balance: 32_000_000_000,
            activation_eligibility_epoch: 0,
            activation_epoch: 0,
            exit_epoch: FAR_FUTURE,
            withdrawable_epoch: FAR_FUTURE,
            aside: Aside::default(),
        });
        state.balances.push(32_000_000_000);
        state.previous_epoch_participation.push(0);
        state.current_epoch_participation.push(0);
        state.inactivity_scores.push(0);
        state
            .validator_pq_registrations
            .push(ValidatorPqRegistration {
                validator_index: index,
                pq_data: [index as u8 + 1; 80],
                target_index: index,
                sweep_threshold: 0,
                slot: 0,
            });
    }
    for proposer in state.proposer_lookahead.iter_mut() {
        *proposer = EARLY_PROPOSER;
    }
    let mut block = BeaconBlock::zero(&s);
    block.state_root = state.root(&s);
    Store::new(&s, state, &block).unwrap()
}

/// Asks at the start of a slot.
fn at_slot<T>(store: &mut Store, seen: &mut Seen, slot: u64, ask: impl Fn(&mut Gate) -> T) -> T {
    let time = store.genesis_time_ms + slot * store.s.slot_duration_ms;
    store.on_tick(time);
    ask(&mut Gate::new(store, seen, time))
}

#[test]
fn signatures_are_checked_with_the_keys_of_their_epoch() {
    let mut store = store_before_izar();
    let mut seen = Seen::default();
    let slots = store.s.slots_per_epoch;
    let none = PqSignature::zero(&store.s.at(Fork::Izar));
    let other_side = Err(Refusal::Ignore(
        "a message is from the other side of Izar's start",
    ));
    for (slot, epoch, expected) in [
        (slots - 1, 0, Ok(())),
        // The first block of Izar can come a little early, but no message comes much earlier.
        (slots - 1, 1, Ok(())),
        (slots - 1, 2, other_side),
        (slots, 0, other_side),
        (slots, 1, Ok(())),
    ] {
        let verdict = at_slot(&mut store, &mut seen, slot, |gate| {
            let claim = Claim {
                message: [0; 32],
                signature: &[0; 96],
                pq_signature: &none,
            };
            gate.check_signer(3, epoch, &claim)
        });
        assert_eq!(verdict, expected, "slot {slot}, epoch {epoch}");
    }
}

#[test]
fn duties_are_those_of_the_epoch() {
    let mut store = store_before_izar();
    let mut seen = Seen::default();
    let slots = store.s.slots_per_epoch;
    for (epoch, fork) in [(0, Fork::Heze), (1, Fork::Izar)] {
        let found = at_slot(&mut store, &mut seen, slots, |gate| {
            gate.at_duties(epoch, |step| Ok(step.s.fork))
        });
        assert_eq!(found, Ok(fork));
    }
}

#[test]
fn izar_draws_its_first_proposers_again() {
    let mut store = store_before_izar();
    let mut seen = Seen::default();
    let slots = store.s.slots_per_epoch;
    let last = at_slot(&mut store, &mut seen, slots, |gate| {
        gate.proposer_after(0, slots - 1)
    });
    assert_eq!(last, Ok(EARLY_PROPOSER));
    let mut drawn = Vec::new();
    for slot in slots..2 * slots {
        let proposer = at_slot(&mut store, &mut seen, slot, |gate| {
            gate.proposer_after(0, slot)
        });
        drawn.push(proposer.unwrap());
    }
    assert!(drawn.iter().any(|it| *it != EARLY_PROPOSER), "{drawn:?}");
}

#[test]
fn only_an_accepted_vote_makes_the_next_one_known() {
    let mut store = store_before_izar();
    let mut seen = Seen::new();
    let s = store.s.at(Fork::Heze);
    let root = store.entries[0].root;
    at_slot(&mut store, &mut seen, 0, |gate| {
        let mut vote = SingleAttestation::zero(&s);
        vote.data.beacon_block_root = root;
        vote.data.target.root = root;
        vote.attester_index = gate
            .at_duties(0, |step| {
                Ok(step.committees(0).unwrap().members(&s, 0, 0)[0])
            })
            .unwrap();
        // Committee members fit in 32 bits. A vote carries a full index.
        let mut other_index = vote.clone();
        other_index.attester_index += 1 << 32;
        assert_eq!(
            gate.single_attestation(&other_index, 0),
            Err(Refusal::Reject("an attester isn't in the committee"))
        );
        let bad = gate.single_attestation_unsettled(&vote, 0).unwrap();
        assert!(matches!(gate.settle(bad, false), Err(Refusal::Reject(_))));
        // Two copies waiting for the same batch. Only the first one counts.
        let first = gate.single_attestation_unsettled(&vote, 0).unwrap();
        let other = gate.single_attestation_unsettled(&vote, 0).unwrap();
        assert_eq!(gate.settle(first, true), Ok(()));
        let known = Err(Refusal::Known("a validator has attested already"));
        assert_eq!(gate.settle(other, true), known);
        // The duplicate check comes before the subnet check.
        assert_eq!(gate.single_attestation(&vote, 1), known);
        let mut next = vote.clone();
        next.data.target.epoch = 1;
        assert_ne!(gate.single_attestation(&next, 0), known);

        // The slasher still needs signed conflicts. A wrong subnet must not
        // use up one of its checks.
        gate.seen.watch();
        assert!(matches!(
            gate.single_attestation(&vote, 1),
            Err(Refusal::Reject(_))
        ));
        assert_eq!(gate.seen.known_checks, 0);
        vote.data.source.root = [1; 32];
        let conflict = gate.single_attestation_unsettled(&vote, 0).unwrap();
        assert_eq!(gate.settle(conflict, true), known);
        assert_eq!(gate.seen.known_checks, 1);
        assert_eq!(gate.seen.take_signed().len(), 1);
    });
}

#[test]
fn votes_end_with_the_last_epoch_before_izar() {
    let mut store = store_before_izar();
    let mut seen = Seen::default();
    let slots = store.s.slots_per_epoch;
    let heze = store.s.at(Fork::Heze);
    let root = store.entries[0].root;

    let mut vote = SingleAttestation::zero(&heze);
    vote.data.slot = slots - 1;
    vote.data.beacon_block_root = root;
    vote.data.target.root = root;
    let mut payload_vote = PayloadAttestationMessage::zero(&heze);
    payload_vote.data.slot = slots - 1;
    let mut aggregate = SignedAggregateAndProof::zero(&heze);
    aggregate.message.aggregate = Attestation::zero(&heze);
    aggregate.message.aggregate.data = vote.data;
    let mut sync_message = SyncCommitteeMessage::zero(&heze);
    sync_message.slot = slots - 1;
    let mut contribution = SignedContributionAndProof::zero(&heze);
    contribution.message.contribution.slot = slots - 1;
    let bits = &mut contribution.message.contribution.aggregation_bits;
    bits.set(0, true);
    let exit = SignedVoluntaryExit::zero(&heze);
    let change = SignedBlsToExecutionChange::zero(&heze);

    let ask = |gate: &mut Gate| {
        [
            gate.single_attestation(&vote, 0),
            gate.payload_attestation(&payload_vote),
            gate.aggregate(&aggregate),
            gate.sync_message(&sync_message, 0),
            gate.contribution(&contribution),
            gate.voluntary_exit(&exit),
            gate.credentials_change(&change),
        ]
    };
    let ends = [
        "an attestation is from the other side of Izar's start",
        "a payload attestation is from the other side of Izar's start",
        "votes aren't put together from Izar on",
        "there are no sync committees from Izar on",
        "there are no sync committees from Izar on",
        "exits come from the execution layer from Izar on",
        "withdrawal addresses can't be set from Izar on",
    ];
    // Something else may be wrong with them before.
    let before = at_slot(&mut store, &mut seen, slots - 1, ask);
    let after = at_slot(&mut store, &mut seen, slots, ask);
    for i in 0..ends.len() {
        assert_ne!(before[i], Err(Refusal::Ignore(ends[i])), "{i}");
        assert_eq!(after[i], Err(Refusal::Ignore(ends[i])), "{i}");
    }
}

#[test]
fn nobody_knows_the_proposers_of_izars_first_epoch() {
    let mut store = store_before_izar();
    let mut seen = Seen::default();
    let slots = store.s.slots_per_epoch;
    let mut signed = SignedProposerPreferences::zero(&store.s);
    signed.message.dependent_root = store.entries[0].root;
    let unknown = Err(Refusal::Ignore(
        "a proposer's slot is in the first epoch of Izar",
    ));
    for (slot, is_refused) in [
        (slots - 1, false),
        (slots, true),
        (2 * slots - 1, true),
        (2 * slots, false),
    ] {
        signed.message.proposal_slot = slot;
        let verdict = at_slot(&mut store, &mut seen, slots - 2, |gate| {
            gate.proposer_preferences(&signed)
        });
        assert_eq!(verdict == unknown, is_refused, "{slot}: {verdict:?}");
    }
}

#[test]
fn a_late_header_is_checked_with_its_parents_keys() {
    let mut store = store_before_izar();
    let mut seen = Seen::default();
    let slots = store.s.slots_per_epoch;
    let mut signed = SignedBeaconBlockHeader::zero(&store.s);
    signed.message.slot = slots - 1;
    signed.message.proposer_index = EARLY_PROPOSER;
    signed.message.parent_root = store.entries[0].root;
    let verdict = at_slot(&mut store, &mut seen, slots, |gate| {
        gate.check_header(&signed)
    });
    assert_eq!(verdict, Ok(0));
}

#[test]
fn a_known_header_with_another_signature_is_checked_again() {
    let mut store = store_before_izar();
    let mut seen = Seen::default();
    let slots = store.s.slots_per_epoch;
    let izar = store.s.at(Fork::Izar);
    let mut signed = SignedBeaconBlockHeader::zero(&izar);
    signed.message.slot = slots;
    signed.message.parent_root = store.entries[0].root;
    signed.message.proposer_index = at_slot(&mut store, &mut seen, slots, |gate| {
        gate.proposer_after(0, slots)
    })
    .unwrap();
    let check = |gate: &mut Gate| gate.check_header(&signed);
    assert_eq!(at_slot(&mut store, &mut seen, slots, check), Ok(0));

    // From here on, signatures count. This one is no signature, but it is known.
    store.s.checks_signatures = true;
    assert_eq!(at_slot(&mut store, &mut seen, slots, check), Ok(0));
    let mut other = signed.clone();
    other.pq_signature = Seq::new(vec![1; signed.pq_signature.len()]);
    let verdict = at_slot(&mut store, &mut seen, slots, |gate| {
        gate.check_header(&other)
    });
    assert_eq!(verdict, Err(Refusal::Reject("a signature is wrong")));
}

/// Signatures that are none, but take the place of some.
fn some_signatures(s: &Spec, count: usize) -> Seq<PqSignature, shape::PqSignatures> {
    Seq::new(vec![PqSignature::zero(s); count])
}

/// A block whose votes have another number of signatures than of attesters is refused, before
/// anything else about it is known.
#[test]
fn each_vote_in_a_block_has_one_signature() {
    let mut store = store_before_izar();
    let mut seen = Seen::default();
    let slots = store.s.slots_per_epoch;
    let izar = store.s.at(Fork::Izar);
    // The signatures of an attestation with three votes, and of the two in a slashing with two
    // attesters and one.
    for (counts, is_refused) in [
        ([3, 2, 1], false),
        ([2, 2, 1], true),
        ([4, 2, 1], true),
        ([0, 2, 1], true),
        ([3, 1, 1], true),
        ([3, 3, 1], true),
        ([3, 2, 0], true),
        ([3, 2, 2], true),
        ([3, 1, 2], true),
    ] {
        let mut attestation = Attestation::zero(&izar);
        attestation.aggregation_bits = Bits::zeros(8);
        for place in [0, 3, 7] {
            attestation.aggregation_bits.set(place, true);
        }
        attestation.pq_signatures = some_signatures(&izar, counts[0]);
        let mut slashing = AttesterSlashing::zero(&izar);
        slashing.attestation_1.attesting_indices = Seq::new(vec![4, 5]);
        slashing.attestation_1.pq_signatures = some_signatures(&izar, counts[1]);
        slashing.attestation_2.attesting_indices = Seq::new(vec![4]);
        slashing.attestation_2.pq_signatures = some_signatures(&izar, counts[2]);
        let mut signed = SignedBeaconBlock::zero(&izar);
        signed.message.slot = slots;
        signed.message.parent_root = [1; 32];
        signed.message.body.attestations = Seq::new(vec![attestation]);
        signed.message.body.attester_slashings = Seq::new(vec![slashing]);
        let (verdict, root) = at_slot(&mut store, &mut seen, slots, |gate| {
            let mut root = None;
            (gate.block_with_root(&signed, &mut root), root)
        });
        let refused = Err(Refusal::Reject(
            "a block has votes with too few or too many signatures",
        ));
        assert_eq!(verdict == refused, is_refused, "{counts:?}: {verdict:?}");
        assert!(is_refused || matches!(verdict, Err(Refusal::Ignore(_))));
        // The root is only worked out for a block that gets so far.
        let expected = (!is_refused).then(|| signed.message.root(&izar));
        assert_eq!(root, expected);
    }
}

#[test]
fn attesters_can_be_slashed_again_with_few_signatures() {
    let mut store = store_before_izar();
    store.s.attester_slashings_disabled_epoch = 0;
    let mut seen = Seen::default();
    let slots = store.s.slots_per_epoch;
    let izar = store.s.at(Fork::Izar);
    let most = izar.max_attester_slashing_signatures_per_block;
    let slashing = |signatures: u64| {
        let mut slashing = AttesterSlashing::zero(&izar);
        slashing.attestation_1.attesting_indices = Seq::new((0..signatures - 1).collect());
        slashing.attestation_1.pq_signatures = some_signatures(&izar, signatures as usize - 1);
        slashing.attestation_2.attesting_indices = Seq::new(vec![0]);
        slashing.attestation_2.pq_signatures = some_signatures(&izar, 1);
        slashing
    };
    let off = Err(Refusal::Ignore("attesters can't be slashed until Izar"));
    let many = Err(Refusal::Reject(
        "a proof against attesters has too many signatures",
    ));
    // The clocks of others can be half a second ahead, which is less than a slot.
    let before = at_slot(&mut store, &mut seen, slots - 1, |gate| {
        gate.attester_slashing(&slashing(most + 1))
    });
    assert_eq!(before, off);
    for (count, is_refused) in [(most, false), (most + 1, true)] {
        let after = at_slot(&mut store, &mut seen, slots, |gate| {
            gate.attester_slashing(&slashing(count))
        });
        assert_ne!(after, off);
        assert_eq!(after == many, is_refused, "{count}: {after:?}");
    }

    // The same bound holds for a block, also if its parent isn't known.
    let mut signed = SignedBeaconBlock::zero(&izar);
    signed.message.slot = slots;
    signed.message.parent_root = [1; 32];
    for (count, expected) in [
        (most, None),
        (
            most + 1,
            Some(Refusal::Reject("a block has too many signatures")),
        ),
    ] {
        signed.message.body.attester_slashings = Seq::new(vec![slashing(count)]);
        let verdict = at_slot(&mut store, &mut seen, slots, |gate| gate.block(&signed));
        match expected {
            Some(refusal) => assert_eq!(verdict, Err(refusal)),
            None => assert!(matches!(verdict, Err(Refusal::Ignore(_))), "{verdict:?}"),
        }
    }
}
