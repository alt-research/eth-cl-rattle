// Blocks from Izar on: every vote with its own signature, secrets instead of signed epochs, and
// attesters that can be slashed again. Signatures aren't checked here, since nobody can sign.

use super::*;
use hashes::shake256;

/// How many slots the validators have secrets for.
const SLOTS: usize = 256;

fn secret(validator: u64, slot: usize) -> [u8; 40] {
    let mut secret = [7; 40];
    secret[..8].copy_from_slice(&validator.to_le_bytes());
    secret[8..16].copy_from_slice(&slot.to_le_bytes());
    secret
}

fn leaf(validator: u64, slot: usize) -> [u8; 40] {
    let mut message = b"VRF_LEAF".to_vec();
    message.extend_from_slice(&secret(validator, slot));
    message.extend_from_slice(&slot.to_le_bytes());
    shake256(&message)
}

/// The proof for a slot, and the root of the tree. It only has the leaves of the first slots.
/// The branches with all others are made up.
fn prove(validator: u64, slot: usize) -> (VrfProof, [u8; 40]) {
    let mut row: Vec<[u8; 40]> = (0..SLOTS).map(|slot| leaf(validator, slot)).collect();
    let mut proof = vec![secret(validator, slot)];
    let mut place = slot;
    for _ in 0..32 {
        proof.push(row.get(place ^ 1).copied().unwrap_or([3; 40]));
        place /= 2;
        row = row
            .chunks(2)
            .map(|pair| {
                let mut both = pair[0].to_vec();
                both.extend_from_slice(pair.get(1).unwrap_or(&[3; 40]));
                shake256(&both)
            })
            .collect();
    }
    (Seq::new(proof), row[0])
}

pub fn reveal(validator: u64, slot: u64) -> Reveal {
    Reveal::Secret(prove(validator, slot as usize).0)
}

/// A chain that is one slot before Izar. All 64 validators have the new keys, and vote in each
/// epoch, 8 of them as the orbit.
fn before_izar() -> Network {
    let mut net = network_until(Fork::Izar);
    net.s.checks_signatures = false;
    net.s.core_size = COUNT - 8;
    net.s.orbit_size = 8;
    let last = net.s.start_of(Fork::Izar) * net.s.slots_per_epoch - 1;
    for index in 0..20 {
        let change = net.change(index);
        assert!(net.pools.operations.add_credentials_change(&change));
    }
    while net.state.slot < last {
        net.next();
        net.vote();
        if net.s.has(Fork::Gloas) {
            net.judge();
        }
        if net.s.has(Fork::Heze) && net.state.validator_pq_registrations.is_empty() {
            for index in 0..COUNT {
                let mut pq_data = [index as u8 + 1; 80];
                pq_data[40..].copy_from_slice(&prove(index, 0).1);
                let registrations = &mut net.state.validator_pq_registrations;
                registrations.push(ValidatorPqRegistration {
                    validator_index: index,
                    pq_data,
                    target_index: index,
                    sweep_threshold: 0,
                    slot: 0,
                });
            }
        }
    }
    net
}

#[test]
fn a_chain_into_izar() {
    let mut net = before_izar();
    assert_eq!(net.s.fork, Fork::Heze);
    let (seen, expected) = (net.seen.len(), net.expected);
    let slots = net.s.slots_per_epoch;
    let start = net.s.start_of(Fork::Izar);
    let mut withdrawn = 0;
    let mut late = 0;
    while net.state.slot < (start + 5) * slots {
        let next = net.state.slot + 1;
        assert_eq!(net.next(), Kept::All, "slot {next}");
        assert!(net.s.has(Fork::Izar));
        let envelope = net.envelope.as_ref().unwrap();
        withdrawn += envelope.payload.withdrawals.len();
        net.vote();
        if next % 5 == 0 {
            net.envelope = None;
            late += 1;
        }
    }
    assert!(withdrawn > 0 && late > 0);
    // Every vote is in the next block, but the last ones, and those before the first block of
    // Izar, whose signatures are of the old kind.
    let of_izar = &net.seen[seen..];
    assert!(of_izar.iter().all(|name| *name == "attestation"));
    assert_eq!(of_izar.len(), net.expected - expected - 1);
    let flags = net.state.previous_epoch_participation.to_vec();
    assert!(flags.iter().all(|flags| *flags == 7));
    assert_eq!(net.state.finalized_checkpoint.epoch, start + 3);
}

#[test]
fn only_the_proposers_own_secret_makes_a_block() {
    let mut net = before_izar();
    net.next();
    net.vote();
    let (s, mut state, wish, built) = net.start();
    let mut step = Step::new(&s, &mut state, &mut net.shared);
    let proposer = step.proposer().unwrap();
    let slot = step.state.slot;
    let requests = wish.parent_requests.clone().unwrap();
    let mut looked_at = step.state.clone();
    let mut look = Step::new(&s, &mut looked_at, step.shared);
    look.apply_parent_execution_payload(&requests).unwrap();
    let contents = net.pools.choose(&mut look).unwrap();
    assert_eq!(contents.attestations.len(), 1);
    let mut make = |reveal: Reveal| {
        let wish = Wish {
            reveal,
            ..wish.clone()
        };
        let built = built.as_ref();
        make_block(&s, &state, &mut net.shared, &wish, contents.clone(), built)
    };
    let made = make(reveal(proposer, slot)).unwrap();
    assert!(made.kept == Kept::All);
    // The block goes there and back, and nobody has to sign its own bid.
    let block = made.block;
    let bid = &block.body.signed_execution_payload_bid;
    assert!(bid.pq_signature.to_vec() == [0; 2264]);
    let bytes = encode(&s, &block);
    assert!(BeaconBlock::read(&s, &bytes).unwrap() == block);
    for wrong in [
        reveal(proposer, slot + 1),
        reveal(proposer ^ 1, slot),
        Reveal::Secret(VrfProof::zero(&s)),
        Reveal::Signature([1; 96]),
        // Nothing can stand for a secret.
        Reveal::Signature(INFINITY_SIGNATURE),
    ] {
        let reason = make(wrong).err().unwrap().0;
        assert_eq!(reason, "the RANDAO reveal is wrong");
    }
    // Before Izar, a secret is as wrong.
    let mut net = network_until(Fork::Electra);
    let (s, state, mut wish, _) = net.start();
    wish.reveal = reveal(proposer, 1);
    let contents = Contents::empty(&s);
    let made = make_block(&s, &state, &mut net.shared, &wish, contents, None);
    assert_eq!(made.err().unwrap().0, "the RANDAO reveal is wrong");
}

#[test]
fn attesters_are_slashed_again() {
    let mut net = before_izar();
    net.next();
    net.vote();
    let mut slashing = AttesterSlashing::zero(&net.s);
    let slots = net.s.slots_per_epoch;
    let epoch = net.state.slot / slots;
    // Only two of them voted twice.
    for (attestation, names) in [
        (&mut slashing.attestation_1, [3, 8, 21]),
        (&mut slashing.attestation_2, [8, 21, 30]),
    ] {
        attestation.data.target.epoch = epoch;
        attestation.data.slot = epoch * slots;
        attestation.attesting_indices = Seq::new(names.to_vec());
        attestation.pq_signatures = Seq::new(vec![PqSignature::zero(&net.s); 3]);
    }
    slashing.attestation_2.data.beacon_block_root = [1; 32];
    assert!(net.pools.operations.add_attester_slashing(&slashing));
    let seen = net.seen.len();
    assert_eq!(net.next(), Kept::All);
    assert_eq!(net.seen[seen..], ["attester slashing", "attestation"]);
    let validators = net.state.validators.to_vec();
    let slashed: Vec<usize> = (0..validators.len())
        .filter(|place| validators[*place].slashed())
        .collect();
    assert_eq!(slashed, [8, 21]);
    net.vote();
    let seen = net.seen.len();
    net.next();
    assert_eq!(net.seen[seen..], ["attestation"]);
}
