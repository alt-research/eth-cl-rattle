// A made-up state, and the next block.

use bls::{G1Affine, SecretKey, to_affine_all};
use transition::constants::{
    DOMAIN_BEACON_ATTESTER, DOMAIN_BEACON_PROPOSER, DOMAIN_RANDAO, DOMAIN_SYNC_COMMITTEE,
};
use transition::{Invalid, Outcome, Shared, Step};
use types::*;

/// Some time after Fulu started, and not at the end of a sync committee.
const EPOCH: u64 = 411_500;
const ETH: u64 = 1_000_000_000;

pub fn spec() -> Spec {
    let s = Spec::mainnet(Fork::Fulu);
    s.at(s.fork_at(EPOCH))
}

fn fault(invalid: Invalid) -> String {
    invalid.0.to_string()
}

/// Something that looks random.
fn root_of(kind: u8, number: u64) -> Root {
    let mut root = [kind; 32];
    root[..8].copy_from_slice(&number.wrapping_mul(0x9e37_79b9_7f4a_7c15).to_le_bytes());
    root
}

/// The public keys of the secret keys from 1 on.
fn pubkeys(count: u64) -> Vec<Pubkey> {
    let generator = G1Affine::generator();
    let mut point = generator.to_jacobian();
    let mut points = Vec::new();
    for _ in 0..count {
        points.push(point);
        point = point.add_affine(&generator);
    }
    to_affine_all(&points)
        .iter()
        .map(|point| point.to_bytes())
        .collect()
}

/// A signature of validators who all sign the same.
fn sign(signers: &[u64], message: &Root) -> Result<Signature, String> {
    let mut sum: u64 = 0;
    for index in signers {
        sum += index + 1;
    }
    let mut key = [0; 32];
    key[24..].copy_from_slice(&sum.to_be_bytes());
    let key = SecretKey::from_bytes(&key).ok_or("a secret key is zero")?;
    Ok(key.sign(message).to_bytes())
}

/// The state some slots into an epoch, at the last slot without a block. Everyone
/// did their duty before.
pub fn state(s: &Spec, count: u64, shared: &mut Shared) -> Result<BeaconState, String> {
    let mut state = BeaconState::zero(s);
    state.genesis_time = 1_606_824_023;
    state.genesis_validators_root = root_of(1, 1);
    state.slot = EPOCH * s.slots_per_epoch + 20;
    state.fork = ForkRecord {
        previous_version: s.versions[Fork::Electra.index()],
        current_version: s.versions[Fork::Fulu.index()],
        epoch: s.epochs[Fork::Fulu.index()],
    };
    let roots = s.slots_per_historical_root;
    let blocks: Vec<Root> = (0..roots).map(|i| root_of(2, i)).collect();
    state.block_roots.replace(blocks);
    state
        .state_roots
        .replace((0..roots).map(|i| root_of(3, i)).collect());
    let mixes = s.epochs_per_historical_vector;
    state
        .randao_mixes
        .replace((0..mixes).map(|i| root_of(4, i)).collect());

    let mut validators = Vec::new();
    let mut balances = Vec::new();
    for (i, pubkey) in pubkeys(count).into_iter().enumerate() {
        let mut credentials = root_of(5, i as u64);
        credentials[..12].copy_from_slice(&[1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        validators.push(Validator {
            pubkey,
            withdrawal_credentials: credentials,
            version: 0,
            pq_pubkey: [0; 40],
            vrf_root: [0; 40],
            execution_address: [0; 20],
            max_effective_balance: 0,
            effective_balance: 32 * ETH,
            slashed: false,
            activation_eligibility_epoch: 0,
            activation_epoch: 0,
            exit_epoch: u64::MAX,
            withdrawable_epoch: u64::MAX,
        });
        balances.push(32 * ETH + i as u64 % 10_000_000);
    }
    state.validators.replace(validators);
    state.balances.replace(balances);
    let count = count as usize;
    state.previous_epoch_participation.replace(vec![7; count]);
    state.current_epoch_participation.replace(vec![0; count]);
    state.inactivity_scores.replace(vec![0; count]);

    for i in 0..3 {
        state.justification_bits.set(i, true);
    }
    let mut step = Step::new(s, &mut state, shared);
    let checkpoint = |step: &Step, epoch: u64| -> Outcome<Checkpoint> {
        Ok(Checkpoint {
            epoch,
            root: step.block_root(epoch)?,
        })
    };
    let finalized = checkpoint(&step, EPOCH - 2).map_err(fault)?;
    let justified = checkpoint(&step, EPOCH - 1).map_err(fault)?;
    step.state.finalized_checkpoint = finalized;
    step.state.previous_justified_checkpoint = finalized;
    step.state.current_justified_checkpoint = justified;
    let committee = step.next_sync_committee().map_err(fault)?;
    step.state.current_sync_committee = Memo::new(committee.clone());
    step.state.next_sync_committee = Memo::new(committee);

    // Each call adds the proposers of the epoch after the next one.
    let slot = step.state.slot;
    for epoch in [EPOCH - 2, EPOCH - 1] {
        step.state.slot = epoch * s.slots_per_epoch;
        step.process_proposer_lookahead().map_err(fault)?;
    }
    step.state.slot = slot;
    Ok(state)
}

/// The state one slot later, which is the slot of the block.
pub fn next_slot(
    s: &Spec,
    before: &BeaconState,
    shared: &mut Shared,
) -> Result<BeaconState, String> {
    let mut state = before.clone();
    let mut step = Step::new(s, &mut state, shared);
    step.process_slots(before.slot + 1).map_err(fault)?;
    Ok(state)
}

/// A block for the state's slot, with the votes of everyone in eight slots. With
/// `absent` above zero, one in so many of them didn't vote.
pub fn block(
    s: &Spec,
    state: &BeaconState,
    shared: &mut Shared,
    absent: usize,
) -> Result<SignedBeaconBlock, String> {
    let mut state = state.clone();
    let mut step = Step::new(s, &mut state, shared);
    let slot = step.state.slot;
    let epoch = step.current_epoch();
    let mut signed = SignedBeaconBlock::zero(s);
    let block = &mut signed.message;
    block.slot = slot;
    block.proposer_index = step.proposer().map_err(fault)?;
    block.parent_root = step.state.latest_block_header.root(s);
    let proposer = [block.proposer_index];
    let body = &mut block.body;
    body.randao_reveal = sign(&proposer, &step.message(&epoch, DOMAIN_RANDAO, epoch))?;

    let target = Checkpoint {
        epoch,
        root: step.block_root(epoch).map_err(fault)?,
    };
    for i in 1..=s.max_attestations_electra {
        let data = AttestationData {
            slot: slot - i,
            index: 0,
            beacon_block_root: step.block_root_at(slot - i).map_err(fault)?,
            source: step.state.current_justified_checkpoint,
            target,
        };
        let attesters = step.slot_committee(data.slot).map_err(fault)?;
        let mut attestation = Attestation::zero(s);
        attestation.data = data;
        attestation.aggregation_bits = Bits::zeros(attesters.len());
        let mut signers = Vec::new();
        for (k, attester) in attesters.iter().enumerate() {
            if absent == 0 || k % absent != absent - 1 {
                attestation.aggregation_bits.set(k, true);
                signers.push(*attester);
            }
        }
        let per_slot = step.committees(epoch).map_err(fault)?.per_slot;
        for k in 0..per_slot {
            attestation.committee_bits.set(k as usize, true);
        }
        let message = step.message(&data, DOMAIN_BEACON_ATTESTER, epoch);
        attestation.signature = sign(&signers, &message)?;
        body.attestations.push(attestation);
    }

    let committee = step.state.current_sync_committee.pubkeys.to_vec();
    let places = step.shared.places(&step.state.validators, &committee);
    let mut signers = Vec::new();
    for (i, place) in places.map_err(fault)?.into_iter().enumerate() {
        signers.push(place as u64);
        body.sync_aggregate.sync_committee_bits.set(i, true);
    }
    let last = step.block_root_at(slot - 1).map_err(fault)?;
    let message = step.message(&last, DOMAIN_SYNC_COMMITTEE, epoch);
    body.sync_aggregate.sync_committee_signature = sign(&signers, &message)?;

    let payload = &mut body.execution_payload;
    payload.prev_randao = step.randao_mix(epoch).map_err(fault)?;
    payload.timestamp = step.time_at(slot).map_err(fault)?;
    payload.block_hash = root_of(6, slot);
    // Everyone can withdraw what they have above 32 ETH.
    for (i, balance) in step.state.balances.to_vec().iter().enumerate() {
        if payload.withdrawals.len() as u64 == s.max_withdrawals_per_payload {
            break;
        }
        if *balance > 32 * ETH {
            let mut address = [0; 20];
            let validator = step.validator(i as u64).map_err(fault)?;
            address.copy_from_slice(&validator.withdrawal_credentials[12..]);
            payload.withdrawals.push(Withdrawal {
                index: payload.withdrawals.len() as u64,
                validator_index: i as u64,
                address,
                amount: balance - 32 * ETH,
            });
        }
    }

    step.process_block(&signed.message).map_err(fault)?;
    step.settle().map_err(fault)?;
    signed.message.state_root = step.state_root();
    let message = step.message(&signed.message, DOMAIN_BEACON_PROPOSER, epoch);
    signed.signature = sign(&proposer, &message)?;
    Ok(signed)
}
