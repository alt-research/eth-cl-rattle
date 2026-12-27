use crate::answers::*;
use crate::bodies;
use crate::checks::*;
use crate::clock::{Clock, Moment};
use crate::doppelganger::{Lookout, Verdict};
use crate::duties::{Duties, Vote};
use crate::events::{Event, Events, NewHead, NewPayload};
use crate::health::{Health, health, order};
use crate::journal::{Broken, next, note, read, start};
use crate::signing::{Chain, Promise, Saying, Seal, is_aggregator, is_sync_aggregator};
use slashing_protection::Protection;
use types::network::*;
use types::{
    Attestation, AttestationData, BeaconBlock, Checkpoint, ExecutionPayloadEnvelope, Fork,
    PayloadAttestationData, Reveal, SignedExecutionPayloadEnvelope, Spec, Ssz, encode,
};

const NETWORK: [u8; 32] = [7; 32];

fn vote(key: u8, source: u64, target: u64) -> Promise {
    Promise {
        pubkey: [key; 48],
        saying: Saying::Vote { source, target },
        signing_root: [target as u8; 32],
    }
}

fn block(key: u8, slot: u64) -> Promise {
    Promise {
        pubkey: [key; 48],
        saying: Saying::Block { slot },
        signing_root: [slot as u8; 32],
    }
}

/// Some frames as they are signed one after another, with the journal after each.
fn journals() -> (Vec<Vec<Promise>>, Vec<Vec<u8>>) {
    let mut protection = Protection::new(NETWORK);
    note(&mut protection, &vote(9, 1, 2)).unwrap();
    let frames = vec![
        vec![vote(1, 3, 4), vote(2, 3, 4), block(3, 130)],
        vec![block(1, 131)],
        vec![],
        vec![vote(1, 4, 5), vote(2, 4, 5), vote(3, 4, 5)],
    ];
    let mut bytes = start(&NETWORK, &protection);
    let mut journals = vec![bytes.clone()];
    for (i, frame) in frames.iter().enumerate() {
        bytes.extend(next(&NETWORK, i as u64 + 1, frame));
        journals.push(bytes.clone());
    }
    (frames, journals)
}

/// What is known after so many frames.
fn after(frames: &[Vec<Promise>]) -> String {
    let mut protection = Protection::new(NETWORK);
    note(&mut protection, &vote(9, 1, 2)).unwrap();
    for promise in frames.iter().flatten() {
        note(&mut protection, promise).unwrap();
    }
    protection.export()
}

#[test]
fn a_journal_that_is_cut_anywhere() {
    let (frames, journals) = journals();
    let whole = journals.last().unwrap();
    for end in 0..=whole.len() {
        let result = read(&whole[..end]);
        // The last journal that was written to its end.
        let Some(done) = journals.iter().rposition(|journal| journal.len() <= end) else {
            assert_eq!(result.err(), Some(Broken::Start));
            continue;
        };
        let (network, recovered) = result.unwrap();
        assert_eq!(network, NETWORK);
        assert_eq!(recovered.protection.export(), after(&frames[..done]));
        assert_eq!(recovered.was_cut, end != journals[done].len());
    }
}

#[test]
fn a_last_frame_with_lost_parts() {
    let (frames, journals) = journals();
    let whole = journals.last().unwrap();
    let before = journals[journals.len() - 2].len();
    // The disk has the new length, but not all that was written.
    for from in before..whole.len() {
        for to in [from + 1, from + 40, whole.len()] {
            let mut lost = whole.clone();
            lost[from..to.min(whole.len())].fill(0);
            if lost == *whole {
                continue;
            }
            let (_, recovered) = read(&lost).unwrap();
            assert!(recovered.was_cut);
            assert_eq!(recovered.protection.export(), after(&frames[..3]));
        }
    }
}

#[test]
fn a_journal_that_lost_something_older() {
    let (_, journals) = journals();
    let whole = journals.last().unwrap();
    let last = journals[journals.len() - 2].len();
    for i in 0..last {
        let mut broken = whole.clone();
        broken[i] ^= 1;
        assert!(read(&broken).is_err(), "byte {i}");
    }
    // A frame is missing as a whole.
    let mut missing = journals[1].clone();
    missing.extend_from_slice(&whole[journals[2].len()..]);
    assert_eq!(read(&missing).err(), Some(Broken::Frame(2)));
    // A journal goes on after one that contradicts what was signed.
    let mut other = whole.clone();
    other.extend(next(&NETWORK, 5, &[block(1, 131), block(1, 100)]));
    assert_eq!(read(&other).err(), Some(Broken::Contradiction));
    assert_eq!(read(b"").err(), Some(Broken::Start));
}

#[test]
fn slots() {
    let s = Spec::mainnet(Fork::Fulu);
    let clock = Clock::new(&s, 1_606_824_023);
    assert_eq!(clock.slot_at(0), None);
    assert_eq!(clock.slot_at(1_606_824_022_999), None);
    assert_eq!(clock.slot_at(1_606_824_023_000), Some(0));
    assert_eq!(clock.slot_at(1_606_824_034_999), Some(0));
    assert_eq!(clock.slot_at(1_606_824_035_000), Some(1));
    // Slot 13,164,544 is the first one of Fulu.
    let start = clock.start_of(13_164_544);
    assert_eq!(start, 1_764_798_551_000);
    assert_eq!(clock.epoch_of(13_164_544), 411_392);
    for (moment, after) in [
        (Moment::Vote, 3999),
        (Moment::SyncMessage, 3999),
        (Moment::Aggregate, 8000),
        (Moment::Contribution, 8000),
    ] {
        assert_eq!(clock.due(&s, 13_164_544, moment), start + after);
    }
    let gloas = clock.first_slot(505_600);
    assert_eq!(
        clock.due(&s, gloas, Moment::Vote),
        clock.start_of(gloas) + 3000
    );
    assert_eq!(
        clock.due(&s, gloas, Moment::PayloadVote),
        clock.start_of(gloas) + 9000
    );
}

fn chain() -> Chain {
    let mut spec = Spec::mainnet(Fork::Phase0);
    spec.epochs[Fork::Electra.index()] = 10;
    spec.epochs[Fork::Fulu.index()] = 20;
    spec.epochs[Fork::Gloas.index()] = u64::MAX;
    Chain {
        spec,
        genesis_validators_root: NETWORK,
    }
}

fn data(slot: u64, source: u64, target: u64) -> AttestationData {
    AttestationData {
        slot,
        index: 0,
        beacon_block_root: [1; 32],
        source: Checkpoint {
            epoch: source,
            root: [2; 32],
        },
        target: Checkpoint {
            epoch: target,
            root: [3; 32],
        },
    }
}

#[test]
fn domains() {
    let chain = chain();
    let root = |object_root: [u8; 32], purpose: u8, version: u8| {
        let s = &chain.spec;
        let domain =
            transition::signing::domain(s, [purpose, 0, 0, 0], [version, 0, 0, 0], NETWORK);
        hashes::sha256_pair(&object_root, &domain)
    };
    let electra = 15 * 32 + 3;
    let fulu = 20 * 32;
    let s = chain.spec_at(electra);
    assert_eq!(s.fork, Fork::Electra);
    assert_eq!(chain.spec_at(fulu).fork, Fork::Fulu);

    let promise = chain.vote(&[4; 48], &data(electra, 14, 15));
    let object = data(electra, 14, 15).root(&s);
    assert_eq!(promise.signing_root, root(object, 1, 5));
    assert_eq!(
        promise.saying,
        Saying::Vote {
            source: 14,
            target: 15
        }
    );
    let mut new = BeaconBlock::zero(&s);
    new.slot = electra;
    let promise = chain.block(&[4; 48], &new);
    assert_eq!(promise.signing_root, root(new.root(&s), 0, 5));
    assert_eq!(promise.saying, Saying::Block { slot: electra });

    // The first slot of a fork uses its version, and the one before doesn't.
    let slot = fulu.root(&s);
    assert_eq!(*chain.selection(fulu).signing_root(), root(slot, 5, 6));
    let slot = (fulu - 1).root(&s);
    assert_eq!(*chain.selection(fulu - 1).signing_root(), root(slot, 5, 5));
    let epoch = 15u64.root(&s);
    assert_eq!(*chain.randao(electra).signing_root(), root(epoch, 2, 5));
    assert_eq!(
        *chain.sync_message(electra, &[9; 32]).signing_root(),
        root([9; 32], 7, 5)
    );
    let selection = SyncAggregatorSelectionData {
        slot: electra,
        subcommittee_index: 3,
    };
    assert_eq!(
        *chain.sync_selection(electra, 3).signing_root(),
        root(selection.root(&s), 8, 5)
    );
    let mut aggregate = AggregateAndProof::zero(&s);
    aggregate.aggregate.data.slot = electra;
    assert_eq!(
        *chain.aggregate(&aggregate).signing_root(),
        root(aggregate.root(&s), 6, 5)
    );
    let mut contribution = ContributionAndProof::zero(&s);
    contribution.contribution.slot = electra;
    assert_eq!(
        *chain.contribution(&contribution).signing_root(),
        root(contribution.root(&s), 9, 5)
    );
}

#[test]
fn domains_of_payloads() {
    let mut chain = chain();
    chain.spec.epochs[Fork::Gloas.index()] = 30;
    let slot = 30 * 32 + 1;
    let s = chain.spec_at(slot);
    assert_eq!(s.fork, Fork::Gloas);
    let root = |object_root: [u8; 32], purpose: u8| {
        let domain = transition::signing::domain(&s, [purpose, 0, 0, 0], [7, 0, 0, 0], NETWORK);
        hashes::sha256_pair(&object_root, &domain)
    };
    let mut envelope = ExecutionPayloadEnvelope::zero(&s);
    envelope.payload.slot_number = slot;
    assert_eq!(
        *chain.payload(&envelope).signing_root(),
        root(envelope.root(&s), 0x0b)
    );
    let seen = PayloadAttestationData {
        beacon_block_root: [4; 32],
        slot,
        payload_present: true,
        blob_data_available: false,
    };
    assert_eq!(
        *chain.payload_vote(&seen).signing_root(),
        root(seen.root(&s), 0x0c)
    );
    assert_eq!(check_payload_vote(&seen, slot), Ok(()));
    assert!(check_payload_vote(&seen, slot + 1).is_err());
}

#[test]
fn aggregators() {
    let s = Spec::mainnet(Fork::Fulu);
    // About 16 of a committee of 512, and all of a small one.
    let mut count = 0;
    let mut sync = 0;
    for i in 0..5120u64 {
        let mut proof = [0; 96];
        proof[..8].copy_from_slice(&i.to_le_bytes());
        count += is_aggregator(512, &proof) as u32;
        sync += is_sync_aggregator(&s, &proof) as u32;
        assert!(is_aggregator(31, &proof));
    }
    assert!((120..200).contains(&count), "{count}");
    assert!((560..720).contains(&sync), "{sync}");
}

#[test]
fn votes_that_nobody_should_sign() {
    let s = Spec::mainnet(Fork::Fulu);
    assert_eq!(check_vote(&s, &data(100, 2, 3), 100, 3), Ok(()));
    assert_eq!(check_vote(&s, &data(5, 0, 0), 5, 0), Ok(()));
    let mut with_index = data(100, 2, 3);
    with_index.index = 1;
    for (bad, slot, epoch) in [
        (data(101, 2, 3), 100, 3),
        (data(100, 2, 4), 100, 3),
        (data(100, 2, u64::MAX), 100, 3),
        (data(100, 3, 3), 100, 3),
        (data(100, 4, 3), 100, 3),
        (data(5, 1, 0), 5, 0),
        (with_index, 100, 3),
    ] {
        assert!(check_vote(&s, &bad, slot, epoch).is_err());
    }
    // From Gloas on, a vote can say that the payload is there.
    let s = Spec::mainnet(Fork::Gloas);
    assert_eq!(check_vote(&s, &with_index, 100, 3), Ok(()));
    with_index.index = 2;
    assert!(check_vote(&s, &with_index, 100, 3).is_err());
}

const DUTY: BlockDuty = BlockDuty {
    pubkey: [1; 48],
    validator_index: 6,
    slot: 77,
};

fn new_block(s: &Spec) -> BeaconBlock {
    let mut block = BeaconBlock::zero(s);
    block.slot = 77;
    block.proposer_index = 6;
    block.parent_root = [4; 32];
    block.body.randao_reveal = [8; 96];
    block
}

/// Parts in SSZ, each of which has its place in front.
fn join(parts: &[&[u8]]) -> Vec<u8> {
    let mut bytes = Vec::new();
    let mut place = 4 * parts.len();
    for part in parts {
        bytes.extend_from_slice(&(place as u32).to_le_bytes());
        place += part.len();
    }
    for part in parts {
        bytes.extend_from_slice(part);
    }
    bytes
}

fn place(bytes: &[u8], i: usize) -> usize {
    u32::from_le_bytes(bytes[i * 4..i * 4 + 4].try_into().unwrap()) as usize
}

const PROOFS: [u8; 96] = [1; 96];
const BLOBS: [u8; 300] = [2; 300];

#[test]
fn blocks() {
    let s = Spec::mainnet(Fork::Fulu);
    let mut block = new_block(&s);
    block.body.execution_payload.fee_recipient = [5; 20];
    let block_bytes = encode(&s, &block);
    let bytes = join(&[&block_bytes, &PROOFS, &BLOBS]);
    let contents = Contents::read(&s, &bytes).unwrap();
    assert!(contents.block == block && contents.envelope.is_none());
    let check = |duty: &BlockDuty, randao: &[u8; 96], recipient: &[u8; 20]| {
        check_block(&s, &contents, duty, &Reveal::Signature(*randao), recipient)
    };
    assert_eq!(check(&DUTY, &[8; 96], &[5; 20]), Ok(()));
    assert!(check(&DUTY, &[8; 96], &[4; 20]).is_err());
    assert!(check(&DUTY, &[9; 96], &[5; 20]).is_err());
    for other in [
        BlockDuty { slot: 78, ..DUTY },
        BlockDuty {
            validator_index: 7,
            ..DUTY
        },
    ] {
        assert!(check(&other, &[8; 96], &[5; 20]).is_err());
    }

    let signed = contents.signed(&Seal::new([3; 96]));
    assert_eq!(place(&signed, 0), 12);
    let (proofs, blobs) = (place(&signed, 1), place(&signed, 2));
    let read = types::SignedBeaconBlock::read(&s, &signed[12..proofs]).unwrap();
    assert!(read.message == block && read.signature == [3; 96]);
    assert_eq!(signed[proofs..blobs], PROOFS);
    assert_eq!(signed[blobs..], BLOBS);
    // Any cut in the block or the places is noticed.
    for end in 0..place(&bytes, 1) {
        assert!(Contents::read(&s, &bytes[..end]).is_err());
    }
}

#[test]
fn blocks_with_late_payloads() {
    let s = Spec::mainnet(Fork::Gloas);
    let mut envelope = ExecutionPayloadEnvelope::zero(&s);
    envelope.payload.slot_number = 77;
    envelope.payload.fee_recipient = [5; 20];
    envelope.payload.block_hash = [6; 32];
    envelope.builder_index = u64::MAX;
    envelope.parent_beacon_block_root = [4; 32];
    let mut block = new_block(&s);
    let bid = &mut block.body.signed_execution_payload_bid.message;
    bid.builder_index = u64::MAX;
    bid.block_hash = [6; 32];
    bid.execution_requests_root = envelope.execution_requests.root(&s);
    envelope.beacon_block_root = block.root(&s);

    let pack = |block: &BeaconBlock, envelope: &ExecutionPayloadEnvelope| {
        let (block, envelope) = (encode(&s, block), encode(&s, envelope));
        join(&[&block, &envelope, &PROOFS, &BLOBS])
    };
    let check = |bytes: &[u8]| {
        let contents = Contents::read(&s, bytes).unwrap();
        check_block(&s, &contents, &DUTY, &Reveal::Signature([8; 96]), &[5; 20])
    };
    let bytes = pack(&block, &envelope);
    assert_eq!(check(&bytes), Ok(()));

    // The block goes alone, and the blobs with the payload.
    let contents = Contents::read(&s, &bytes).unwrap();
    let signed = types::SignedBeaconBlock::read(&s, &contents.signed(&Seal::new([3; 96]))).unwrap();
    assert!(signed.message == block && signed.signature == [3; 96]);
    let sent = contents.signed_payload(&Seal::new([7; 96]));
    let (proofs, blobs) = (place(&sent, 1), place(&sent, 2));
    let signed = SignedExecutionPayloadEnvelope::read(&s, &sent[12..proofs]).unwrap();
    assert!(signed.message == envelope && signed.signature == [7; 96]);
    assert_eq!(sent[proofs..blobs], PROOFS);
    assert_eq!(sent[blobs..], BLOBS);
    for end in 0..place(&bytes, 2) {
        assert!(Contents::read(&s, &bytes[..end]).is_err());
    }

    // Nothing is signed whose payload is another one, or pays others.
    let changes: [fn(&mut ExecutionPayloadEnvelope); 7] = [
        |envelope| envelope.payload.slot_number = 78,
        |envelope| envelope.payload.fee_recipient = [9; 20],
        |envelope| envelope.payload.block_hash = [9; 32],
        |envelope| envelope.builder_index = 3,
        |envelope| envelope.beacon_block_root = [9; 32],
        |envelope| envelope.parent_beacon_block_root = [9; 32],
        |envelope| {
            let s = Spec::mainnet(Fork::Gloas);
            let request = types::WithdrawalRequest::zero(&s);
            envelope.execution_requests.withdrawals.push(request);
        },
    ];
    for (i, change) in changes.iter().enumerate() {
        let mut other = envelope.clone();
        change(&mut other);
        assert!(check(&pack(&block, &other)).is_err(), "change {i}");
    }
    // Neither is a block with a builder's bid, or one that costs something.
    for (builder, value) in [(3, 0), (u64::MAX, 1)] {
        let mut block = block.clone();
        let bid = &mut block.body.signed_execution_payload_bid.message;
        (bid.builder_index, bid.value) = (builder, value);
        let mut envelope = envelope.clone();
        envelope.beacon_block_root = block.root(&s);
        assert!(check(&pack(&block, &envelope)).is_err());
    }
}

#[test]
fn aggregates_and_contributions() {
    let s = Spec::mainnet(Fork::Fulu);
    let text = r#"{"version":"fulu","data":{"aggregation_bits":"0x0b","committee_bits":"0x0400000000000000",
        "data":{"slot":"100","index":"0","beacon_block_root":"0x0101010101010101010101010101010101010101010101010101010101010101",
        "source":{"epoch":"2","root":"0x0202020202020202020202020202020202020202020202020202020202020202"},
        "target":{"epoch":"3","root":"0x0303030303030303030303030303030303030303030303030303030303030303"}},
        "signature":"SIGNATURE"}}"#;
    let text = text.replace("SIGNATURE", &("0x".to_string() + &"09".repeat(96)));
    let aggregate = read_aggregate(&s, text.as_bytes()).unwrap();
    assert_eq!(check_aggregate(&aggregate, &data(100, 2, 3), 2), Ok(()));
    assert!(check_aggregate(&aggregate, &data(100, 2, 3), 1).is_err());
    assert!(check_aggregate(&aggregate, &data(101, 2, 3), 2).is_err());
    // It is written as it was read.
    let signed = SignedAggregateAndProof {
        message: AggregateAndProof {
            aggregator_index: 5,
            aggregate,
            selection_proof: [1; 96],
        },
        signature: [2; 96],
    };
    let body = String::from_utf8(bodies::aggregates(&s, vec![signed])).unwrap();
    assert!(
        body.starts_with(
            "[{\"message\":{\"aggregator_index\":\"5\",\"aggregate\":{\"aggregation_bits\":\"0x0b\""
        ),
        "{body}"
    );
    assert!(body.contains("\"committee_bits\":\"0x0400000000000000\""));
    let empty = Attestation::zero(&s);
    assert!(check_aggregate(&empty, &empty.data, 0).is_err());

    let mut contribution = SyncCommitteeContribution::zero(&s);
    contribution.slot = 9;
    contribution.subcommittee_index = 2;
    assert!(check_contribution(&contribution, 9, 2, &[0; 32]).is_err());
    contribution.aggregation_bits.set(3, true);
    assert_eq!(check_contribution(&contribution, 9, 2, &[0; 32]), Ok(()));
    assert!(check_contribution(&contribution, 9, 1, &[0; 32]).is_err());
    assert!(check_contribution(&contribution, 8, 2, &[0; 32]).is_err());
    assert!(check_contribution(&contribution, 9, 2, &[1; 32]).is_err());
}

#[test]
fn answers() {
    let key = "0x".to_string() + &"01".repeat(48);
    let root = "0x".to_string() + &"02".repeat(32);
    let text = format!(
        r#"{{"dependent_root":"{root}","execution_optimistic":false,"data":[{{"pubkey":"{key}",
        "validator_index":"1","committee_index":"2","committee_length":"3","committees_at_slot":"4",
        "validator_committee_index":"5","slot":"6"}}]}}"#
    );
    let (dependent, duties) = read_vote_duties(text.as_bytes()).unwrap();
    assert_eq!(dependent, [2; 32]);
    assert_eq!(
        duties,
        [VoteDuty {
            pubkey: [1; 48],
            validator_index: 1,
            slot: 6,
            committee_index: 2,
            committee_length: 3,
            committees_at_slot: 4,
        }]
    );
    // One entry that can't be read makes the answer useless, and doesn't just go missing.
    let broken = text.replace("\"6\"", "\"x\"");
    assert_eq!(read_vote_duties(broken.as_bytes()), None);
    let (_, blocks) = read_block_duties(text.as_bytes()).unwrap();
    assert_eq!(blocks[0].slot, 6);
    let (dependent, duties) = read_payload_duties(text.as_bytes()).unwrap();
    assert_eq!((dependent, duties[0].slot), ([2; 32], 6));
    assert_eq!((duties[0].pubkey, duties[0].validator_index), ([1; 48], 1));
    let seen = format!(
        r#"{{"version":"gloas","data":{{"beacon_block_root":"{root}","slot":"6","payload_present":true,
        "blob_data_available":false}}}}"#
    );
    let read = read_payload_vote(seen.as_bytes()).unwrap();
    assert_eq!((read.beacon_block_root, read.slot), ([2; 32], 6));
    assert!(read.payload_present && !read.blob_data_available);
    // What the node doesn't say isn't made up.
    assert!(read_payload_vote(seen.replace("true", "1").as_bytes()).is_none());
    let text = format!(
        r#"{{"data":[{{"pubkey":"{key}","validator_index":"1","validator_sync_committee_indices":["7",300]}}]}}"#
    );
    assert_eq!(
        read_sync_duties(text.as_bytes()).unwrap()[0].positions,
        [7, 300]
    );
    let text = format!(
        r#"{{"data":[{{"index":"1","balance":"1","status":"active_ongoing","validator":{{"pubkey":"{key}"}}}}]}}"#
    );
    let known = &read_validators(text.as_bytes()).unwrap()[0];
    assert_eq!((known.index, known.status.as_str()), (1, "active_ongoing"));
    let text =
        format!(r#"{{"execution_optimistic":true,"finalized":false,"data":{{"root":"{root}"}}}}"#);
    assert!(read_head(text.as_bytes()).unwrap().is_optimistic);
    // If a node doesn't say whether its head was checked, it doesn't count as checked.
    assert_eq!(
        read_head(format!(r#"{{"data":{{"root":"{root}"}}}}"#).as_bytes()),
        None
    );
    assert_eq!(
        read_error(b"{\"code\":400,\"message\":\"no\\n\\u001b[1m\"}"),
        "no[1m"
    );
    assert_eq!(read_error(b"<html>\n"), "<html>");

    let text = br#"{"data":{"PRESET_BASE":"minimal","SECONDS_PER_SLOT":"6","SLOT_DURATION_MS":"6000","ELECTRA_FORK_EPOCH":"0","FULU_FORK_EPOCH":"3","SLOTS_PER_EPOCH":"8"}}"#;
    let spec = read_spec(text).unwrap();
    assert_eq!((spec.slots_per_epoch, spec.sync_committee_size), (8, 32));
    assert_eq!(spec.fork_at(2), Fork::Electra);
    assert_eq!(spec.fork_at(1 << 60), Fork::Fulu);
}

#[test]
fn requests() {
    assert_eq!(bodies::who(&[]), b"{\"ids\":[]}");
    assert_eq!(bodies::indices(&[1, 22]), b"[\"1\",\"22\"]");
    let duty = SyncDuty {
        pubkey: [1; 48],
        validator_index: 5,
        positions: vec![1, 2],
    };
    assert_eq!(
        bodies::sync_subscriptions(&[duty], 9),
        br#"[{"validator_index":"5","sync_committee_indices":["1","2"],"until_epoch":"9"}]"#
    );
    for body in [
        bodies::subscriptions(&[(vote_duty(3, 1), true)]),
        bodies::preparations(&[(1, [3; 20]), (2, [3; 20])]),
    ] {
        assert!(json::parse(&body).is_ok());
    }
    let path = bodies::new_block(4, &Reveal::Signature([1; 96]), &[2; 32], 0);
    assert!(path.starts_with("/eth/v3/validator/blocks/4?randao_reveal=0x0101"));
    assert!(path.ends_with("&builder_boost_factor=0"));
    assert!(!path.contains(' '));
    let path = bodies::new_late_block(4, &Reveal::Signature([1; 96]), &[2; 32]);
    assert!(path.starts_with("/eth/v4/validator/blocks/4?randao_reveal=0x0101"));
    assert!(path.ends_with("&include_payload=true") && !path.contains(' '));
    let body = json::parse(bodies::NO_BUILDERS).unwrap();
    assert_eq!(
        body.get("builder_boost_factor").and_then(json::Json::text),
        Some("0")
    );
    let message = PayloadAttestationMessage::zero(&Spec::mainnet(Fork::Gloas));
    let body = bodies::payload_votes(&Spec::mainnet(Fork::Gloas), vec![message]);
    assert!(body.starts_with(b"[{\"validator_index\":\"0\",\"data\":{\"beacon_block_root\""));
}

fn vote_duty(slot: u64, index: u64) -> VoteDuty {
    VoteDuty {
        pubkey: [1; 48],
        validator_index: index,
        slot,
        committee_index: 0,
        committee_length: 4,
        committees_at_slot: 1,
    }
}

#[test]
fn duties_that_change() {
    let mut duties = Duties::new();
    assert!(duties.needs_votes(5, 2, None));
    let vote = |slot| Vote {
        duty: vote_duty(slot, 1),
        aggregates: None,
    };
    duties.set_votes(5, [1; 32], 2, vec![vote(160)]);
    duties.set_votes(6, [2; 32], 2, vec![vote(195)]);
    assert!(!duties.needs_votes(5, 2, Some(&[1; 32])));
    assert!(duties.needs_votes(5, 3, None));
    assert!(duties.needs_votes(5, 2, Some(&[9; 32])));
    let mut head = NewHead {
        slot: 170,
        root: [0; 32],
        this_epoch: [1; 32],
        next_epoch: [2; 32],
        is_optimistic: false,
    };
    assert!(!duties.take_head(&head, 5));
    head.next_epoch = [0; 32];
    assert!(!duties.take_head(&head, 5));
    head.next_epoch = [3; 32];
    assert!(duties.take_head(&head, 5));
    assert!(!duties.needs_votes(5, 2, None) && duties.needs_votes(6, 2, None));
    // The old ones stay until there are new ones.
    assert_eq!(duties.votes_at(195).len(), 1);
    duties.set_votes(6, [3; 32], 2, vec![vote(196)]);
    assert!(duties.votes_at(195).is_empty() && duties.votes_at(196).len() == 1);
    assert_eq!(duties.subscriptions(6, 196).len(), 1);
    assert_eq!(duties.subscriptions(6, 197).len(), 0);
    let member = |slot, index| PayloadDuty {
        pubkey: [1; 48],
        validator_index: index,
        slot,
    };
    assert!(duties.needs_payloads(5, 2, None));
    // The same validator can be there twice.
    let committee = vec![member(170, 1), member(171, 2), member(170, 1)];
    duties.set_payloads(5, [1; 32], 2, committee);
    assert!(!duties.needs_payloads(5, 2, Some(&[1; 32])));
    assert!(duties.needs_payloads(5, 3, None));
    assert!(duties.needs_payloads(5, 2, Some(&[2; 32])));
    assert_eq!(duties.payloads_at(170), [member(170, 1)]);
    duties.forget_before(6, 0);
    assert!(duties.votes_at(160).is_empty() && duties.payloads_at(170).is_empty());
}

#[test]
fn sync_committees_that_change() {
    let chain = chain();
    // A period has 256 epochs of 32 slots.
    for (slot, period) in [
        (0, 0),
        (8190, 0),
        (8191, 1),
        (8192, 1),
        (16_382, 1),
        (16_383, 2),
    ] {
        assert_eq!(chain.sync_period(slot), period, "slot {slot}");
    }
    let member = |key| SyncDuty {
        pubkey: [key; 48],
        validator_index: key as u64,
        positions: vec![3],
    };
    let mut duties = Duties::new();
    assert!(duties.needs_period(0, 2));
    duties.set_period(0, 2, vec![member(1)]);
    duties.set_period(1, 2, vec![member(2)]);
    assert!(!duties.needs_period(1, 2) && duties.needs_period(1, 3));
    let signer = |duties: &Duties, slot| {
        let duties = duties.sync_duties(chain.sync_period(slot));
        duties
            .iter()
            .map(|duty| duty.validator_index)
            .collect::<Vec<_>>()
    };
    assert_eq!(signer(&duties, 8190), [1]);
    assert_eq!(signer(&duties, 8191), [2]);
    duties.forget_before(0, 1);
    assert!(signer(&duties, 8190).is_empty());
    assert_eq!(signer(&duties, 8192), [2]);
}

#[test]
fn events() {
    let root = |byte: &str| "0x".to_string() + &byte.repeat(32);
    let text = format!(
        ": hello\n\nevent: head\r\ndata: {{\"slot\":\"10\",\"block\":\"{}\",\"state\":\"0x\",\"epoch_transition\":false,\
         \"previous_duty_dependent_root\":\"{}\",\"current_duty_dependent_root\":\"{}\",\"execution_optimistic\":false}}\r\n\r\n\
         event: block\ndata: {{}}\n\n\
         event: execution_payload_available\ndata: {{\"slot\":\"10\",\"block_root\":\"{}\"}}\n\n",
        root("0a"),
        root("0b"),
        root("0c"),
        root("0a")
    );
    let expected = NewHead {
        slot: 10,
        root: [10; 32],
        this_epoch: [11; 32],
        next_epoch: [12; 32],
        is_optimistic: false,
    };
    for size in 1..text.len() {
        let mut events = Events::new();
        let mut found = Vec::new();
        for piece in text.as_bytes().chunks(size) {
            found.extend(events.take(piece));
        }
        let payload = NewPayload {
            slot: 10,
            root: [10; 32],
        };
        assert_eq!(found, [Event::Head(expected), Event::Payload(payload)]);
    }
}

#[test]
fn lookout() {
    let (a, b, c) = ([1; 48], [2; 48], [3; 48]);
    let answer = |x, y| [(1, x), (2, y)];
    assert!(Lookout::off().may_sign(&a));
    // Before the genesis, there is nothing to look out for. A key that isn't known yet waits.
    let mut early = Lookout::on();
    assert!(!early.may_sign(&a));
    early.watch(&a, 1, None);
    early.take(5, 5, &[(1, true)]);
    assert!(early.may_sign(&a));

    let start = || {
        let mut lookout = Lookout::on();
        lookout.watch(&a, 1, Some(10));
        lookout.watch(&b, 2, Some(10));
        lookout
    };
    let mut lookout = start();
    assert_eq!(lookout.verdict(), Verdict::Wait(12));
    // Our own votes from before the restart don't count.
    lookout.take(10, 10, &answer(true, true));
    lookout.take(11, 11, &answer(false, false));
    lookout.take(11, 10, &answer(true, false));
    assert!(!lookout.may_sign(&a));
    // Nothing counts as silence but an answer about the key.
    lookout.take(12, 11, &[(1, false)]);
    lookout.take(12, 11, &[]);
    assert!(lookout.may_sign(&a) && !lookout.may_sign(&b));
    assert_eq!(lookout.verdict(), Verdict::Wait(12));
    lookout.take(12, 11, &answer(false, false));
    assert!(lookout.may_sign(&b));
    assert_eq!(lookout.verdict(), Verdict::Free);
    lookout.watch(&a, 1, Some(14));
    assert!(lookout.may_sign(&a));
    // From Izar on, the chain knows the validator by its other key.
    let other = [0; 48];
    lookout.watch(&other, 1, Some(15));
    assert!(lookout.may_sign(&other));

    // A key that comes later waits by itself, while the others sign.
    lookout.watch(&c, 3, Some(20));
    assert!(!lookout.may_sign(&c) && lookout.may_sign(&a));
    assert_eq!(lookout.verdict(), Verdict::Wait(22));
    let all = |z| [(1, true), (2, true), (3, z)];
    lookout.take(21, 21, &all(false));
    lookout.take(21, 20, &all(true));
    lookout.take(22, 22, &all(false));
    assert!(!lookout.may_sign(&c));
    lookout.take(22, 21, &all(false));
    assert!(lookout.may_sign(&c));
    // One that comes anew is looked out for anew.
    lookout.forget(&c);
    assert!(!lookout.may_sign(&c));
    lookout.watch(&c, 3, Some(30));
    lookout.take(31, 31, &all(true));
    assert_eq!(lookout.verdict(), Verdict::Seen(3));
    assert!(!lookout.may_sign(&a));

    let mut lookout = start();
    lookout.take(12, 12, &answer(false, true));
    lookout.take(12, 11, &answer(false, false));
    assert_eq!(lookout.verdict(), Verdict::Seen(2));

    // A key that has gone isn't looked out for: what it signs elsewhere is someone else's.
    let mut lookout = start();
    lookout.keep(&[a]);
    lookout.take(11, 11, &answer(false, true));
    assert_eq!(lookout.verdict(), Verdict::Wait(12));
    assert!(!lookout.may_sign(&b));
}

#[test]
fn nodes() {
    let ready = Syncing {
        head_slot: 100,
        sync_distance: 1,
        is_syncing: false,
        is_optimistic: false,
        is_execution_offline: false,
    };
    // The slots after its head may have no block, unless another node knows of one.
    for (distance, newest, expected) in [
        (0, 100, Health::Ready),
        (1, 101, Health::Ready),
        (2, 100, Health::Ready),
        (8, 100, Health::Ready),
        (2, 101, Health::Ready),
        (2, 102, Health::Late),
        (8, 108, Health::Late),
        (9, 100, Health::Syncing),
        (9, 109, Health::Syncing),
        (0, 0, Health::Ready),
    ] {
        let node = Syncing {
            sync_distance: distance,
            ..ready
        };
        assert_eq!(health(&node, newest), expected, "{distance}, {newest}");
    }
    let last = Syncing {
        head_slot: u64::MAX,
        ..ready
    };
    assert_eq!(health(&last, u64::MAX), Health::Ready);
    let late = Syncing {
        is_optimistic: true,
        ..ready
    };
    assert_eq!(health(&late, 100), Health::Late);
    let syncing = Syncing {
        sync_distance: 9,
        is_syncing: true,
        ..ready
    };
    assert_eq!(health(&syncing, 100), Health::Syncing);
    let nodes = [
        Health::Gone,
        Health::Ready,
        Health::Syncing,
        Health::Late,
        Health::Ready,
    ];
    assert_eq!(order(&nodes), [1, 4, 3, 2, 0]);
}

/// A member of some JSON, by its path.
fn at<'a>(value: &'a json::Json, path: &[&str]) -> &'a json::Json {
    let mut here = value;
    for name in path {
        here = here
            .get(name)
            .unwrap_or_else(|| panic!("no {name} in {path:?}"));
    }
    here
}

fn text_at(value: &json::Json, path: &[&str]) -> String {
    at(value, path).text().unwrap().to_string()
}

#[test]
fn requests_to_a_remote_signer() {
    use crate::remote::{read_public_keys, read_signature, request, sign_path};
    use crate::signing::Message;
    let chain = chain();
    let electra = 15 * 32 + 3;
    let fulu = 20 * 32 + 1;
    let s = chain.spec_at(electra);
    let root = [5; 32];
    let parse = |message: &Message| json::parse(&request(&chain, message, &root)).unwrap();

    let vote = parse(&Message::Vote(data(electra, 14, 15)));
    assert_eq!(text_at(&vote, &["type"]), "ATTESTATION");
    assert_eq!(text_at(&vote, &["signingRoot"]), json::to_hex(&root));
    assert_eq!(
        text_at(&vote, &["attestation", "slot"]),
        electra.to_string()
    );
    assert_eq!(text_at(&vote, &["attestation", "target", "epoch"]), "15");
    let fork = |value: &json::Json, name: &str| text_at(value, &["fork_info", "fork", name]);
    assert_eq!(fork(&vote, "current_version"), "0x05000000");
    assert_eq!(fork(&vote, "previous_version"), "0x04000000");
    assert_eq!(fork(&vote, "epoch"), "10");
    assert_eq!(
        text_at(&vote, &["fork_info", "genesis_validators_root"]),
        json::to_hex(&NETWORK)
    );
    // A vote is of the fork of its target.
    let late = parse(&Message::Vote(data(20 * 32 - 1, 18, 20)));
    assert_eq!(fork(&late, "current_version"), "0x06000000");

    let mut new = BeaconBlock::zero(&chain.spec_at(fulu));
    new.slot = fulu;
    new.proposer_index = 7;
    let block = parse(&Message::block(&chain.spec_at(fulu), &new));
    assert_eq!(text_at(&block, &["type"]), "BLOCK_V2");
    assert_eq!(text_at(&block, &["beacon_block", "version"]), "FULU");
    let header = at(&block, &["beacon_block", "block_header"]);
    assert_eq!(text_at(header, &["proposer_index"]), "7");
    assert_eq!(
        text_at(header, &["body_root"]),
        json::to_hex(&new.body.root(&chain.spec_at(fulu)))
    );
    assert_eq!(fork(&block, "current_version"), "0x06000000");
    assert_eq!(fork(&block, "previous_version"), "0x05000000");

    let randao = parse(&chain.randao(electra).message().clone());
    assert_eq!(text_at(&randao, &["type"]), "RANDAO_REVEAL");
    assert_eq!(text_at(&randao, &["randao_reveal", "epoch"]), "15");
    let selection = parse(chain.selection(electra).message());
    assert_eq!(
        text_at(&selection, &["aggregation_slot", "slot"]),
        electra.to_string()
    );
    let mut aggregate = AggregateAndProof::zero(&s);
    aggregate.aggregate.data.slot = electra;
    aggregate.aggregator_index = 3;
    let sent = parse(chain.aggregate(&aggregate).message());
    assert_eq!(text_at(&sent, &["type"]), "AGGREGATE_AND_PROOF_V2");
    assert_eq!(
        text_at(&sent, &["aggregate_and_proof", "version"]),
        "ELECTRA"
    );
    assert_eq!(
        text_at(&sent, &["aggregate_and_proof", "data", "aggregator_index"]),
        "3"
    );
    // From Electra on, an aggregate says which committees it has.
    at(
        &sent,
        &["aggregate_and_proof", "data", "aggregate", "committee_bits"],
    );
    let message = parse(chain.sync_message(electra, &[9; 32]).message());
    assert_eq!(
        text_at(&message, &["sync_committee_message", "beacon_block_root"]),
        json::to_hex(&[9; 32])
    );
    let selection = parse(chain.sync_selection(electra, 3).message());
    assert_eq!(
        text_at(&selection, &["type"]),
        "SYNC_COMMITTEE_SELECTION_PROOF"
    );
    assert_eq!(
        text_at(
            &selection,
            &["sync_aggregator_selection_data", "subcommittee_index"]
        ),
        "3"
    );
    let mut contribution = ContributionAndProof::zero(&s);
    contribution.contribution.slot = electra;
    let sent = parse(chain.contribution(&contribution).message());
    assert_eq!(
        text_at(&sent, &["type"]),
        "SYNC_COMMITTEE_CONTRIBUTION_AND_PROOF"
    );
    at(
        &sent,
        &["contribution_and_proof", "contribution", "aggregation_bits"],
    );

    // From Gloas on, payloads and what payload committees saw.
    let mut gloas = super::tests::chain();
    gloas.spec.epochs[Fork::Gloas.index()] = 30;
    let slot = 30 * 32 + 2;
    let g = gloas.spec_at(slot);
    let mut envelope = ExecutionPayloadEnvelope::zero(&g);
    envelope.payload.slot_number = slot;
    let sent = json::parse(&request(&gloas, gloas.payload(&envelope).message(), &root)).unwrap();
    assert_eq!(text_at(&sent, &["type"]), "EXECUTION_PAYLOAD_ENVELOPE");
    assert_eq!(
        text_at(&sent, &["execution_payload_envelope", "version"]),
        "GLOAS"
    );
    at(
        &sent,
        &[
            "execution_payload_envelope",
            "data",
            "payload",
            "transactions",
        ],
    );
    assert_eq!(fork(&sent, "current_version"), "0x07000000");
    let seen = PayloadAttestationData {
        beacon_block_root: [4; 32],
        slot,
        payload_present: true,
        blob_data_available: false,
    };
    let sent = json::parse(&request(&gloas, gloas.payload_vote(&seen).message(), &root)).unwrap();
    assert_eq!(text_at(&sent, &["type"]), "PAYLOAD_ATTESTATION_MESSAGE");
    let data = at(&sent, &["payload_attestation_message", "data"]);
    assert!(at(data, &["payload_present"]).is_true());
    assert!(!at(data, &["blob_data_available"]).is_true());
    assert_eq!(text_at(data, &["slot"]), slot.to_string());

    // What builders are told. Preferences are signed for the fork of the block, and a
    // registration for none.
    let wanted = types::network::ProposerPreferences {
        dependent_root: [4; 32],
        proposal_slot: slot,
        validator_index: 7,
        fee_recipient: [8; 20],
        target_gas_limit: 60_000_000,
    };
    let sent = json::parse(&request(
        &gloas,
        gloas.preferences(&wanted).message(),
        &root,
    ))
    .unwrap();
    assert_eq!(text_at(&sent, &["type"]), "PROPOSER_PREFERENCES");
    assert_eq!(
        text_at(&sent, &["proposer_preferences", "version"]),
        "GLOAS"
    );
    assert_eq!(
        text_at(&sent, &["proposer_preferences", "data", "target_gas_limit"]),
        "60000000"
    );
    assert_eq!(fork(&sent, "current_version"), "0x07000000");
    let registration = types::builder::ValidatorRegistration {
        fee_recipient: [8; 20],
        gas_limit: 60_000_000,
        timestamp: 1_800_000_000,
        pubkey: [2; 48],
    };
    // What a proposer signs for a builder: the version of the slot's fork, and no fork_info,
    // as Lighthouse and ethlambda send it.
    let auth = types::builder::BuilderRequestAuth {
        data: types::Seq::new(b"builder.example.com".to_vec()),
        slot,
    };
    let harmless = gloas.request_auth(&auth);
    assert_eq!(
        *harmless.signing_root(),
        builder::auth_root(&gloas.spec, &auth)
    );
    let sent = json::parse(&request(&gloas, harmless.message(), &root)).unwrap();
    assert_eq!(text_at(&sent, &["type"]), "BUILDER_REQUEST_AUTH");
    assert!(sent.get("fork_info").is_none());
    let signed = at(&sent, &["builder_request_auth"]);
    assert_eq!(text_at(signed, &["version"]), "GLOAS");
    assert_eq!(
        text_at(signed, &["data", "data"]),
        json::to_hex(b"builder.example.com")
    );
    assert_eq!(text_at(signed, &["data", "slot"]), slot.to_string());
    let sent = parse(chain.registration(&registration).message());
    assert_eq!(text_at(&sent, &["type"]), "VALIDATOR_REGISTRATION");
    assert!(sent.get("fork_info").is_none());
    let data = at(&sent, &["validator_registration"]);
    assert_eq!(text_at(data, &["fee_recipient"]), json::to_hex(&[8; 20]));
    assert_eq!(text_at(data, &["gas_limit"]), "60000000");
    assert_eq!(text_at(data, &["timestamp"]), "1800000000");
    assert_eq!(text_at(data, &["pubkey"]), json::to_hex(&[2; 48]));

    // The answers: JSON, a JSON text, or only the hexadecimal.
    let signature = json::to_hex(&[3; 96]);
    for answer in [
        format!(r#"{{"signature":"{signature}"}}"#),
        format!(r#""{signature}""#),
        format!("{signature}\n"),
    ] {
        assert_eq!(read_signature(answer.as_bytes()), Some([3; 96]));
    }
    for bad in ["", "{}", "0x1234", r#"{"signature":1}"#, "[]"] {
        assert_eq!(read_signature(bad.as_bytes()), None, "{bad}");
    }
    let keys = format!(
        r#"["{}","{}"]"#,
        json::to_hex(&[1; 48]),
        json::to_hex(&[2; 48])
    );
    assert_eq!(
        read_public_keys(keys.as_bytes()),
        Some(vec![[1; 48], [2; 48]])
    );
    assert_eq!(read_public_keys(b"[\"0x12\"]"), None);
    assert_eq!(
        sign_path(&[0xab; 48]),
        format!("/api/v1/eth2/sign/0x{}", "ab".repeat(48))
    );
}

#[test]
fn key_manager_requests() {
    use crate::keymanager::*;
    let key = json::to_hex(&[1; 48]);
    let path = |name: &str| format!("/eth/v1/validator/{key}/{name}");
    assert_eq!(
        read_request("GET", "/eth/v1/keystores", b""),
        Ok(Asked::Keystores)
    );
    assert_eq!(
        read_request("GET", "/eth/v1/remotekeys?x=1", b""),
        Ok(Asked::RemoteKeys)
    );
    let import =
        br#"{"keystores":["{}","{\"a\":1}"],"passwords":["x","y"],"slashing_protection":"{}"}"#;
    assert_eq!(
        read_request("POST", "/eth/v1/keystores", import),
        Ok(Asked::ImportKeystores(Import {
            keystores: vec!["{}".to_string(), "{\"a\":1}".to_string()],
            passwords: vec!["x".to_string(), "y".to_string()],
            slashing_protection: Some("{}".to_string()),
        }))
    );
    let to_delete = format!(r#"{{"pubkeys":["{key}","{key}"]}}"#);
    assert_eq!(
        read_request("DELETE", "/eth/v1/keystores", to_delete.as_bytes()),
        Ok(Asked::DeleteKeystores(vec![[1; 48], [1; 48]]))
    );
    let remote = format!(
        r#"{{"remote_keys":[{{"pubkey":"{key}","url":"http://a:9"}},{{"pubkey":"{key}"}}]}}"#
    );
    assert_eq!(
        read_request("POST", "/eth/v1/remotekeys", remote.as_bytes()),
        Ok(Asked::ImportRemoteKeys(vec![
            ([1; 48], Some("http://a:9".to_string())),
            ([1; 48], None)
        ]))
    );
    let address = json::to_hex(&[2; 20]);
    let body = format!(r#"{{"ethaddress":"{address}"}}"#);
    assert_eq!(
        read_request("POST", &path("feerecipient"), body.as_bytes()),
        Ok(Asked::Set([1; 48], Value::FeeRecipient([2; 20])))
    );
    assert_eq!(
        read_request("POST", &path("gas_limit"), br#"{"gas_limit":"30000000"}"#),
        Ok(Asked::Set([1; 48], Value::GasLimit(30_000_000)))
    );
    let mut graffiti = [0; 32];
    graffiti[..5].copy_from_slice(b"hello");
    assert_eq!(
        read_request("POST", &path("graffiti"), br#"{"graffiti":"hello"}"#),
        Ok(Asked::Set([1; 48], Value::Graffiti(graffiti)))
    );
    assert_eq!(
        read_request("DELETE", &path("graffiti"), b""),
        Ok(Asked::Forget(Setting::Graffiti, [1; 48]))
    );
    assert_eq!(
        read_request("GET", &path("gas_limit"), b""),
        Ok(Asked::Get(Setting::GasLimit, [1; 48]))
    );

    // What is refused, and how.
    let status = |method: &str, target: &str, body: &[u8]| {
        read_request(method, target, body)
            .err()
            .map(|(status, _)| status)
    };
    assert_eq!(status("GET", "/eth/v1/keystore", b""), Some(404));
    assert_eq!(
        status("GET", "/eth/v1/validator/0x12/graffiti", b""),
        Some(400)
    );
    assert_eq!(status("PUT", &path("graffiti"), b""), Some(405));
    assert_eq!(
        status(
            "POST",
            "/eth/v1/keystores",
            br#"{"keystores":["{}"],"passwords":[]}"#
        ),
        Some(400)
    );
    assert_eq!(status("POST", "/eth/v1/keystores", b"no"), Some(400));
    let zero = format!(r#"{{"ethaddress":"{}"}}"#, json::to_hex(&[0; 20]));
    assert_eq!(
        status("POST", &path("feerecipient"), zero.as_bytes()),
        Some(400)
    );
    assert_eq!(
        status("POST", &path("gas_limit"), br#"{"gas_limit":"0"}"#),
        Some(400)
    );
    let long = format!(r#"{{"graffiti":"{}"}}"#, "x".repeat(33));
    assert_eq!(
        status("POST", &path("graffiti"), long.as_bytes()),
        Some(400)
    );

    // The token.
    let token = "0123abcd";
    let code = |field: Option<&str>| check_token(field, token).err().map(|(status, _)| status);
    assert_eq!(code(Some("Bearer 0123abcd")), None);
    assert_eq!(code(Some(" Bearer 0123abcd ")), None);
    assert_eq!(code(Some("BEARER 0123abcd")), None);
    assert_eq!(code(None), Some(401));
    assert_eq!(code(Some("Basic 0123abcd")), Some(401));
    // An empty token is none.
    assert_eq!(code(Some("Bearer ")), Some(401));
    for wrong in [
        "Bearer 0123abce",
        "Bearer 0123abc",
        "Bearer 0123abcdd",
        "Bearer x",
    ] {
        assert_eq!(code(Some(wrong)), Some(403), "{wrong}");
    }

    // The answers.
    let list = keystores(&[([1; 48], "m/12381/3600/0/0/0".to_string(), false)]);
    assert_eq!(
        String::from_utf8(list).unwrap(),
        format!(
            r#"{{"data":[{{"validating_pubkey":"{key}","derivation_path":"m/12381/3600/0/0/0","readonly":false}}]}}"#
        )
    );
    let done = statuses(&[Status::Imported, Status::Error("no".to_string())]);
    assert_eq!(
        done,
        br#"{"data":[{"status":"imported"},{"status":"error","message":"no"}]}"#
    );
    let gone = deleted(
        &[Status::Deleted, Status::NotActive, Status::NotFound],
        "{}",
    );
    assert_eq!(
        gone,
        br#"{"data":[{"status":"deleted"},{"status":"not_active"},{"status":"not_found"}],"slashing_protection":"{}"}"#
    );
    assert_eq!(
        String::from_utf8(setting(&[1; 48], &Value::Graffiti(graffiti))).unwrap(),
        format!(r#"{{"data":{{"pubkey":"{key}","graffiti":"hello"}}}}"#)
    );
    assert_eq!(
        String::from_utf8(setting(&[1; 48], &Value::GasLimit(5))).unwrap(),
        format!(r#"{{"data":{{"pubkey":"{key}","gas_limit":"5"}}}}"#)
    );
    let files = remote_file(&[([1; 48], "http://a:9".to_string())]);
    assert_eq!(
        read_remote_file(files.as_bytes()),
        Some(vec![([1; 48], "http://a:9".to_string())])
    );
}

#[test]
fn slashing_protection_of_some_keys() {
    use crate::keymanager::only;
    let mut protection = Protection::new(NETWORK);
    for promise in [vote(1, 2, 3), vote(2, 2, 3), block(3, 9)] {
        note(&mut protection, &promise).unwrap();
    }
    let all = protection.export();
    let (text, known) = only(all.as_bytes(), &[[3; 48], [4; 48], [1; 48], [3; 48]]).unwrap();
    assert_eq!(known, [true, false, true, true]);
    let mut other = Protection::new(NETWORK);
    other.import(text.as_bytes()).unwrap();
    // It knows what keys 1 and 3 have signed, and nothing of key 2.
    assert!(note(&mut other, &vote(1, 2, 3)).is_ok());
    assert!(
        note(
            &mut other,
            &Promise {
                signing_root: [9; 32],
                ..vote(1, 2, 3)
            }
        )
        .is_err()
    );
    assert!(
        note(
            &mut other,
            &Promise {
                signing_root: [8; 32],
                ..block(3, 9)
            }
        )
        .is_err()
    );
    assert!(
        note(
            &mut other,
            &Promise {
                signing_root: [9; 32],
                ..vote(2, 2, 3)
            }
        )
        .is_ok()
    );
    let (none, known) = only(all.as_bytes(), &[]).unwrap();
    assert!(known.is_empty());
    assert!(none.contains(r#""data":[]"#), "{none}");
    assert!(only(b"[]", &[[1; 48]]).is_none());
}

#[test]
fn choices_for_single_keys() {
    use crate::per_key::{Choices, Defaults, PerKey, graffiti_of, graffiti_text};
    let defaults = Defaults {
        fee_recipient: [1; 20],
        gas_limit: 60_000_000,
        graffiti: [0; 32],
    };
    let mut per_key = PerKey::new(defaults);
    let chosen = Choices {
        fee_recipient: Some([2; 20]),
        gas_limit: None,
        graffiti: graffiti_of("ours"),
    };
    per_key.set(&[7; 48], chosen);
    assert_eq!(per_key.fee_recipient(&[7; 48]), [2; 20]);
    assert_eq!(per_key.fee_recipient(&[8; 48]), [1; 20]);
    assert_eq!(per_key.gas_limit(&[7; 48]), 60_000_000);
    assert_eq!(graffiti_text(&per_key.graffiti(&[7; 48])), "ours");
    let text = per_key.to_json();
    let mut again = PerKey::new(defaults);
    again.read(text.as_bytes()).unwrap();
    assert_eq!(again.get(&[7; 48]), chosen);
    assert!(again.read(b"[{\"pubkey\":\"0x12\"}]").is_none());
    assert_eq!(again.get(&[7; 48]), chosen);
    again.set(&[7; 48], Choices::default());
    assert_eq!(again.to_json(), "[]");
    assert_eq!(graffiti_text(&[0xff; 32]), json::to_hex(&[0xff; 32]));
}

/// A block of Gloas that takes a builder's bid is signed only if it is the one asked for, and
/// pays the validator's address.
#[test]
fn blocks_with_bids() {
    let s = Spec::minimal(Fork::Gloas);
    let mut block = new_block(&s);
    let bid = &mut block.body.signed_execution_payload_bid.message;
    bid.slot = 77;
    bid.parent_block_root = [4; 32];
    bid.fee_recipient = [3; 20];
    bid.builder_index = 2;
    let check = |block: &BeaconBlock| {
        check_bid_block(&s, block, &DUTY, &Reveal::Signature([8; 96]), &[3; 20])
    };
    assert_eq!(check(&block), Ok(()));
    let changes: [fn(&mut BeaconBlock); 6] = [
        |block| block.slot = 78,
        |block| block.proposer_index = 5,
        |block| block.body.randao_reveal = [9; 96],
        |block| {
            block
                .body
                .signed_execution_payload_bid
                .message
                .builder_index = u64::MAX
        },
        |block| {
            block
                .body
                .signed_execution_payload_bid
                .message
                .parent_block_root = [5; 32]
        },
        |block| {
            block
                .body
                .signed_execution_payload_bid
                .message
                .fee_recipient = [4; 20]
        },
    ];
    for change in changes {
        let mut wrong = block.clone();
        change(&mut wrong);
        assert!(check(&wrong).is_err());
    }
    let fulu = Spec::minimal(Fork::Fulu);
    let before = new_block(&fulu);
    assert!(check_bid_block(&fulu, &before, &DUTY, &Reveal::Signature([8; 96]), &[3; 20]).is_err());
}

/// A proof that does or doesn't make a member of a committee of 32 an aggregator.
fn proof_that(chooses: bool) -> [u8; 96] {
    for seed in 0..=255u8 {
        let proof = [seed; 96];
        if is_aggregator(32, &proof) == chooses {
            return proof;
        }
    }
    panic!("no such proof");
}

#[test]
fn selections_go_to_middleware_and_back() {
    use crate::selections::{Selection, body, combined, read};
    let vote = Selection {
        validator_index: 3,
        slot: 17,
        subcommittee: None,
        proof: [1; 96],
    };
    let sync = Selection {
        subcommittee: Some(2),
        ..vote
    };
    let ones = format!("0x{}", "01".repeat(96));
    assert_eq!(
        String::from_utf8(body(&[vote, vote])).unwrap(),
        format!(
            r#"[{{"validator_index":"3","slot":"17","selection_proof":"{ones}"}},{{"validator_index":"3","slot":"17","selection_proof":"{ones}"}}]"#
        )
    );
    assert_eq!(
        String::from_utf8(body(&[sync])).unwrap(),
        format!(
            r#"[{{"validator_index":"3","slot":"17","subcommittee_index":"2","selection_proof":"{ones}"}}]"#
        )
    );
    assert_eq!(body(&[]), b"[]");
    // The answer as Charon gives it, in another order and with more than was asked.
    let twos = format!("0x{}", "02".repeat(96));
    let threes = format!("0x{}", "03".repeat(96));
    let answer = format!(
        r#"{{"data":[{{"validator_index":"4","slot":"17","selection_proof":"{threes}"}},
        {{"validator_index":"3","slot":"17","selection_proof":"{twos}"}}]}}"#
    );
    let given = read(answer.as_bytes(), false).unwrap();
    assert_eq!(given.len(), 2);
    let other = Selection { slot: 18, ..vote };
    assert_eq!(combined(&[vote, other], &given), [Some([2; 96]), None]);
    // A sync answer needs the part, and a vote's doesn't count for it.
    assert_eq!(read(answer.as_bytes(), true), None);
    assert_eq!(combined(&[sync], &given), [None]);
    let answer = format!(
        r#"{{"data":[{{"validator_index":"3","slot":"17","subcommittee_index":"2","selection_proof":"{twos}"}}]}}"#
    );
    assert_eq!(
        combined(&[sync], &read(answer.as_bytes(), true).unwrap()),
        [Some([2; 96])]
    );
    // A partial proof that comes back unchanged wasn't combined.
    let echo =
        format!(r#"{{"data":[{{"validator_index":"3","slot":"17","selection_proof":"{ones}"}}]}}"#);
    assert_eq!(
        combined(&[vote], &read(echo.as_bytes(), false).unwrap()),
        [None]
    );
    for bad in [
        "",
        "{}",
        r#"{"data":{}}"#,
        r#"{"data":[{"validator_index":"3","slot":"17"}]}"#,
        r#"{"data":[{"validator_index":"3","slot":"17","selection_proof":"0x01"}]}"#,
        r#"{"data":[{"validator_index":3,"slot":"17","selection_proof":"0x01"}]}"#,
    ] {
        assert_eq!(read(bad.as_bytes(), false), None, "{bad}");
    }
}

#[test]
fn only_combined_proofs_choose_aggregators() {
    use crate::selections::{Selections, aggregates};
    let duty = VoteDuty {
        committee_length: 32,
        ..vote_duty(17, 3)
    };
    let (yes, no) = (proof_that(true), proof_that(false));
    // Without middleware, the key's proof decides.
    let mut selections = Selections::new();
    assert_eq!(aggregates(&mut selections, false, &duty, &yes), Some(yes));
    assert_eq!(aggregates(&mut selections, false, &duty, &no), None);
    assert!(selections.is_empty());

    // With it, a partial proof that would choose doesn't, until the combined one comes.
    assert_eq!(aggregates(&mut selections, true, &duty, &yes), None);
    let missing = selections.missing(16, 24);
    assert_eq!(missing.len(), 1);
    assert_eq!(missing[0].proof, yes);
    assert!(selections.missing(18, 24).is_empty());
    assert!(selections.missing(0, 17).is_empty());
    assert_eq!(selections.take(&missing, &[Some(no)]), [(3, 17, no)]);
    assert!(selections.missing(16, 24).is_empty());
    // The combined proof doesn't choose, though the partial one would.
    assert_eq!(aggregates(&mut selections, true, &duty, &yes), None);
    assert_eq!(selections.combined(3, 17), Some(no));
    // A proof that came twice is taken once.
    assert!(selections.take(&missing, &[Some(yes)]).is_empty());

    // And the other way round.
    let other = vote_duty(18, 4);
    let other = VoteDuty {
        committee_length: 32,
        ..other
    };
    assert_eq!(aggregates(&mut selections, true, &other, &no), None);
    let missing = selections.missing(16, 24);
    assert_eq!(selections.take(&missing, &[Some(yes)]), [(4, 18, yes)]);
    assert_eq!(aggregates(&mut selections, true, &other, &no), Some(yes));

    // A new partial proof for a duty, which only another key gives, needs a new combined one.
    // An answer to the old one is of no use then.
    let old = selections.missing(0, 100);
    assert!(old.is_empty());
    let asked = vec![crate::selections::Selection {
        validator_index: 4,
        slot: 18,
        subcommittee: None,
        proof: no,
    }];
    assert_eq!(aggregates(&mut selections, true, &other, &[9; 96]), None);
    assert!(selections.take(&asked, &[Some(yes)]).is_empty());
    assert_eq!(selections.missing(0, 100).len(), 1);
    assert_eq!(selections.len(), 2);
    selections.forget_before(18);
    assert_eq!(selections.len(), 1);
    assert_eq!(selections.combined(3, 17), None);
}

#[test]
fn a_combined_proof_chooses_an_aggregator_once() {
    let mut duties = Duties::new();
    let duty = VoteDuty {
        committee_length: 32,
        ..vote_duty(17, 3)
    };
    let (yes, no) = (proof_that(true), proof_that(false));
    duties.set_votes(
        2,
        [0; 32],
        1,
        vec![Vote {
            duty,
            aggregates: None,
        }],
    );
    assert_eq!(duties.choose(3, 17, &no), None);
    assert_eq!(duties.choose(3, 18, &yes), None);
    assert_eq!(duties.choose(4, 17, &yes), None);
    assert_eq!(duties.votes_at(17)[0].aggregates, None);
    assert_eq!(duties.choose(3, 17, &yes), Some(duty));
    assert_eq!(duties.votes_at(17)[0].aggregates, Some(yes));
    assert_eq!(duties.subscriptions(2, 0), [(duty, true)]);
    assert_eq!(duties.choose(3, 17, &yes), None);
}

/// `builder_definitions.yml`, as Lighthouse documents it.
#[test]
fn builder_definitions() {
    use crate::builders::*;
    let key = |byte: u8| format!("0x{}", format!("{byte:02x}").repeat(48));
    let text = format!(
        r#"# For all keys
min_bid: 0
builder_boost_factor: 100

builders:
  - enabled: true
    url: "https://Builder-A.example.com/"
    max_execution_payment: 1000000000
  - enabled: true
    url: "https://builder-b.example.com"
    max_execution_payment: "1000000000"
    min_bid: 500000000
    builder_boost_factor: 120
    builder_pubkeys:
      - "{b}"
    auth_data: "0x6275696c"
  - enabled: false
    url: "https://off.example.com"
    max_execution_payment: 0

validator_configs:
  "{one}":
    min_bid: 7
    builders: []
  "{two}":
    builder_boost_factor: 90
"#,
        b = key(0xb),
        one = key(1),
        two = key(2),
    );
    let definitions = Definitions::read(text.as_bytes()).unwrap();
    assert!(definitions.has_builders());
    let all = definitions.of(&[3; 48], 1, 2);
    assert_eq!((all.min_bid, all.builder_boost_factor), (0, 100));
    assert_eq!(all.builders.len(), 2);
    let a = &all.builders[0];
    assert_eq!(a.url, "https://Builder-A.example.com/");
    assert_eq!(a.auth_data, b"builder-a.example.com");
    assert_eq!((a.min_bid, a.builder_boost_factor), (Some(0), Some(100)));
    assert_eq!(a.max_execution_payment, 1_000_000_000);
    let b = &all.builders[1];
    assert_eq!(b.auth_data, b"buil");
    assert_eq!(b.builder_pubkeys, vec![[0xb; 48]]);
    assert_eq!(
        (b.min_bid, b.builder_boost_factor),
        (Some(500_000_000), Some(120))
    );
    let one = definitions.of(&[1; 48], 1, 2);
    assert_eq!((one.min_bid, one.builder_boost_factor), (7, 100));
    assert!(one.builders.is_empty());
    let two = definitions.of(&[2; 48], 1, 2);
    assert_eq!(two.builder_boost_factor, 90);
    assert_eq!(two.builders[0].builder_boost_factor, Some(90));
    // What a key wants comes before what the file has for a builder.
    assert_eq!(two.builders[1].builder_boost_factor, Some(90));
    assert_eq!(two.builders[1].min_bid, Some(500_000_000));

    // What the options say counts where the file says nothing.
    let none = Definitions::read(b"").unwrap();
    assert!(!none.has_builders());
    let wanted = none.of(&[1; 48], 5, 110);
    assert_eq!((wanted.min_bid, wanted.builder_boost_factor), (5, 110));
    assert!(Definitions::read(b"# nothing\n").is_ok());

    // What goes to the node: the request for a block, and the preferences.
    let s = Spec::minimal(Fork::Gloas);
    let signed = vec![(b.url.clone(), [9; 96])];
    let config = config(&all, 40, &signed);
    assert_eq!(
        config.builders.len(),
        1,
        "a builder without a signature isn't asked"
    );
    let entry = &config.builders[0];
    assert_eq!(&entry.url[..], b"https://builder-b.example.com");
    assert_eq!(entry.auth.message.slot, 40);
    assert_eq!(&entry.auth.message.data[..], b"buil");
    assert_eq!(entry.auth.signature, [9; 96]);
    assert_eq!(
        (entry.min_bid, entry.builder_boost_factor),
        (500_000_000, 120)
    );
    let body = String::from_utf8(beacon_api::to_json(&s, &config)).unwrap();
    assert!(body.starts_with(r#"{"min_bid":"0","builder_boost_factor":"100","builders":[{"url":"https://builder-b.example.com","#), "{body}");
    let auth = types::builder::SignedBuilderRequestAuth {
        message: auth(b, 40),
        signature: [9; 96],
    };
    let entry = preferences_entry(&[1; 48], b, auth);
    let body = String::from_utf8(bodies::builder_preferences(&s, vec![entry])).unwrap();
    assert!(
        body.starts_with(&format!(
            r#"[{{"proposer_pubkey":"{}","url":"https://builder-b.example.com","#,
            key(1)
        )),
        "{body}"
    );
    assert!(
        body.ends_with(r#""max_execution_payment":"1000000000"}]"#),
        "{body}"
    );

    for (wrong, why) in [
        ("builders: 3", "builders isn't a list"),
        (
            "builders:\n  - url: \"https://a.example\"",
            "no max_execution_payment",
        ),
        ("builders:\n  - max_execution_payment: 1", "no url"),
        (
            "builders:\n  - url: \"ftp://a.example\"\n    max_execution_payment: 1",
            "http://",
        ),
        (
            "builders:\n  - url: \"https://u@a.example\"\n    max_execution_payment: 1",
            "user",
        ),
        (
            "builders:\n  - url: \"https://a.example\"\n    max_execution_payment: 1\n    auth_data: \"0x\"",
            "auth_data",
        ),
        (
            "builders:\n  - url: \"https://a.example\"\n    max_execution_payment: 1\n    auth_data: \"abc\"",
            "auth_data",
        ),
        (
            "builders:\n  - url: \"https://a.example\"\n    max_execution_payment: 1\n    enabled: yes",
            "enabled",
        ),
        (
            "builders:\n  - url: \"https://a.example\"\n    max_execution_payment: -1",
            "whole number",
        ),
        (
            "builders:\n  - url: \"https://a.example\"\n    max_execution_payment: 1\n    builder_pubkeys: [\"0x12\"]",
            "48 bytes",
        ),
        (
            "builders:\n  - url: \"https://a.example\"\n    max_execution_paymnet: 1",
            "unknown member",
        ),
        ("min_bids: 1", "unknown member"),
        (
            "validator_configs:\n  \"0x12\":\n    min_bid: 1",
            "isn't a key",
        ),
        (
            "builders:\n  - url: \"https://a.example\"\n    max_execution_payment: 1\n  - url: \"https://a.example\"\n    max_execution_payment: 2",
            "https://a.example twice",
        ),
        ("[", "YAML"),
    ] {
        let Err(reason) = Definitions::read(wrong.as_bytes()) else {
            panic!("{wrong} was read");
        };
        assert!(reason.contains(why), "{wrong}: {reason}");
    }
    let many: String = (0..65)
        .map(|i| format!("  - url: \"https://b{i}.example\"\n    max_execution_payment: 0\n"))
        .collect();
    let Err(reason) = Definitions::read(format!("builders:\n{many}").as_bytes()) else {
        panic!("65 builders were read");
    };
    assert!(reason.contains("more than 64"), "{reason}");
}

/// A key's own list of builders, whose payments may come from the file's, as in Lighthouse.
#[test]
fn builders_of_a_key() {
    use crate::builders::Definitions;
    let key = format!("0x{}", "01".repeat(48));
    let text = format!(
        r#"builders:
  - url: "https://a.example"
    max_execution_payment: 7
    min_bid: 70
  - url: "https://off.example"
    enabled: false
    max_execution_payment: 9
validator_configs:
  "{key}":
    min_bid: 3
    builders:
      - url: "https://a.example"
      - url: "https://b.example"
        max_execution_payment: 8
        min_bid: 80
      - url: "https://off.example"
"#
    );
    let payments = |text: &str| -> Vec<(u64, Option<u64>)> {
        let definitions = Definitions::read(text.as_bytes()).unwrap();
        let wanted = definitions.of(&[1; 48], 1, 2);
        let builders = wanted.builders.iter();
        builders
            .map(|builder| (builder.max_execution_payment, builder.min_bid))
            .collect()
    };
    assert_eq!(payments(&text), [(7, Some(3)), (8, Some(80)), (0, Some(3))]);
    // With other data to sign, it isn't the same builder.
    let own = "      - url: \"https://a.example\"\n";
    let named = text.replace(own, &format!("{own}        auth_data: \"0x01\"\n"));
    assert_eq!(payments(&named)[0], (0, Some(3)));
    // Without a list of its own, a key has the file's builders, but still its own least bid.
    let start = text.find("    builders:\n").unwrap();
    let inherits = &text[..start];
    assert_eq!(payments(inherits), [(7, Some(3))]);
    let without = inherits.replace("    min_bid: 3\n", "    builder_boost_factor: 9\n");
    assert_eq!(payments(&without), [(7, Some(70))]);
}
