// The columns that others give as answers are checked beside the chain.

use super::backfill::{SETUP, key};
use super::execution::Client;
use super::news::{block_with_blobs, message, orders_of};
use crate::clock::{milliseconds, pause};
use crate::network::{Event, Order};
use crate::prover::{Ended, Job, Proved, Prover, Proving, Signed, SignedPayload, count_right};
use crate::proving::{BlockColumns, which_of_blocks_are_proved};
use gossip::Topic;
use kzg::{CellProver, Setup};
use peers::Fault;
use reqresp::{Answer, Request, StatusV2};
use std::sync::{Arc, Mutex};
use transition::PqCheck;
use types::network::DataColumnSidecar;
use types::{Fork, PqSignature, Pubkey, Root, Seq, Spec, Ssz, encode};

fn setup() -> Arc<Setup> {
    let text = include_str!("../../../../crates/kzg/trusted_setup_4096.json");
    Arc::new(Setup::from_json_text(text, true).unwrap())
}

/// The first `count` columns of one blob, and its commitment.
fn columns(s: &Spec, setup: &Setup, count: u64) -> (Pubkey, Vec<DataColumnSidecar>) {
    let mut blob = vec![0; 131_072];
    blob[1] = 7;
    let commitment = setup.blob_to_kzg_commitment(&blob).unwrap();
    let (cells, proofs) = CellProver::new(setup)
        .compute_cells_and_kzg_proofs(setup, &blob)
        .unwrap();
    let mut out = Vec::new();
    for index in 0..count {
        let mut sidecar = DataColumnSidecar::zero(s);
        sidecar.index = index;
        sidecar.column.push(Seq::new(cells[index as usize].clone()));
        sidecar.kzg_proofs.push(proofs[index as usize]);
        out.push(sidecar);
    }
    (commitment, out)
}

fn wait_for(proving: &mut Proving, count: usize) -> Vec<Proved> {
    let end = milliseconds() + 20_000;
    let mut all = Vec::new();
    while all.len() < count {
        assert!(milliseconds() < end, "the columns are never checked");
        all.extend(proving.take());
        pause(1);
    }
    all
}

/// An answer ends once all of its columns are checked, those of two blocks one after the other.
#[test]
fn an_answer_ends_after_its_columns() {
    let s = Spec::minimal(Fork::Fulu);
    let setup = setup();
    let (commitment, right) = columns(&s, &setup, 20);
    let mut partly_wrong = right.clone();
    partly_wrong[3].kzg_proofs = right[4].kzg_proofs.clone();
    let of_block = |root: u8, sidecars: &[DataColumnSidecar]| BlockColumns {
        root: [root; 32],
        s: s.clone(),
        commitments: vec![commitment],
        sidecars: sidecars.to_vec(),
    };
    let job = |number: u64, root: u8, sidecars: &[DataColumnSidecar]| Job {
        number,
        from: 9,
        blocks: vec![of_block(root, sidecars)],
        payloads: Vec::new(),
    };
    let end = |number: u64| Ended {
        number,
        is_good: true,
        at: 5,
    };

    let (prover, mut proving) = Prover::new(Arc::clone(&setup), 4);
    // Nobody checks anything yet.
    proving.start(job(1, 1, &right));
    proving.start(job(1, 2, &partly_wrong));
    proving.start(Job {
        number: 2,
        from: 9,
        blocks: vec![of_block(3, &right[..1]), of_block(4, &partly_wrong[2..5])],
        payloads: Vec::new(),
    });
    assert!(proving.end(end(3)).is_some_and(|it| it.number == 3));
    assert!(proving.end(end(1)).is_none());
    assert!(proving.take().is_empty() && proving.take_ended().is_empty());

    let thread = std::thread::spawn(move || prover.run());
    let done = wait_for(&mut proving, 3);
    // The second had no end yet.
    let ended = proving.take_ended();
    assert_eq!(ended.len(), 1);
    assert_eq!((ended[0].number, ended[0].at), (1, 5));
    assert!(proving.end(end(2)).is_some() && proving.take_ended().is_empty());

    let numbers = |proved: &Proved, place: usize, root: u8| -> Vec<u64> {
        let block = &proved.blocks[place];
        assert_eq!(block.root, [root; 32]);
        for (index, ssz) in &block.columns {
            assert!(*ssz == encode(&s, &right[*index as usize]));
        }
        block.columns.iter().map(|(index, _)| *index).collect()
    };
    assert!(done[0].are_all_right && done[0].blocks.len() == 1);
    assert_eq!(numbers(&done[0], 0, 1), (0..20).collect::<Vec<_>>());
    let others: Vec<u64> = (0..20).filter(|index| *index != 3).collect();
    assert!(!done[1].are_all_right && done[1].blocks.len() == 1);
    assert_eq!(numbers(&done[1], 0, 2), others);
    // Only the wrong column of one block is left out.
    assert!(!done[2].are_all_right && done[2].blocks.len() == 2);
    assert_eq!(numbers(&done[2], 0, 3), [0]);
    assert_eq!(numbers(&done[2], 1, 4), [2, 4]);
    // The thread ends with the chain.
    drop(proving);
    thread.join().unwrap();
}

/// Columns of several blocks give the same on any number of threads, and wrong ones are told
/// apart in each block.
#[test]
fn wrong_columns_are_found_in_each_block() {
    let s = Spec::minimal(Fork::Fulu);
    let setup = setup();
    let (commitment, right) = columns(&s, &setup, 128);
    // Enough in both halves for a thread each.
    for wrong in [vec![], vec![(1, 7)], vec![(0, 0), (2, 127), (2, 3)]] {
        let mut blocks = Vec::new();
        let mut expected = Vec::new();
        for (place, count) in [128, 128, 128, 0, 1].into_iter().enumerate() {
            let mut sidecars = right[..count].to_vec();
            let mut are_right = vec![true; count];
            for (_, index) in wrong.iter().filter(|(block, _)| *block == place) {
                sidecars[*index].kzg_proofs = right[(*index + 1) % 128].kzg_proofs.clone();
                are_right[*index] = false;
            }
            blocks.push(BlockColumns {
                root: [place as u8; 32],
                s: s.clone(),
                commitments: vec![commitment],
                sidecars,
            });
            expected.push(are_right);
        }
        for threads in [1, 2, 5] {
            assert_eq!(
                which_of_blocks_are_proved(&setup, &blocks, threads),
                expected
            );
        }
    }
    assert!(which_of_blocks_are_proved(&setup, &[], 4).is_empty());
}

/// A wrong column among those that came is asked for again, of another node, and the others
/// aren't.
#[test]
fn only_a_wrong_column_is_asked_for_again() {
    let client = Client::new("asked");
    let made = Arc::new(Mutex::new(Vec::new()));
    let asked = Arc::new(Mutex::new(Vec::new()));
    let (keep, columns, list) = (Arc::clone(&made), Arc::clone(&made), Arc::clone(&asked));
    let status = |peer: u64| {
        let status = StatusV2 {
            fork_digest: [1; 4],
            finalized_root: [0; 32],
            finalized_epoch: 0,
            head_root: [0; 32],
            head_slot: 0,
            earliest_available_slot: 0,
        };
        Event::Status(peer, status, (0..128).collect())
    };
    let orders = orders_of(
        "asked",
        Some(&client),
        |spec, state, genesis, setup| {
            let (signed, sidecars, _) = block_with_blobs(spec, state, genesis, setup);
            *keep.lock().unwrap() = sidecars;
            let block = message(200, Topic::Block, encode(spec, &signed));
            vec![status(2), status(3), block]
        },
        move |events, seen| {
            let columns = columns.lock().unwrap();
            let end = milliseconds() + 30_000;
            let mut answered = Vec::new();
            let mut count = 0;
            // The node keeps 64 columns, and gets one of them twice.
            while count < 65 {
                assert!(milliseconds() < end, "{count} columns were asked for");
                let mut news = Vec::new();
                seen.each(|order| {
                    if let Order::Ask(ask) = order
                        && !answered.contains(&ask.number)
                        && let Request::ColumnsByRoot(ids) = &ask.request
                    {
                        answered.push(ask.number);
                        let wanted: Vec<u64> = ids[0].columns.iter().copied().collect();
                        news.push((ask.peer, ask.number, wanted));
                    }
                });
                for (from, number, wanted) in news {
                    for index in &wanted {
                        let mut sidecar = columns[*index as usize].clone();
                        if count == 5 {
                            let other = (*index as usize + 1) % 64;
                            sidecar.kzg_proofs = columns[other].kzg_proofs.clone();
                        }
                        count += 1;
                        list.lock().unwrap().push((from, *index));
                        events.put(Event::Part {
                            number,
                            from,
                            answer: Answer::Column(sidecar),
                        });
                    }
                    events.put(Event::End(number, true));
                }
                pause(5);
            }
            pause(300);
        },
    );
    let asked = asked.lock().unwrap();
    assert_eq!(asked.len(), 65);
    let (liar, wrong) = asked[5];
    for index in 0..64 {
        let all: Vec<u64> = asked
            .iter()
            .filter(|(_, other)| *other == index)
            .map(|(from, _)| *from)
            .collect();
        if index == wrong {
            assert!(all.len() == 2 && all[0] == liar && all[1] != liar);
        } else {
            assert_eq!(all.len(), 1, "{index}");
        }
    }
    let mut blamed = Vec::new();
    for order in &orders {
        if let Order::Blame(from, Fault::Wrong) = order {
            blamed.push(*from);
        }
    }
    assert!(blamed.contains(&liar), "{blamed:?}");
}

/// Who signed something.
#[derive(Clone, Copy)]
enum By {
    Right,
    Other,
    /// The signature is no point of the curve.
    Nobody,
    Unknown,
}

fn signed(by: By, message: Root) -> Signed {
    let signature = match by {
        By::Unknown => return Signed::Unchecked,
        By::Right => key(1).sign(&message).to_bytes(),
        By::Other => key(2).sign(&message).to_bytes(),
        By::Nobody => [0xff; 96],
    };
    Signed::Bls {
        key: key(1).public_key(),
        message,
        signature,
    }
}

#[test]
fn blocks_count_until_one_is_not_signed() {
    let cases: [(&[By], usize); 8] = [
        (&[], 0),
        (&[By::Unknown], 1),
        (&[By::Right, By::Unknown, By::Right], 3),
        (&[By::Right, By::Right, By::Other, By::Right], 2),
        (&[By::Right, By::Nobody, By::Right, By::Right], 1),
        (&[By::Nobody, By::Right], 0),
        (&[By::Other], 0),
        (&[By::Unknown, By::Right, By::Nobody, By::Other], 2),
    ];
    let (prover, proving) = Prover::new(Arc::clone(&SETUP), 2);
    let thread = std::thread::spawn(move || prover.run());
    for (kinds, count) in cases {
        let all = || {
            let numbered = kinds.iter().enumerate();
            numbered.map(|(i, by)| signed(*by, [i as u8; 32])).collect()
        };
        let here: Vec<Signed> = all();
        assert_eq!(count_right(&here), count);
        assert_eq!(proving.take_count(), None);
        proving.count(all());
        let mut counted = None;
        while counted.is_none() {
            counted = proving.take_count();
            pause(1);
        }
        assert_eq!(counted, Some(count));
    }
    drop(proving);
    thread.join().unwrap();
}

/// Signatures from before Izar and from after it can stand beside each other, and each kind is
/// checked together.
#[test]
fn a_wrong_signature_of_either_kind_ends_the_count() {
    let mut key = xmss::Key::generate(&[7; xmss::SEED], 4).unwrap();
    // For each place, the right one and one of another message.
    let mut checks = Vec::new();
    for i in 0..12u8 {
        let message = [i; 32];
        checks.push([i, i + 100].map(|first| {
            let mut padded = [0; xmss::MESSAGE];
            padded[..32].copy_from_slice(&message);
            padded[0] = first;
            let signature = PqSignature::new(key.sign(i.into(), &padded).unwrap());
            PqCheck::new(&key.public_key(), &message, &signature)
        }));
    }
    for wrong in 0..=checks.len() {
        for is_old in [false, true] {
            let mut all = Vec::new();
            for (i, [right, other]) in checks.iter().enumerate() {
                let message = [i as u8; 32];
                all.push(if i == wrong && is_old {
                    signed(By::Other, message)
                } else if i == wrong {
                    Signed::PostQuantum(other.clone())
                } else if i % 4 == 0 {
                    signed(By::Right, message)
                } else if i == 9 {
                    signed(By::Unknown, message)
                } else {
                    Signed::PostQuantum(right.clone())
                });
            }
            assert_eq!(count_right(&all), wrong);
        }
    }
}

#[test]
fn a_wrong_payload_leaves_the_others() {
    // By the right key, by one that nobody knows any more, by another one, and by none.
    let kinds = [By::Right, By::Unknown, By::Other, By::Right, By::Nobody];
    for count in 0..=kinds.len() {
        let mut payloads = Vec::new();
        for (i, by) in kinds.iter().take(count).enumerate() {
            let root = [i as u8; 32];
            payloads.push(SignedPayload {
                root,
                ssz: vec![i as u8],
                signature: signed(*by, root),
            });
        }
        let job = Job {
            number: 5,
            from: 9,
            blocks: Vec::new(),
            payloads,
        };
        let proved = job.run(&SETUP, 2);
        let right: Vec<(Root, Vec<u8>)> = (0..count as u8)
            .filter(|i| *i != 2 && *i != 4)
            .map(|i| ([i; 32], vec![i]))
            .collect();
        assert!(proved.payloads == right, "{count}");
        assert_eq!(proved.are_all_right, count < 3);
        assert!(proved.blocks.is_empty());
    }
}
