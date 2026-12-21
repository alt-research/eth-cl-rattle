// Duties against those that another node gives for the same states:
//
//     DUTIES=folder CONFIG=config.yaml cargo test --release -p keystore --test duties -- --nocapture
//
// `tools/record_duties.py` writes the folder, and the config is the network's.

use json::Json;
use keystore::{
    attester_duties, dependent_root, proposer_dependent_root, proposer_duties, ptc_dependent_root,
    ptc_duties, sync_duties,
};
use std::collections::BTreeMap;
use std::fs;
use transition::{Shared, Step};
use types::{BeaconState, Fork, Root, Ssz};

fn number(value: &Json, name: &str) -> u64 {
    value.get(name).unwrap().text().unwrap().parse().unwrap()
}

fn root(value: &Json, name: &str) -> Root {
    value
        .get(name)
        .unwrap()
        .bytes()
        .unwrap()
        .try_into()
        .unwrap()
}

/// The node's rows, sorted. `None` if it refused.
fn rows(answer: &Json, names: &[&str]) -> Option<Vec<Vec<u64>>> {
    let mut rows = Vec::new();
    for duty in answer.get("data")?.items() {
        rows.push(names.iter().map(|name| number(duty, name)).collect());
    }
    rows.sort();
    Some(rows)
}

fn sorted(mut rows: Vec<Vec<u64>>) -> Vec<Vec<u64>> {
    rows.sort();
    rows
}

const ATTESTER: [&str; 6] = [
    "validator_index",
    "slot",
    "committee_index",
    "committee_length",
    "committees_at_slot",
    "validator_committee_index",
];

#[derive(Default)]
struct Counts {
    /// By kind and fork: answers that were the same, and the duties in them.
    same: BTreeMap<(&'static str, &'static str), (usize, usize)>,
    /// Answers that only the node gave, and that only this code gave.
    only_theirs: BTreeMap<(&'static str, &'static str), usize>,
    only_ours: BTreeMap<(&'static str, &'static str), usize>,
}

impl Counts {
    fn compare(
        &mut self,
        kind: &'static str,
        fork: Fork,
        what: &str,
        ours: Option<Vec<Vec<u64>>>,
        theirs: Option<Vec<Vec<u64>>>,
    ) -> bool {
        let key = (kind, fork.name());
        match (ours, theirs) {
            (Some(ours), Some(theirs)) => {
                assert_eq!(ours, theirs, "{kind}, {what}");
                let same = self.same.entry(key).or_default();
                same.0 += 1;
                same.1 += ours.len();
                return true;
            }
            (Some(_), None) => *self.only_ours.entry(key).or_default() += 1,
            (None, Some(_)) => *self.only_theirs.entry(key).or_default() += 1,
            (None, None) => {}
        }
        false
    }
}

#[test]
fn same_as_another_node() {
    let (Ok(folder), Ok(config)) = (std::env::var("DUTIES"), std::env::var("CONFIG")) else {
        println!("DUTIES and CONFIG aren't set, so nothing was compared");
        return;
    };
    let base = config::read(&fs::read(config).unwrap()).unwrap();
    let mut slots: Vec<u64> = Vec::new();
    for entry in fs::read_dir(&folder).unwrap() {
        let name = entry.unwrap().file_name().into_string().unwrap();
        if let Some(slot) = name.strip_suffix(".json") {
            slots.push(slot.parse().unwrap());
        }
    }
    slots.sort();
    let mut counts = Counts::default();
    let mut roots = 0;
    for slot in &slots {
        let record = json::parse(&fs::read(format!("{folder}/{slot}.json")).unwrap()).unwrap();
        let genesis = root(&record, "genesis_block_root");
        let bytes = fs::read(format!("{folder}/{slot}.ssz")).unwrap();
        let s = base.at(base.fork_at(slot / base.slots_per_epoch));
        let mut state = BeaconState::read(&s, &bytes).unwrap();
        assert_eq!(state.slot, *slot);
        let count = state.validators.len() as u64;
        let all: Vec<u64> = (0..count).collect();
        let mut shared = Shared::new();
        let mut step = Step::new(&s, &mut state, &mut shared);
        for (about, answers) in record.get("epochs").unwrap().members() {
            let epoch: u64 = about.parse().unwrap();
            let what = format!("slot {slot}, epoch {epoch}");
            let mut check_root = |answer: &Json, ours: Option<Root>| {
                assert_eq!(
                    ours.unwrap_or(genesis),
                    root(answer, "dependent_root"),
                    "{what}"
                );
                roots += 1;
            };

            let answer = answers.get("attester").unwrap();
            let ours = attester_duties(&mut step, epoch, &all).ok();
            if let Some(duties) = &ours {
                check_keys(&step, duties.iter().map(|d| (d.validator_index, d.pubkey)));
                // Asking for some gives their part of the whole.
                let some: Vec<u64> = all.iter().copied().filter(|i| i % 3 == 0).collect();
                let part = attester_duties(&mut step, epoch, &some).unwrap();
                let mut right = duties.clone();
                right.retain(|duty| duty.validator_index % 3 == 0);
                assert_eq!(part, right);
            }
            let ours = ours.map(|duties| {
                sorted(
                    duties
                        .iter()
                        .map(|d| {
                            vec![
                                d.validator_index,
                                d.slot,
                                d.committee_index,
                                d.committee_length,
                                d.committees_at_slot,
                                d.position,
                            ]
                        })
                        .collect(),
                )
            });
            if counts.compare("attester", s.fork, &what, ours, rows(answer, &ATTESTER)) {
                check_root(answer, dependent_root(&step, epoch).unwrap());
            }

            let names = ["slot", "validator_index"];
            let ours = || {
                let duties = proposer_duties(&step, epoch).ok()?;
                check_keys(&step, duties.iter().map(|d| (d.validator_index, d.pubkey)));
                Some(
                    duties
                        .iter()
                        .map(|d| vec![d.slot, d.validator_index])
                        .collect(),
                )
            };
            let answer = answers.get("proposer").unwrap();
            counts.compare("proposer", s.fork, &what, ours(), rows(answer, &names));
            let answer = answers.get("proposer_v2").unwrap();
            if counts.compare("proposer v2", s.fork, &what, ours(), rows(answer, &names)) {
                check_root(answer, proposer_dependent_root(&step, epoch).unwrap());
            }

            let answer = answers.get("sync").unwrap();
            let ours = sync_rows(&step, epoch, &all);
            counts.compare("sync", s.fork, &what, ours, sync_answers(answer));

            let answer = answers.get("ptc").unwrap();
            let ours = ptc_duties(&step, epoch, &all).ok().map(|duties| {
                check_keys(&step, duties.iter().map(|d| (d.validator_index, d.pubkey)));
                sorted(
                    duties
                        .iter()
                        .map(|d| vec![d.slot, d.validator_index])
                        .collect(),
                )
            });
            if counts.compare("ptc", s.fork, &what, ours, rows(answer, &names)) {
                check_root(answer, ptc_dependent_root(&step, epoch).unwrap());
            }
        }
        let next = record.get("next_period").unwrap();
        let epoch = match next.get("epoch").unwrap() {
            Json::Number(digits) => digits.parse().unwrap(),
            _ => panic!("no epoch"),
        };
        let ours = sync_rows(&step, epoch, &all);
        let theirs = sync_answers(next.get("sync").unwrap());
        counts.compare("next sync", s.fork, &format!("slot {slot}"), ours, theirs);
    }
    println!("{} states", slots.len());
    for ((kind, fork), (answers, duties)) in &counts.same {
        println!("{kind}, {fork}: {answers} answers with {duties} duties are the same");
    }
    println!("{roots} dependent roots are the same");
    println!("only from the node: {:?}", counts.only_theirs);
    println!("only from here: {:?}", counts.only_ours);
}

fn check_keys(step: &Step, duties: impl Iterator<Item = (u64, types::Pubkey)>) {
    for (index, pubkey) in duties {
        assert_eq!(
            step.state.validators.get(index as usize).unwrap().pubkey,
            pubkey
        );
    }
}

fn sync_rows(step: &Step, epoch: u64, all: &[u64]) -> Option<Vec<Vec<u64>>> {
    let duties = sync_duties(step, epoch, all).ok()?;
    let row = |duty: &keystore::SyncDuty| {
        let mut row = vec![duty.validator_index];
        row.extend(&duty.positions);
        row
    };
    Some(sorted(duties.iter().map(row).collect()))
}

fn sync_answers(answer: &Json) -> Option<Vec<Vec<u64>>> {
    let mut rows = Vec::new();
    for duty in answer.get("data")?.items() {
        let mut row = vec![number(duty, "validator_index")];
        for place in duty
            .get("validator_sync_committee_indices")
            .unwrap()
            .items()
        {
            row.push(place.text().unwrap().parse().unwrap());
        }
        rows.push(row);
    }
    Some(sorted(rows))
}
