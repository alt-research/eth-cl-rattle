// What this node keeps for light clients, and finds again after a restart.
//
// `light::Collector` follows the blocks since the last final one. When more becomes final,
// what can't change any more goes to the disk: a starting point for each final epoch, as
// the header with the branch to its committee, and per period of the sync committee the
// committee and the best update. The committee is the same for all starting points of a
// period, so it is there once.
//
// This learns from Nimbus, which keeps the same on its disk, and from the specs'
// `full-node.md`.

use crate::node::log;
use crate::telling::Teller;
use beacon_api::{Event, Topic as Subject};
use database::Database;
use gossip::{LightSent, Topic};
use light::{Collector, is_better, update_to};
use reqresp::MOST_LIGHT_UPDATES;
use store::Record;
use types::light::{
    LightClientBootstrap, LightClientFinalityUpdate, LightClientHeader,
    LightClientOptimisticUpdate, LightClientUpdate,
};
use types::{BeaconBlock, BeaconState, FORKS, Fork, Root, Seq, Spec, Ssz, SyncCommittee, encode};

/// How many starting points stay in memory once they are on the disk. Updates of blocks
/// that saw an older final block need its header.
const KEPT_BOOTSTRAPS: usize = 16;

/// Data and the fork whose rules it follows.
pub type Forked<T> = (Fork, T);

/// What is known of a period of the sync committee.
struct Period {
    number: u64,
    committee: Option<SyncCommittee>,
    /// The best update up to the last final block.
    best: Option<Forked<LightClientUpdate>>,
}

/// A message for gossip: the topic, the epoch whose rules it follows, and its SSZ.
pub struct Message {
    pub topic: Topic,
    pub epoch: u64,
    pub data: Vec<u8>,
}

pub struct Light {
    s: Spec,
    /// `None` until a block with sync committees is here.
    collector: Option<Collector>,
    periods: Vec<Period>,
    finality: Option<Forked<LightClientFinalityUpdate>>,
    optimistic: Option<Forked<LightClientOptimisticUpdate>>,
    /// What went to other nodes on gossip, or was passed on from them.
    pub sent: LightSent,
    /// What the Beacon API's clients have heard of.
    told: LightSent,
}

fn epoch_of(s: &Spec, slot: u64) -> u64 {
    slot.checked_div(s.slots_per_epoch).unwrap_or(0)
}

/// The period of the sync committee of a slot.
pub fn period_of(s: &Spec, slot: u64) -> u64 {
    epoch_of(s, slot)
        .checked_div(s.epochs_per_sync_committee_period)
        .unwrap_or(0)
}

fn spec_at(s: &Spec, slot: u64) -> Spec {
    s.at(s.fork_at(epoch_of(s, slot)))
}

fn fork_of(byte: u8) -> Option<Fork> {
    FORKS.get(byte as usize).copied()
}

fn fork_byte(fork: Fork) -> u8 {
    fork.index().min(255) as u8
}

/// The better of two updates of the same period. They are compared in the later fork,
/// but each stays in that of its attested header, which is what light clients get.
fn better(
    s: &Spec,
    old: Option<Forked<LightClientUpdate>>,
    new: Option<Forked<LightClientUpdate>>,
) -> Option<Forked<LightClientUpdate>> {
    let (Some((old_fork, old_update)), Some((new_fork, new_update))) = (&old, &new) else {
        return old.or(new);
    };
    let to = s.at((*old_fork).max(*new_fork));
    let old_to = update_to(&s.at(*old_fork), &to, old_update);
    let new_to = update_to(&s.at(*new_fork), &to, new_update);
    if is_better(&to, &new_to, &old_to) {
        new
    } else {
        old
    }
}

/// The place of a period, which is added if it isn't there yet.
fn period_mut(periods: &mut Vec<Period>, number: u64) -> Option<&mut Period> {
    if !periods.iter().any(|period| period.number == number) {
        periods.push(Period {
            number,
            committee: None,
            best: None,
        });
    }
    periods.iter_mut().find(|period| period.number == number)
}

/// On the disk: the length of the committee's SSZ in 8 bytes, the committee, and then the
/// fork of the best update in a byte and the update, if there is one.
fn period_bytes(s: &Spec, period: &Period) -> Vec<u8> {
    let committee = match &period.committee {
        Some(committee) => encode(s, committee),
        None => Vec::new(),
    };
    let mut bytes = (committee.len() as u64).to_le_bytes().to_vec();
    bytes.extend(committee);
    if let Some((fork, update)) = &period.best {
        bytes.push(fork_byte(*fork));
        bytes.extend(encode(&s.at(*fork), update));
    }
    bytes
}

fn read_period(s: &Spec, number: u64, bytes: &[u8]) -> Option<Period> {
    let (length, rest) = bytes.split_first_chunk::<8>()?;
    let length = usize::try_from(u64::from_le_bytes(*length)).ok()?;
    let (committee, rest) = rest.split_at_checked(length)?;
    let committee = if length == 0 {
        None
    } else {
        // There are none in Phase 0, whose rules `s` has at first in most networks.
        Some(SyncCommittee::read(&s.at(Fork::Altair), committee).ok()?)
    };
    let best = match rest.split_first() {
        None => None,
        Some((fork, ssz)) => {
            let fork = fork_of(*fork)?;
            Some((fork, LightClientUpdate::read(&s.at(fork), ssz).ok()?))
        }
    };
    Some(Period {
        number,
        committee,
        best,
    })
}

/// On the disk: the fork in a byte, the length of the branch in another, its roots, and
/// the header.
fn bootstrap_bytes(s: &Spec, bootstrap: &Forked<LightClientBootstrap>) -> Vec<u8> {
    let (fork, bootstrap) = bootstrap;
    let branch = &bootstrap.current_sync_committee_branch;
    let mut bytes = vec![fork_byte(*fork), branch.len().min(255) as u8];
    for root in branch.iter() {
        bytes.extend_from_slice(root);
    }
    bytes.extend(encode(&s.at(*fork), &bootstrap.header));
    bytes
}

/// A starting point from the disk, without its committee.
fn read_bootstrap(s: &Spec, bytes: &[u8]) -> Option<(Fork, Vec<Root>, LightClientHeader)> {
    let (fork, rest) = bytes.split_first()?;
    let fork = fork_of(*fork)?;
    let (count, mut rest) = rest.split_first()?;
    let mut branch = Vec::new();
    for _ in 0..*count {
        let (root, after) = rest.split_first_chunk::<32>()?;
        branch.push(*root);
        rest = after;
    }
    let header = LightClientHeader::read(&s.at(fork), rest).ok()?;
    Some((fork, branch, header))
}

impl Light {
    /// Finds what was saved before.
    pub fn open(s: &Spec, database: &Database) -> Light {
        let mut periods = Vec::new();
        for number in database.index().periods() {
            match database.period(number) {
                Ok(Some(bytes)) => match read_period(s, number, &bytes) {
                    Some(period) => periods.push(period),
                    None => log(&format!("The light clients' period {number} can't be read")),
                },
                Ok(None) => {}
                Err(reason) => log(&reason),
            }
        }
        Light {
            s: s.clone(),
            collector: None,
            periods,
            finality: None,
            optimistic: None,
            sent: LightSent::default(),
            told: LightSent::default(),
        }
    }

    /// Starts from the final block that the chain here starts from, and the state after
    /// it. That has to be the block's own state, whose root the block has.
    pub fn start(&mut self, block: &BeaconBlock, state: &BeaconState, database: &Database) {
        if state.slot != block.slot {
            return;
        }
        let s = spec_at(&self.s, state.slot);
        if let Ok(mut collector) = Collector::new(&s, block, state) {
            // The next blocks still name older final ones, and their updates have those headers.
            let places = database.index().lights_before(block.slot, KEPT_BOOTSTRAPS);
            let mut older = Vec::new();
            for place in places {
                match self.bootstrap(&place.root, database) {
                    Ok(Some(bootstrap)) => older.push((place.root, bootstrap)),
                    Ok(None) => {}
                    Err(reason) => log(&reason),
                }
            }
            older.append(&mut collector.bootstraps);
            collector.bootstraps = older;
            self.collector = Some(collector);
        }
    }

    /// Takes in a block that was added, and the state after it.
    pub fn on_block(&mut self, block: &BeaconBlock, state: &BeaconState) {
        if let Some(collector) = &mut self.collector {
            collector.on_block(block, state);
            return;
        }
        let s = spec_at(&self.s, block.slot);
        if let Ok(mut collector) = Collector::new(&s, block, state) {
            // It isn't final yet, so light clients can't start from it.
            collector.bootstraps.clear();
            self.collector = Some(collector);
        }
    }

    /// The head has changed, or what is final. Saves what can't change any more.
    pub fn on_head(&mut self, head: &Root, database: &mut Database) -> Result<(), String> {
        let Some(collector) = &mut self.collector else {
            return Ok(());
        };
        let old = collector.finalized_epoch;
        if let Err(invalid) = collector.on_head(head) {
            if collector.head() != Some(*head) && invalid.0 == "the head isn't known" {
                // It began with a block that lost, so it begins again with the next one.
                self.collector = None;
                return Ok(());
            }
        }
        self.finality = collector.finality_update();
        self.optimistic = collector.optimistic_update();
        if collector.finalized_epoch > old {
            self.seal(database)?;
        }
        Ok(())
    }

    /// Saves the starting points that became final, and the best updates of the periods
    /// up to the last final block.
    fn seal(&mut self, database: &mut Database) -> Result<(), String> {
        let Light {
            s,
            collector,
            periods,
            ..
        } = self;
        let Some(collector) = collector else {
            return Ok(());
        };
        let mut changed = Vec::new();
        let mut records = Vec::new();
        for (root, bootstrap) in &collector.bootstraps {
            if database.index().light(root).is_some() {
                continue;
            }
            let slot = bootstrap.1.header.beacon.slot;
            records.push(Record::light(slot, *root, bootstrap_bytes(s, bootstrap)));
            let number = period_of(s, slot);
            if let Some(period) = period_mut(periods, number)
                && period.committee.is_none()
            {
                period.committee = Some(bootstrap.1.current_sync_committee.clone());
                changed.push(number);
            }
        }
        let extra = collector.bootstraps.len().saturating_sub(KEPT_BOOTSTRAPS);
        let old = std::mem::take(&mut collector.bootstraps);
        collector.bootstraps = old.into_iter().skip(extra).collect();

        let last = collector.final_slot().map(|slot| period_of(s, slot));
        let mut sealed = Vec::new();
        for (number, update) in std::mem::take(&mut collector.best_updates) {
            if last.is_some_and(|last| number < last) {
                sealed.push((number, update));
            } else {
                collector.best_updates.push((number, update));
            }
        }
        sealed.extend(collector.final_best());
        for (number, update) in sealed {
            let Some(period) = period_mut(periods, number) else {
                continue;
            };
            let best = better(s, period.best.clone(), Some(update));
            if best != period.best {
                period.best = best;
                changed.push(number);
            }
        }
        for period in periods.iter() {
            if changed.contains(&period.number) {
                records.push(Record::period(period.number, period_bytes(s, period)));
            }
        }
        database.save(&records)
    }

    /// Forgets the periods before one. Their records on the disk go with `Keep`.
    pub fn prune(&mut self, first: u64) {
        self.periods.retain(|period| period.number >= first);
    }

    /// A starting point at a final block.
    pub fn bootstrap(
        &self,
        root: &Root,
        database: &Database,
    ) -> Result<Option<Forked<LightClientBootstrap>>, String> {
        if let Some(collector) = &self.collector {
            for (known, bootstrap) in &collector.bootstraps {
                if known == root {
                    return Ok(Some(bootstrap.clone()));
                }
            }
        }
        let Some(bytes) = database.light(root)? else {
            return Ok(None);
        };
        let Some((fork, branch, header)) = read_bootstrap(&self.s, &bytes) else {
            return Err("a light client's starting point can't be read".to_string());
        };
        let number = period_of(&self.s, header.beacon.slot);
        let period = self.periods.iter().find(|period| period.number == number);
        let Some(committee) = period.and_then(|period| period.committee.clone()) else {
            return Ok(None);
        };
        let bootstrap = LightClientBootstrap {
            header,
            current_sync_committee: committee,
            current_sync_committee_branch: Seq::new(branch),
        };
        Ok(Some((fork, bootstrap)))
    }

    /// The best update of a period in the chain of the head.
    pub fn best(&self, number: u64) -> Option<Forked<LightClientUpdate>> {
        let period = self.periods.iter().find(|period| period.number == number);
        let sealed = period.and_then(|period| period.best.clone());
        let mut current = None;
        if let Some(collector) = &self.collector {
            for (known, update) in &collector.best_updates {
                if *known == number {
                    current = Some(update.clone());
                }
            }
        }
        better(&self.s, sealed, current)
    }

    /// The best updates of periods in a row, as far as there are any.
    pub fn updates(&self, start: u64, count: u64) -> Vec<Forked<LightClientUpdate>> {
        let mut found = Vec::new();
        for number in start..start.saturating_add(count.min(MOST_LIGHT_UPDATES)) {
            match self.best(number) {
                Some(update) => found.push(update),
                None => break,
            }
        }
        found
    }

    pub fn finality(&self) -> Option<&Forked<LightClientFinalityUpdate>> {
        self.finality.as_ref()
    }

    pub fn optimistic(&self) -> Option<&Forked<LightClientOptimisticUpdate>> {
        self.optimistic.as_ref()
    }

    /// Tells the Beacon API's clients of updates that are new.
    pub fn tell(&mut self, teller: &Teller) {
        if let Some((fork, update)) = &self.finality
            && self.told.is_new_finality(update)
        {
            self.told.note_finality(update);
            let s = self.s.at(*fork);
            teller.tell(Subject::LightClientFinalityUpdate, || {
                Event::light_client_finality_update(&s, update)
            });
        }
        if let Some((fork, update)) = &self.optimistic
            && self.told.is_new_optimistic(update)
        {
            self.told.note_optimistic(update);
            let s = self.s.at(*fork);
            teller.tell(Subject::LightClientOptimisticUpdate, || {
                Event::light_client_optimistic_update(&s, update)
            });
        }
    }

    /// The updates that go on gossip now: those that are new, once the block with their
    /// signatures had time to come everywhere. `due` says when that is for a slot. Old
    /// ones stay here.
    pub fn messages(&mut self, now_ms: u64, slot: u64, due: impl Fn(u64) -> u64) -> Vec<Message> {
        let mut messages = Vec::new();
        let is_ready = |signature_slot: u64| {
            signature_slot.saturating_add(1) >= slot && now_ms >= due(signature_slot)
        };
        if let Some((fork, update)) = &self.finality
            && is_ready(update.signature_slot)
            && self.sent.is_new_finality(update)
        {
            self.sent.note_finality(update);
            messages.push(Message {
                topic: Topic::LightFinality,
                epoch: epoch_of(&self.s, update.attested_header.beacon.slot),
                data: encode(&self.s.at(*fork), update),
            });
        }
        if let Some((fork, update)) = &self.optimistic
            && is_ready(update.signature_slot)
            && self.sent.is_new_optimistic(update)
        {
            self.sent.note_optimistic(update);
            messages.push(Message {
                topic: Topic::LightOptimistic,
                epoch: epoch_of(&self.s, update.attested_header.beacon.slot),
                data: encode(&self.s.at(*fork), update),
            });
        }
        messages
    }
}
