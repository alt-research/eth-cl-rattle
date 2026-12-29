// Large answers in parts. Such an answer isn't in memory as a whole: each part is made just
// before it is sent, from a copy of a state that nothing changes any more. A copy shares its
// pages with the node's own states, so it takes little memory, where all validators of a large
// network take most of a gigabyte as text.
//
// An answer starts with its length. So whoever plans one goes through all of it once, and only
// counts. What is counted and what is written comes from the same lines of code, and each part
// is compared with the plan when it is made.
//
// This learns from Teku, which writes an answer to the socket while it makes it, and from
// ethlambda, which writes validators as text straight from the state.

use crate::exploring::{AttestationReward, Committee};
use crate::node::StatePlace;
use crate::registry::{Entry, Wanted, put_balance, put_identity, put_validator, status};
use crate::response::Kind;
use crate::rewards::put_reward;
use crate::text::{Count, Out};
use crate::values::{InSteps, Step};
use std::ops::Range;
use std::sync::Arc;
use types::{BeaconState, Root, Spec};

/// How long a part is at most, but for a single long item. So much fits into the cache of a
/// processor's core: it is still there when it is copied to the socket, and the memory of one
/// part is used again for the next.
pub(crate) const PART: usize = 1 << 19;

/// What an answer lists of a state.
pub(crate) enum Shown {
    Validators(Wanted),
    Balances(Kind),
    Identities(Kind),
    /// All of it as SSZ. The items are bytes.
    Ssz,
    /// All of it as JSON.
    Json(Vec<Step>),
}

/// A state, and what is shown of it.
struct Source {
    s: Spec,
    state: Arc<BeaconState>,
    root: Root,
    shown: Shown,
    /// The places of the validators that were asked for, unless all were.
    places: Option<Vec<usize>>,
}

/// What an answer lists.
enum List {
    Of(Source),
    Committees(Vec<Committee>),
    Rewards(Vec<AttestationReward>),
}

/// Some items of the list, one after the other.
struct Part {
    first: usize,
    count: usize,
    /// How many bytes they take, with the commas before them.
    length: usize,
}

/// An answer's body that is made part by part.
pub struct Parts {
    list: List,
    /// What comes before the first item, and after the last.
    open: Vec<u8>,
    close: Vec<u8>,
    parts: Vec<Part>,
    length: usize,
}

impl Source {
    /// How many items there are, and how many of them are counted at once.
    fn items(&self) -> (usize, usize) {
        let validators = match &self.places {
            Some(places) => places.len(),
            None => self.state.validators.len(),
        };
        match &self.shown {
            Shown::Validators(_) => (validators, 128),
            Shown::Balances(_) | Shown::Identities(_) => (validators, 512),
            Shown::Ssz => (self.state.encoded_length(&self.s), PART),
            Shown::Json(steps) => (steps.len(), 1),
        }
    }

    /// Which validator an item is about.
    fn place(&self, item: usize) -> usize {
        match &self.places {
            Some(places) => places.get(item).copied().unwrap_or(usize::MAX),
            None => item,
        }
    }

    fn balance(&self, place: usize) -> u64 {
        self.state.balances.get(place).copied().unwrap_or(0)
    }

    /// Adds some items. `is_first` says whether the list has none yet, so that no comma is due.
    fn put<O: Out>(&self, items: Range<usize>, is_first: bool, out: &mut O) {
        let mut is_first = is_first;
        match &self.shown {
            Shown::Validators(wanted) => self.put_validators(wanted, items, is_first, out),
            Shown::Balances(kind) => {
                for item in items {
                    let place = self.place(item);
                    if place < self.state.validators.len() {
                        put_balance(place as u64, self.balance(place), *kind, is_first, out);
                        is_first = false;
                    }
                }
            }
            Shown::Identities(kind) => {
                for item in items {
                    let place = self.place(item);
                    if let Some(validator) = self.state.validators.get(place) {
                        put_identity(&self.s, place as u64, validator, *kind, is_first, out);
                        is_first = false;
                    }
                }
            }
            Shown::Ssz => {
                let count = items.end.saturating_sub(items.start);
                let start = items.start;
                out.with(|out| self.state.encode_part(&self.s, start, count, out));
            }
            Shown::Json(steps) => {
                for item in items {
                    if let Some(step) = steps.get(item) {
                        out.with(|out| self.state.put_step(&self.s, step, out));
                    }
                }
            }
        }
    }

    fn put_validators<O: Out>(
        &self,
        wanted: &Wanted,
        items: Range<usize>,
        is_first: bool,
        out: &mut O,
    ) {
        let mut is_first = is_first;
        let epoch = self.state.slot.checked_div(self.s.slots_per_epoch);
        let epoch = epoch.unwrap_or(0);
        for item in items {
            let place = self.place(item);
            let Some(validator) = self.state.validators.get(place) else {
                continue;
            };
            let balance = self.balance(place);
            let entry = Entry {
                index: place as u64,
                validator,
                balance,
                status: status(validator, balance, epoch),
            };
            if wanted.takes(entry.status) {
                put_validator(&self.s, &entry, is_first, out);
                is_first = false;
            }
        }
    }
}

impl List {
    fn items(&self) -> (usize, usize) {
        match self {
            List::Of(source) => source.items(),
            List::Committees(committees) => (committees.len(), 1),
            List::Rewards(rewards) => (rewards.len(), 512),
        }
    }

    fn put<O: Out>(&self, items: Range<usize>, is_first: bool, out: &mut O) {
        let mut is_first = is_first;
        match self {
            List::Of(source) => source.put(items, is_first, out),
            List::Committees(committees) => {
                for committee in committees.get(items).unwrap_or(&[]) {
                    put_committee(committee, is_first, out);
                    is_first = false;
                }
            }
            List::Rewards(rewards) => {
                for reward in rewards.get(items).unwrap_or(&[]) {
                    put_reward(reward, is_first, out);
                    is_first = false;
                }
            }
        }
    }

    /// How many bytes some items take. `counter` can be used again and again.
    fn count(&self, items: Range<usize>, is_first: bool, counter: &mut Count) -> usize {
        if let List::Of(source) = self
            && let Shown::Ssz = source.shown
        {
            return items.end.saturating_sub(items.start);
        }
        counter.length = 0;
        self.put(items, is_first, counter);
        counter.length
    }

    /// How many bytes of memory it takes, besides a state.
    fn size(&self) -> usize {
        match self {
            List::Of(source) => match &source.places {
                Some(places) => places.len().saturating_mul(8),
                None => 0,
            },
            List::Committees(committees) => {
                let mut members = 0usize;
                for committee in committees {
                    members = members.saturating_add(committee.validators.len());
                }
                members.saturating_mul(8)
            }
            // Each has seven numbers and a mark.
            List::Rewards(rewards) => rewards.len().saturating_mul(64),
        }
    }
}

impl Parts {
    /// Plans an answer about a state. What is shown of it comes between `open` and `close`.
    pub(crate) fn of_state(
        s: Spec,
        state: BeaconState,
        place: &StatePlace,
        shown: Shown,
        places: Option<Vec<usize>>,
        open: Vec<u8>,
        close: Vec<u8>,
    ) -> Parts {
        let source = Source {
            s,
            state: Arc::new(state),
            root: place.root,
            shown,
            places,
        };
        Parts::plan(List::Of(source), open, close)
    }

    pub(crate) fn of_committees(list: Vec<Committee>, open: Vec<u8>, close: Vec<u8>) -> Parts {
        Parts::plan(List::Committees(list), open, close)
    }

    pub(crate) fn of_rewards(list: Vec<AttestationReward>, open: Vec<u8>, close: Vec<u8>) -> Parts {
        Parts::plan(List::Rewards(list), open, close)
    }

    /// Says which items each part has. Those that a request leaves out take no bytes.
    fn plan(list: List, open: Vec<u8>, close: Vec<u8>) -> Parts {
        let (items, step) = list.items();
        let mut parts: Vec<Part> = Vec::new();
        let mut sum = open.len().saturating_add(close.len());
        let mut counter = Count::default();
        for i in 0..items.div_ceil(step.max(1)) {
            let first = i.saturating_mul(step);
            let end = first.saturating_add(step).min(items);
            let length = list.count(first..end, parts.is_empty(), &mut counter);
            if length == 0 {
                continue;
            }
            sum = sum.saturating_add(length);
            match parts.last_mut() {
                Some(part) if part.length.saturating_add(length) <= PART => {
                    part.count = end.saturating_sub(part.first);
                    part.length = part.length.saturating_add(length);
                }
                _ => parts.push(Part {
                    first,
                    count: end.saturating_sub(first),
                    length,
                }),
            }
        }
        Parts {
            list,
            open,
            close,
            parts,
            length: sum,
        }
    }

    /// How many bytes the whole answer has.
    pub fn length(&self) -> usize {
        self.length
    }

    /// How many bytes the longest part has at most.
    pub fn longest(&self) -> usize {
        let mut longest = 0usize;
        for part in &self.parts {
            longest = longest.max(part.length);
        }
        let ends = self.open.len().saturating_add(self.close.len());
        longest.saturating_add(ends)
    }

    /// Adds the part with a number, and says whether it is as long as planned. If not, nothing
    /// may be sent any more, as the client was told another length. `None` after the last part.
    pub fn put(&self, number: usize, out: &mut Vec<u8>) -> Option<bool> {
        let start = out.len();
        let mut length = 0usize;
        if number == 0 {
            out.extend_from_slice(&self.open);
            length = self.open.len();
        }
        match self.parts.get(number) {
            Some(part) => {
                let items = part.first..part.first.saturating_add(part.count);
                self.list.put(items, number == 0, out);
                length = length.saturating_add(part.length);
            }
            // An empty list has a first part, too.
            None if number == 0 => {}
            None => return None,
        }
        if number.saturating_add(1) >= self.parts.len() {
            out.extend_from_slice(&self.close);
            length = length.saturating_add(self.close.len());
        }
        Some(out.len().saturating_sub(start) == length)
    }

    /// The whole answer in one piece.
    pub(crate) fn whole(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.length);
        for number in 0..self.parts.len().max(1) {
            self.put(number, &mut out);
        }
        out
    }

    /// The state it is made from, if there is one, with its root and about how many bytes it takes.
    /// Another copy of the same state can take its place.
    pub fn source(&mut self) -> Option<(Root, &mut Arc<BeaconState>, usize)> {
        match &mut self.list {
            List::Of(source) => {
                let size = source.state.encoded_length(&source.s);
                Some((source.root, &mut source.state, size))
            }
            _ => None,
        }
    }

    /// Lets the plan say another length for a part.
    #[cfg(test)]
    pub(crate) fn damage(&mut self, number: usize) {
        if let Some(part) = self.parts.get_mut(number) {
            part.length = part.length.saturating_add(1);
        }
    }

    /// How many bytes of memory it takes, besides its state and the part that is being sent.
    pub fn own_size(&self) -> usize {
        // Each has three numbers.
        let parts = self.parts.len().saturating_mul(24);
        parts.saturating_add(self.list.size())
    }
}

/// Adds a committee, with a comma before it unless it is the first.
fn put_committee<O: Out>(committee: &Committee, is_first: bool, out: &mut O) {
    out.put(if is_first {
        "{\"index\":\""
    } else {
        ",{\"index\":\""
    });
    out.digits(committee.index);
    out.put("\",\"slot\":\"");
    out.digits(committee.slot);
    out.put("\",\"validators\":[");
    let mut is_first = true;
    for validator in &committee.validators {
        out.put(if is_first { "\"" } else { ",\"" });
        is_first = false;
        out.digits(*validator);
        out.put("\"");
    }
    out.put("]}");
}
