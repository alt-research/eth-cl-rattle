// The payloads that wait for something. From Gloas on, a payload comes in an envelope of its
// own, after its block, and its columns are looked for with it. Once it has passed its checks
// and its block is in the chain, the execution client can look at it. Once it has passed its
// checks and all its columns are here, it is announced and saved. It is ready once it is saved
// and the execution client has answered. A builder can also keep a payload back, so other nodes
// are only asked for one that a block builds on, or that is late.

use crate::shares::{Room, Waiting, without};
use types::Root;

/// More payloads than this never wait.
const MOST_KEPT: usize = 1024;

/// So many payloads of one node may wait whose blocks nobody has seen, and so many of all, with
/// their bytes. One has at most 10 MiB. With more, whoever has the most gives way.
const MOST_STRANGE_OF_ONE: usize = 2;
const STRANGE: Room = Room {
    places: 32,
    bytes: 64 << 20,
};

/// How long columns have to come by gossip after their payload.
const GRACE: u64 = 1500;

/// How long to wait after all nodes were asked, if a block builds on the payload, and if
/// none does.
const AGAIN: u64 = 2000;
const PAUSE: u64 = 10_000;

/// A payload that can be added to the chain.
pub struct ReadyPayload {
    pub root: Root,
    pub slot: u64,
    pub from: u64,
    /// The signed envelope.
    pub ssz: Vec<u8>,
    /// The numbers of its columns, and their SSZ.
    pub columns: Vec<(u64, Vec<u8>)>,
}

/// A payload with all its columns, to be saved.
pub struct WholePayload {
    pub slot: u64,
    /// The signed envelope.
    pub ssz: Vec<u8>,
    pub columns: Vec<(u64, Vec<u8>)>,
}

/// Who was asked for something, and when to ask again.
struct Search {
    tried: Vec<u64>,
    is_asked: bool,
    /// Nobody is asked before both times.
    due: u64,
    rest_until: u64,
}

impl Search {
    fn new() -> Search {
        Search {
            tried: Vec::new(),
            is_asked: false,
            due: u64::MAX,
            rest_until: 0,
        }
    }

    fn is_due(&self, now: u64) -> bool {
        !self.is_asked && self.due <= now && self.rest_until <= now
    }

    fn suits(&self, peer: u64, now: u64) -> bool {
        self.is_due(now) && !self.tried.contains(&peer)
    }

    fn end(&mut self, peer: u64) {
        self.is_asked = false;
        self.tried.push(peer);
    }

    /// Lets nodes be asked again, once none is left.
    fn rest(&mut self, now: u64, pause: u64) {
        if self.is_due(now) && !self.tried.is_empty() {
            self.tried.clear();
            self.rest_until = now.saturating_add(pause);
        }
    }
}

struct Parcel {
    /// Of the block.
    root: Root,
    slot: u64,
    /// Those that came later have a higher number.
    order: u64,
    /// Whether the block was seen, so that `missing` is known.
    is_expected: bool,
    /// Who sent the payload, and its envelope.
    payload: Option<(u64, Vec<u8>)>,
    /// Whether the payload passed the checks of the gossip, or as many when it came by request.
    is_checked: bool,
    /// Whether the payload and its columns are being saved, and whether they are saved.
    is_saving: bool,
    is_saved: bool,
    /// Whether the execution client looks at the payload, and whether it has answered.
    is_running: bool,
    is_executed: bool,
    missing: Vec<u64>,
    columns: Vec<(u64, Vec<u8>)>,
    is_needed: bool,
    for_payload: Search,
    for_columns: Search,
    /// It isn't ready before this time.
    ready_at: u64,
}

impl Parcel {
    fn new(root: Root, slot: u64) -> Parcel {
        Parcel {
            root,
            slot,
            order: 0,
            is_expected: false,
            payload: None,
            is_checked: false,
            is_saving: false,
            is_saved: false,
            is_running: false,
            is_executed: false,
            missing: Vec::new(),
            columns: Vec::new(),
            is_needed: false,
            for_payload: Search::new(),
            for_columns: Search::new(),
            ready_at: 0,
        }
    }

    fn pause(&self) -> u64 {
        if self.is_needed { AGAIN } else { PAUSE }
    }
}

pub struct Shelf {
    parcels: Vec<Parcel>,
    /// How many parcels there were.
    count: u64,
}

impl Shelf {
    pub fn new() -> Shelf {
        Shelf {
            parcels: Vec::new(),
            count: 0,
        }
    }

    pub fn len(&self) -> usize {
        self.parcels.len()
    }

    fn find(&mut self, root: &Root) -> Option<&mut Parcel> {
        for parcel in self.parcels.iter_mut() {
            if parcel.root == *root {
                return Some(parcel);
            }
        }
        None
    }

    fn get(&self, root: &Root) -> Option<&Parcel> {
        for parcel in &self.parcels {
            if parcel.root == *root {
                return Some(parcel);
            }
        }
        None
    }

    /// Whether the payload of a block that was seen is waited for.
    pub fn is_expected(&self, root: &Root) -> bool {
        self.get(root).is_some_and(|parcel| parcel.is_expected)
    }

    pub fn has_payload(&self, root: &Root) -> bool {
        self.get(root)
            .is_some_and(|parcel| parcel.payload.is_some())
    }

    /// Makes a place for the payload of a block that was seen. `needs` are its columns.
    pub fn expect(&mut self, root: Root, slot: u64, needs: Vec<u64>) {
        if let Some(parcel) = self.find(&root) {
            if !parcel.is_expected {
                parcel.is_expected = true;
                parcel.slot = slot;
                parcel.missing = needs;
            }
            return;
        }
        if self.parcels.len() >= MOST_KEPT {
            return;
        }
        let mut parcel = Parcel::new(root, slot);
        parcel.is_expected = true;
        parcel.missing = needs;
        self.put(parcel);
    }

    /// Keeps the parcels in the order of their slots, so that the oldest are asked for first.
    fn put(&mut self, mut parcel: Parcel) {
        self.count = self.count.saturating_add(1);
        parcel.order = self.count;
        let slot = parcel.slot;
        let mut waiting = vec![parcel];
        let all = std::mem::take(&mut self.parcels);
        for other in all {
            if other.slot > slot {
                self.parcels.append(&mut waiting);
            }
            self.parcels.push(other);
        }
        self.parcels.append(&mut waiting);
    }

    /// A block builds on this payload, so it is asked for at once.
    pub fn need(&mut self, root: &Root, now: u64) {
        if let Some(parcel) = self.find(root)
            && !parcel.is_needed
        {
            parcel.is_needed = true;
            for search in [&mut parcel.for_payload, &mut parcel.for_columns] {
                search.due = search.due.min(now);
                search.rest_until = 0;
            }
        }
    }

    /// Others may be asked for this payload from a time on.
    pub fn ask_from(&mut self, root: &Root, due: u64) {
        if let Some(parcel) = self.find(root) {
            for search in [&mut parcel.for_payload, &mut parcel.for_columns] {
                search.due = search.due.min(due);
            }
        }
    }

    /// Makes room for a payload whose block nobody has seen, if there is some for it.
    fn make_room(&mut self, from: u64, size: usize) -> bool {
        let mut strange = Vec::new();
        let mut of_one = 0usize;
        for (place, parcel) in self.parcels.iter().enumerate() {
            if !parcel.is_expected
                && let Some((peer, held)) = &parcel.payload
            {
                if *peer == from {
                    of_one = of_one.saturating_add(1);
                }
                strange.push(Waiting {
                    place,
                    owner: *peer,
                    bytes: held.len(),
                    order: parcel.order,
                });
            }
        }
        if of_one >= MOST_STRANGE_OF_ONE {
            return false;
        }
        let Some(gone) = STRANGE.make(&strange, from, size) else {
            return false;
        };
        self.parcels = without(std::mem::take(&mut self.parcels), &gone);
        true
    }

    /// Takes a payload. One that was checked takes the place of one that wasn't. Gives
    /// whether it is of use.
    pub fn take_payload(
        &mut self,
        root: &Root,
        slot: u64,
        from: u64,
        ssz: Vec<u8>,
        is_checked: bool,
        now: u64,
    ) -> bool {
        if self.get(root).is_none() {
            if self.parcels.len() >= MOST_KEPT || !self.make_room(from, ssz.len()) {
                return false;
            }
            self.put(Parcel::new(*root, slot));
        }
        let Some(parcel) = self.find(root) else {
            return false;
        };
        if parcel.payload.is_some() && !is_checked {
            return false;
        }
        parcel.payload = Some((from, ssz));
        parcel.is_checked = is_checked;
        // Its columns are on their way, too.
        let search = &mut parcel.for_columns;
        if search.due > now {
            search.due = now.saturating_add(GRACE);
        }
        true
    }

    /// Takes a column that was checked. Gives whether a payload waits for it.
    pub fn take_column(&mut self, root: &Root, index: u64, ssz: Vec<u8>) -> bool {
        let Some(parcel) = self.find(root) else {
            return false;
        };
        let mut was_missing = false;
        let missing = std::mem::take(&mut parcel.missing);
        for other in missing {
            if other == index {
                was_missing = true;
            } else {
                parcel.missing.push(other);
            }
        }
        if was_missing {
            parcel.columns.push((index, ssz));
        }
        was_missing
    }

    /// Notes that a payload that came by request passed the checks.
    pub fn check(&mut self, root: &Root) {
        if let Some(parcel) = self.find(root)
            && parcel.payload.is_some()
        {
            parcel.is_checked = true;
        }
    }

    /// The payloads that came by request and weren't checked yet, with their envelopes, if
    /// `is_known` knows their blocks.
    pub fn unchecked(&self, is_known: &impl Fn(&Root) -> bool) -> Vec<(Root, u64, Vec<u8>)> {
        let mut found = Vec::new();
        for parcel in &self.parcels {
            if let Some((_, ssz)) = &parcel.payload
                && !parcel.is_checked
                && parcel.is_expected
                && is_known(&parcel.root)
            {
                found.push((parcel.root, parcel.slot, ssz.clone()));
            }
        }
        found
    }

    /// The blocks of the same payloads.
    pub fn unchecked_roots(&self, is_known: &impl Fn(&Root) -> bool) -> Vec<Root> {
        let mut found = Vec::new();
        for parcel in &self.parcels {
            if parcel.payload.is_some()
                && !parcel.is_checked
                && parcel.is_expected
                && is_known(&parcel.root)
            {
                found.push(parcel.root);
            }
        }
        found
    }

    /// A payload that came by request isn't that of its block. Gives who sent it, and lets
    /// others be asked.
    pub fn refuse_unchecked(&mut self, root: &Root, now: u64) -> Option<u64> {
        let parcel = self.find(root)?;
        if parcel.is_checked {
            return None;
        }
        let (from, _) = parcel.payload.take()?;
        let search = &mut parcel.for_payload;
        search.tried.push(from);
        search.due = search.due.min(now);
        Some(from)
    }

    /// A payload that passed its checks and has all its columns, if it isn't saved yet. From
    /// now on it counts as being saved.
    pub fn save(&mut self, root: &Root) -> Option<WholePayload> {
        let parcel = self.find(root)?;
        let is_whole = parcel.is_expected
            && parcel.payload.is_some()
            && parcel.is_checked
            && parcel.missing.is_empty();
        if !is_whole || parcel.is_saving {
            return None;
        }
        let (_, ssz) = parcel.payload.as_ref()?;
        parcel.is_saving = true;
        Some(WholePayload {
            slot: parcel.slot,
            ssz: ssz.clone(),
            columns: parcel.columns.clone(),
        })
    }

    /// A payload that is being saved is saved now, unless it was refused meanwhile.
    pub fn note_saved(&mut self, root: &Root) {
        if let Some(parcel) = self.find(root) {
            parcel.is_saved = parcel.is_saving;
        }
    }

    /// The oldest payload that passed its checks and that the execution client should look
    /// at now, with its envelope. `is_known` says which blocks are in the chain.
    pub fn next_to_execute(
        &self,
        is_known: &impl Fn(&Root) -> bool,
        now: u64,
    ) -> Option<(Root, Vec<u8>)> {
        let mut best: Option<&Parcel> = None;
        for parcel in &self.parcels {
            let is_older = best.is_none_or(|best| parcel.slot < best.slot);
            if is_older
                && parcel.is_expected
                && parcel.payload.is_some()
                && parcel.is_checked
                && !parcel.is_running
                && !parcel.is_executed
                && parcel.ready_at <= now
                && is_known(&parcel.root)
            {
                best = Some(parcel);
            }
        }
        let best = best?;
        let (_, ssz) = best.payload.as_ref()?;
        Some((best.root, ssz.clone()))
    }

    /// The execution client looks at a payload now.
    pub fn start_execution(&mut self, root: &Root) {
        if let Some(parcel) = self.find(root) {
            parcel.is_running = true;
        }
    }

    /// The execution client has judged a payload, or it had no answer, so that the payload
    /// is handed to it again from `again` on.
    pub fn end_execution(&mut self, root: &Root, is_judged: bool, again: u64) {
        if let Some(parcel) = self.find(root) {
            parcel.is_running = false;
            parcel.is_executed = is_judged;
            if !is_judged {
                parcel.ready_at = again;
            }
        }
    }

    /// Whether the block was seen, and nothing is missing of the columns that it promised.
    pub fn has_columns(&self, root: &Root) -> bool {
        self.get(root)
            .is_some_and(|parcel| parcel.is_expected && parcel.missing.is_empty())
    }

    pub fn needs_column(&self, root: &Root, index: u64) -> bool {
        self.get(root)
            .is_some_and(|parcel| parcel.missing.contains(&index))
    }

    /// The oldest payload that the execution client has judged and that can be added now.
    /// `is_known` says which blocks are in the chain.
    pub fn take_ready(
        &mut self,
        is_known: &impl Fn(&Root) -> bool,
        now: u64,
    ) -> Option<ReadyPayload> {
        let mut best: Option<(u64, Root)> = None;
        for parcel in &self.parcels {
            let is_older = best.is_none_or(|(slot, _)| parcel.slot < slot);
            if is_older
                && parcel.is_expected
                && parcel.payload.is_some()
                && parcel.is_checked
                && parcel.is_executed
                && parcel.is_saved
                && parcel.missing.is_empty()
                && parcel.ready_at <= now
                && is_known(&parcel.root)
            {
                best = Some((parcel.slot, parcel.root));
            }
        }
        let (slot, root) = best?;
        let parcel = self.find(&root)?;
        let (from, ssz) = parcel.payload.take()?;
        let columns = std::mem::take(&mut parcel.columns);
        Some(ReadyPayload {
            root,
            slot,
            from,
            ssz,
            columns,
        })
    }

    /// Keeps a payload that was ready, since the execution client has no answer yet.
    pub fn put_back(&mut self, ready: ReadyPayload, ready_at: u64) {
        if let Some(parcel) = self.find(&ready.root) {
            parcel.payload = Some((ready.from, ready.ssz));
            parcel.columns = ready.columns;
            parcel.ready_at = ready_at;
        }
    }

    /// A payload that was ready isn't that of its block. Somebody else may have the right one.
    pub fn refuse(&mut self, ready: ReadyPayload, now: u64) {
        if let Some(parcel) = self.find(&ready.root) {
            parcel.columns = ready.columns;
            parcel.is_checked = false;
            parcel.is_executed = false;
            parcel.is_saving = false;
            parcel.is_saved = false;
            let search = &mut parcel.for_payload;
            search.tried.push(ready.from);
            search.due = search.due.min(now);
        }
    }

    /// It was added, or never can be.
    pub fn remove(&mut self, root: &Root) {
        self.parcels.retain(|parcel| parcel.root != *root);
    }

    /// Drops all payloads but those that can still be added. Those whose blocks nobody has
    /// seen by the next slot were made up.
    pub fn retain(&mut self, newest: u64, is_useful: &impl Fn(&Root, u64) -> bool) {
        self.parcels.retain(|parcel| {
            (parcel.is_expected || parcel.slot.saturating_add(1) >= newest)
                && is_useful(&parcel.root, parcel.slot)
        });
    }

    /// The payloads to ask a node for now, which has all blocks from `earliest` on.
    pub fn payloads_from(&self, peer: u64, earliest: u64, now: u64) -> Vec<Root> {
        let mut roots = Vec::new();
        for parcel in &self.parcels {
            if parcel.payload.is_none()
                && parcel.slot >= earliest
                && parcel.for_payload.suits(peer, now)
            {
                roots.push(parcel.root);
            }
        }
        roots
    }

    /// The same for columns, of those that the node keeps.
    pub fn columns_from(
        &self,
        peer: u64,
        kept: &[u64],
        earliest: u64,
        now: u64,
    ) -> Vec<(Root, Vec<u64>)> {
        let mut all = Vec::new();
        for parcel in &self.parcels {
            if parcel.slot < earliest || !parcel.for_columns.suits(peer, now) {
                continue;
            }
            let mut columns = Vec::new();
            for column in &parcel.missing {
                if kept.contains(column) {
                    columns.push(*column);
                }
            }
            if !columns.is_empty() {
                all.push((parcel.root, columns));
            }
        }
        all
    }

    pub fn note_asked_payloads(&mut self, roots: &[Root]) {
        for parcel in self.parcels.iter_mut() {
            if roots.contains(&parcel.root) {
                parcel.for_payload.is_asked = true;
            }
        }
    }

    pub fn note_asked_columns(&mut self, roots: &[Root]) {
        for parcel in self.parcels.iter_mut() {
            if roots.contains(&parcel.root) {
                parcel.for_columns.is_asked = true;
            }
        }
    }

    /// Whether one of these payloads isn't here yet.
    pub fn lacks_payloads(&self, roots: &[Root]) -> bool {
        self.parcels
            .iter()
            .any(|parcel| parcel.payload.is_none() && roots.contains(&parcel.root))
    }

    /// The same for columns, of those that the node keeps.
    pub fn lacks_columns(&self, roots: &[Root], kept: &[u64]) -> bool {
        self.parcels.iter().any(|parcel| {
            roots.contains(&parcel.root) && parcel.missing.iter().any(|index| kept.contains(index))
        })
    }

    /// An answer with payloads is over.
    pub fn end_payloads(&mut self, roots: &[Root], peer: u64) {
        for parcel in self.parcels.iter_mut() {
            if roots.contains(&parcel.root) {
                parcel.for_payload.end(peer);
            }
        }
    }

    pub fn end_columns(&mut self, roots: &[Root], peer: u64) {
        for parcel in self.parcels.iter_mut() {
            if roots.contains(&parcel.root) {
                parcel.for_columns.end(peer);
            }
        }
    }

    /// Lets nodes be asked again for payloads that none of them had.
    pub fn rest_payloads(&mut self, now: u64) {
        for parcel in self.parcels.iter_mut() {
            let pause = parcel.pause();
            if parcel.payload.is_none() {
                parcel.for_payload.rest(now, pause);
            }
        }
    }

    pub fn rest_columns(&mut self, now: u64) {
        for parcel in self.parcels.iter_mut() {
            let pause = parcel.pause();
            if !parcel.missing.is_empty() {
                parcel.for_columns.rest(now, pause);
            }
        }
    }
}
