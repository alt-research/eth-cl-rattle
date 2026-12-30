// What is on the disk, by its names. The index changes only after the disk did, so it
// never has what a failed write didn't bring there.

use crate::columns::bit_of;
use crate::history::History;
use crate::names::{Kind, Name, Root};
use crate::pack::window_of;
use crate::pointers::Pointers;
use crate::record::Record;
use table::{Set, Table};

/// A block, or the state after it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Place {
    pub slot: u64,
    pub root: Root,
}

/// What the index knows of a block.
#[derive(Clone, Copy)]
struct Block {
    slot: u64,
    /// `None` if the file wasn't read since the start, as with those before the anchor.
    parent: Option<Root>,
    /// Whether it is in a pack without the transactions and withdrawals of its payload.
    is_blinded: bool,
}

/// From which slots on things stay after they are final. What is needed for a restart
/// stays in any case, so with `u64::MAX` for both, nothing else does.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Keep {
    /// For blocks and their payload envelopes.
    pub blocks_from: u64,
    /// For data columns, and for the blobs of the forks before them.
    pub columns_from: u64,
    /// The first period of the sync committee whose data for light clients stays.
    pub periods_from: u64,
}

/// Why pointers can't be written: they would point to something that isn't there.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Missing {
    /// The anchor's state.
    State,
    /// The anchor's block. Only the genesis has none.
    AnchorBlock,
    /// A block between the anchor and the head.
    Chain,
    /// The justified checkpoint isn't between the anchor and the head.
    Justified,
    /// The finalized checkpoint isn't between the anchor and the head.
    Finalized,
}

/// How many pointers with the newest anchor stay, in case that the last can't be read. The
/// same number of histories stays.
const POINTERS_KEPT: usize = 2;

const NO_ROOT: Root = [0; 32];

#[derive(Default)]
pub struct Index {
    states: Vec<Place>,
    blocks: Table<Root, Block>,
    /// The slots of the envelopes, by the block.
    envelopes: Table<Root, u64>,
    /// The same for blinded envelopes.
    blinded: Table<Root, u64>,
    /// The slots of the columns that have a file of their own, by the block and the column.
    columns: Table<(Root, u64), u64>,
    /// The slots and the columns of the files that have several, by the block.
    column_sets: Table<Root, Vec<(u64, u128)>>,
    /// The slot and the columns of each block that are in a pack.
    packed_columns: Table<Root, (u64, u128)>,
    /// The slots of the blobs, by the block and the blob's index.
    blobs: Table<(Root, u64), u64>,
    /// The numbers of all files with histories, and the newest history that was read or
    /// written.
    history_files: Vec<u64>,
    history: Option<(u64, History)>,
    /// The numbers of all files with pointers, whether they can be read or not.
    pointer_files: Vec<u64>,
    /// The pointers that were read or written, with the newest at the end.
    pointers: Vec<(u64, Pointers)>,
    keys: Vec<u64>,
    /// The slots of what light clients get to know of blocks, by the block.
    light: Table<Root, u64>,
    /// The periods with data for light clients.
    periods: Vec<u64>,
    /// The numbers of all packs, whether they can be read or not.
    packs: Set<u64>,
    /// The numbers of the packs that blocks and envelopes with files of their own would go into.
    loose: Set<u64>,
    /// The first slot of a whole block in each pack, or `u64::MAX` if it has none.
    wholes: Table<u64, u64>,
    /// The same for packs of columns.
    column_packs: Set<u64>,
    loose_columns: Set<u64>,
    /// The slots of the diffs of the archive, by the block.
    diffs: Table<Root, u64>,
    /// With an archive, how many slots a window has, of which the oldest state stays.
    archive: Option<u64>,
    /// Above the numbers of all pointers and keys so far.
    next: u64,
}

fn by_slot(mut places: Vec<Place>) -> Vec<Place> {
    places.sort_unstable_by_key(|place| (place.slot, place.root));
    places
}

impl Index {
    pub fn new() -> Index {
        Index::default()
    }

    /// Notes something that is on the disk now.
    pub fn add(&mut self, name: &Name) {
        let place = Place {
            slot: name.slot,
            root: name.root,
        };
        match name.kind {
            Kind::State => {
                if !self.states.contains(&place) {
                    self.states.push(place);
                }
            }
            Kind::Block => {
                let block = Block {
                    slot: name.slot,
                    parent: None,
                    is_blinded: false,
                };
                self.blocks.insert(name.root, block);
                self.loose.insert(window_of(name.slot), ());
            }
            Kind::Envelope => {
                self.envelopes.insert(name.root, name.slot);
                self.loose.insert(window_of(name.slot), ());
            }
            Kind::Blinded => {
                self.blinded.insert(name.root, name.slot);
                self.loose.insert(window_of(name.slot), ());
            }
            Kind::Column => {
                self.columns.insert((name.root, name.number), name.slot);
                self.loose_columns.insert(window_of(name.slot), ());
            }
            Kind::Columns => {
                self.loose_columns.insert(window_of(name.slot), ());
                let set = (name.slot, name.columns);
                match self.column_sets.get_mut(&name.root) {
                    Some(sets) => {
                        if !sets.contains(&set) {
                            sets.push(set);
                        }
                    }
                    None => self.column_sets.insert(name.root, vec![set]),
                }
            }
            Kind::Pointers => {
                if !self.pointer_files.contains(&name.number) {
                    self.pointer_files.push(name.number);
                }
                self.next = self.next.max(name.number.saturating_add(1));
            }
            Kind::Keys => {
                if !self.keys.contains(&name.number) {
                    self.keys.push(name.number);
                }
                self.next = self.next.max(name.number.saturating_add(1));
            }
            Kind::Blob => self.blobs.insert((name.root, name.number), name.slot),
            Kind::History => {
                if !self.history_files.contains(&name.number) {
                    self.history_files.push(name.number);
                }
                self.next = self.next.max(name.number.saturating_add(1));
            }
            Kind::Light => self.light.insert(name.root, name.slot),
            Kind::Period => {
                if !self.periods.contains(&name.number) {
                    self.periods.push(name.number);
                }
            }
            Kind::Diff => self.diffs.insert(name.root, name.slot),
            Kind::Pack => self.packs.insert(name.number, ()),
            Kind::ColumnPack => self.column_packs.insert(name.number, ()),
            // Only packs have these, and `add_packed` knows them.
            Kind::BlindedBlock => {}
            // The slasher's files aren't in the node's folder.
            Kind::Cells | Kind::Votes | Kind::Proposals | Kind::Progress => {}
        }
    }

    /// The same for a record whose content is known.
    pub fn add_record(&mut self, record: &Record) {
        self.add(&record.name);
        match record.name.kind {
            Kind::Block => {
                if let Some(block) = self.blocks.get_mut(&record.name.root) {
                    block.parent = Some(record.parent);
                }
            }
            Kind::Pointers => {
                if let Some(pointers) = Pointers::read(&record.content) {
                    self.pointers.push((record.name.number, pointers));
                    self.pointers.sort_by_key(|(number, _)| *number);
                }
            }
            Kind::History => {
                let number = record.name.number;
                let is_newer = self.history.is_none_or(|(newest, _)| number > newest);
                if let Some(history) = History::read(&record.content)
                    && is_newer
                {
                    self.history = Some((number, history));
                }
            }
            _ => {}
        }
    }

    /// Notes that something isn't there any more, or can't be read.
    pub fn remove(&mut self, name: &Name) {
        self.remove_all(&[*name]);
    }

    /// The same for many. It looks at everything once, however many they are.
    pub fn remove_all(&mut self, names: &[Name]) {
        let mut blocks: Set<Root> = Set::new();
        let mut envelopes: Set<Root> = Set::new();
        let mut blinded: Set<Root> = Set::new();
        let mut columns: Set<(Root, u64)> = Set::new();
        let mut blobs: Set<(Root, u64)> = Set::new();
        let mut light: Set<Root> = Set::new();
        let mut diffs: Set<Root> = Set::new();
        let mut packs: Set<u64> = Set::new();
        let mut column_packs: Set<u64> = Set::new();
        let mut has_empty_sets = false;
        for name in names {
            match name.kind {
                Kind::State => self
                    .states
                    .retain(|state| state.slot != name.slot || state.root != name.root),
                Kind::Block | Kind::BlindedBlock => blocks.insert(name.root, ()),
                Kind::Envelope => envelopes.insert(name.root, ()),
                Kind::Blinded => blinded.insert(name.root, ()),
                Kind::Column => columns.insert((name.root, name.number), ()),
                Kind::Columns => {
                    if let Some(sets) = self.column_sets.get_mut(&name.root) {
                        sets.retain(|(_, columns)| *columns != name.columns);
                        has_empty_sets = has_empty_sets || sets.is_empty();
                    }
                }
                Kind::Pointers => {
                    self.pointer_files.retain(|number| *number != name.number);
                    self.pointers.retain(|(number, _)| *number != name.number);
                }
                Kind::Keys => self.keys.retain(|number| *number != name.number),
                Kind::Blob => blobs.insert((name.root, name.number), ()),
                Kind::History => {
                    self.history_files.retain(|number| *number != name.number);
                    if self
                        .history
                        .is_some_and(|(number, _)| number == name.number)
                    {
                        self.history = None;
                    }
                }
                Kind::Light => light.insert(name.root, ()),
                Kind::Period => self.periods.retain(|number| *number != name.number),
                Kind::Diff => diffs.insert(name.root, ()),
                Kind::Pack => packs.insert(name.number, ()),
                Kind::ColumnPack => column_packs.insert(name.number, ()),
                Kind::Cells | Kind::Votes | Kind::Proposals | Kind::Progress => {}
            }
        }
        if !diffs.is_empty() {
            self.diffs.retain(|root, _| !diffs.contains(root));
        }
        if !packs.is_empty() {
            self.packs.retain(|pack, _| !packs.contains(pack));
            self.wholes.retain(|pack, _| !packs.contains(pack));
        }
        if !column_packs.is_empty() {
            self.column_packs
                .retain(|pack, _| !column_packs.contains(pack));
            self.packed_columns
                .retain(|_, (slot, _)| !column_packs.contains(&window_of(*slot)));
        }
        if !light.is_empty() {
            self.light.retain(|root, _| !light.contains(root));
        }
        if !blocks.is_empty() {
            self.blocks.retain(|root, _| !blocks.contains(root));
        }
        if !envelopes.is_empty() {
            self.envelopes.retain(|root, _| !envelopes.contains(root));
        }
        if !blinded.is_empty() {
            self.blinded.retain(|root, _| !blinded.contains(root));
        }
        if !columns.is_empty() {
            self.columns.retain(|column, _| !columns.contains(column));
        }
        if has_empty_sets {
            self.column_sets.retain(|_, sets| !sets.is_empty());
        }
        if !blobs.is_empty() {
            self.blobs.retain(|blob, _| !blobs.contains(blob));
        }
    }

    /// A whole block.
    pub fn block(&self, root: &Root) -> Option<Name> {
        let block = self.blocks.get(root)?;
        (!block.is_blinded).then(|| Name::of_block(Kind::Block, block.slot, *root))
    }

    /// The name that a block has in its pack if it is blinded. Another thread may have done that
    /// before the index knows it, so this gives it for all blocks.
    pub fn blinded_block(&self, root: &Root) -> Option<Name> {
        let slot = self.slot_of_block(root)?;
        Some(Name::of_block(Kind::BlindedBlock, slot, *root))
    }

    /// The slot of a block, whole or blinded.
    pub fn slot_of_block(&self, root: &Root) -> Option<u64> {
        Some(self.blocks.get(root)?.slot)
    }

    /// The parent of a block, if the block was read or written since the start. That is so for
    /// all from the oldest anchor on.
    pub fn parent_of_block(&self, root: &Root) -> Option<Root> {
        self.blocks.get(root)?.parent
    }

    /// The whole envelope of a block.
    pub fn envelope(&self, block: &Root) -> Option<Name> {
        let slot = *self.envelopes.get(block)?;
        Some(Name::of_block(Kind::Envelope, slot, *block))
    }

    /// The blinded envelope of a block.
    pub fn blinded(&self, block: &Root) -> Option<Name> {
        let slot = *self.blinded.get(block)?;
        Some(Name::of_block(Kind::Blinded, slot, *block))
    }

    /// Whether a block's envelope is there, whole or blinded.
    pub fn has_envelope(&self, block: &Root) -> bool {
        self.envelopes.contains(block) || self.blinded.contains(block)
    }

    /// Whole envelopes that may be blinded, the oldest first, after a slot and a root if
    /// given, and at most so many: those that no restart needs, since they are before the
    /// anchors of all pointers that stay. Those that were blinded before a crash, but not
    /// removed, aren't among them: `prunable` has them.
    pub fn blindable(&self, after: Option<(u64, Root)>, most: usize) -> Vec<Name> {
        let mut names = Vec::new();
        let before = self.needed_from(&self.kept_pointers());
        for (root, slot) in self.envelopes.entries() {
            let is_after = match after {
                Some(place) => (*slot, *root) > place,
                None => true,
            };
            if *slot < before && is_after && !self.blinded.contains(root) {
                names.push(Name::of_block(Kind::Envelope, *slot, *root));
            }
        }
        names.sort_unstable_by_key(|name| (name.slot, name.root));
        names.truncate(most);
        names
    }

    /// The names of all packs.
    pub fn packs(&self) -> Vec<Name> {
        let mut names = Vec::with_capacity(self.packs.len());
        for (number, _) in self.packs.entries() {
            names.push(Name::numbered(Kind::Pack, *number));
        }
        for (number, _) in self.column_packs.entries() {
            names.push(Name::numbered(Kind::ColumnPack, *number));
        }
        names
    }

    /// Notes the records that a pack has.
    pub fn add_packed(&mut self, pack: &Name, names: &[Name]) {
        self.add(pack);
        if pack.kind == Kind::Pack {
            let mut first = u64::MAX;
            for name in names {
                if name.kind == Kind::Block {
                    first = first.min(name.slot);
                }
            }
            self.wholes.insert(pack.number, first);
        }
        for name in names {
            match name.kind {
                // What is known of a block's parent stays known.
                Kind::Block if !self.blocks.contains(&name.root) => {
                    let block = Block {
                        slot: name.slot,
                        parent: None,
                        is_blinded: false,
                    };
                    self.blocks.insert(name.root, block);
                }
                Kind::BlindedBlock => match self.blocks.get_mut(&name.root) {
                    Some(block) => block.is_blinded = true,
                    None => {
                        let block = Block {
                            slot: name.slot,
                            parent: None,
                            is_blinded: true,
                        };
                        self.blocks.insert(name.root, block);
                    }
                },
                Kind::Envelope => self.envelopes.insert(name.root, name.slot),
                Kind::Blinded => self.blinded.insert(name.root, name.slot),
                Kind::Columns => self
                    .packed_columns
                    .insert(name.root, (name.slot, name.columns)),
                _ => {}
            }
        }
    }

    /// Notes that the records with files of their own went into this pack, as far as they can.
    pub fn end_packing(&mut self, pack: &Name) {
        let loose = match pack.kind {
            Kind::ColumnPack => &mut self.loose_columns,
            _ => &mut self.loose,
        };
        loose.retain(|number, _| *number != pack.number);
    }

    /// The oldest packs that can be made, or made again, and at most so many. Each comes with
    /// the names of all blocks and envelopes that belong into it, wherever they are. No restart
    /// needs them, and nothing more is to come: the slots are before the anchors of all pointers
    /// that stay, the blocks go back further, and no whole envelope is left that may still be
    /// blinded. Those from before the slot `stay_before` stay whole.
    pub fn packable(&self, stay_before: u64, most: usize) -> Vec<(Name, Vec<Name>)> {
        let (from, before) = self.settled_windows();
        let mut unready: Set<u64> = Set::new();
        for (_, slot) in self.envelopes.entries() {
            if *slot >= stay_before {
                unready.insert(window_of(*slot), ());
            }
        }
        let mut numbers = Vec::new();
        for (number, _) in self.loose.entries() {
            if from <= *number && *number < before && !unready.contains(number) {
                numbers.push(*number);
            }
        }
        numbers.sort_unstable();
        numbers.truncate(most);
        if numbers.is_empty() {
            return Vec::new();
        }
        let mut places: Table<u64, usize> = Table::new();
        let mut packs = Vec::with_capacity(numbers.len());
        for number in numbers {
            places.insert(number, packs.len());
            packs.push((Name::numbered(Kind::Pack, number), Vec::new()));
        }
        for (root, block) in self.blocks.entries() {
            if let Some(place) = places.get(&window_of(block.slot))
                && let Some((_, names)) = packs.get_mut(*place)
            {
                names.push(Name::of_block(Kind::Block, block.slot, *root));
            }
        }
        for (root, slot) in self.envelopes.entries() {
            // One that is blinded too is on its way out.
            if !self.blinded.contains(root)
                && let Some(place) = places.get(&window_of(*slot))
                && let Some((_, names)) = packs.get_mut(*place)
            {
                names.push(Name::of_block(Kind::Envelope, *slot, *root));
            }
        }
        for (root, slot) in self.blinded.entries() {
            if let Some(place) = places.get(&window_of(*slot))
                && let Some((_, names)) = packs.get_mut(*place)
            {
                names.push(Name::of_block(Kind::Blinded, *slot, *root));
            }
        }
        packs
    }

    /// The packs that have whole blocks from before a slot, the newest first. Those into which
    /// something with a file of its own belongs aren't among them, as `packable` has them.
    pub fn packs_with_wholes(&self, before_slot: u64) -> Vec<Name> {
        let (from, before) = self.settled_windows();
        let mut numbers = Vec::new();
        for (number, first) in self.wholes.entries() {
            if *first < before_slot
                && from <= *number
                && *number < before
                && !self.loose.contains(number)
            {
                numbers.push(*number);
            }
        }
        numbers.sort_unstable();
        let mut names = Vec::with_capacity(numbers.len());
        for number in numbers.iter().rev() {
            names.push(Name::numbered(Kind::Pack, *number));
        }
        names
    }

    /// From which window on, and before which, all blocks are here and no restart needs them.
    fn settled_windows(&self) -> (u64, u64) {
        let before = window_of(self.needed_from(&self.kept_pointers()));
        let from = match self.history() {
            // Older blocks may still come.
            Some(history) if history.parent != NO_ROOT => {
                window_of(history.oldest.slot).saturating_add(1)
            }
            _ => 0,
        };
        (from, before)
    }

    /// The oldest packs of columns that can be made, or made again, and at most so many, for
    /// slots after one from which on all columns are here. Each comes with the names of the files
    /// that go into it.
    pub fn columns_packable(&self, settled_from: u64, most: usize) -> Vec<(Name, Vec<Name>)> {
        let (mut from, before) = self.settled_windows();
        if settled_from > 0 {
            from = from.max(window_of(settled_from).saturating_add(1));
        }
        let mut numbers = Vec::new();
        for (number, _) in self.loose_columns.entries() {
            if from <= *number && *number < before {
                numbers.push(*number);
            }
        }
        numbers.sort_unstable();
        numbers.truncate(most);
        if numbers.is_empty() {
            return Vec::new();
        }
        let mut places: Table<u64, usize> = Table::new();
        let mut packs: Vec<(Name, Vec<Name>)> = Vec::with_capacity(numbers.len());
        for number in numbers {
            places.insert(number, packs.len());
            packs.push((Name::numbered(Kind::ColumnPack, number), Vec::new()));
        }
        for ((root, column), slot) in self.columns.entries() {
            if let Some(place) = places.get(&window_of(*slot))
                && let Some((_, names)) = packs.get_mut(*place)
            {
                names.push(Name::of_column(*slot, *root, *column));
            }
        }
        for (root, sets) in self.column_sets.entries() {
            for (slot, columns) in sets {
                if let Some(place) = places.get(&window_of(*slot))
                    && let Some((_, names)) = packs.get_mut(*place)
                {
                    names.push(Name::of_columns(*slot, *root, *columns));
                }
            }
        }
        packs
    }

    /// The first slot that the blocks from the anchors of some pointers on begin with.
    fn needed_from(&self, kept: &[(u64, Pointers)]) -> u64 {
        let mut needed_from = u64::MAX;
        for (_, pointers) in kept {
            needed_from = needed_from.min(self.first_slot(&pointers.anchor));
        }
        if kept.is_empty() {
            // Without pointers, nobody knows what is needed.
            needed_from = 0;
        }
        needed_from
    }

    /// The file that has a column of a block, alone or with others. If it is in a pack, this is
    /// the name that a file with the block's columns there would have.
    pub fn column(&self, block: &Root, column: u64) -> Option<Name> {
        if let Some(sets) = self.column_sets.get(block) {
            for (slot, columns) in sets {
                if columns & bit_of(column) != 0 {
                    return Some(Name::of_columns(*slot, *block, *columns));
                }
            }
        }
        if let Some(slot) = self.columns.get(&(*block, column)) {
            return Some(Name::of_column(*slot, *block, column));
        }
        let (slot, columns) = *self.packed_columns.get(block)?;
        (columns & bit_of(column) != 0).then(|| Name::of_columns(slot, *block, columns))
    }

    pub fn blob(&self, block: &Root, index: u64) -> Option<Name> {
        let slot = *self.blobs.get(&(*block, index))?;
        Some(Name::of_blob(slot, *block, index))
    }

    /// What a light client gets to know of a block, if it was saved.
    pub fn light(&self, block: &Root) -> Option<Name> {
        let slot = *self.light.get(block)?;
        Some(Name::of_block(Kind::Light, slot, *block))
    }

    /// The newest blocks before a slot that have such data, the oldest of them first.
    pub fn lights_before(&self, slot: u64, most: usize) -> Vec<Place> {
        let mut places = Vec::new();
        for (root, at) in self.light.entries() {
            if *at < slot {
                places.push(Place {
                    slot: *at,
                    root: *root,
                });
            }
        }
        places.sort_unstable_by_key(|place| (place.slot, place.root));
        places.split_off(places.len().saturating_sub(most))
    }

    /// The data of light clients for a period, if it was saved.
    pub fn period(&self, period: u64) -> Option<Name> {
        self.periods
            .contains(&period)
            .then(|| Name::numbered(Kind::Period, period))
    }

    /// The periods with data for light clients.
    pub fn periods(&self) -> Vec<u64> {
        let mut periods = self.periods.clone();
        periods.sort_unstable();
        periods
    }

    /// Which columns of a block are there, out of some.
    pub fn columns(&self, block: &Root, wanted: &[u64]) -> Vec<u64> {
        let mut found = Vec::new();
        for column in wanted {
            if self.column(block, *column).is_some() {
                found.push(*column);
            }
        }
        found
    }

    /// A block in the first occupied slot, without sorting the whole history.
    pub fn oldest_block(&self) -> Option<Place> {
        let mut first: Option<Place> = None;
        for (root, block) in self.blocks.entries() {
            if first.is_none_or(|place| block.slot < place.slot) {
                first = Some(Place {
                    slot: block.slot,
                    root: *root,
                });
                if block.slot == 0 {
                    break;
                }
            }
        }
        first
    }

    /// The blocks from one slot up to another, in the order of their slots. Those that lost
    /// to a fork are among them until something after them is final.
    pub fn blocks_between(&self, first: u64, last: u64) -> Vec<Place> {
        let mut places = Vec::new();
        for (root, block) in self.blocks.entries() {
            if first <= block.slot && block.slot <= last {
                places.push(Place {
                    slot: block.slot,
                    root: *root,
                });
            }
        }
        by_slot(places)
    }

    pub fn has_state(&self, place: &Place) -> bool {
        self.states.contains(place)
    }

    /// From now on, the archive keeps all final blocks, its diffs, and the oldest state of
    /// each window of so many slots.
    pub fn keep_archive(&mut self, window: u64) {
        self.archive = Some(window);
    }

    /// Whether it keeps an archive, which makes states again from whole blocks.
    pub fn has_archive(&self) -> bool {
        self.archive.is_some()
    }

    /// The newest state or diff of a block up to a slot, which the archive starts from.
    /// A state comes before a diff of the same block.
    pub fn archived_before(&self, slot: u64) -> Option<Name> {
        let mut newest: Option<Name> = None;
        let is_newer = |newest: &Option<Name>, found: u64| match newest {
            Some(name) => found > name.slot,
            None => true,
        };
        for state in &self.states {
            if state.slot <= slot && is_newer(&newest, state.slot) {
                newest = Some(Name::of_block(Kind::State, state.slot, state.root));
            }
        }
        for (root, found) in self.diffs.entries() {
            if *found <= slot && is_newer(&newest, *found) {
                newest = Some(Name::of_block(Kind::Diff, *found, *root));
            }
        }
        newest
    }

    /// The oldest state or diff of a block after a slot. Its block is final, so the blocks
    /// of the final chain are those that lead to it.
    pub fn archived_after(&self, slot: u64) -> Option<Name> {
        let mut oldest: Option<Name> = None;
        let is_older = |oldest: &Option<Name>, found: u64| match oldest {
            Some(name) => found < name.slot,
            None => true,
        };
        for state in &self.states {
            if state.slot > slot && is_older(&oldest, state.slot) {
                oldest = Some(Name::of_block(Kind::State, state.slot, state.root));
            }
        }
        for (root, found) in self.diffs.entries() {
            if *found > slot && is_older(&oldest, *found) {
                oldest = Some(Name::of_block(Kind::Diff, *found, *root));
            }
        }
        oldest
    }

    /// The newest state up to a slot that the archive keeps, which its diffs are of.
    pub fn whole_state_before(&self, slot: u64) -> Option<Name> {
        let mut newest: Option<Place> = None;
        for state in &self.states {
            let is_newer = match newest {
                Some(place) => state.slot > place.slot,
                None => true,
            };
            if state.slot <= slot && is_newer && self.is_archived(state) {
                newest = Some(*state);
            }
        }
        let place = newest?;
        Some(Name::of_block(Kind::State, place.slot, place.root))
    }

    /// Whether the archive keeps a state: whether it is the oldest of its window.
    fn is_archived(&self, state: &Place) -> bool {
        let Some(window) = self.archive else {
            return false;
        };
        let Some(own) = state.slot.checked_div(window) else {
            return false;
        };
        for other in &self.states {
            if other.slot < state.slot && other.slot.checked_div(window) == Some(own) {
                return false;
            }
        }
        true
    }

    /// The slot that the blocks from an anchor on begin with. Its block may be older than
    /// its state, if the slots in between have no block.
    pub(crate) fn first_slot(&self, anchor: &Place) -> u64 {
        match self.blocks.get(&anchor.root) {
            Some(block) => block.slot.min(anchor.slot),
            None => anchor.slot,
        }
    }

    /// The newest history that was read or written.
    pub fn history(&self) -> Option<History> {
        self.history.map(|(_, history)| history)
    }

    /// The names of all files with histories, the newest first. Only `Database` reads them.
    pub fn history_files(&self) -> Vec<Name> {
        let mut numbers = self.history_files.clone();
        numbers.sort_unstable();
        let mut names = Vec::new();
        for number in numbers.iter().rev() {
            names.push(Name::numbered(Kind::History, *number));
        }
        names
    }

    /// The record that makes this the newest history. Its oldest block has to be on the
    /// disk, unless it is of the genesis, which has none.
    pub fn write_history(&self, history: &History) -> Option<Record> {
        let is_there = history.oldest.slot == 0 || self.blocks.contains(&history.oldest.root);
        is_there.then(|| Record::history(self.next, history))
    }

    /// The names of all files with keys, the oldest first.
    pub fn keys(&self) -> Vec<Name> {
        let mut numbers = self.keys.clone();
        numbers.sort_unstable();
        let mut names = Vec::new();
        for number in numbers {
            names.push(Name::numbered(Kind::Keys, number));
        }
        names
    }

    /// The names of all files with pointers, the oldest first.
    pub(crate) fn pointer_files(&self) -> Vec<Name> {
        let mut numbers = self.pointer_files.clone();
        numbers.sort_unstable();
        let mut names = Vec::new();
        for number in numbers {
            names.push(Name::numbered(Kind::Pointers, number));
        }
        names
    }

    /// The pointers that can be read, with the newest at the end.
    pub fn pointers(&self) -> &[(u64, Pointers)] {
        &self.pointers
    }

    /// The next number for pointers or keys.
    pub fn next_number(&self) -> u64 {
        self.next
    }

    /// The blocks after the anchor up to the head, with the newest first. `None` if one of
    /// them isn't there, or if they don't lead to the anchor.
    pub fn chain(&self, anchor: &Root, head: &Root) -> Option<Vec<Place>> {
        let mut places = Vec::new();
        let mut root = *head;
        let mut above = u64::MAX;
        for _ in 0..self.blocks.len().saturating_add(1) {
            if root == *anchor {
                return Some(places);
            }
            let block = self.blocks.get(&root)?;
            // A parent is always older.
            if block.slot >= above {
                return None;
            }
            above = block.slot;
            places.push(Place {
                slot: block.slot,
                root,
            });
            root = block.parent?;
        }
        None
    }

    /// Whether all is there that pointers need, but not whether it can be read.
    pub fn check(&self, pointers: &Pointers) -> Result<(), Missing> {
        let anchor = &pointers.anchor;
        if !self.has_state(anchor) {
            return Err(Missing::State);
        }
        if anchor.slot != 0 && !self.blocks.contains(&anchor.root) {
            return Err(Missing::AnchorBlock);
        }
        let Some(chain) = self.chain(&anchor.root, &pointers.head.root) else {
            return Err(Missing::Chain);
        };
        let is_known = |root: &Root| {
            // Before anything is justified, checkpoints have no root.
            let mut is_known = *root == anchor.root || *root == NO_ROOT;
            for place in &chain {
                is_known = is_known || place.root == *root;
            }
            is_known
        };
        if !is_known(&pointers.justified.root) {
            return Err(Missing::Justified);
        }
        if !is_known(&pointers.finalized.root) {
            return Err(Missing::Finalized);
        }
        Ok(())
    }

    /// The record that makes these the newest pointers. What they point to has to be on the
    /// disk already.
    pub fn point(&self, pointers: Pointers) -> Result<Record, Missing> {
        self.check(&pointers)?;
        Ok(pointers.to_record(self.next))
    }

    /// The pointers that stay: the newest ones, and the newest of those with the anchor
    /// before. So if the state of one can't be read, there is another.
    fn kept_pointers(&self) -> Vec<(u64, Pointers)> {
        let mut kept: Vec<(u64, Pointers)> = Vec::new();
        let mut newest = None;
        for (number, pointers) in self.pointers.iter().rev() {
            match newest {
                None => {
                    newest = Some(pointers.anchor);
                    kept.push((*number, *pointers));
                }
                Some(anchor) => {
                    if pointers.anchor != anchor {
                        kept.push((*number, *pointers));
                        break;
                    }
                    if kept.len() < POINTERS_KEPT {
                        kept.push((*number, *pointers));
                    }
                }
            }
        }
        kept
    }

    /// The blocks that something final excludes. Those before the first block whose parent
    /// isn't known were looked at when they were newer.
    fn lost(&self, kept: &[(u64, Pointers)]) -> Set<Root> {
        let mut lost = Set::new();
        let Some((_, newest)) = kept.first() else {
            return lost;
        };
        let Some(finalized) = self.blocks.get(&newest.finalized.root) else {
            return lost;
        };
        let last = finalized.slot;
        let mut first = last;
        let mut chain: Set<Root> = Set::new();
        let mut root = newest.finalized.root;
        for _ in 0..self.blocks.len() {
            let Some(block) = self.blocks.get(&root) else {
                break;
            };
            if block.slot > first {
                break;
            }
            first = block.slot;
            chain.insert(root, ());
            match block.parent {
                Some(parent) => root = parent,
                None => break,
            }
        }
        // An older set of pointers may lead to a block that lost since.
        for (_, pointers) in kept {
            let older = self.chain(&pointers.anchor.root, &pointers.head.root);
            for place in older.unwrap_or_default() {
                chain.insert(place.root, ());
            }
        }
        for (root, block) in self.blocks.entries() {
            if first <= block.slot && block.slot <= last && !chain.contains(root) {
                lost.insert(*root, ());
            }
        }
        lost
    }

    /// What can go, now that something is final. It is all that the newest pointers and
    /// those before them don't need, and that `keep` doesn't ask for.
    pub fn prunable(&self, keep: &Keep) -> Vec<Name> {
        let mut names = Vec::new();
        let kept = self.kept_pointers();
        let Some((_, newest)) = kept.first() else {
            // Without pointers, nobody knows what is needed.
            return names;
        };
        for number in &self.pointer_files {
            if !kept.iter().any(|(kept, _)| kept == number) {
                names.push(Name::numbered(Kind::Pointers, *number));
            }
        }
        for state in &self.states {
            let is_anchor = kept.iter().any(|(_, pointers)| pointers.anchor == *state);
            // The pointers that name a newer state may still be on their way to the disk.
            let is_next = state.slot > newest.anchor.slot;
            if !is_anchor && !is_next && !self.is_archived(state) {
                names.push(Name::of_block(Kind::State, state.slot, state.root));
            }
        }
        let needed_from = self.needed_from(&kept);
        let mut blocks_from = needed_from.min(keep.blocks_from);
        if self.archive.is_some() {
            blocks_from = 0;
        } else {
            // Without an archive, its diffs are of no use.
            for (root, slot) in self.diffs.entries() {
                names.push(Name::of_block(Kind::Diff, *slot, *root));
            }
        }
        let columns_from = needed_from.min(keep.columns_from);
        let lost = self.lost(&kept);
        // What is in a pack goes with all of it.
        let is_old = |slot: u64| {
            let window = window_of(slot);
            slot < blocks_from && (window < window_of(blocks_from) || !self.packs.contains(&window))
        };
        for (number, _) in self.packs.entries() {
            if *number < window_of(blocks_from) {
                names.push(Name::numbered(Kind::Pack, *number));
            }
        }
        for (root, block) in self.blocks.entries() {
            if is_old(block.slot) || lost.contains(root) {
                names.push(Name::of_block(Kind::Block, block.slot, *root));
            }
        }
        for (root, slot) in self.envelopes.entries() {
            // One that is blinded too was being blinded when the node stopped.
            let is_blinded = *slot < needed_from && self.blinded.contains(root);
            if is_old(*slot) || lost.contains(root) || is_blinded {
                names.push(Name::of_block(Kind::Envelope, *slot, *root));
            }
        }
        for (root, slot) in self.blinded.entries() {
            if is_old(*slot) || lost.contains(root) {
                names.push(Name::of_block(Kind::Blinded, *slot, *root));
            }
        }
        for (number, _) in self.column_packs.entries() {
            if *number < window_of(columns_from) {
                names.push(Name::numbered(Kind::ColumnPack, *number));
            }
        }
        for ((root, column), slot) in self.columns.entries() {
            if *slot < columns_from || lost.contains(root) {
                names.push(Name::of_column(*slot, *root, *column));
            }
        }
        for (root, sets) in self.column_sets.entries() {
            for (slot, columns) in sets {
                if *slot < columns_from || lost.contains(root) {
                    names.push(Name::of_columns(*slot, *root, *columns));
                }
            }
        }
        for ((root, index), slot) in self.blobs.entries() {
            if *slot < columns_from || lost.contains(root) {
                names.push(Name::of_blob(*slot, *root, *index));
            }
        }
        for name in self.history_files().into_iter().skip(POINTERS_KEPT) {
            names.push(name);
        }
        // Only final blocks have these, so none is lost.
        for (root, slot) in self.light.entries() {
            if *slot < keep.blocks_from {
                names.push(Name::of_block(Kind::Light, *slot, *root));
            }
        }
        for period in &self.periods {
            if *period < keep.periods_from {
                names.push(Name::numbered(Kind::Period, *period));
            }
        }
        names
    }
}
