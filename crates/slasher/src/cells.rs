// The table of votes. It has a cell for each validator and target epoch of the last
// `history` epochs, which holds the first vote of the validator for that target that the
// slasher kept. The epochs go round, so that the cell of an epoch is used again `history`
// epochs later, and a cell also says which round of the epochs it is of.
//
// A cell is 64 bits, the lowest first:
//
//      0 16  the target minus the source, plus one: zero if the cell is empty
//     16 16  the round: the target over `history`
//     32 32  the number of the vote's data among those of its target
//
// The files of cells are by validators and epochs: each has `validators` validators of
// `epochs` epochs, validator by validator. Each row of them has one more file, after those
// of the epochs, with the highest source and the highest target of each validator's kept
// votes. When these are below a new vote's, the slasher doesn't look for votes around it.
//
// Where a file is missing or damaged, its cells count as empty. Then the slasher may miss
// a slashing, but it never finds a wrong one, since it only ever accuses with two votes
// that it has and that it checks.

use crate::config::{Config, number};

/// The spans that a cell can hold are below this.
pub(crate) const SPANS: u64 = 1 << 16;

pub(crate) fn cell(span: u64, round: u64, data: u32) -> u64 {
    (span & 0xffff) | (round & 0xffff) << 16 | (data as u64) << 32
}

pub(crate) fn span_of(cell: u64) -> u64 {
    cell & 0xffff
}

pub(crate) fn round_of(cell: u64) -> u64 {
    cell >> 16 & 0xffff
}

pub(crate) fn data_of(cell: u64) -> u32 {
    (cell >> 32) as u32
}

/// Where a cell is: in which file, and where in it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct Place {
    /// The row of the validator, and the column of the epoch.
    pub(crate) file: (u64, u64),
    pub(crate) at: usize,
}

impl Config {
    /// Where the cell of a validator and a target epoch is.
    pub(crate) fn place(&self, validator: u64, epoch: u64) -> Place {
        let row = validator.checked_div(self.validators).unwrap_or(0);
        let turn = epoch.checked_rem(self.history).unwrap_or(0);
        let column = turn.checked_div(self.epochs).unwrap_or(0);
        let across = validator.checked_rem(self.validators).unwrap_or(0);
        let down = turn.checked_rem(self.epochs).unwrap_or(0);
        let at = across.saturating_mul(self.epochs).saturating_add(down);
        Place {
            file: (row, column),
            at: at as usize,
        }
    }

    /// Where the highest source of a validator's kept votes is. Its highest target comes
    /// after it.
    pub(crate) fn highest_place(&self, validator: u64) -> Place {
        let row = validator.checked_div(self.validators).unwrap_or(0);
        let across = validator.checked_rem(self.validators).unwrap_or(0);
        Place {
            file: (row, self.columns()),
            at: across.saturating_mul(2) as usize,
        }
    }

    /// How many files of epochs a row has. The one of the highest votes comes after them.
    pub(crate) fn columns(&self) -> u64 {
        self.history.checked_div(self.epochs).unwrap_or(0)
    }

    /// The round of the epochs that a target is in.
    pub(crate) fn round(&self, epoch: u64) -> u64 {
        epoch.checked_div(self.history).unwrap_or(0) & 0xffff
    }

    /// How many numbers a file has.
    pub(crate) fn size(&self, file: (u64, u64)) -> usize {
        if file.1 == self.columns() {
            self.validators.saturating_mul(2) as usize
        } else {
            self.validators.saturating_mul(self.epochs) as usize
        }
    }
}

/// One file of cells, or of the highest votes.
#[derive(Clone, PartialEq, Debug)]
pub(crate) struct Chunk {
    pub(crate) cells: Vec<u64>,
    /// Whether it changed since it was written.
    pub(crate) dirty: bool,
}

impl Chunk {
    pub(crate) fn empty(size: usize) -> Chunk {
        Chunk {
            cells: vec![0; size],
            dirty: false,
        }
    }

    pub(crate) fn get(&self, at: usize) -> u64 {
        match self.cells.get(at) {
            Some(cell) => *cell,
            None => 0,
        }
    }

    pub(crate) fn set(&mut self, at: usize, value: u64) {
        if let Some(cell) = self.cells.get_mut(at) {
            if *cell != value {
                *cell = value;
                self.dirty = true;
            }
        }
    }

    /// What its file holds.
    pub(crate) fn content(&self, config: Config) -> Vec<u8> {
        let mut content = Vec::with_capacity(self.cells.len().saturating_mul(8).saturating_add(32));
        config.write(&mut content);
        for cell in &self.cells {
            content.extend_from_slice(&cell.to_le_bytes());
        }
        content
    }

    /// The chunk in a file. It is empty if the file is of another setup or of another size.
    pub(crate) fn read(config: Config, size: usize, content: &[u8]) -> Chunk {
        let mut chunk = Chunk::empty(size);
        let Some((theirs, mut rest)) = Config::read(content) else {
            return chunk;
        };
        if theirs != config || rest.len() != size.saturating_mul(8) {
            return chunk;
        }
        let mut cells = Vec::with_capacity(size);
        for _ in 0..size {
            let Some((cell, after)) = number(rest) else {
                return chunk;
            };
            cells.push(cell);
            rest = after;
        }
        chunk.cells = cells;
        chunk
    }
}
