// How the slasher is set up: how far back it looks, and how its table of votes is cut into
// files. The files on the disk were made with one setup, and only that one reads them.

/// The most epochs that it can look back.
pub const MOST_HISTORY: u64 = 1 << 16;

/// The most cells in one file, which are 8 MiB.
pub const MOST_CELLS: u64 = 1 << 20;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Config {
    /// How many target epochs back it compares votes, and how many epochs back it keeps
    /// the headers of blocks.
    pub history: u64,
    /// How many epochs one file of cells has.
    pub epochs: u64,
    /// How many validators one file of cells has.
    pub validators: u64,
    /// The network's slots in an epoch.
    pub slots: u64,
}

impl Config {
    /// As in Lighthouse: 4096 epochs, which is about 18 days, in files of 16 epochs and 256
    /// validators.
    pub fn new(slots: u64) -> Config {
        Config {
            history: 4096,
            epochs: 16,
            validators: 256,
            slots,
        }
    }

    /// Why it can't be used, if it can't.
    pub fn check(&self) -> Result<(), &'static str> {
        if self.slots == 0 || self.epochs == 0 || self.validators == 0 {
            return Err("an epoch needs slots, and a file needs epochs and validators");
        }
        if self.history < self.epochs || self.history > MOST_HISTORY {
            return Err("the history needs at least one file's epochs and at most 65536");
        }
        if self.history.checked_rem(self.epochs) != Some(0) {
            return Err("the history has to be a whole number of files' epochs");
        }
        let cells = self.epochs.saturating_mul(self.validators);
        if cells > MOST_CELLS {
            return Err("a file may have at most 1048576 cells: epochs times validators");
        }
        Ok(())
    }

    /// Puts it at the end of a file.
    pub(crate) fn write(self, out: &mut Vec<u8>) {
        for number in [self.history, self.epochs, self.validators, self.slots] {
            out.extend_from_slice(&number.to_le_bytes());
        }
    }

    /// The setup at the front of a file, and what comes after it.
    pub(crate) fn read(bytes: &[u8]) -> Option<(Config, &[u8])> {
        let (history, rest) = number(bytes)?;
        let (epochs, rest) = number(rest)?;
        let (validators, rest) = number(rest)?;
        let (slots, rest) = number(rest)?;
        let config = Config {
            history,
            epochs,
            validators,
            slots,
        };
        Some((config, rest))
    }
}

/// A number at the front, little-endian, and what comes after it.
pub(crate) fn number(bytes: &[u8]) -> Option<(u64, &[u8])> {
    let (number, rest) = bytes.split_first_chunk::<8>()?;
    Some((u64::from_le_bytes(*number), rest))
}
