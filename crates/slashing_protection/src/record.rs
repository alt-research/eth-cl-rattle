// What has been signed, and what may be.

use table::Table;

pub type Pubkey = [u8; 48];
pub type Root = [u8; 32];

/// Why a message must not be signed.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Danger {
    /// Another block for this slot, or a later one, may have been signed.
    Block,
    /// Another vote for this target, or a later one, may have been signed.
    DoubleVote,
    /// A vote that this one surrounds may have been signed.
    SurroundVote,
    /// Its source is after its target.
    Backwards,
}

/// The newest message of a kind, and its signing root if there is just one.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct Newest {
    pub number: u64,
    pub root: Option<Root>,
}

#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub(crate) struct Record {
    pub block: Option<Newest>,
    pub source: Option<u64>,
    pub target: Option<Newest>,
}

/// What the validators of a network have signed.
pub struct Protection {
    pub(crate) genesis_validators_root: Root,
    pub(crate) records: Table<Pubkey, Record>,
}

impl Newest {
    /// Adds a message, which can be older.
    pub fn add(newest: &mut Option<Newest>, number: u64, root: Option<Root>) {
        *newest = Some(match *newest {
            Some(before) if before.number > number => before,
            Some(before) if before.number == number && before.root != root => {
                Newest { number, root: None }
            }
            _ => Newest { number, root },
        });
    }

    /// Whether a message is newer, or the same once more.
    fn allows(newest: &Option<Newest>, number: u64, root: &Root) -> bool {
        match newest {
            None => true,
            Some(before) => {
                number > before.number || number == before.number && before.root == Some(*root)
            }
        }
    }
}

impl Record {
    pub fn add_source(&mut self, source: u64) {
        self.source = Some(match self.source {
            Some(before) if before > source => before,
            _ => source,
        });
    }

    /// Adds all that another record has.
    pub fn add_all(&mut self, other: &Record) {
        if let Some(block) = &other.block {
            Newest::add(&mut self.block, block.number, block.root);
        }
        if let Some(source) = other.source {
            self.add_source(source);
        }
        if let Some(target) = &other.target {
            Newest::add(&mut self.target, target.number, target.root);
        }
    }
}

impl Protection {
    pub fn new(genesis_validators_root: Root) -> Protection {
        Protection {
            genesis_validators_root,
            records: Table::new(),
        }
    }

    pub(crate) fn record(&self, pubkey: &Pubkey) -> Record {
        match self.records.get(pubkey) {
            Some(record) => *record,
            None => Record::default(),
        }
    }

    /// Notes a block that is about to be signed, if that is safe. What this
    /// changes has to be stored before the signature leaves the machine.
    pub fn sign_block(
        &mut self,
        pubkey: &Pubkey,
        slot: u64,
        signing_root: &Root,
    ) -> Result<(), Danger> {
        let mut record = self.record(pubkey);
        if !Newest::allows(&record.block, slot, signing_root) {
            return Err(Danger::Block);
        }
        Newest::add(&mut record.block, slot, Some(*signing_root));
        self.records.insert(*pubkey, record);
        Ok(())
    }

    /// The same for an attestation.
    pub fn sign_attestation(
        &mut self,
        pubkey: &Pubkey,
        source: u64,
        target: u64,
        signing_root: &Root,
    ) -> Result<(), Danger> {
        if source > target {
            return Err(Danger::Backwards);
        }
        let mut record = self.record(pubkey);
        if !Newest::allows(&record.target, target, signing_root) {
            return Err(Danger::DoubleVote);
        }
        if let Some(before) = record.source
            && source < before
        {
            return Err(Danger::SurroundVote);
        }
        Newest::add(&mut record.target, target, Some(*signing_root));
        record.add_source(source);
        self.records.insert(*pubkey, record);
        Ok(())
    }
}
