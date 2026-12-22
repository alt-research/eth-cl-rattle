// The registrations that validators gave a node, which it hands on to builders. A builder
// keeps the newest one of each validator, and validators sign them anew in each epoch.

use table::Table;
use types::Pubkey;
use types::builder::{SignedValidatorRegistration, ValidatorRegistration};

/// How many validators are kept at most.
pub const MOST_REGISTRATIONS: usize = 1 << 16;

pub struct Registry {
    /// The newest registration of each validator, and the epoch in which it was handed on.
    kept: Table<Pubkey, (SignedValidatorRegistration, Option<u64>)>,
}

impl Registry {
    pub fn new() -> Registry {
        Registry { kept: Table::new() }
    }

    pub fn len(&self) -> usize {
        self.kept.len()
    }

    pub fn is_empty(&self) -> bool {
        self.kept.is_empty()
    }

    /// What a validator told builders last.
    pub fn of(&self, pubkey: &Pubkey) -> Option<&ValidatorRegistration> {
        self.kept.get(pubkey).map(|(signed, _)| &signed.message)
    }

    /// Takes registrations in an epoch, and gives those that builders have to get: the new
    /// ones, and those that they didn't get in this epoch. An older one than is known is left
    /// out, and so is one more than there is room for.
    pub fn take(
        &mut self,
        epoch: u64,
        given: &[SignedValidatorRegistration],
    ) -> Vec<SignedValidatorRegistration> {
        let mut due = Vec::new();
        for signed in given {
            let pubkey = signed.message.pubkey;
            let sent = match self.kept.get(&pubkey) {
                Some((known, _)) if known.message.timestamp > signed.message.timestamp => continue,
                Some((known, sent)) if known.message == signed.message => *sent,
                Some(_) => None,
                None if self.kept.len() >= MOST_REGISTRATIONS => continue,
                None => None,
            };
            if sent == Some(epoch) {
                continue;
            }
            self.kept.insert(pubkey, (*signed, Some(epoch)));
            due.push(*signed);
        }
        due
    }

    /// Notes that builders didn't get some, so that they are given again.
    pub fn forget_sent(&mut self, signed: &[SignedValidatorRegistration]) {
        for registration in signed {
            if let Some((_, sent)) = self.kept.get_mut(&registration.message.pubkey) {
                *sent = None;
            }
        }
    }
}

impl Default for Registry {
    fn default() -> Registry {
        Registry::new()
    }
}
