// A validator. A state has more than a million of them, and a client keeps several states and
// often walks over all of them. So what few have before Izar takes up no more than a pointer.
// With that, one takes up 128 bytes, which is two lines of a processor's cache.

use crate::codec::{Fault, Level, Ssz};
use crate::compare::Difference;
use crate::spec::{Fork, Spec};
use crate::{Address, PqPubkey, Pubkey, Root, as_pubkey, container};
use std::sync::Arc;

#[derive(Clone, PartialEq)]
pub struct Validator {
    /// Zeros from Izar on.
    pub pubkey: Pubkey,
    /// Zeros from Izar on.
    pub withdrawal_credentials: Root,
    pub aside: Aside,
    pub effective_balance: u64,
    pub activation_eligibility_epoch: u64,
    pub activation_epoch: u64,
    pub exit_epoch: u64,
    pub withdrawable_epoch: u64,
}

/// What few validators have before Izar. From then on, all of them do: it holds what they have
/// in place of a BLS key and credentials.
#[derive(Clone, Copy, PartialEq)]
pub struct Extra {
    pub slashed: bool,
    pub version: u8,
    pub pq_pubkey: PqPubkey,
    /// The root of a tree of secrets, one for each slot.
    pub vrf_root: PqPubkey,
    /// Zero if withdrawals had no address before Izar.
    pub execution_address: Address,
    pub max_effective_balance: u64,
}

const NOTHING: Extra = Extra {
    slashed: false,
    version: 0,
    pq_pubkey: [0; 40],
    vrf_root: [0; 40],
    execution_address: [0; 20],
    max_effective_balance: 0,
};

/// That, or nothing if it is all zero.
#[derive(Clone, Default, PartialEq)]
pub struct Aside {
    /// `None` for zeros, always.
    part: Option<Arc<Extra>>,
}

impl Aside {
    pub fn new(part: &Extra) -> Aside {
        if *part == NOTHING {
            return Aside { part: None };
        }
        Aside {
            part: Some(Arc::new(*part)),
        }
    }

    pub fn get(&self) -> Extra {
        match &self.part {
            Some(part) => **part,
            None => NOTHING,
        }
    }
}

container! {
    /// How a validator is written before Izar.
    #[derive(Copy)]
    EarlyValidator {
        pubkey: Pubkey;
        withdrawal_credentials: Root;
        effective_balance: u64;
        slashed: bool;
        activation_eligibility_epoch: u64;
        activation_epoch: u64;
        exit_epoch: u64;
        withdrawable_epoch: u64;
    }
}

container! {
    /// How a validator is written from Izar on.
    #[derive(Copy)]
    PqValidator progressive from Izar {
        version: u8;
        pq_pubkey: PqPubkey;
        vrf_root: PqPubkey;
        execution_address: Address;
        max_effective_balance: u64;
        effective_balance: u64;
        slashed: bool;
        activation_eligibility_epoch: u64;
        activation_epoch: u64;
        exit_epoch: u64;
        withdrawable_epoch: u64;
    }
}

/// How many bytes a validator takes before Izar.
const EARLY: usize = 121;

impl Validator {
    /// The same as `EarlyValidator` writes, all at once. Nothing else is in a state so often.
    fn early_bytes(&self) -> [u8; EARLY] {
        let mut bytes = [0; EARLY];
        bytes[..48].copy_from_slice(&self.pubkey);
        bytes[48..80].copy_from_slice(&self.withdrawal_credentials);
        bytes[80..88].copy_from_slice(&self.effective_balance.to_le_bytes());
        bytes[88] = self.slashed() as u8;
        bytes[89..97].copy_from_slice(&self.activation_eligibility_epoch.to_le_bytes());
        bytes[97..105].copy_from_slice(&self.activation_epoch.to_le_bytes());
        bytes[105..113].copy_from_slice(&self.exit_epoch.to_le_bytes());
        bytes[113..].copy_from_slice(&self.withdrawable_epoch.to_le_bytes());
        bytes
    }

    pub fn slashed(&self) -> bool {
        match &self.aside.part {
            Some(part) => part.slashed,
            None => false,
        }
    }

    pub fn set_slashed(&mut self) {
        let mut part = self.aside.get();
        part.slashed = true;
        self.aside = Aside::new(&part);
    }

    pub fn pq_pubkey(&self) -> PqPubkey {
        match &self.aside.part {
            Some(part) => part.pq_pubkey,
            None => [0; 40],
        }
    }

    pub fn execution_address(&self) -> Address {
        match &self.aside.part {
            Some(part) => part.execution_address,
            None => [0; 20],
        }
    }

    pub fn max_effective_balance(&self) -> u64 {
        match &self.aside.part {
            Some(part) => part.max_effective_balance,
            None => 0,
        }
    }

    /// Its key of either kind.
    pub fn any_key(&self, s: &Spec) -> Pubkey {
        if s.has(Fork::Izar) {
            as_pubkey(&self.pq_pubkey())
        } else {
            self.pubkey
        }
    }

    pub fn early(&self) -> EarlyValidator {
        EarlyValidator {
            pubkey: self.pubkey,
            withdrawal_credentials: self.withdrawal_credentials,
            effective_balance: self.effective_balance,
            slashed: self.slashed(),
            activation_eligibility_epoch: self.activation_eligibility_epoch,
            activation_epoch: self.activation_epoch,
            exit_epoch: self.exit_epoch,
            withdrawable_epoch: self.withdrawable_epoch,
        }
    }

    pub fn post_quantum(&self) -> PqValidator {
        let part = self.aside.get();
        PqValidator {
            version: part.version,
            pq_pubkey: part.pq_pubkey,
            vrf_root: part.vrf_root,
            execution_address: part.execution_address,
            max_effective_balance: part.max_effective_balance,
            effective_balance: self.effective_balance,
            slashed: part.slashed,
            activation_eligibility_epoch: self.activation_eligibility_epoch,
            activation_epoch: self.activation_epoch,
            exit_epoch: self.exit_epoch,
            withdrawable_epoch: self.withdrawable_epoch,
        }
    }
}

impl From<EarlyValidator> for Validator {
    fn from(own: EarlyValidator) -> Validator {
        Validator {
            pubkey: own.pubkey,
            withdrawal_credentials: own.withdrawal_credentials,
            aside: Aside::new(&Extra {
                slashed: own.slashed,
                ..NOTHING
            }),
            effective_balance: own.effective_balance,
            activation_eligibility_epoch: own.activation_eligibility_epoch,
            activation_epoch: own.activation_epoch,
            exit_epoch: own.exit_epoch,
            withdrawable_epoch: own.withdrawable_epoch,
        }
    }
}

impl From<PqValidator> for Validator {
    fn from(own: PqValidator) -> Validator {
        Validator {
            pubkey: [0; 48],
            withdrawal_credentials: [0; 32],
            aside: Aside::new(&Extra {
                slashed: own.slashed,
                version: own.version,
                pq_pubkey: own.pq_pubkey,
                vrf_root: own.vrf_root,
                execution_address: own.execution_address,
                max_effective_balance: own.max_effective_balance,
            }),
            effective_balance: own.effective_balance,
            activation_eligibility_epoch: own.activation_eligibility_epoch,
            activation_epoch: own.activation_epoch,
            exit_epoch: own.exit_epoch,
            withdrawable_epoch: own.withdrawable_epoch,
        }
    }
}

impl Ssz for Validator {
    fn zero(s: &Spec) -> Validator {
        Validator::from(EarlyValidator::zero(s))
    }

    fn fixed_size(s: &Spec) -> Option<usize> {
        if s.has(Fork::Izar) {
            PqValidator::fixed_size(s)
        } else {
            EarlyValidator::fixed_size(s)
        }
    }

    fn write(&self, s: &Spec, out: &mut Vec<u8>) {
        if s.has(Fork::Izar) {
            self.post_quantum().write(s, out);
        } else {
            out.extend_from_slice(&self.early_bytes());
        }
    }

    fn read(s: &Spec, bytes: &[u8]) -> Result<Validator, Fault> {
        if s.has(Fork::Izar) {
            Ok(Validator::from(PqValidator::read(s, bytes)?))
        } else {
            Ok(Validator::from(EarlyValidator::read(s, bytes)?))
        }
    }

    fn root(&self, s: &Spec) -> Root {
        if s.has(Fork::Izar) {
            self.post_quantum().root(s)
        } else {
            self.early().root(s)
        }
    }

    fn tree_into(&self, s: &Spec, level: &mut Level) -> Option<usize> {
        if s.has(Fork::Izar) {
            self.post_quantum().tree_into(s, level)
        } else {
            self.early().tree_into(s, level)
        }
    }

    fn compare(&self, other: &Validator, s: &Spec, place: &str, found: &mut Vec<Difference>) {
        if s.has(Fork::Izar) {
            let (left, right) = (self.post_quantum(), other.post_quantum());
            left.compare(&right, s, place, found);
        } else {
            self.early().compare(&other.early(), s, place, found);
        }
    }
}
