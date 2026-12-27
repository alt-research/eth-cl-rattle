// What the threads share. Each of them does one kind of work, so that a slow answer for one
// thing holds up nothing else:
//
// - `planning` finds out what there is to do, and how the nodes are.
// - `listening` hears of new heads.
// - `voting`, `sync_committee`, `payload_committee` and `proposing` do it.

use crate::clock::now;
use crate::keeper::Keeper;
use crate::keys::Keys;
use crate::locks::Mutex;
use http::Address;
use std::io::{Write, stderr};
use types::{Fork, Pubkey, Root, Signature};
use validator_core::builders::{Definitions, Wanted};
use validator_core::clock::Clock;
use validator_core::doppelganger::Lookout;
use validator_core::duties::Duties;
use validator_core::events::{NewHead, NewPayload};
use validator_core::health::{Health, order};
use validator_core::per_key::PerKey;
use validator_core::selections::Selections;
use validator_core::signing::Chain;

/// The last fork whose rules this program knows.
pub const NEWEST: Fork = Fork::Izar;

/// What our validators want of builders.
#[derive(Clone)]
pub struct Builders {
    /// How much a builder's payload counts against the node's own, in percent.
    pub boost_factor: u64,
    /// In Gwei: a bid for less isn't taken, from Gloas on.
    pub min_bid: u64,
    /// The builders that proposers ask themselves, from Gloas on, and what each key wants.
    pub definitions: Definitions,
}

impl Builders {
    /// What a key wants of builders.
    pub fn of(&self, pubkey: &Pubkey) -> Wanted {
        self.definitions.of(pubkey, self.min_bid, self.boost_factor)
    }
}

/// What a proposer signed for the builders that it asks itself in a slot: each builder's
/// address, and the signature.
pub type Auths = Vec<(String, Signature)>;

/// What changes while the program runs.
pub struct Facts {
    pub duties: Duties,
    /// Those of our validators that the chain knows.
    pub indices: Vec<(Pubkey, u64)>,
    /// How each node is.
    pub health: Vec<Health>,
    /// Whether each node has said that it is of our network. Until then it isn't asked.
    pub is_ours: Vec<bool>,
    pub head: Option<NewHead>,
    /// The last payload that a node has checked, from Gloas on.
    pub payload: Option<NewPayload>,
    /// A new head says that duties have changed.
    pub is_stale: bool,
    /// Keys have come or gone, or what is chosen for them.
    pub has_new_keys: bool,
    /// Who gets the fees of coming blocks, as our proposers have signed it for builders: the
    /// slot, the key and the address. Nodes keep to it even if the user chooses another
    /// address meanwhile.
    pub promised: Vec<(u64, Pubkey, types::Address)>,
    /// What our proposers have signed for the builders that they ask themselves, from Gloas
    /// on: the slot, the key, and each builder's URL with its signature.
    pub auths: Vec<(u64, Pubkey, Auths)>,
    pub lookout: Lookout,
    /// The selection proofs of our votes, with `--distributed`.
    pub selections: Selections,
    /// Why the program has to end.
    reason: Option<String>,
}

pub struct Board {
    pub chain: Chain,
    pub clock: Clock,
    pub nodes: Vec<Address>,
    /// `None` if builders' payloads aren't wanted.
    pub builders: Option<Builders>,
    pub keys: Keys,
    /// Fee recipients, gas limits and graffiti, for each key and for all.
    pub per_key: Mutex<PerKey>,
    pub keeper: Mutex<Keeper>,
    pub facts: Mutex<Facts>,
    /// Nothing is signed before this slot.
    pub first_slot: u64,
    /// The keys are shares of distributed validators, and the nodes are middleware.
    pub distributed: bool,
}

/// Writes a line for the user. If this fails, there is nobody to tell.
pub fn log(text: &str) {
    let _ = stderr().write_all(format!("{text}\n").as_bytes());
}

impl Facts {
    pub fn new(nodes: usize, lookout: Lookout) -> Facts {
        Facts {
            duties: Duties::new(),
            indices: Vec::new(),
            health: vec![Health::Gone; nodes],
            is_ours: vec![false; nodes],
            head: None,
            payload: None,
            is_stale: false,
            has_new_keys: false,
            promised: Vec::new(),
            auths: Vec::new(),
            lookout,
            selections: Selections::new(),
            reason: None,
        }
    }
}

impl Board {
    /// The slot that it is now. `None` before the genesis.
    pub fn slot(&self) -> Option<u64> {
        self.clock.slot_at(now())
    }

    pub fn end_of(&self, slot: u64) -> u64 {
        self.clock.start_of(slot.saturating_add(1))
    }

    pub fn fee_recipient_of(&self, pubkey: &Pubkey) -> types::Address {
        self.per_key.lock().fee_recipient(pubkey)
    }

    /// Who has to get the fees of a block that pays `found`: the address that is chosen for
    /// the key, unless another one was signed for this slot before.
    pub fn fee_recipient_in(
        &self,
        slot: u64,
        pubkey: &Pubkey,
        found: &types::Address,
    ) -> types::Address {
        if self
            .facts
            .lock()
            .promised
            .contains(&(slot, *pubkey, *found))
        {
            return *found;
        }
        self.fee_recipient_of(pubkey)
    }

    pub fn graffiti_of(&self, pubkey: &Pubkey) -> Root {
        self.per_key.lock().graffiti(pubkey)
    }

    /// Keys have come or gone, so the duties and what the nodes know have to be found anew.
    pub fn keys_have_changed(&self) {
        let pubkeys = self.keys.pubkeys();
        let mut facts = self.facts.lock();
        facts.indices.retain(|(pubkey, _)| pubkeys.contains(pubkey));
        facts.lookout.keep(&pubkeys);
        facts.is_stale = true;
        facts.has_new_keys = true;
    }

    /// Ends the program, for the first reason that is given.
    pub fn stop(&self, reason: String) {
        let mut facts = self.facts.lock();
        if facts.reason.is_none() {
            facts.reason = Some(reason);
        }
    }

    pub fn is_over(&self) -> bool {
        self.facts.lock().reason.is_some()
    }

    pub fn reason(&self) -> Option<String> {
        self.facts.lock().reason.clone()
    }

    /// Whether anything at all may be signed in a slot. The duties of each key also wait for
    /// the lookout.
    pub fn may_sign(&self, slot: u64) -> bool {
        let fork = self.chain.spec_at(slot).fork;
        slot >= self.first_slot && fork >= Fork::Electra && fork <= NEWEST
    }

    /// The places of the nodes that are of our network, the best first.
    pub fn order(&self) -> Vec<usize> {
        let facts = self.facts.lock();
        let mut places = Vec::with_capacity(facts.health.len());
        for place in order(&facts.health) {
            if facts.is_ours.get(place) == Some(&true) {
                places.push(place);
            }
        }
        places
    }

    /// The same without those that don't answer.
    pub fn present(&self) -> Vec<usize> {
        let mut places = self.order();
        let facts = self.facts.lock();
        places.retain(|place| facts.health.get(*place) != Some(&Health::Gone));
        places
    }

    /// Whether some node follows the chain well enough to know its head.
    pub fn has_good_node(&self) -> bool {
        for health in &self.facts.lock().health {
            if *health <= Health::Late {
                return true;
            }
        }
        false
    }

    /// A node doesn't answer. It is asked last until it does.
    pub fn is_gone(&self, node: usize) {
        if let Some(health) = self.facts.lock().health.get_mut(node) {
            *health = Health::Gone;
        }
    }

    /// Whether a node has said that it has the payload of this very slot's block.
    pub fn has_payload(&self, slot: u64) -> bool {
        match &self.facts.lock().payload {
            Some(payload) => payload.slot == slot,
            None => false,
        }
    }

    /// The block of this very slot, once a node has it as its head.
    pub fn head_of(&self, slot: u64) -> Option<Root> {
        match &self.facts.lock().head {
            Some(head) if head.slot == slot && !head.is_optimistic => Some(head.root),
            _ => None,
        }
    }
}
