// Answers about one state, apart from the chain: what is in it, who is in its committees, and
// what validators got for blocks and attestations, for those who ask the API. The rules are
// those that the transition pays them by.
//
// The chain's thread gathers what a question needs, which is quick, since a copy of a state
// shares its pages. Whoever has the question can then answer it, on any thread. The state of
// a slot without a block is made there, too.

use beacon_api::{
    AttestationReward, AttestationRewards, BlockPlace, BlockRewards, Committee, Exploring, Genesis,
    Id, IdealReward, Identity, MetaData, Node, Peer, Refusal, Request, Response, StatePlace,
    Stored, Syncing, Validating, respond,
};
use json::Json;
use transition::math::divide;
use transition::{Deltas, Outcome, Shared, Step};
use types::{
    BeaconState, Fork, Root, SignedBeaconBlock, SignedExecutionPayloadEnvelope, Spec, Ssz,
};

/// A state to begin with, and the slot that it has to be moved on to.
pub struct Base {
    pub fork: Fork,
    pub state: BeaconState,
    /// Its root, if that is known. It isn't if the state has to be moved on.
    pub root: Option<Root>,
    pub slot: u64,
    pub is_finalized: bool,
    pub is_optimistic: bool,
}

/// What a question goes by. Without it, the answer says why.
pub enum Matter {
    /// The first of these states, or the first that has the root.
    State(Vec<Base>, Option<Root>),
    /// There is none, but it is being made.
    Coming,
    /// The last state in which attestations of an epoch can be included.
    Epoch(Result<Base, Refusal>),
    /// A block, its SSZ, and the state before it for its proposer's rewards, or the one after it
    /// for those of its sync committee.
    Block(Option<BlockPlace>, Result<(Base, Vec<u8>), Refusal>),
}

/// A question with all that its answer needs.
pub struct Question {
    pub request: Request,
    pub matter: Matter,
    /// The committees that the chain's thread knows. Shuffling a million validators takes long.
    pub shared: Shared,
}

impl Question {
    /// Whether a state has to be moved on first, which can take long.
    pub fn moves(&self) -> bool {
        self.has(|base| base.slot > base.state.slot)
    }

    /// Whether the root of a state has to be found first, which takes a moment.
    pub fn hashes(&self) -> bool {
        matches!(self.matter, Matter::State(..)) && self.has(|base| base.root.is_none())
    }

    fn has(&self, fits: impl Fn(&Base) -> bool) -> bool {
        match &self.matter {
            Matter::State(bases, _) => bases.iter().any(fits),
            Matter::Coming => false,
            Matter::Epoch(base) => base.as_ref().is_ok_and(fits),
            Matter::Block(_, found) => found.as_ref().is_ok_and(|(base, _)| fits(base)),
        }
    }

    /// Whether there is nothing to look at, so that the answer only says so.
    pub fn is_empty(&self) -> bool {
        match &self.matter {
            Matter::State(bases, _) => bases.is_empty(),
            Matter::Coming => true,
            Matter::Epoch(base) => base.is_err(),
            Matter::Block(_, found) => found.is_err(),
        }
    }

    /// Makes the answer. `stops` says whether nobody waits for it any more.
    pub fn answer(self, spec: &Spec, stops: &impl Fn() -> bool) -> Response {
        let mut apart = Apart::new(spec, self.matter, self.shared, stops);
        respond(&mut apart, &self.request)
    }
}

/// A state, with its place and its rules.
struct At {
    place: StatePlace,
    s: Spec,
    state: BeaconState,
    shared: Shared,
}

impl At {
    fn step(&mut self) -> Step<'_> {
        Step::new(&self.s, &mut self.state, &mut self.shared)
    }
}

/// A node that knows one state, and maybe one block.
pub struct Apart<'a> {
    spec: &'a Spec,
    at: Option<At>,
    block: Option<BlockPlace>,
    signed: Option<SignedBeaconBlock>,
    /// Why there are no rewards.
    refusal: Option<Refusal>,
    is_coming: bool,
    nothing: Json,
}

fn no_state() -> Refusal {
    Refusal::Unknown("State not found".to_string())
}

/// For what a state doesn't say, such as something far ahead.
fn known<T>(outcome: Outcome<T>) -> Result<T, Refusal> {
    outcome.map_err(|invalid| Refusal::Bad(invalid.0.to_string()))
}

fn failed<T>(outcome: Outcome<T>) -> Result<T, Refusal> {
    outcome.map_err(|invalid| Refusal::Failed(invalid.0.to_string()))
}

/// A gain without the loss. Both are far smaller than what fits.
fn difference(gain: u64, loss: u64) -> i64 {
    let signed = |amount: u64| i64::try_from(amount).unwrap_or(i64::MAX);
    signed(gain).saturating_sub(signed(loss))
}

fn delta(part: Option<&Deltas>, index: usize) -> i64 {
    let Some(part) = part else {
        return 0;
    };
    let gain = part.rewards.get(index).copied().unwrap_or(0);
    let loss = part.penalties.get(index).copied().unwrap_or(0);
    difference(gain, loss)
}

/// What one validator gets. Who had no duty gets nothing.
fn reward_of(rewards: &transition::AttestationRewards, index: usize) -> AttestationReward {
    // Only Phase 0 has five parts, and pays for an early inclusion.
    let (inclusion, inactivity) = match rewards.parts.len() {
        5 => (rewards.parts.get(3), rewards.parts.get(4)),
        _ => (None, rewards.parts.get(3)),
    };
    AttestationReward {
        validator_index: index as u64,
        source: delta(rewards.parts.first(), index),
        target: delta(rewards.parts.get(1), index),
        head: delta(rewards.parts.get(2), index),
        inclusion_delay: inclusion.map(|part| part.rewards.get(index).copied().unwrap_or(0)),
        inactivity: delta(inactivity, index),
    }
}

/// The validators in the sync committee of an epoch, in its order.
fn validators_of(step: &mut Step, epoch: u64) -> Result<Vec<u64>, Refusal> {
    if !step.s.has(Fork::Altair) {
        let reason = "there is no sync committee before altair";
        return Err(Refusal::Bad(reason.to_string()));
    }
    let length = step.s.epochs_per_sync_committee_period;
    let period = divide(epoch, length);
    let now = divide(step.current_epoch(), length);
    let committee = if period == now {
        &step.state.current_sync_committee
    } else if period == now.saturating_add(1) {
        &step.state.next_sync_committee
    } else {
        let reason = "the state doesn't know the sync committee of this epoch";
        return Err(Refusal::Bad(reason.to_string()));
    };
    let pubkeys = committee.pubkeys.to_vec();
    step.look_for(&pubkeys);
    let mut found = Vec::with_capacity(pubkeys.len());
    for pubkey in &pubkeys {
        match step.find(pubkey) {
            Some(place) => found.push(place as u64),
            None => return Err(Refusal::Failed("a member isn't a validator".to_string())),
        }
    }
    Ok(found)
}

impl Base {
    /// Moves the state on to its slot, epoch by epoch, and gives its rules there. Its root is
    /// only right if the caller needs it.
    fn moved(
        self,
        spec: &Spec,
        shared: Shared,
        needs_root: bool,
        stops: &impl Fn() -> bool,
    ) -> Result<At, Refusal> {
        let mut at = At {
            place: StatePlace {
                root: [0; 32],
                slot: self.slot,
                is_finalized: self.is_finalized,
                is_optimistic: self.is_optimistic,
            },
            s: spec.at(self.fork),
            state: self.state,
            shared,
        };
        while at.state.slot < self.slot {
            if stops() {
                return Err(Refusal::Failed("the node stops".to_string()));
            }
            let next = divide(at.state.slot, spec.slots_per_epoch).saturating_add(1);
            let slot = next.saturating_mul(spec.slots_per_epoch).min(self.slot);
            let mut step = at.step();
            failed(step.process_slots(slot))?;
            let s = step.s.clone();
            at.s = s;
        }
        at.place.slot = at.state.slot;
        at.place.root = match self.root {
            Some(root) => root,
            None if needs_root => at.state.root(&at.s),
            None => [0; 32],
        };
        Ok(at)
    }
}

impl<'a> Apart<'a> {
    pub fn new(
        spec: &'a Spec,
        matter: Matter,
        shared: Shared,
        stops: &impl Fn() -> bool,
    ) -> Apart<'a> {
        let mut apart = Apart {
            spec,
            at: None,
            block: None,
            signed: None,
            refusal: None,
            is_coming: false,
            nothing: Json::Null,
        };
        if let Err(refusal) = apart.look(matter, shared, stops) {
            apart.refusal = Some(refusal);
        }
        apart
    }

    /// Gets everything ready.
    fn look(
        &mut self,
        matter: Matter,
        shared: Shared,
        stops: &impl Fn() -> bool,
    ) -> Result<(), Refusal> {
        match matter {
            Matter::State(bases, root) => {
                for base in bases {
                    let shared = Shared::with_committees_of(&shared);
                    let at = base.moved(self.spec, shared, true, stops)?;
                    if root.is_none_or(|root| root == at.place.root) {
                        self.at = Some(at);
                        break;
                    }
                }
            }
            Matter::Coming => self.is_coming = true,
            Matter::Epoch(base) => self.at = Some(base?.moved(self.spec, shared, false, stops)?),
            Matter::Block(place, found) => {
                self.block = place;
                let (base, ssz) = found?;
                let slot = place.map_or(base.slot, |place| place.slot);
                let s = self
                    .spec
                    .at(self.spec.fork_at(divide(slot, self.spec.slots_per_epoch)));
                let signed = SignedBeaconBlock::read(&s, &ssz)
                    .map_err(|_| Refusal::Failed("the stored block can't be read".to_string()))?;
                self.signed = Some(signed);
                self.at = Some(base.moved(self.spec, shared, false, stops)?);
            }
        }
        Ok(())
    }

    /// The state, or why there is none.
    fn at(&mut self) -> Result<&mut At, Refusal> {
        if let Some(refusal) = &self.refusal {
            return Err(refusal.clone());
        }
        self.at.as_mut().ok_or_else(no_state)
    }
}

impl Node for Apart<'_> {
    fn spec(&self) -> &Spec {
        self.spec
    }

    fn find_block(&self, _id: &Id) -> Option<BlockPlace> {
        self.block
    }

    fn find_state(&self, _id: &Id) -> Option<StatePlace> {
        Some(self.at.as_ref()?.place)
    }

    fn state(&self, _place: &StatePlace) -> Option<Stored<'_, BeaconState>> {
        Some(Stored::Value(&self.at.as_ref()?.state))
    }

    fn is_coming(&self, _id: &Id) -> bool {
        self.is_coming
    }

    // Nobody asks it for the rest.

    fn config(&self) -> &Json {
        &self.nothing
    }

    fn version(&self) -> &str {
        ""
    }

    fn identity(&self) -> Identity {
        Identity {
            peer_id: String::new(),
            enr: String::new(),
            p2p_addresses: Vec::new(),
            discovery_addresses: Vec::new(),
            metadata: MetaData {
                sequence_number: 0,
                attestation_subnets: [0; 8],
                sync_subnets: 0,
                custody_group_count: 0,
            },
        }
    }

    fn syncing(&self) -> Syncing {
        Syncing {
            head_slot: 0,
            distance: 0,
            is_syncing: false,
            is_optimistic: false,
            is_execution_offline: false,
        }
    }

    fn peers(&self) -> &[Peer] {
        &[]
    }

    fn genesis(&self) -> Option<Genesis> {
        None
    }

    fn find_blocks(&self, _slot: Option<u64>, _parent: Option<&Root>) -> Vec<BlockPlace> {
        Vec::new()
    }

    fn block(&self, _root: &Root) -> Option<Stored<'_, SignedBeaconBlock>> {
        None
    }

    fn envelope(&self, _root: &Root) -> Option<(Stored<'_, SignedExecutionPayloadEnvelope>, bool)> {
        None
    }
}

impl Validating for Apart<'_> {}

impl Exploring for Apart<'_> {
    fn block_rewards(&mut self, _block: &BlockPlace) -> Result<BlockRewards, Refusal> {
        let signed = self.signed.take();
        let at = self.at()?;
        let signed = signed.ok_or_else(no_state)?;
        let rewards = failed(at.step().block_rewards(&signed.message))?;
        Ok(BlockRewards {
            proposer_index: signed.message.proposer_index,
            total: failed(rewards.total())?,
            attestations: rewards.attestations,
            sync_aggregate: rewards.sync_aggregate,
            proposer_slashings: rewards.proposer_slashings,
            attester_slashings: rewards.attester_slashings,
        })
    }

    /// A validator can be in the committee more than once, and gets all of it.
    fn sync_rewards(&mut self, _block: &BlockPlace) -> Result<Vec<(u64, i64)>, Refusal> {
        let signed = self.signed.take();
        let at = self.at()?;
        let signed = signed.ok_or_else(no_state)?;
        let aggregate = &signed.message.body.sync_aggregate;
        let mut each = failed(at.step().sync_committee_rewards(aggregate))?;
        each.sort_unstable();
        let mut found: Vec<(u64, i64)> = Vec::with_capacity(each.len());
        for (index, amount, has_signed) in each {
            let reward = if has_signed {
                difference(amount, 0)
            } else {
                difference(0, amount)
            };
            match found.last_mut() {
                Some((last, sum)) if *last == index => *sum = sum.saturating_add(reward),
                _ => found.push((index, reward)),
            }
        }
        Ok(found)
    }

    fn attestation_rewards(
        &mut self,
        _epoch: u64,
        validators: Option<&[u64]>,
    ) -> Result<AttestationRewards, Refusal> {
        let at = self.at()?;
        let place = at.place;
        let rewards = failed(at.step().attestation_rewards())?;
        let mut ideal = Vec::with_capacity(rewards.ideal.len());
        for reward in &rewards.ideal {
            ideal.push(IdealReward {
                effective_balance: reward.effective_balance,
                head: reward.head,
                target: reward.target,
                source: reward.source,
                inclusion_delay: reward.inclusion,
            });
        }
        let count = rewards.is_eligible.len();
        let mut each = Vec::with_capacity(validators.map_or(count, |some| some.len()));
        match validators {
            Some(validators) => {
                for index in validators {
                    let index = usize::try_from(*index).unwrap_or(usize::MAX);
                    if index < count {
                        each.push(reward_of(&rewards, index));
                    }
                }
            }
            None => {
                for index in 0..count {
                    if rewards.is_eligible.get(index) == Some(&true) {
                        each.push(reward_of(&rewards, index));
                    }
                }
            }
        }
        Ok(AttestationRewards {
            is_optimistic: place.is_optimistic,
            is_finalized: place.is_finalized,
            ideal,
            each,
        })
    }

    fn committees(&mut self, _state: &StatePlace, epoch: u64) -> Result<Vec<Committee>, Refusal> {
        let at = self.at()?;
        let mut step = at.step();
        let s = step.s.clone();
        let first = known(step.start_of(epoch))?;
        let committees = known(step.committees(epoch))?;
        let mut found = Vec::new();
        for i in 0..s.slots_per_epoch {
            let slot = first.saturating_add(i);
            for index in 0..committees.per_slot {
                let validators = committees.members(&s, slot, index);
                found.push(Committee {
                    index,
                    slot,
                    validators,
                });
            }
        }
        Ok(found)
    }

    fn sync_committee(&mut self, _state: &StatePlace, epoch: u64) -> Result<Vec<u64>, Refusal> {
        validators_of(&mut self.at()?.step(), epoch)
    }

    fn payload_committee(&mut self, _state: &StatePlace, slot: u64) -> Result<Vec<u64>, Refusal> {
        known(self.at()?.step().ptc(slot)).map(|members| members.to_vec())
    }
}
