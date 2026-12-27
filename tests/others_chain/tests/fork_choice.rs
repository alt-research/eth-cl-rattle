// Teku's own fork choice cases: 32 chains of phase 0 under the minimal preset, in which blocks
// and votes come early, late, twice, without their parent or badly signed.
//
// Learned from Teku's `ForkChoiceIntegrationTest`: what is refused is kept, and tried again
// before each later step, and the votes in a block count like votes that came by themselves.

use fork_choice::{Execution, Store, Verdict};
use json::Json;
use others_chain::*;
use std::mem::take;
use std::path::{Path, PathBuf};
use types::network::PowBlock;
use types::{
    Attestation, BeaconBlock, BeaconState, Fork, NewPayloadRequest, Root, SignedBeaconBlock, Spec,
    Ssz,
};

const FOLDER: &str = "fork-choice-tests/src/integration-test/resources";

/// Phase 0 has no payloads to ask about.
struct NoPayloads;

impl Execution for NoPayloads {
    fn new_payload(&mut self, _: &Spec, _: &NewPayloadRequest) -> Option<Verdict> {
        None
    }

    fn pow_block(&self, _: &Root) -> Option<PowBlock> {
        None
    }
}

struct Chain {
    s: Spec,
    store: Store,
    cache: PathBuf,
    blocks: Vec<SignedBeaconBlock>,
    votes: Vec<Attestation>,
}

impl Chain {
    fn new(cache: &Path, genesis: &str) -> Result<Chain, String> {
        let s = Spec::minimal(Fork::Phase0);
        let state: BeaconState = load(&s, &cache.join(genesis));
        let mut block = BeaconBlock::zero(&s);
        block.state_root = state.root(&s);
        let store = Store::new(&s, state, &block).map_err(|invalid| invalid.0.to_string())?;
        Ok(Chain {
            s,
            store,
            cache: cache.to_path_buf(),
            blocks: Vec::new(),
            votes: Vec::new(),
        })
    }

    fn add(&mut self, signed: &SignedBeaconBlock) -> bool {
        let outcome = self.store.on_block(signed, true, &mut NoPayloads);
        if outcome.is_ok() {
            self.store.take_votes(&signed.message, false);
        }
        outcome.is_ok()
    }

    /// Tries again what was refused so far.
    fn retry(&mut self) {
        for block in take(&mut self.blocks) {
            if !self.add(&block) {
                self.blocks.push(block);
            }
        }
        for vote in take(&mut self.votes) {
            if self.store.on_attestation(&vote, false).is_err() {
                self.votes.push(vote);
            }
        }
    }

    fn step(&mut self, step: &Json) -> Outcome {
        self.retry();
        if let Some(slot) = step.get("slot") {
            let start = self.store.genesis_time_ms;
            let end = start + config::number(slot)? * self.s.slot_duration_ms;
            while self.store.time_ms < end {
                self.store.on_tick(self.store.time_ms + 1000);
            }
            return same("the slot", self.store.current_slot(), config::number(slot)?);
        }
        if let Some(file) = step.get("block") {
            let file = self.cache.join(file.text().ok_or("no name")?);
            let block: SignedBeaconBlock = load(&self.s, &file);
            for vote in block.message.body.attestations.iter() {
                self.votes.push(vote.clone());
            }
            if !self.add(&block) {
                self.blocks.push(block);
            }
            return Ok(());
        }
        if let Some(file) = step.get("attestation") {
            let file = self.cache.join(file.text().ok_or("no name")?);
            let vote: Attestation = load(&self.s, &file);
            if self.store.on_attestation(&vote, false).is_err() {
                self.votes.push(vote);
            }
            return Ok(());
        }
        let checks = step.get("checks").ok_or("an unknown step")?;
        for (name, value) in checks.members() {
            self.check(name, value)?;
        }
        Ok(())
    }

    fn check(&mut self, name: &str, value: &Json) -> Outcome {
        match name {
            "head" => {
                let head = self.store.head().map_err(|invalid| invalid.0.to_string())?;
                let head = self.store.entries[head.place].root;
                same(
                    "the head",
                    json::to_hex(&head),
                    json::to_hex(&config::fixed::<32>(value)?),
                )
            }
            "block_in_store" => {
                let is_in = self.store.find(&config::fixed(value)?).is_some();
                ensure(is_in, "a block isn't in the store")
            }
            "block_not_in_store" => {
                let is_in = self.store.find(&config::fixed(value)?).is_some();
                ensure(!is_in, "a block is in the store that is invalid")
            }
            "justified_checkpoint_epoch" => {
                same(name, self.store.justified.epoch, config::number(value)?)
            }
            other => Err(format!("no check {other}")),
        }
    }
}

fn run(folder: &Path, file: &Path) -> Outcome {
    let case = yaml::parse(&bytes(file)).map_err(|e| format!("isn't YAML at {}", e.0))?;
    let genesis = config::member(&case, "genesis")?;
    let genesis = genesis.text().ok_or("no genesis")?;
    let mut chain = Chain::new(&folder.join("cache"), genesis)?;
    let steps = config::member(&case, "steps")?.items();
    ensure(!steps.is_empty(), "no steps")?;
    for (i, step) in steps.iter().enumerate() {
        chain.step(step).map_err(|e| format!("step {i}: {e}"))?;
    }
    Ok(())
}

#[test]
fn chains_of_teku() {
    let Some(teku) = client("teku") else { return };
    let folder = teku.join(FOLDER);
    let mut report = Report::new("Teku, fork choice");
    for kind in [
        "valid_block",
        "valid_attestation",
        "invalid_block",
        "invalid_attestation",
    ] {
        for file in files(&folder.join(kind)) {
            report.note(&format!("{kind}/{}", name(&file)), run(&folder, &file));
        }
    }
    report.end(32);
}
