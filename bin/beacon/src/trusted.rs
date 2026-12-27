// Whether a chain is safe to go on from: its start isn't too old, and it has the block that
// the user trusts.

use crate::clock::milliseconds;
use fork_choice::Store;
use json::{hex, to_hex};
use types::{BeaconState, Checkpoint, Spec};

/// Reads ROOT:EPOCH, as the specification writes it.
pub fn read_checkpoint(text: &str) -> Option<Checkpoint> {
    let (root, epoch) = text.split_once(':')?;
    Some(Checkpoint {
        epoch: epoch.parse::<u64>().ok()?,
        root: <[u8; 32]>::try_from(hex(root)?.as_slice()).ok()?,
    })
}

/// Checks that a state is of the network that the node is set up for, as Lodestar does: the
/// version of its fork is the one that the configuration gives the fork of that epoch, and no
/// other fork has begun since. A source or a folder of another network would else give a chain
/// whose rules and names aren't those of the configuration.
pub fn check_network(spec: &Spec, state: &BeaconState) -> Result<(), String> {
    let fork = spec.fork_at(state.fork.epoch);
    let version = spec.version_of(fork);
    if state.fork.current_version != version {
        return Err(format!(
            "the state is of another network: its fork version from epoch {} on is {}, and the \
             configuration's is {} ({}). Check --network and --checkpoint-sync-url",
            state.fork.epoch,
            to_hex(&state.fork.current_version),
            to_hex(&version),
            fork.name()
        ));
    }
    let epoch = state.slot.checked_div(spec.slots_per_epoch).unwrap_or(0);
    let now = spec.fork_at(epoch);
    if now != fork {
        return Err(format!(
            "the state is of another network: it is still in {} at epoch {epoch}, and the \
             configuration has {} there. Check --network and --checkpoint-sync-url",
            fork.name(),
            now.name()
        ));
    }
    Ok(())
}

/// Checks that the last block that a node knew isn't too old, given the state that it starts
/// from.
pub fn check_age(store: &mut Store, last_slot: u64) -> Result<(), String> {
    let safe_for = store
        .at_block(0, |step| step.weak_subjectivity_period())
        .map_err(|invalid| invalid.0.to_string())?;
    let since_genesis = milliseconds().saturating_sub(store.genesis_time_ms);
    let slot = since_genesis
        .checked_div(store.s.slot_duration_ms)
        .unwrap_or(0);
    let (epoch, last) = (store.epoch_of(slot), store.epoch_of(last_slot));
    if epoch <= last.saturating_add(safe_for) {
        return Ok(());
    }
    Err(format!(
        "the last block here is of epoch {last}, and it is epoch {epoch} now. After {safe_for} \
         epochs, validators that have left can make up another chain, and nothing in it shows \
         that (weak subjectivity). Start with an empty folder and a recent state from \
         --checkpoint-sync-url, or take the risk with --ignore-ws-check"
    ))
}

/// Checks that the final chain has a block that the user trusts. Gives whether that is known
/// already, which it isn't until its epoch is final.
pub fn check_root(store: &Store, trusted: &Checkpoint) -> Result<bool, String> {
    if trusted.epoch > store.finalized.epoch {
        return Ok(false);
    }
    let entry = store
        .find(&store.finalized.root)
        .and_then(|place| store.entries.get(place))
        .ok_or("the final block isn't known")?;
    let state = entry.state().ok_or("the final state isn't here")?;
    let slot = trusted.epoch.saturating_mul(store.s.slots_per_epoch);
    let kept = store.s.slots_per_historical_root;
    let root = if slot >= state.slot {
        entry.root
    } else if state.slot.saturating_sub(slot) > kept {
        return Err(format!(
            "epoch {} of --wss-checkpoint is too long before the final epoch {} to be checked",
            trusted.epoch, store.finalized.epoch
        ));
    } else {
        let place = slot.checked_rem(kept).unwrap_or(0) as usize;
        *state
            .block_roots
            .get(place)
            .ok_or("a block's root is missing")?
    };
    if root == trusted.root {
        return Ok(true);
    }
    Err(format!(
        "this isn't the chain of --wss-checkpoint: at the start of epoch {}, its block is {}",
        trusted.epoch,
        to_hex(&root)
    ))
}
