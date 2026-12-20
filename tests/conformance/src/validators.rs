// The vectors for what a validator must not sign (EIP-3076), and for the tree
// of deposits (EIP-4881).

use crate::cases::{fixed, member, number};
use crate::inputs::{expect, load};
use crate::{files, tally::Tally};
use deposits::{DepositTree, Snapshot};
use json::Json;
use slashing_protection::Protection;

pub fn run_slashing(folder: &str, tally: &mut Tally) {
    let mut paths = Vec::new();
    files::all(folder, ".json", &mut paths);
    for path in &paths {
        let test = load(path);
        // The folder may have other files, such as the format's schema.
        if let Ok(test) = &test
            && test.get("steps").is_none()
        {
            continue;
        }
        let outcome = test.and_then(|test| slashing_case(&test));
        tally.count("slashing protection", &path[folder.len()..], outcome);
    }
}

fn is_true(value: &Json, name: &str) -> Result<bool, String> {
    Ok(member(value, name)?.is_true())
}

/// Clients that keep only the newest messages may refuse more than those that
/// keep all. Ours is between them, since it signs the same message again.
fn is_allowed(is_signed: bool, message: &Json) -> Result<bool, String> {
    Ok(if is_signed {
        is_true(message, "should_succeed_complete")?
    } else {
        !is_true(message, "should_succeed")?
    })
}

fn slashing_case(test: &Json) -> Result<(), String> {
    let network = fixed(member(test, "genesis_validators_root")?)?;
    let mut protection = Protection::new(network);
    for step in member(test, "steps")?.items() {
        let before = protection.export();
        let is_read = protection.import_json(member(step, "interchange")?).is_ok();
        if is_read != is_true(step, "should_succeed")? {
            return Err(format!("read a file: {is_read}"));
        }
        if !is_read {
            expect(
                protection.export() == before,
                "an unreadable file had an effect",
            )?;
        }
        let root = |message: &Json| match message.get("signing_root") {
            Some(root) => fixed(root),
            None => Ok([0; 32]),
        };
        for block in member(step, "blocks")?.items() {
            let pubkey = fixed(member(block, "pubkey")?)?;
            let slot = number(member(block, "slot")?)?;
            let signed = protection.sign_block(&pubkey, slot, &root(block)?);
            if !is_allowed(signed.is_ok(), block)? {
                return Err(format!("the block of slot {slot}: {signed:?}"));
            }
        }
        for vote in member(step, "attestations")?.items() {
            let pubkey = fixed(member(vote, "pubkey")?)?;
            let source = number(member(vote, "source_epoch")?)?;
            let target = number(member(vote, "target_epoch")?)?;
            let signed = protection.sign_attestation(&pubkey, source, target, &root(vote)?);
            if !is_allowed(signed.is_ok(), vote)? {
                return Err(format!("the vote {source} to {target}: {signed:?}"));
            }
        }
        // What one client writes, another has to understand.
        let mut copy = Protection::new(network);
        let is_read = copy.import(protection.export().as_bytes()).is_ok();
        expect(
            is_read && copy.export() == protection.export(),
            "can't read its own file",
        )?;
    }
    Ok(())
}

pub fn run_deposits(path: &str, tally: &mut Tally) {
    match load(path) {
        Ok(tests) => {
            let tests = tests.items();
            let mut all = DepositTree::new();
            for test in tests {
                if let Ok(leaf) = member(test, "deposit_data_root").and_then(fixed) {
                    all.push(leaf);
                }
            }
            let mut tree = DepositTree::new();
            for (i, test) in tests.iter().enumerate() {
                let outcome = deposit_case(&mut tree, &mut all, test);
                tally.count("deposits", &format!("deposit {i}"), outcome);
            }
        }
        Err(reason) => tally.count("deposits", path, Err(reason)),
    }
}

/// Adds a deposit to one tree, and makes it final in another that has them all.
fn deposit_case(tree: &mut DepositTree, all: &mut DepositTree, test: &Json) -> Result<(), String> {
    let data = member(test, "deposit_data")?;
    let deposit = types::DepositData {
        pubkey: fixed(member(data, "pubkey")?)?,
        withdrawal_credentials: fixed(member(data, "withdrawal_credentials")?)?,
        amount: number(member(data, "amount")?)?,
        signature: fixed(member(data, "signature")?)?,
    };
    let leaf = types::Ssz::root(&deposit, &types::Spec::mainnet(types::Fork::Phase0));
    let expected: [u8; 32] = fixed(member(test, "deposit_data_root")?)?;
    expect(leaf == expected, "the deposit has another root")?;
    let eth1 = member(test, "eth1_data")?;
    let root: [u8; 32] = fixed(member(eth1, "deposit_root")?)?;
    let count = number(member(eth1, "deposit_count")?)?;
    let block_hash = fixed(member(eth1, "block_hash")?)?;
    expect(tree.push(leaf), "the tree is full")?;
    expect(
        tree.count() == count && tree.root() == root,
        "the tree has another root",
    )?;

    let expected = member(test, "snapshot")?;
    let mut finalized = Vec::new();
    for root in member(expected, "finalized")?.items() {
        finalized.push(fixed(root)?);
    }
    let expected = Snapshot {
        finalized,
        deposit_root: fixed(member(expected, "deposit_root")?)?,
        deposit_count: number(member(expected, "deposit_count")?)?,
        execution_block_hash: fixed(member(expected, "execution_block_hash")?)?,
        execution_block_height: number(member(expected, "execution_block_height")?)?,
    };
    let whole = all.root();
    let height = number(member(test, "block_height")?)?;
    expect(all.finalize(count, block_hash, height), "can't be final")?;
    expect(all.snapshot() == expected, "another snapshot")?;
    expect(all.root() == whole, "forgetting deposits changes the root")?;
    let copy = DepositTree::from_snapshot(&expected).ok_or("can't use the snapshot")?;
    expect(copy.root() == root, "the snapshot's tree has another root")
}
