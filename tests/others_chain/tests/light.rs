// Light clients, on mainnet's own data and on another client's table of rules.

use light::{
    CURRENT_COMMITTEE, Client, NEXT_COMMITTEE, bootstrap_to, execution_root, finalized_index,
};
use light::{header_of, header_to, index_of_field, is_better, update_to};
use others_chain::*;
use ssz::proof::root_from_branch;
use transition::signing::fork_of_digest;
use types::light::{
    LightClientBootstrap, LightClientFinalityUpdate, LightClientOptimisticUpdate, LightClientUpdate,
};
use types::{BeaconBlock, Fork, Spec, Ssz};

fn number(bytes: &[u8]) -> usize {
    u64::from_le_bytes(bytes.try_into().unwrap()) as usize
}

/// Mainnet's light client data around the start of Capella: a bootstrap, updates of several
/// periods and the latest ones. Learned from Nimbus's `test_libnimbus_lc.c`, which has the
/// trusted root: all of them are valid.
#[test]
fn mainnet_of_nimbus() {
    let Some(nimbus) = client("nimbus") else {
        return;
    };
    let folder = nimbus.join("beacon_chain/libnimbus_lc/test_files");
    let s = Spec::mainnet(Fork::Capella);
    let network = root(MAINNET);
    let trusted = root("15cf56ebf887ede9cf3fc10a26ec83828628932c100e42c98c84f83da710c863");
    // Any time after the updates will do.
    let now = 13_000_000;
    let mut report = Report::new("Nimbus, light client on mainnet");
    let bootstrap: LightClientBootstrap = load(&s, &folder.join("bootstrap.ssz"));
    let bootstrap = bootstrap_to(&s, &s, &bootstrap);
    let other = Client::new(&s, network, &[1; 32], bootstrap.clone());
    report.note("another root", ensure(other.is_err(), "it isn't noticed"));
    let mut wrong = bootstrap.clone();
    wrong.current_sync_committee.aggregate_pubkey[1] ^= 1;
    let other = Client::new(&s, network, &trusted, wrong);
    report.note(
        "another committee",
        ensure(other.is_err(), "it isn't noticed"),
    );
    let mut light = match Client::new(&s, network, &trusted, bootstrap) {
        Ok(light) => light,
        Err(invalid) => panic!("the bootstrap is refused: {}", invalid.0),
    };
    let period = light.finalized_header.beacon.slot / (32 * 256);
    report.note("the bootstrap", same("the period", period, 800));

    let file = bytes(&folder.join("updates.ssz"));
    let mut rest = &file[..];
    let mut count = 0;
    while !rest.is_empty() {
        let (length, after) = rest.split_at(8);
        let (chunk, after) = after.split_at(number(length));
        rest = after;
        let (digest, update) = chunk.split_at(4);
        let fork = fork_of_digest(&s, digest.try_into().unwrap(), network).unwrap();
        let old = s.at(fork);
        let update: LightClientUpdate = read(&old, update).unwrap();
        // Without one of its votes, a signature is wrong.
        let mut less = update_to(&old, light.spec(), &update);
        let bits = &mut less.sync_aggregate.sync_committee_bits;
        let first = (0..bits.len()).find(|i| bits.get(*i)).unwrap();
        bits.set(first, false);
        let outcome = light.on_update(&less, now);
        let is_refused = ensure(outcome.is_err(), "a wrong signature isn't noticed");
        let update = update_to(&old, light.spec(), &update);
        let outcome = light.on_update(&update, now).map_err(|e| e.0.to_string());
        let slot = light.finalized_header.beacon.slot;
        let outcome = is_refused
            .and(outcome)
            .and_then(|()| same("the final slot", slot, update.finalized_header.beacon.slot));
        report.note(&format!("update {count}"), outcome);
        count += 1;
    }
    println!(
        "  {count} updates, up to slot {}",
        light.finalized_header.beacon.slot
    );

    // The other two kinds count as updates that lack some parts.
    let last: LightClientFinalityUpdate = load(&s, &folder.join("finUpdate.ssz"));
    let mut update = LightClientUpdate::zero(&s);
    update.attested_header = last.attested_header;
    update.finalized_header = last.finalized_header;
    update.finality_branch = last.finality_branch;
    update.sync_aggregate = last.sync_aggregate;
    update.signature_slot = last.signature_slot;
    let outcome = light.on_update(&update, now).map_err(|e| e.0.to_string());
    let slot = light.finalized_header.beacon.slot;
    let outcome =
        outcome.and_then(|()| same("the final slot", slot, update.finalized_header.beacon.slot));
    report.note("finUpdate", outcome);

    let last: LightClientOptimisticUpdate = load(&s, &folder.join("optUpdate.ssz"));
    let mut update = LightClientUpdate::zero(&s);
    update.attested_header = last.attested_header;
    update.sync_aggregate = last.sync_aggregate;
    update.signature_slot = last.signature_slot;
    let outcome = light.on_update(&update, now).map_err(|e| e.0.to_string());
    let slot = light.optimistic_header.beacon.slot;
    let outcome =
        outcome.and_then(|()| same("the last slot", slot, update.attested_header.beacon.slot));
    report.note("optUpdate", outcome);
    // No test of Nimbus uses this one.
    let bytes = bytes(&folder.join("optimistic_update.ssz"));
    let other = read::<LightClientOptimisticUpdate>(&s, &bytes);
    report.note("optimistic_update", other.map(|_| ()));
    report.end(10);
}

/// What ethlambda has from EthLib, a formal model of the protocol: which of two updates is
/// better, and where in a state's tree the parts are that light clients need.
#[test]
fn rules_of_ethlib() {
    let Some(ethlambda) = client("ethlambda") else {
        return;
    };
    let source = text(&ethlambda.join("soundness/ethlib_vectors.txt"));
    let mut report = Report::new("ethlambda, light clients in EthLib");
    let value = |line: &str, name: &str| -> String {
        let parts = line.split_whitespace();
        let mut found = parts.filter_map(|part| part.strip_prefix(&format!("{name}=")));
        found
            .next()
            .unwrap_or_else(|| panic!("no {name}: {line}"))
            .to_string()
    };
    let update = |s: &Spec, facts: &str| -> LightClientUpdate {
        let facts: Vec<&str> = facts.split('/').collect();
        let number = |i: usize| facts[i].parse::<u64>().unwrap();
        let mut update = LightClientUpdate::zero(s);
        for i in 0..number(0) as usize {
            update.sync_aggregate.sync_committee_bits.set(i, true);
        }
        // Any branch that isn't empty shows that it has the part.
        if facts[1] == "true" {
            update.next_sync_committee_branch[0] = [1; 32];
        }
        if facts[2] == "true" {
            update.finality_branch[0] = [1; 32];
        }
        update.attested_header.beacon.slot = number(3);
        update.finalized_header.beacon.slot = number(4);
        update.signature_slot = number(5);
        update
    };
    for line in source.lines() {
        if line.starts_with("update_ranking ") {
            let s = match value(line, "preset").as_str() {
                "mainnet" => Spec::mainnet(Fork::Altair),
                _ => Spec::minimal(Fork::Altair),
            };
            let new = update(&s, &value(line, "new"));
            let old = update(&s, &value(line, "old"));
            let ours = is_better(&s, &new, &old);
            report.note(
                line,
                same("the first one", ours, value(line, "better") == "true"),
            );
        } else if line.starts_with("state_gindices ") {
            let fork = Fork::from_name(&value(line, "fork")).unwrap();
            let s = Spec::mainnet(fork);
            let slot = s.start_of(fork) * s.slots_per_epoch;
            let number = |name: &str| value(line, name).parse::<u128>().unwrap();
            let ours = [
                finalized_index(&s, slot),
                index_of_field(&s, slot, CURRENT_COMMITTEE),
                index_of_field(&s, slot, NEXT_COMMITTEE),
            ];
            let theirs = [
                "finalized_root",
                "current_sync_committee",
                "next_sync_committee",
            ];
            report.note(line, same("the places", ours, theirs.map(number)));
        } else if line.starts_with("gindex_constant ") {
            // Ours has no such numbers. It has branches, whose length and sides say the same.
            let index = value(line, "value").parse::<u128>().unwrap();
            let depth = 127 - index.leading_zeros() as usize;
            let (fork, is_hash) = match value(line, "name").as_str() {
                "EXECUTION_PAYLOAD_GINDEX" => (Fork::Capella, false),
                "EXECUTION_BLOCK_HASH_GINDEX" => (Fork::Capella, true),
                "EXECUTION_BLOCK_HASH_GINDEX_DENEB" => (Fork::Deneb, true),
                _ => (Fork::Gloas, true),
            };
            let s = Spec::mainnet(fork);
            let mut block = BeaconBlock::zero(&s);
            block.slot = s.start_of(fork) * s.slots_per_epoch;
            block.body.graffiti = [7; 32];
            block.body.execution_payload.block_hash = [8; 32];
            block
                .body
                .signed_execution_payload_bid
                .message
                .parent_block_hash = [8; 32];
            block.body.signed_execution_payload_bid.message.block_hash = [9; 32];
            let mut header = header_of(&s, &block);
            let mut leaf = execution_root(&s, &header);
            if is_hash {
                // From Gloas on, headers of all forks prove the hash itself.
                header = header_to(&s, &s.at(Fork::Gloas), &header);
                leaf = [8; 32];
            }
            let branch = &header.execution_branch;
            let root = root_from_branch(&leaf, &branch[branch.len() - depth..], index);
            let is_right = root == Some(header.beacon.body_root);
            report.note(
                line,
                ensure(is_right, "our branch isn't one for that place"),
            );
        }
    }
    report.end(57);
}
