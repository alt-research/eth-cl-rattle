// Runs the light client of `crates/light` on what a node said, with all signatures
// checked: a starting point, the best updates of some periods, and the latest finality
// update. `tools/check_light.py fetch` saves them in a folder:
//
//     network.txt             the root of the genesis' validators and the trusted block
//     bootstrap-FORK.ssz
//     update-PERIOD-FORK.ssz  for each period, with the period in 20 digits
//     finality-FORK.ssz
//
// Prints what the client knows after each, and fails at the first that it refuses.

use light::Client;
use std::fs;
use types::light::{LightClientBootstrap, LightClientFinalityUpdate, LightClientUpdate};
use types::{Fork, Root, Spec, Ssz};

fn root(text: &str) -> Result<Root, String> {
    let digits = text.trim().strip_prefix("0x").unwrap_or(text.trim());
    let mut root = [0; 32];
    if digits.len() != 64 {
        return Err(format!("{text} isn't a root"));
    }
    for (i, byte) in root.iter_mut().enumerate() {
        let pair = digits.get(2 * i..2 * i + 2).unwrap_or("");
        *byte = u8::from_str_radix(pair, 16).map_err(|_| format!("{text} isn't a root"))?;
    }
    Ok(root)
}

/// The files of a folder whose names start with something, in order, with the fork
/// that ends their names.
fn files(folder: &str, start: &str) -> Result<Vec<(String, Fork)>, String> {
    let mut found = Vec::new();
    let entries = fs::read_dir(folder).map_err(|error| format!("{folder}: {error}"))?;
    for entry in entries {
        let entry = entry.map_err(|error| format!("{folder}: {error}"))?;
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        let Some(rest) = name
            .strip_prefix(start)
            .and_then(|r| r.strip_suffix(".ssz"))
        else {
            continue;
        };
        let fork_name = rest.rsplit('-').next().unwrap_or(rest);
        let Some(fork) = Fork::from_name(fork_name) else {
            return Err(format!("{name} names no fork"));
        };
        found.push((format!("{folder}/{name}"), fork));
    }
    found.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(found)
}

fn read<T: Ssz>(s: &Spec, path: &str) -> Result<T, String> {
    let bytes = fs::read(path).map_err(|error| format!("{path}: {error}"))?;
    T::read(s, &bytes).map_err(|fault| format!("{path}: {}", fault.name()))
}

fn signers(update: &LightClientUpdate) -> usize {
    update.sync_aggregate.sync_committee_bits.count()
}

/// Takes an update under the rules of its fork.
fn take(client: &mut Client, fork: Fork, update: &LightClientUpdate) -> Result<(), String> {
    if fork > client.spec().fork {
        client.upgrade(fork);
    }
    let s = client.spec().clone();
    let update = light::update_to(&s.at(fork), &s, update);
    client
        .on_update(&update, update.signature_slot)
        .map_err(|invalid| invalid.0.to_string())
}

fn show(client: &Client, what: &str) {
    println!(
        "{what}: final slot {}, newest signed slot {}",
        client.finalized_header.beacon.slot, client.optimistic_header.beacon.slot
    );
}

pub fn run(arguments: &[String]) -> Result<(), String> {
    let [config, folder] = arguments else {
        return Err("client needs a config.yaml and a folder".to_string());
    };
    let text = fs::read(config).map_err(|error| format!("{config}: {error}"))?;
    let spec = config::read(&text).map_err(|error| format!("{config}: {error}"))?;
    let path = format!("{folder}/network.txt");
    let network = fs::read_to_string(&path).map_err(|error| format!("{path}: {error}"))?;
    let mut lines = network.lines();
    let validators_root = root(lines.next().unwrap_or(""))?;
    let trusted = root(lines.next().unwrap_or(""))?;

    let Some((path, fork)) = files(folder, "bootstrap-")?.into_iter().next() else {
        return Err(format!("{folder} has no bootstrap"));
    };
    let s = spec.at(fork);
    let bootstrap: LightClientBootstrap = read(&s, &path)?;
    let mut client = Client::new(&s, validators_root, &trusted, bootstrap)
        .map_err(|invalid| format!("{path}: {}", invalid.0))?;
    show(&client, &format!("started in {}", fork.name()));
    for (path, fork) in files(folder, "update-")? {
        let update: LightClientUpdate = read(&spec.at(fork), &path)?;
        take(&mut client, fork, &update).map_err(|reason| format!("{path}: {reason}"))?;
        let slot = update.attested_header.beacon.slot;
        let count = signers(&update);
        show(&client, &format!("{path}, signed for {slot} by {count}"));
    }
    for (path, fork) in files(folder, "finality-")? {
        let s = spec.at(fork);
        let finality: LightClientFinalityUpdate = read(&s, &path)?;
        let mut update = LightClientUpdate::zero(&s);
        update.attested_header = finality.attested_header;
        update.finalized_header = finality.finalized_header;
        update.finality_branch = finality.finality_branch;
        update.sync_aggregate = finality.sync_aggregate;
        update.signature_slot = finality.signature_slot;
        take(&mut client, fork, &update).map_err(|reason| format!("{path}: {reason}"))?;
        show(&client, &format!("{path}, signed by {}", signers(&update)));
    }
    Ok(())
}
