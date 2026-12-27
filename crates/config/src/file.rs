// What a configuration file says.

use json::Json;
use types::{Fork, Spec};

/// Reads a whole file. It names the preset that it builds on.
pub fn read(text: &[u8]) -> Result<Spec, String> {
    let file = yaml::parse(text).map_err(|error| format!("isn't YAML at {}", error.0))?;
    let preset = member(&file, "PRESET_BASE")?;
    let mut spec = match preset.text() {
        Some("mainnet") => Spec::mainnet(Fork::Phase0),
        Some("minimal") => Spec::minimal(Fork::Phase0),
        _ => return Err("there is no such preset".to_string()),
    };
    configure(&mut spec, &file)?;
    // A setting that this client has, and that is no number, would keep the preset's value.
    for (name, value) in file.members() {
        let lower = name.to_lowercase();
        if let Err(error) = number(value)
            && spec.clone().set(&lower, 0)
        {
            return Err(format!("{name}: {error}"));
        }
    }
    let mut i = 1;
    while i < spec.epochs.len() {
        if spec.epochs[i] < spec.epochs[i - 1] {
            return Err("a fork starts before the one before it".to_string());
        }
        i += 1;
    }
    if spec.slot_duration_ms == 0 {
        return Err("slots have to last longer".to_string());
    }
    if spec.slots_per_epoch == 0 {
        return Err("epochs have to be longer".to_string());
    }
    Ok(spec)
}

pub fn number(value: &Json) -> Result<u64, String> {
    match value {
        Json::Number(digits) | Json::Text(digits) => digits
            .parse()
            .map_err(|_| format!("{digits} is no 64-bit number")),
        _ => Err("expected a number".to_string()),
    }
}

/// A member of a map.
pub fn member<'a>(value: &'a Json, name: &str) -> Result<&'a Json, String> {
    value.get(name).ok_or_else(|| format!("no member {name}"))
}

pub fn fixed<const N: usize>(value: &Json) -> Result<[u8; N], String> {
    let bytes = value.bytes().ok_or("expected hexadecimal digits")?;
    <[u8; N]>::try_from(bytes.as_slice()).map_err(|_| "wrong number of digits".to_string())
}

/// Applies a configuration file.
pub fn configure(spec: &mut Spec, config: &Json) -> Result<(), String> {
    // Files from before SLOT_DURATION_MS give the length of a slot in seconds.
    if config.get("SLOT_DURATION_MS").is_none()
        && let Some(seconds) = config.get("SECONDS_PER_SLOT")
    {
        let seconds = number(seconds)?;
        spec.slot_duration_ms = seconds.checked_mul(1000).ok_or("slots are too long")?;
    }
    for (name, value) in config.members() {
        let lower = name.to_lowercase();
        if let Some(fork) = lower.strip_suffix("_fork_epoch")
            && let Some(fork) = Fork::from_name(fork)
        {
            let epoch = number(value)?;
            if let Some(planned) = spec.epochs.get_mut(fork.index()) {
                *planned = epoch;
            }
            continue;
        }
        if let Some(fork) = lower.strip_suffix("_fork_version") {
            let fork = if fork == "genesis" {
                Some(Fork::Phase0)
            } else {
                Fork::from_name(fork)
            };
            if let Some(fork) = fork {
                let version = fixed(value)?;
                if let Some(known) = spec.versions.get_mut(fork.index()) {
                    *known = version;
                }
            }
            continue;
        }
        match lower.as_str() {
            "blob_schedule" => {
                spec.blob_schedule = schedule(value, "MAX_BLOBS_PER_BLOCK")?;
            }
            "gas_limit_schedule" => {
                spec.gas_limit_schedule = schedule(value, "GAS_LIMIT")?;
            }
            "terminal_block_hash" => spec.terminal_block_hash = fixed(value)?,
            "deposit_contract_address" => spec.deposit_contract_address = fixed(value)?,
            "terminal_total_difficulty" => {
                if let Json::Number(digits) | Json::Text(digits) = value {
                    spec.terminal_total_difficulty = wide_number(digits)?;
                }
            }
            _ => {
                if let Ok(number) = number(value) {
                    spec.set(&lower, number);
                }
            }
        }
    }
    Ok(())
}

/// What changes at some epochs without a fork.
fn schedule(value: &Json, name: &str) -> Result<Vec<(u64, u64)>, String> {
    let mut entries = Vec::new();
    for entry in value.items() {
        entries.push((
            number(member(entry, "EPOCH")?)?,
            number(member(entry, name)?)?,
        ));
    }
    Ok(entries)
}

/// Reads decimal digits into 256 bits, little-endian.
pub fn wide_number(digits: &str) -> Result<[u8; 32], String> {
    let mut number = [0u8; 32];
    for digit in digits.bytes() {
        if !digit.is_ascii_digit() {
            return Err(format!("{digits} is no number"));
        }
        let mut carry = (digit - b'0') as u32;
        for byte in &mut number {
            carry = carry.saturating_add(*byte as u32 * 10);
            *byte = carry as u8;
            carry >>= 8;
        }
        if carry != 0 {
            return Err(format!("{digits} has more than 256 bits"));
        }
    }
    Ok(number)
}
