// Vectors that are one file each, with an input and an output.

use crate::{files, tally::Tally};
use json::Json;

pub fn load(path: &str) -> Result<Json, String> {
    let bytes = files::read(path).ok_or("can't read it")?;
    if path.ends_with(".json") {
        return json::parse(&bytes).map_err(|_| "isn't JSON".to_string());
    }
    yaml::parse(&bytes).map_err(|error| format!("isn't YAML at {}", error.0))
}

/// Runs every file below a folder. The folder that a file is in names the
/// function that it tests.
pub fn each(
    folder: &str,
    group: &str,
    tally: &mut Tally,
    mut run: impl FnMut(&str, &Json, &Json) -> Option<Result<(), String>>,
) {
    let mut paths = Vec::new();
    files::all(folder, ".yaml", &mut paths);
    for path in &paths {
        let name = &path[folder.len()..];
        let parts: Vec<&str> = name.split('/').collect();
        if name.ends_with("/manifest.yaml") {
            continue;
        }
        // HANDLER/CASE.yaml or HANDLER/CASE/data.yaml, after a slash.
        if parts.len() < 3 {
            continue;
        }
        let handler = parts[1];
        let outcome = match load(path) {
            Ok(test) => match (test.get("input"), test.get("output")) {
                (Some(input), Some(output)) => run(handler, input, output),
                _ => Some(Err("has no input or output".to_string())),
            },
            Err(reason) => Some(Err(reason)),
        };
        match outcome {
            Some(outcome) => tally.count(&format!("{group} {handler}"), name, outcome),
            None => tally.skip(&format!("{group} {handler}")),
        }
    }
}

/// Bytes of a fixed number, or nothing if there are more or fewer.
pub fn array<const N: usize>(value: &Json) -> Option<[u8; N]> {
    let bytes = bytes(value)?;
    <[u8; N]>::try_from(bytes.as_slice()).ok()
}

pub fn arrays<const N: usize>(value: &Json) -> Option<Vec<[u8; N]>> {
    let mut list = Vec::new();
    for item in value.items() {
        list.push(array(item)?);
    }
    Some(list)
}

/// Hexadecimal digits, with or without `0x`.
pub fn bytes(value: &Json) -> Option<Vec<u8>> {
    let digits = match value {
        Json::Text(digits) | Json::Number(digits) => digits,
        _ => return None,
    };
    if digits.starts_with("0x") {
        json::hex(digits)
    } else {
        json::hex(&format!("0x{digits}"))
    }
}

pub fn all_bytes(value: &Json) -> Option<Vec<Vec<u8>>> {
    let mut list = Vec::new();
    for item in value.items() {
        list.push(bytes(item)?);
    }
    Some(list)
}

pub fn slices(list: &[Vec<u8>]) -> Vec<&[u8]> {
    let mut slices = Vec::new();
    for item in list {
        slices.push(item.as_slice());
    }
    slices
}

/// Whether the result is the expected one. No output means that the input has
/// to be refused.
pub fn same(ours: Option<Vec<u8>>, output: &Json) -> Result<(), String> {
    let theirs = match output {
        Json::Null => None,
        _ => Some(bytes(output).ok_or("the output isn't bytes")?),
    };
    expect(ours == theirs, "another result")
}

pub fn answer(ours: Option<bool>, output: &Json) -> Result<(), String> {
    let theirs = match output {
        Json::Bool(answer) => Some(*answer),
        _ => None,
    };
    expect(ours == theirs, "another answer")
}

pub fn expect(holds: bool, reason: &str) -> Result<(), String> {
    if holds {
        Ok(())
    } else {
        Err(reason.to_string())
    }
}
