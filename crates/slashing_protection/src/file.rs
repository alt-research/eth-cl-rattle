// The file in which clients hand over what has been signed (EIP-3076).

use crate::record::{Newest, Protection, Pubkey, Record, Root};
use json::Json;

const VERSION: &str = "5";

/// Why a file can't be read.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum BadFile {
    Json,
    Format,
    Version,
    /// It's about another network.
    Network,
}

impl Protection {
    /// Adds what a file says has been signed, or nothing if it can't be read.
    pub fn import(&mut self, text: &[u8]) -> Result<(), BadFile> {
        let file = json::parse(text).map_err(|_| BadFile::Json)?;
        self.import_json(&file)
    }

    pub fn import_json(&mut self, file: &Json) -> Result<(), BadFile> {
        let about = member(file, "metadata")?;
        if member(about, "interchange_format_version")?.text() != Some(VERSION) {
            return Err(BadFile::Version);
        }
        if fixed(member(about, "genesis_validators_root")?)? != self.genesis_validators_root {
            return Err(BadFile::Network);
        }
        // Nothing counts before all of it could be read.
        let mut records = Vec::new();
        for validator in list(member(file, "data")?)? {
            let pubkey: Pubkey = fixed(member(validator, "pubkey")?)?;
            let mut record = Record::default();
            for block in list(member(validator, "signed_blocks")?)? {
                let slot = number(member(block, "slot")?)?;
                Newest::add(&mut record.block, slot, signing_root(block)?);
            }
            for vote in list(member(validator, "signed_attestations")?)? {
                record.add_source(number(member(vote, "source_epoch")?)?);
                let target = number(member(vote, "target_epoch")?)?;
                Newest::add(&mut record.target, target, signing_root(vote)?);
            }
            records.push((pubkey, record));
        }
        for (pubkey, new) in records {
            let mut record = self.record(&pubkey);
            record.add_all(&new);
            self.records.insert(pubkey, record);
        }
        Ok(())
    }

    /// Writes a file that any client can read.
    pub fn export(&self) -> String {
        let mut data = Vec::new();
        for (pubkey, record) in self.records.entries() {
            let mut blocks = Vec::new();
            if let Some(block) = &record.block {
                blocks.push(message(vec![("slot", block.number)], &block.root));
            }
            let mut votes = Vec::new();
            if let (Some(source), Some(target)) = (record.source, &record.target) {
                let numbers = vec![("source_epoch", source), ("target_epoch", target.number)];
                votes.push(message(numbers, &target.root));
            }
            data.push(Json::Object(vec![
                (String::from("pubkey"), hex(pubkey)),
                (String::from("signed_blocks"), Json::List(blocks)),
                (String::from("signed_attestations"), Json::List(votes)),
            ]));
        }
        let about = Json::Object(vec![
            (
                String::from("interchange_format_version"),
                Json::Text(String::from(VERSION)),
            ),
            (
                String::from("genesis_validators_root"),
                hex(&self.genesis_validators_root),
            ),
        ]);
        json::write(&Json::Object(vec![
            (String::from("metadata"), about),
            (String::from("data"), Json::List(data)),
        ]))
    }
}

fn hex(bytes: &[u8]) -> Json {
    Json::Text(json::to_hex(bytes))
}

fn message(numbers: Vec<(&str, u64)>, root: &Option<Root>) -> Json {
    let mut members = Vec::new();
    for (name, number) in numbers {
        members.push((String::from(name), Json::Text(number.to_string())));
    }
    if let Some(root) = root {
        members.push((String::from("signing_root"), hex(root)));
    }
    Json::Object(members)
}

fn member<'a>(value: &'a Json, name: &str) -> Result<&'a Json, BadFile> {
    value.get(name).ok_or(BadFile::Format)
}

fn list(value: &Json) -> Result<&[Json], BadFile> {
    match value {
        Json::List(items) => Ok(items),
        _ => Err(BadFile::Format),
    }
}

/// A key or a root. The file's format has `0x` before all of them, and no digit may be missing:
/// what a key has signed would count for another key.
fn fixed<const N: usize>(value: &Json) -> Result<[u8; N], BadFile> {
    let text = value.text().ok_or(BadFile::Format)?;
    if !text.starts_with("0x") {
        return Err(BadFile::Format);
    }
    let bytes = json::hex(text).ok_or(BadFile::Format)?;
    <[u8; N]>::try_from(bytes.as_slice()).map_err(|_| BadFile::Format)
}

fn signing_root(message: &Json) -> Result<Option<Root>, BadFile> {
    match message.get("signing_root") {
        Some(root) => Ok(Some(fixed(root)?)),
        None => Ok(None),
    }
}

/// Numbers are in quotes, since not all JSON readers know large ones.
fn number(value: &Json) -> Result<u64, BadFile> {
    let digits = match value {
        Json::Text(digits) | Json::Number(digits) => digits.as_bytes(),
        _ => return Err(BadFile::Format),
    };
    if digits.is_empty() {
        return Err(BadFile::Format);
    }
    let mut number: u64 = 0;
    for &digit in digits {
        if !digit.is_ascii_digit() {
            return Err(BadFile::Format);
        }
        number = match number.checked_mul(10) {
            Some(tens) => tens,
            None => return Err(BadFile::Format),
        };
        number = match number.checked_add((digit - b'0') as u64) {
            Some(sum) => sum,
            None => return Err(BadFile::Format),
        };
    }
    Ok(number)
}
