// What the key manager has chosen for single keys: who gets the fees of their blocks, the gas
// limit that they want, and their graffiti. A key without a choice of its own has the
// program's.

use crate::read;
use json::{Json, to_hex};
use slashing_protection::Pubkey;
use table::Table;
use types::{Address, Root};

/// The choices of one key. `None` is the program's.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Choices {
    pub fee_recipient: Option<Address>,
    pub gas_limit: Option<u64>,
    pub graffiti: Option<Root>,
}

impl Choices {
    pub fn is_empty(&self) -> bool {
        *self == Choices::default()
    }
}

/// The program's own choices.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Defaults {
    pub fee_recipient: Address,
    pub gas_limit: u64,
    pub graffiti: Root,
}

pub struct PerKey {
    pub defaults: Defaults,
    chosen: Table<Pubkey, Choices>,
}

/// Reads bytes in hexadecimal, with 0x before them.
pub fn fixed<const N: usize>(text: &str) -> Option<[u8; N]> {
    read::fixed(Some(&Json::Text(text.to_string())))
}

/// A number in decimal, which JSON may have in quotes.
pub fn number(value: &Json) -> Option<u64> {
    read::count(value)
}

/// Graffiti as text, up to 32 bytes, with zeros after it.
pub fn graffiti_of(text: &str) -> Option<Root> {
    let mut graffiti = [0; 32];
    graffiti
        .get_mut(..text.len())?
        .copy_from_slice(text.as_bytes());
    Some(graffiti)
}

/// The text of graffiti, without the zeros after it. Bytes that aren't text are given in
/// hexadecimal.
pub fn graffiti_text(graffiti: &Root) -> String {
    let mut end = 0;
    let mut place: usize = 0;
    for byte in graffiti.iter() {
        place = place.saturating_add(1);
        if *byte != 0 {
            end = place;
        }
    }
    let used = graffiti.get(..end).unwrap_or(&[]);
    match String::from_utf8(used.to_vec()) {
        Ok(text) => text,
        Err(_) => to_hex(graffiti),
    }
}

impl PerKey {
    pub fn new(defaults: Defaults) -> PerKey {
        PerKey {
            defaults,
            chosen: Table::new(),
        }
    }

    pub fn get(&self, pubkey: &Pubkey) -> Choices {
        match self.chosen.get(pubkey) {
            Some(choices) => *choices,
            None => Choices::default(),
        }
    }

    pub fn set(&mut self, pubkey: &Pubkey, choices: Choices) {
        if choices.is_empty() {
            self.chosen.retain(|key, _| key != pubkey);
        } else {
            self.chosen.insert(*pubkey, choices);
        }
    }

    pub fn fee_recipient(&self, pubkey: &Pubkey) -> Address {
        self.get(pubkey)
            .fee_recipient
            .unwrap_or(self.defaults.fee_recipient)
    }

    pub fn gas_limit(&self, pubkey: &Pubkey) -> u64 {
        self.get(pubkey)
            .gas_limit
            .unwrap_or(self.defaults.gas_limit)
    }

    pub fn graffiti(&self, pubkey: &Pubkey) -> Root {
        self.get(pubkey).graffiti.unwrap_or(self.defaults.graffiti)
    }

    /// All choices, as the file has them.
    pub fn to_json(&self) -> String {
        let mut items = Vec::with_capacity(self.chosen.len());
        for (pubkey, choices) in self.chosen.entries() {
            let mut members = vec![(String::from("pubkey"), Json::Text(to_hex(pubkey)))];
            if let Some(address) = &choices.fee_recipient {
                members.push((String::from("fee_recipient"), Json::Text(to_hex(address))));
            }
            if let Some(gas_limit) = choices.gas_limit {
                members.push((String::from("gas_limit"), Json::Text(gas_limit.to_string())));
            }
            if let Some(graffiti) = &choices.graffiti {
                members.push((String::from("graffiti"), Json::Text(to_hex(graffiti))));
            }
            items.push(Json::Object(members));
        }
        json::write(&Json::List(items))
    }

    /// Takes the choices of a file. Nothing changes if it can't be read.
    pub fn read(&mut self, text: &[u8]) -> Option<()> {
        let Json::List(items) = json::parse(text).ok()? else {
            return None;
        };
        let mut read = Vec::with_capacity(items.len());
        for item in &items {
            let pubkey: Pubkey = fixed(item.get("pubkey")?.text()?)?;
            let mut choices = Choices::default();
            if let Some(address) = item.get("fee_recipient") {
                choices.fee_recipient = Some(fixed(address.text()?)?);
            }
            if let Some(gas_limit) = item.get("gas_limit") {
                choices.gas_limit = Some(number(gas_limit)?);
            }
            if let Some(graffiti) = item.get("graffiti") {
                choices.graffiti = Some(fixed(graffiti.text()?)?);
            }
            read.push((pubkey, choices));
        }
        for (pubkey, choices) in read {
            self.set(&pubkey, choices);
        }
        Some(())
    }
}
