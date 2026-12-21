// How a request names a block or a state.

use types::Root;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Id {
    Head,
    Genesis,
    Finalized,
    /// Only for states.
    Justified,
    Slot(u64),
    Root(Root),
}

/// A number in decimal digits, and nothing else.
pub(crate) fn number(text: &str) -> Option<u64> {
    // `parse` would take a sign, too.
    for byte in text.bytes() {
        if !byte.is_ascii_digit() {
            return None;
        }
    }
    text.parse().ok()
}

/// `0x` and 64 hexadecimal digits.
pub(crate) fn root(text: &str) -> Option<Root> {
    if text.len() != 66 || !text.starts_with("0x") {
        return None;
    }
    <Root>::try_from(json::hex(text)?.as_slice()).ok()
}

impl Id {
    pub fn of_state(text: &str) -> Option<Id> {
        match text {
            "head" => Some(Id::Head),
            "genesis" => Some(Id::Genesis),
            "finalized" => Some(Id::Finalized),
            "justified" => Some(Id::Justified),
            _ => match number(text) {
                Some(slot) => Some(Id::Slot(slot)),
                None => root(text).map(Id::Root),
            },
        }
    }

    pub fn of_block(text: &str) -> Option<Id> {
        match Id::of_state(text) {
            Some(Id::Justified) => None,
            id => id,
        }
    }
}
