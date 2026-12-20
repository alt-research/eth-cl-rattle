// What some JSON says.

use crate::hex::hex;

pub enum Json {
    Null,
    Bool(bool),
    /// A number, as it was written.
    Number(String),
    Text(String),
    List(Vec<Json>),
    /// The members in their order.
    Object(Vec<(String, Json)>),
}

impl Json {
    /// The member with this name.
    pub fn get(&self, name: &str) -> Option<&Json> {
        for (key, value) in self.members() {
            if key.as_str() == name {
                return Some(value);
            }
        }
        None
    }

    /// The members of an object, or none.
    pub fn members(&self) -> &[(String, Json)] {
        match self {
            Json::Object(members) => members,
            _ => &[],
        }
    }

    /// The items of a list, or none.
    pub fn items(&self) -> &[Json] {
        match self {
            Json::List(items) => items,
            _ => &[],
        }
    }

    pub fn text(&self) -> Option<&str> {
        match self {
            Json::Text(text) => Some(text),
            _ => None,
        }
    }

    pub fn is_null(&self) -> bool {
        matches!(self, Json::Null)
    }

    pub fn is_true(&self) -> bool {
        matches!(self, Json::Bool(true))
    }

    /// The bytes that some hexadecimal text stands for, with or without `0x`.
    /// An odd number of digits counts as if a zero came first.
    pub fn bytes(&self) -> Option<Vec<u8>> {
        hex(self.text()?)
    }
}
