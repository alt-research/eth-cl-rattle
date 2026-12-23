// Reading the consensus types from JSON, the opposite of `ToJson`.

use json::Json;
use types::{Bits, Capacity, Memo, Seq, Shape, Spec, Ssz, Tracked};

/// The place that isn't as it should be, such as `.message.slot` or `[3]`. It is empty for
/// the value itself.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Misread(pub String);

impl Misread {
    fn here() -> Misread {
        Misread(String::new())
    }
}

/// A value that can be read from JSON as `ToJson` writes it. As in SSZ, no list is longer
/// than it may be. Members that nobody knows are skipped.
pub trait FromJson: Sized {
    /// Whether these are bytes, a list of which is one hexadecimal text.
    const IS_BYTE: bool = false;

    fn from_json(s: &Spec, value: &Json) -> Result<Self, Misread>;

    /// The value of a byte, if it is one.
    fn of_byte(_byte: u8) -> Option<Self> {
        None
    }
}

/// A number in quotation marks.
pub(crate) fn number(value: &Json) -> Option<u64> {
    crate::ids::number(value.text()?)
}

/// `0x` and two hexadecimal digits for each byte.
pub(crate) fn bytes(value: &Json) -> Option<Vec<u8>> {
    let text = value.text()?;
    if !text.starts_with("0x") || text.len() % 2 != 0 {
        return None;
    }
    json::hex(text)
}

/// The same for a certain number of bytes.
pub(crate) fn fixed<const N: usize>(value: &Json) -> Option<[u8; N]> {
    <[u8; N]>::try_from(bytes(value)?.as_slice()).ok()
}

/// Reads a member into its place.
pub(crate) fn member<T: FromJson>(
    s: &Spec,
    object: &Json,
    name: &str,
    place: &mut T,
) -> Result<(), Misread> {
    let Some(value) = object.get(name) else {
        return Err(Misread(format!(".{name}")));
    };
    match T::from_json(s, value) {
        Ok(value) => {
            *place = value;
            Ok(())
        }
        Err(Misread(inner)) => Err(Misread(format!(".{name}{inner}"))),
    }
}

/// A member with a number of 256 bits, which is stored little-endian.
pub(crate) fn wide_member(object: &Json, name: &str, place: &mut [u8; 32]) -> Result<(), Misread> {
    let found = object.get(name).and_then(|value| value.text());
    match found.and_then(wide_number) {
        Some(value) => {
            *place = value;
            Ok(())
        }
        None => Err(Misread(format!(".{name}"))),
    }
}

/// A member that is text, and bytes in SSZ, no longer than its list may be.
pub(crate) fn text_member<C: Capacity>(
    s: &Spec,
    object: &Json,
    name: &str,
    place: &mut Seq<u8, C>,
) -> Result<(), Misread> {
    let found = object.get(name).and_then(|value| value.text());
    match found {
        Some(text) if fits(C::shape(s), text.len()) => {
            *place = Seq::new(text.as_bytes().to_vec());
            Ok(())
        }
        _ => Err(Misread(format!(".{name}"))),
    }
}

fn wide_number(text: &str) -> Option<[u8; 32]> {
    // More digits can only be zeros in front, or too much.
    if text.is_empty() || text.len() > 78 {
        return None;
    }
    let mut value = [0u8; 32];
    for digit in text.bytes() {
        if !digit.is_ascii_digit() {
            return None;
        }
        // Ten times what there is, and the digit.
        let mut carry = (digit & 15) as u32;
        for byte in &mut value {
            let part = *byte as u32 * 10 + (carry & 255);
            *byte = part as u8;
            carry = part >> 8;
        }
        if carry != 0 {
            return None;
        }
    }
    Some(value)
}

/// Whether a list or a vector may have so many elements.
fn fits(shape: Shape, length: usize) -> bool {
    let length = length as u64;
    match shape {
        Shape::Vector(wanted) => length == wanted,
        _ => shape.limit().is_none_or(|limit| length <= limit),
    }
}

fn items<T: FromJson>(s: &Spec, value: &Json, shape: Shape) -> Result<Vec<T>, Misread> {
    let Json::List(list) = value else {
        return Err(Misread::here());
    };
    if !fits(shape, list.len()) {
        return Err(Misread::here());
    }
    let mut items = Vec::with_capacity(list.len());
    for item in list {
        match T::from_json(s, item) {
            Ok(item) => items.push(item),
            Err(Misread(inner)) => return Err(Misread(format!("[{}]{inner}", items.len()))),
        }
    }
    Ok(items)
}

impl FromJson for u8 {
    const IS_BYTE: bool = true;

    fn from_json(_s: &Spec, value: &Json) -> Result<u8, Misread> {
        let small = number(value).and_then(|number| u8::try_from(number).ok());
        small.ok_or(Misread::here())
    }

    fn of_byte(byte: u8) -> Option<u8> {
        Some(byte)
    }
}

impl FromJson for u16 {
    fn from_json(_s: &Spec, value: &Json) -> Result<u16, Misread> {
        let small = number(value).and_then(|number| u16::try_from(number).ok());
        small.ok_or(Misread::here())
    }
}

impl FromJson for u64 {
    fn from_json(_s: &Spec, value: &Json) -> Result<u64, Misread> {
        number(value).ok_or(Misread::here())
    }
}

impl FromJson for bool {
    fn from_json(_s: &Spec, value: &Json) -> Result<bool, Misread> {
        match value {
            Json::Bool(value) => Ok(*value),
            _ => Err(Misread::here()),
        }
    }
}

impl<const N: usize> FromJson for [u8; N] {
    fn from_json(_s: &Spec, value: &Json) -> Result<[u8; N], Misread> {
        fixed(value).ok_or(Misread::here())
    }
}

impl<T: FromJson, C: Capacity> FromJson for Seq<T, C> {
    fn from_json(s: &Spec, value: &Json) -> Result<Seq<T, C>, Misread> {
        let shape = C::shape(s);
        if !T::IS_BYTE {
            return Ok(Seq::new(items(s, value, shape)?));
        }
        let Some(bytes) = bytes(value) else {
            return Err(Misread::here());
        };
        if !fits(shape, bytes.len()) {
            return Err(Misread::here());
        }
        let mut items = Vec::with_capacity(bytes.len());
        for byte in bytes {
            match T::of_byte(byte) {
                Some(item) => items.push(item),
                None => return Err(Misread::here()),
            }
        }
        Ok(Seq::new(items))
    }
}

impl<T: FromJson + Ssz + Clone + PartialEq, C: Capacity> FromJson for Tracked<T, C> {
    fn from_json(s: &Spec, value: &Json) -> Result<Tracked<T, C>, Misread> {
        Ok(Tracked::new(items(s, value, C::shape(s))?))
    }
}

impl<T: FromJson> FromJson for Memo<T> {
    fn from_json(s: &Spec, value: &Json) -> Result<Memo<T>, Misread> {
        Ok(Memo::new(T::from_json(s, value)?))
    }
}

/// Bits look like their SSZ.
impl<C: Capacity> FromJson for Bits<C> {
    fn from_json(s: &Spec, value: &Json) -> Result<Bits<C>, Misread> {
        let bits = bytes(value).and_then(|bytes| Bits::read(s, &bytes).ok());
        bits.ok_or(Misread::here())
    }
}
