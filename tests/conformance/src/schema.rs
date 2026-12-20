// SSZ types that are known only at run time: what a value of them looks like,
// how it is encoded and hashed, and where its parts sit in the hash tree.
//
// The client's own types live in the `types` crate. The official vectors of SSZ
// give a type as data, so they need this.

use hashes::sha256_pair;
use ssz::merkle::{
    Root, ZERO_ROOT, chunks_of, depth_for, merkleize, merkleize_progressive, number_chunk,
    root_at_depth,
};
use ssz::parts::{patch_offset, reserve_offset, write_bit_list};
use ssz::proof::{depth_of, join, progressive_index};
use ssz_read::{
    Fault, OFFSET, Offsets, check_bit_vector, list_count, list_offsets, read_bit_list,
    split_offset, vector_offsets,
};

#[derive(Clone, PartialEq, Debug)]
pub struct Field {
    pub name: String,
    pub kind: Type,
}

#[derive(Clone, PartialEq, Debug)]
pub struct Choice {
    pub selector: u8,
    pub kind: Type,
}

#[derive(Clone, PartialEq, Debug)]
pub enum Type {
    Boolean,
    /// The same as an integer of one byte, but for its form in JSON.
    Byte,
    /// An unsigned integer of this many bytes.
    Uint(usize),
    BitVector(u64),
    BitList(u64),
    ProgressiveBitList(Option<u64>),
    ByteVector(u64),
    ByteList(u64),
    Vector(Box<Type>, u64),
    List(Box<Type>, u64),
    ProgressiveList(Box<Type>, Option<u64>),
    Container(Vec<Field>),
    /// The places of the layout, and a field for each place that is in use.
    ProgressiveContainer(Vec<bool>, Vec<Field>),
    Union(Vec<Choice>),
}

#[derive(Clone, PartialEq, Debug)]
pub enum Value {
    Boolean(bool),
    /// Little-endian, filled up with zeros.
    Uint(Root),
    /// The bits, eight to a byte, and how many there are.
    Bits(Vec<u8>, usize),
    Bytes(Vec<u8>),
    /// The elements of a list or a vector, or the fields of a container.
    Items(Vec<Value>),
    Choice(u8, Box<Value>),
}

/// Why a type can't exist.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum BadType {
    ContainerEmpty,
    LayoutFieldCount,
    LayoutTooWide,
    LayoutTrailingGap,
    LayoutWidth,
    UintWidth,
    UnionEmpty,
    UnionIncompatible,
    UnionSelectorRange,
    VectorEmpty,
}

impl BadType {
    pub fn name(&self) -> &'static str {
        match self {
            BadType::ContainerEmpty => "CONTAINER_EMPTY",
            BadType::LayoutFieldCount => "LAYOUT_FIELD_COUNT",
            BadType::LayoutTooWide => "LAYOUT_TOO_WIDE",
            BadType::LayoutTrailingGap => "LAYOUT_TRAILING_GAP",
            BadType::LayoutWidth => "LAYOUT_WIDTH",
            BadType::UintWidth => "UINT_WIDTH",
            BadType::UnionEmpty => "UNION_EMPTY",
            BadType::UnionIncompatible => "UNION_INCOMPATIBLE",
            BadType::UnionSelectorRange => "UNION_SELECTOR_RANGE",
            BadType::VectorEmpty => "VECTOR_EMPTY",
        }
    }
}

/// Checks a type and everything inside it. The other functions are meant for
/// types that passed.
pub fn check_type(kind: &Type) -> Result<(), BadType> {
    match kind {
        Type::Boolean
        | Type::Byte
        | Type::BitList(_)
        | Type::ProgressiveBitList(_)
        | Type::ByteList(_) => Ok(()),
        Type::Uint(width) => match width {
            1 | 2 | 4 | 8 | 16 | 32 => Ok(()),
            _ => Err(BadType::UintWidth),
        },
        Type::BitVector(length) | Type::ByteVector(length) => nonzero(*length),
        Type::Vector(element, length) => {
            nonzero(*length)?;
            check_type(element)
        }
        Type::List(element, _) | Type::ProgressiveList(element, _) => check_type(element),
        Type::Container(fields) => {
            if fields.is_empty() {
                return Err(BadType::ContainerEmpty);
            }
            check_fields(fields)
        }
        Type::ProgressiveContainer(layout, fields) => {
            check_layout(layout, fields.len())?;
            check_fields(fields)
        }
        Type::Union(choices) => check_choices(choices),
    }
}

fn nonzero(length: u64) -> Result<(), BadType> {
    if length == 0 {
        Err(BadType::VectorEmpty)
    } else {
        Ok(())
    }
}

fn check_fields(fields: &[Field]) -> Result<(), BadType> {
    let mut i = 0;
    while i < fields.len() {
        check_type(&fields[i].kind)?;
        i += 1;
    }
    Ok(())
}

fn check_layout(layout: &[bool], fields: usize) -> Result<(), BadType> {
    if layout.is_empty() {
        return Err(BadType::LayoutWidth);
    }
    if !layout[layout.len() - 1] {
        return Err(BadType::LayoutTrailingGap);
    }
    if layout.len() > 256 {
        return Err(BadType::LayoutTooWide);
    }
    let mut used = 0;
    let mut i = 0;
    while i < layout.len() {
        if layout[i] {
            used += 1;
        }
        i += 1;
    }
    if used == fields {
        Ok(())
    } else {
        Err(BadType::LayoutFieldCount)
    }
}

fn check_choices(choices: &[Choice]) -> Result<(), BadType> {
    if choices.is_empty() {
        return Err(BadType::UnionEmpty);
    }
    let mut i = 0;
    while i < choices.len() {
        if choices[i].selector < 1 || choices[i].selector > 127 {
            return Err(BadType::UnionSelectorRange);
        }
        check_type(&choices[i].kind)?;
        i += 1;
    }
    i = 0;
    while i < choices.len() {
        let mut j = i + 1;
        while j < choices.len() {
            if !is_compatible(&choices[i].kind, &choices[j].kind) {
                return Err(BadType::UnionIncompatible);
            }
            j += 1;
        }
        i += 1;
    }
    Ok(())
}

/// Whether two types put the same things at the same places of their trees, so
/// that one union can offer both.
pub fn is_compatible(a: &Type, b: &Type) -> bool {
    let bytes_a = byte_sequence(a);
    let bytes_b = byte_sequence(b);
    if bytes_a.is_some() || bytes_b.is_some() {
        return bytes_a == bytes_b;
    }
    match (a, b) {
        (Type::Boolean, Type::Boolean) => true,
        (Type::Byte | Type::Uint(_), Type::Byte | Type::Uint(_)) => fixed_size(a) == fixed_size(b),
        (Type::BitVector(m), Type::BitVector(n)) => m == n,
        (Type::BitList(m), Type::BitList(n)) => m == n,
        (Type::ProgressiveBitList(_), Type::ProgressiveBitList(_)) => true,
        (Type::Vector(x, m), Type::Vector(y, n)) => m == n && is_compatible(x, y),
        (Type::List(x, m), Type::List(y, n)) => m == n && is_compatible(x, y),
        (Type::ProgressiveList(x, _), Type::ProgressiveList(y, _)) => is_compatible(x, y),
        (Type::Container(x), Type::Container(y)) => fields_agree(x, y),
        (Type::ProgressiveContainer(p, x), Type::ProgressiveContainer(q, y)) => {
            layouts_agree(p, x, q, y)
        }
        (Type::Union(x), Type::Union(y)) => choices_agree(x, y),
        _ => false,
    }
}

/// Whether a type is a byte vector or a byte list under any name, and how
/// long.
fn byte_sequence(kind: &Type) -> Option<(bool, u64)> {
    match kind {
        Type::ByteVector(length) => Some((true, *length)),
        Type::ByteList(limit) => Some((false, *limit)),
        Type::Vector(element, length) if is_byte(element) => Some((true, *length)),
        Type::List(element, limit) if is_byte(element) => Some((false, *limit)),
        _ => None,
    }
}

fn is_byte(kind: &Type) -> bool {
    matches!(kind, Type::Byte | Type::Uint(1))
}

fn fields_agree(a: &[Field], b: &[Field]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0;
    while i < a.len() {
        if a[i].name != b[i].name || !is_compatible(&a[i].kind, &b[i].kind) {
            return false;
        }
        i += 1;
    }
    true
}

/// Fields at the same place have to agree, and fields of the same name have to
/// be at the same place.
fn layouts_agree(p: &[bool], a: &[Field], q: &[bool], b: &[Field]) -> bool {
    let mut i = 0;
    while i < a.len() {
        let place = place_of(p, i);
        let mut j = 0;
        while j < b.len() {
            let same_place = place == place_of(q, j);
            if same_place != (a[i].name == b[j].name) {
                return false;
            }
            if same_place && !is_compatible(&a[i].kind, &b[j].kind) {
                return false;
            }
            j += 1;
        }
        i += 1;
    }
    true
}

fn choices_agree(a: &[Choice], b: &[Choice]) -> bool {
    let mut i = 0;
    while i < a.len() {
        let mut j = 0;
        while j < b.len() {
            if !is_compatible(&a[i].kind, &b[j].kind) {
                return false;
            }
            j += 1;
        }
        i += 1;
    }
    true
}

/// The place that the `i`th field has in a layout.
fn place_of(layout: &[bool], i: usize) -> usize {
    let mut seen = 0;
    let mut place = 0;
    while place < layout.len() {
        if layout[place] {
            if seen == i {
                return place;
            }
            seen += 1;
        }
        place += 1;
    }
    place
}

/// The size of every value of a type, if they all have the same.
pub fn fixed_size(kind: &Type) -> Option<usize> {
    match kind {
        Type::Boolean | Type::Byte => Some(1),
        Type::Uint(width) => Some(*width),
        Type::BitVector(length) => Some(length.div_ceil(8) as usize),
        Type::ByteVector(length) => Some(*length as usize),
        Type::Vector(element, length) => fixed_size(element)?.checked_mul(*length as usize),
        Type::Container(fields) | Type::ProgressiveContainer(_, fields) => {
            let mut total = 0usize;
            let mut i = 0;
            while i < fields.len() {
                total = total.checked_add(fixed_size(&fields[i].kind)?)?;
                i += 1;
            }
            Some(total)
        }
        _ => None,
    }
}

pub fn decode(kind: &Type, bytes: &[u8]) -> Result<Value, Fault> {
    match kind {
        Type::Boolean => {
            if bytes.len() != 1 {
                return Err(Fault::Scope);
            }
            if bytes[0] > 1 {
                return Err(Fault::NotABit);
            }
            Ok(Value::Boolean(bytes[0] == 1))
        }
        Type::Byte => decode_uint(1, bytes),
        Type::Uint(width) => decode_uint(*width, bytes),
        Type::BitVector(length) => {
            check_bit_vector(bytes, *length)?;
            Ok(Value::Bits(bytes.to_vec(), *length as usize))
        }
        Type::BitList(limit) => bit_list(bytes, Some(*limit)),
        Type::ProgressiveBitList(limit) => bit_list(bytes, *limit),
        Type::ByteVector(length) => {
            if bytes.len() as u64 != *length {
                return Err(Fault::Scope);
            }
            Ok(Value::Bytes(bytes.to_vec()))
        }
        Type::ByteList(limit) => {
            if bytes.len() as u64 > *limit {
                return Err(Fault::Limit);
            }
            Ok(Value::Bytes(bytes.to_vec()))
        }
        Type::Vector(element, length) => decode_vector(element, *length as usize, bytes),
        Type::List(element, limit) => decode_list(element, Some(*limit), bytes),
        Type::ProgressiveList(element, limit) => decode_list(element, *limit, bytes),
        Type::Container(fields) | Type::ProgressiveContainer(_, fields) => {
            decode_fields(fields, bytes)
        }
        Type::Union(choices) => {
            if bytes.is_empty() {
                return Err(Fault::NoSelector);
            }
            match find_choice(choices, bytes[0]) {
                Some(choice) => {
                    let value = decode(&choice.kind, &bytes[1..])?;
                    Ok(Value::Choice(bytes[0], Box::new(value)))
                }
                None => Err(Fault::UnknownSelector),
            }
        }
    }
}

fn decode_uint(width: usize, bytes: &[u8]) -> Result<Value, Fault> {
    if bytes.len() != width || width == 0 || width > 32 {
        return Err(Fault::Scope);
    }
    Ok(Value::Uint(chunks_of(bytes)[0]))
}

fn bit_list(bytes: &[u8], limit: Option<u64>) -> Result<Value, Fault> {
    let (data, length) = read_bit_list(bytes, limit)?;
    Ok(Value::Bits(data, length))
}

pub fn find_choice(choices: &[Choice], selector: u8) -> Option<&Choice> {
    let mut i = 0;
    while i < choices.len() {
        if choices[i].selector == selector {
            return Some(&choices[i]);
        }
        i += 1;
    }
    None
}

fn decode_vector(element: &Type, length: usize, bytes: &[u8]) -> Result<Value, Fault> {
    match fixed_size(element) {
        Some(width) => {
            if width.checked_mul(length) != Some(bytes.len()) {
                return Err(Fault::Scope);
            }
            decode_items(element, width, length, bytes)
        }
        None => decode_bodies(element, &vector_offsets(bytes, length)?),
    }
}

fn decode_list(element: &Type, limit: Option<u64>, bytes: &[u8]) -> Result<Value, Fault> {
    if bytes.is_empty() {
        return Ok(Value::Items(Vec::new()));
    }
    match fixed_size(element) {
        Some(width) => {
            let count = list_count(bytes, width, limit)?;
            decode_items(element, width, count, bytes)
        }
        None => decode_bodies(element, &list_offsets(bytes, limit)?),
    }
}

fn decode_items(element: &Type, width: usize, count: usize, bytes: &[u8]) -> Result<Value, Fault> {
    let mut items = Vec::with_capacity(count);
    let mut rest = bytes;
    let mut i = 0;
    while i < count {
        let Some((item, after)) = rest.split_at_checked(width) else {
            return Err(Fault::ScopeTooSmall);
        };
        items.push(decode(element, item)?);
        rest = after;
        i += 1;
    }
    Ok(Value::Items(items))
}

fn decode_bodies(element: &Type, offsets: &Offsets) -> Result<Value, Fault> {
    let mut items = Vec::with_capacity(offsets.count());
    let mut i = 0;
    while i < offsets.count() {
        items.push(decode(element, offsets.body(i)?)?);
        i += 1;
    }
    Ok(Value::Items(items))
}

/// The size of the part of a container that comes before the bodies.
fn head_size(fields: &[Field]) -> usize {
    let mut total = 0usize;
    let mut i = 0;
    while i < fields.len() {
        let width = match fixed_size(&fields[i].kind) {
            Some(width) => width,
            None => OFFSET,
        };
        total = total.saturating_add(width);
        i += 1;
    }
    total
}

fn decode_fields(fields: &[Field], bytes: &[u8]) -> Result<Value, Fault> {
    let head = head_size(fields);
    let mut bodies = 0;
    let mut i = 0;
    while i < fields.len() {
        if fixed_size(&fields[i].kind).is_none() {
            bodies += 1;
        }
        i += 1;
    }
    if bodies == 0 && bytes.len() != head {
        return Err(Fault::Scope);
    }
    if bytes.len() < head {
        return Err(Fault::ScopeTooSmall);
    }
    let mut found: Vec<Option<Value>> = Vec::with_capacity(fields.len());
    let mut offsets = Offsets::new(bytes);
    let mut rest = bytes;
    i = 0;
    while i < fields.len() {
        match fixed_size(&fields[i].kind) {
            Some(width) => {
                let Some((field, after)) = rest.split_at_checked(width) else {
                    return Err(Fault::ScopeTooSmall);
                };
                found.push(Some(decode(&fields[i].kind, field)?));
                rest = after;
            }
            None => {
                let (start, after) = split_offset(rest)?;
                offsets.push(start);
                found.push(None);
                rest = after;
            }
        }
        i += 1;
    }
    offsets.check(head)?;
    let mut items = Vec::with_capacity(fields.len());
    let mut body = 0;
    i = 0;
    for value in found {
        match value {
            Some(value) => items.push(value),
            None => {
                items.push(decode(&fields[i].kind, offsets.body(body)?)?);
                body += 1;
            }
        }
        i += 1;
    }
    Ok(Value::Items(items))
}

/// Writes a value. Nothing is written for a value that isn't of the type.
pub fn encode(kind: &Type, value: &Value, out: &mut Vec<u8>) {
    match (kind, value) {
        (Type::Boolean, Value::Boolean(value)) => out.push(*value as u8),
        (Type::Byte, Value::Uint(number)) => out.push(number[0]),
        (Type::Uint(width), Value::Uint(number)) => append(out, &number[..*width]),
        (Type::BitVector(_), Value::Bits(data, _)) => append(out, data),
        (Type::BitList(_) | Type::ProgressiveBitList(_), Value::Bits(data, length)) => {
            write_bit_list(data, *length, out);
        }
        (Type::ByteVector(_) | Type::ByteList(_), Value::Bytes(data)) => append(out, data),
        (Type::Vector(element, _), Value::Items(items))
        | (Type::List(element, _), Value::Items(items))
        | (Type::ProgressiveList(element, _), Value::Items(items)) => {
            encode_elements(element, items, out);
        }
        (Type::Container(fields), Value::Items(items))
        | (Type::ProgressiveContainer(_, fields), Value::Items(items)) => {
            encode_fields(fields, items, out);
        }
        (Type::Union(choices), Value::Choice(selector, value)) => {
            if let Some(choice) = find_choice(choices, *selector) {
                out.push(*selector);
                encode(&choice.kind, value, out);
            }
        }
        _ => {}
    }
}

fn append(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(bytes);
}

fn encode_elements(element: &Type, items: &[Value], out: &mut Vec<u8>) {
    let start = out.len();
    let fixed = fixed_size(element).is_some();
    let mut i = 0;
    if !fixed {
        while i < items.len() {
            reserve_offset(out);
            i += 1;
        }
    }
    i = 0;
    while i < items.len() {
        if !fixed {
            let offset = out.len() - start;
            patch_offset(out, start + OFFSET * i, offset);
        }
        encode(element, &items[i], out);
        i += 1;
    }
}

fn encode_fields(fields: &[Field], items: &[Value], out: &mut Vec<u8>) {
    if fields.len() != items.len() {
        return;
    }
    let start = out.len();
    let mut holes = Vec::new();
    let mut i = 0;
    while i < fields.len() {
        if fixed_size(&fields[i].kind).is_some() {
            encode(&fields[i].kind, &items[i], out);
        } else {
            holes.push((i, out.len()));
            reserve_offset(out);
        }
        i += 1;
    }
    i = 0;
    while i < holes.len() {
        let (field, hole) = holes[i];
        let offset = out.len() - start;
        patch_offset(out, hole, offset);
        encode(&fields[field].kind, &items[field], out);
        i += 1;
    }
}

/// How a value hangs in its tree: its leaves, how they are arranged, and the
/// word that the root is hashed with at the end.
struct Layout<'a> {
    leaves: Vec<Root>,
    /// The type and the value behind each leaf, unless the leaves are packed.
    nested: Vec<Option<(&'a Type, &'a Value)>>,
    /// The most leaves there can be, or nothing for a progressive tree.
    limit: Option<u64>,
    word: Option<Root>,
}

fn chunk_limit(width: usize, count: u64) -> u64 {
    (count as u128 * width as u128).div_ceil(32) as u64
}

/// The size of elements that share chunks.
fn basic_width(kind: &Type) -> Option<usize> {
    match kind {
        Type::Boolean | Type::Byte => Some(1),
        Type::Uint(width) => Some(*width),
        _ => None,
    }
}

fn packed<'a>(leaves: Vec<Root>, limit: Option<u64>, word: Option<Root>) -> Layout<'a> {
    Layout {
        leaves,
        nested: Vec::new(),
        limit,
        word,
    }
}

fn sequence<'a>(
    element: &'a Type,
    items: &'a [Value],
    limit: Option<u64>,
    is_list: bool,
) -> Layout<'a> {
    let word = if is_list {
        Some(number_chunk(items.len() as u64))
    } else {
        None
    };
    if let Some(width) = basic_width(element) {
        let mut bytes = Vec::new();
        encode_elements(element, items, &mut bytes);
        let limit = limit.map(|limit| chunk_limit(width, limit));
        return packed(chunks_of(&bytes), limit, word);
    }
    let mut leaves = Vec::with_capacity(items.len());
    let mut nested = Vec::with_capacity(items.len());
    let mut i = 0;
    while i < items.len() {
        leaves.push(root(element, &items[i]));
        nested.push(Some((element, &items[i])));
        i += 1;
    }
    Layout {
        leaves,
        nested,
        limit,
        word,
    }
}

fn container<'a>(places: Option<&[bool]>, fields: &'a [Field], items: &'a [Value]) -> Layout<'a> {
    let mut leaves = Vec::new();
    let mut nested = Vec::new();
    let mut word = ZERO_ROOT;
    let count = match places {
        Some(places) => places.len(),
        None => fields.len(),
    };
    let mut field = 0;
    let mut place = 0;
    while place < count {
        let used = match places {
            Some(places) => places[place],
            None => true,
        };
        if used && field < fields.len() && field < items.len() {
            word[place / 8] |= 1 << (place % 8);
            leaves.push(root(&fields[field].kind, &items[field]));
            nested.push(Some((&fields[field].kind, &items[field])));
            field += 1;
        } else {
            leaves.push(ZERO_ROOT);
            nested.push(None);
        }
        place += 1;
    }
    let is_progressive = places.is_some();
    Layout {
        limit: if is_progressive {
            None
        } else {
            Some(count as u64)
        },
        word: if is_progressive { Some(word) } else { None },
        leaves,
        nested,
    }
}

fn layout<'a>(kind: &'a Type, value: &'a Value) -> Layout<'a> {
    match (kind, value) {
        (Type::Boolean, Value::Boolean(value)) => {
            packed(vec![number_chunk(*value as u64)], Some(1), None)
        }
        (Type::Byte | Type::Uint(_), Value::Uint(number)) => packed(vec![*number], Some(1), None),
        (Type::BitVector(length), Value::Bits(data, _)) => {
            packed(chunks_of(data), Some(length.div_ceil(256)), None)
        }
        (Type::BitList(limit), Value::Bits(data, length)) => packed(
            chunks_of(data),
            Some(limit.div_ceil(256)),
            Some(number_chunk(*length as u64)),
        ),
        (Type::ProgressiveBitList(_), Value::Bits(data, length)) => {
            packed(chunks_of(data), None, Some(number_chunk(*length as u64)))
        }
        (Type::ByteVector(length), Value::Bytes(data)) => {
            packed(chunks_of(data), Some(length.div_ceil(32)), None)
        }
        (Type::ByteList(limit), Value::Bytes(data)) => packed(
            chunks_of(data),
            Some(limit.div_ceil(32)),
            Some(number_chunk(data.len() as u64)),
        ),
        (Type::Vector(element, length), Value::Items(items)) => {
            sequence(element, items, Some(*length), false)
        }
        (Type::List(element, limit), Value::Items(items)) => {
            sequence(element, items, Some(*limit), true)
        }
        (Type::ProgressiveList(element, _), Value::Items(items)) => {
            sequence(element, items, None, true)
        }
        (Type::Container(fields), Value::Items(items)) => container(None, fields, items),
        (Type::ProgressiveContainer(places, fields), Value::Items(items)) => {
            container(Some(places), fields, items)
        }
        (Type::Union(choices), Value::Choice(selector, value)) => {
            match find_choice(choices, *selector) {
                Some(choice) => Layout {
                    leaves: vec![root(&choice.kind, value)],
                    nested: vec![Some((&choice.kind, value))],
                    limit: Some(1),
                    word: Some(number_chunk(*selector as u64)),
                },
                None => packed(Vec::new(), Some(1), None),
            }
        }
        _ => packed(Vec::new(), Some(1), None),
    }
}

/// The root of a value's hash tree.
pub fn root(kind: &Type, value: &Value) -> Root {
    let layout = layout(kind, value);
    let body = match layout.limit {
        Some(limit) => merkleize(&layout.leaves, limit),
        None => merkleize_progressive(&layout.leaves),
    };
    match layout.word {
        Some(word) => sha256_pair(&body, &word),
        None => body,
    }
}

/// One step of the way from a value to a part of it.
#[derive(Clone, PartialEq, Debug)]
pub enum Step {
    /// A field of a container.
    Name(String),
    /// An element, or the option of a union with this selector. It's `None` if
    /// the number is negative or too large.
    Position(Option<u64>),
    Length,
    ActiveFields,
    Selector,
}

/// Why a path leads nowhere.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum NoPath {
    NotAPosition,
    NoMixin,
    NoParts,
    NoPartsMixin,
    NoSuchField,
    NoSuchOption,
    NoSuchPosition,
    /// The index has more than 127 bits.
    TooDeep,
}

impl NoPath {
    pub fn name(&self) -> &'static str {
        match self {
            NoPath::NotAPosition => "NOT_A_POSITION",
            NoPath::NoMixin => "NO_MIXIN",
            NoPath::NoParts => "NO_PARTS",
            NoPath::NoPartsMixin => "NO_PARTS_MIXIN",
            NoPath::NoSuchField => "NO_SUCH_FIELD",
            NoPath::NoSuchOption => "NO_SUCH_OPTION",
            NoPath::NoSuchPosition => "NO_SUCH_POSITION",
            NoPath::TooDeep => "TOO_DEEP",
        }
    }
}

/// How many chunks a value has room for at its own level, or nothing for a
/// progressive type.
pub fn chunk_count(kind: &Type) -> Option<u64> {
    match kind {
        Type::Boolean | Type::Byte | Type::Uint(_) | Type::Union(_) => Some(1),
        Type::BitVector(n) | Type::BitList(n) => Some(n.div_ceil(256)),
        Type::ByteVector(n) | Type::ByteList(n) => Some(n.div_ceil(32)),
        Type::Vector(element, n) | Type::List(element, n) => match basic_width(element) {
            Some(width) => Some(chunk_limit(width, *n)),
            None => Some(*n),
        },
        Type::Container(fields) => Some(fields.len() as u64),
        Type::ProgressiveContainer(_, _)
        | Type::ProgressiveList(_, _)
        | Type::ProgressiveBitList(_) => None,
    }
}

static BIT: Type = Type::Boolean;
static BYTE: Type = Type::Byte;

enum Place<'a> {
    Chunk(u64, &'a Type),
    Direct(&'a Type),
}

/// Finds the chunk that holds one part of a type.
fn find<'a>(kind: &'a Type, step: &Step) -> Result<Place<'a>, NoPath> {
    let (element, length, per_chunk) = match kind {
        Type::Container(fields) | Type::ProgressiveContainer(_, fields) => {
            return find_field(kind, fields, step);
        }
        Type::Union(choices) => {
            return match step {
                Step::Position(Some(n)) if *n <= 255 => match find_choice(choices, *n as u8) {
                    Some(choice) => Ok(Place::Direct(&choice.kind)),
                    None => Err(NoPath::NoSuchOption),
                },
                Step::Position(_) => Err(NoPath::NoSuchOption),
                _ => Err(NoPath::NotAPosition),
            };
        }
        Type::BitVector(n) | Type::BitList(n) => (&BIT, Some(*n), 256),
        Type::ProgressiveBitList(_) => (&BIT, None, 256),
        Type::ByteVector(n) | Type::ByteList(n) => (&BYTE, Some(*n), 32),
        Type::Vector(element, n) | Type::List(element, n) => (&**element, Some(*n), per(element)),
        Type::ProgressiveList(element, _) => (&**element, None, per(element)),
        Type::Boolean | Type::Byte | Type::Uint(_) => return Err(NoPath::NoParts),
    };
    match step {
        Step::Position(Some(n)) => {
            if let Some(length) = length {
                if *n >= length {
                    return Err(NoPath::NoSuchPosition);
                }
            }
            Ok(Place::Chunk(*n / per_chunk, element))
        }
        Step::Position(None) => Err(NoPath::NoSuchPosition),
        _ => Err(NoPath::NotAPosition),
    }
}

/// How many elements share a chunk.
fn per(element: &Type) -> u64 {
    match basic_width(element) {
        Some(width) if width > 0 && width <= 32 => 32 / width as u64,
        _ => 1,
    }
}

fn find_field<'a>(kind: &Type, fields: &'a [Field], step: &Step) -> Result<Place<'a>, NoPath> {
    let name = match step {
        Step::Name(name) => name,
        _ => return Err(NoPath::NoSuchField),
    };
    let mut i = 0;
    while i < fields.len() {
        if fields[i].name == *name {
            let place = match kind {
                Type::ProgressiveContainer(layout, _) => place_of(layout, i),
                _ => i,
            };
            return Ok(Place::Chunk(place as u64, &fields[i].kind));
        }
        i += 1;
    }
    Err(NoPath::NoSuchField)
}

fn mixes_in(kind: &Type, step: &Step) -> bool {
    match kind {
        Type::BitList(_)
        | Type::ProgressiveBitList(_)
        | Type::ByteList(_)
        | Type::List(_, _)
        | Type::ProgressiveList(_, _) => *step == Step::Length,
        Type::ProgressiveContainer(_, _) => *step == Step::ActiveFields,
        Type::Union(_) => *step == Step::Selector,
        _ => false,
    }
}

/// The generalized index of the node that a path names.
pub fn index_of(kind: &Type, path: &[Step]) -> Result<u128, NoPath> {
    let mut index = 1;
    let mut current = kind;
    let mut i = 0;
    while i < path.len() {
        let step = &path[i];
        if basic_width(current).is_some() {
            return Err(NoPath::NoParts);
        }
        if matches!(step, Step::Length | Step::ActiveFields | Step::Selector) {
            if !mixes_in(current, step) {
                return Err(NoPath::NoMixin);
            }
            if i + 1 < path.len() {
                return Err(NoPath::NoPartsMixin);
            }
            return below(index, 3);
        }
        let place = find(current, step)?;
        match place {
            Place::Direct(next) => {
                index = below(index, 2)?;
                current = next;
            }
            Place::Chunk(chunk, next) => {
                let inner = match chunk_count(current) {
                    Some(count) => (1u128 << depth_for(count)) + chunk as u128,
                    None => progressive_index(chunk),
                };
                if has_word(current) {
                    index = below(index, 2)?;
                }
                index = below(index, inner)?;
                current = next;
            }
        }
        i += 1;
    }
    Ok(index)
}

fn below(outer: u128, inner: u128) -> Result<u128, NoPath> {
    match join(outer, inner) {
        Some(index) => Ok(index),
        None => Err(NoPath::TooDeep),
    }
}

fn has_word(kind: &Type) -> bool {
    mixes_in(kind, &Step::Length) || mixes_in(kind, &Step::ActiveFields)
}

/// Why a value has no node at an index.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum NoNode {
    /// There is no index 0.
    NotAnIndex,
    IntoMixin,
    IntoPacked,
    IntoGap,
    PastSpine,
}

impl NoNode {
    pub fn name(&self) -> &'static str {
        match self {
            NoNode::NotAnIndex => "NOT_A_GINDEX",
            NoNode::IntoMixin => "PATH_INTO_MIXIN",
            NoNode::IntoPacked => "PATH_INTO_PACKED",
            NoNode::IntoGap => "PATH_INTO_GAP",
            NoNode::PastSpine => "PATH_PAST_SPINE",
        }
    }
}

/// The lowest `count` bits of an index.
fn low_bits(index: u128, count: usize) -> u128 {
    index & ((1 << count) - 1)
}

/// The node of a value's tree at a generalized index.
pub fn node(kind: &Type, value: &Value, index: u128) -> Result<Root, NoNode> {
    if index == 0 {
        return Err(NoNode::NotAnIndex);
    }
    if index == 1 {
        return Ok(root(kind, value));
    }
    let layout = layout(kind, value);
    let mut depth = depth_of(index);
    if let Some(word) = layout.word {
        depth -= 1;
        if index >> depth & 1 == 1 {
            return if depth == 0 {
                Ok(word)
            } else {
                Err(NoNode::IntoMixin)
            };
        }
    }
    let mut first = 0;

    let height = match layout.limit {
        Some(limit) => depth_for(limit),
        None => {
            // Walk down the spine until the index turns left.
            let mut level = 0;
            loop {
                if depth == 0 {
                    let end = if first < layout.leaves.len() {
                        first
                    } else {
                        layout.leaves.len()
                    };
                    return Ok(spine_from(&layout.leaves[end..], level));
                }
                if first >= layout.leaves.len() {
                    return Err(NoNode::PastSpine);
                }
                depth -= 1;
                if index >> depth & 1 == 0 {
                    break;
                }
                first += 1 << level;
                level += 2;
            }
            level
        }
    };
    if depth <= height {
        let below = height - depth;
        let start = first as u128 + (low_bits(index, depth) << below);
        return Ok(part_of(&layout.leaves, start, below));
    }
    let rest = depth - height;
    let leaf = first as u128 + low_bits(index >> rest, height);
    if layout.nested.is_empty() && !layout.leaves.is_empty() {
        return Err(NoNode::IntoPacked);
    }
    if leaf >= layout.nested.len() as u128 {
        return Err(NoNode::IntoGap);
    }
    match layout.nested[leaf as usize] {
        Some((kind, value)) => node(kind, value, 1 << rest | low_bits(index, rest)),
        None => Err(NoNode::IntoGap),
    }
}

/// The root of 2 to the `depth` leaves from `start` on.
fn part_of(leaves: &[Root], start: u128, depth: usize) -> Root {
    if start >= leaves.len() as u128 {
        return root_at_depth(&[], depth);
    }
    let start = start as usize;
    let rest = leaves.len() - start;
    let count = if depth < 63 && rest > 1 << depth {
        1 << depth
    } else {
        rest
    };
    root_at_depth(&leaves[start..start + count], depth)
}

/// The rest of a progressive tree, whose next subtree has the given depth.
fn spine_from(leaves: &[Root], depth: usize) -> Root {
    if leaves.is_empty() {
        return ZERO_ROOT;
    }
    let width = 1usize << depth;
    if leaves.len() <= width {
        return sha256_pair(&root_at_depth(leaves, depth), &ZERO_ROOT);
    }
    sha256_pair(
        &root_at_depth(&leaves[..width], depth),
        &spine_from(&leaves[width..], depth + 2),
    )
}
