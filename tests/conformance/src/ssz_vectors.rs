// The vectors of ethereum/ssz-specs: encodings, roots, generalized indices,
// Merkle proofs, illegal types, and the mapping to JSON.

use crate::multiproof::{self, BadRequest};
use crate::schema::{self, BadType, Choice, Field, Step, Type, Value};
use crate::{files, tally::Tally};
use json::Json;
use ssz::merkle::{Root, depth_for};
use ssz::proof::{depth_of, root_from_branch};

type Outcome = Result<(), String>;

pub fn run(folder: &str, tally: &mut Tally) {
    let mut paths = Vec::new();
    files::all(folder, ".json", &mut paths);
    for path in &paths {
        let name = &path[folder.len()..];
        let format = match name.split('/').nth(1) {
            Some(format) if !format.ends_with(".json") => format,
            // The index and the manifest.
            _ => continue,
        };
        tally.count("ssz", name, case(path, format));
    }
}

fn case(path: &str, format: &str) -> Outcome {
    let bytes = files::read(path).ok_or("can't read it")?;
    let test = json::parse(&bytes).map_err(|_| "isn't JSON")?;
    let is_valid = matches!(get(&test, "valid")?, Json::Bool(true));
    let kind = read_type(get(&test, "typeDescriptor")?);
    if format == "ssz_type_rejection" {
        return match kind {
            Ok(_) => Err("accepted an illegal type".to_string()),
            Err(reason) => expect_reason(&test, &reason),
        };
    }
    let kind = kind?;
    match format {
        "ssz" => encoding(&test, &kind, is_valid),
        "ssz_gindex" => index(&test, &kind, is_valid),
        "proof" => branch(&test, &kind, is_valid),
        "multiproof" => multiproof(&test, &kind, is_valid),
        "ssz_json" => document(&test, &kind, is_valid),
        _ => Err(format!("no runner for {format}")),
    }
}

fn get<'a>(value: &'a Json, name: &str) -> Result<&'a Json, String> {
    value.get(name).ok_or(format!("has no {name}"))
}

fn text<'a>(value: &'a Json, name: &str) -> Result<&'a str, String> {
    get(value, name)?.text().ok_or(format!("{name} isn't text"))
}

fn expect_reason(test: &Json, reason: &str) -> Outcome {
    let expected = text(test, "rejectionReason")?;
    if expected == reason {
        Ok(())
    } else {
        Err(format!("refused as {reason} instead of {expected}"))
    }
}

fn hex(value: &Json, name: &str) -> Result<Vec<u8>, String> {
    get(value, name)?.bytes().ok_or(format!("{name} isn't hex"))
}

fn chunk(value: &Json) -> Option<Root> {
    let bytes = value.bytes()?;
    if bytes.len() != 32 {
        return None;
    }
    let mut root = [0; 32];
    root.copy_from_slice(&bytes);
    Some(root)
}

/// A whole number, which JSON may hold as a number or as text.
fn number(value: &Json) -> Option<i64> {
    match value {
        Json::Number(digits) => digits.parse().ok(),
        _ => None,
    }
}

/// Reads a capacity, such as the limit of a list.
fn capacity(value: &Json, name: &str) -> Result<Option<u64>, String> {
    match value.get(name) {
        None => Ok(None),
        Some(found) => match number(found) {
            Some(n) if n >= 0 => Ok(Some(n as u64)),
            Some(_) => Err("CAPACITY_NEGATIVE".to_string()),
            None => Err("a capacity isn't a number".to_string()),
        },
    }
}

fn needed(value: Option<u64>) -> Result<u64, String> {
    value.ok_or("UNDECLARED".to_string())
}

/// Builds a type, or says by the name in the vectors why it can't exist.
fn read_type(descriptor: &Json) -> Result<Type, String> {
    let kind = build_type(descriptor)?;
    match schema::check_type(&kind) {
        Ok(()) => Ok(kind),
        Err(reason) => Err(BadType::name(&reason).to_string()),
    }
}

fn build_type(descriptor: &Json) -> Result<Type, String> {
    let kind = text(descriptor, "kind")?;
    let length = capacity(descriptor, "length")?;
    let limit = capacity(descriptor, "limit")?;
    let is_vector = matches!(kind, "BitVector" | "ByteVector" | "Vector");
    let has_limit = matches!(
        kind,
        "BitList" | "ByteList" | "List" | "ProgressiveList" | "ProgressiveBitList"
    );
    if length.is_some() && !is_vector || limit.is_some() && !has_limit {
        return Err("NOT_ENTITLED".to_string());
    }
    Ok(match kind {
        "Boolean" => Type::Boolean,
        "Byte" => Type::Byte,
        "BitVector" => Type::BitVector(needed(length)?),
        "BitList" => Type::BitList(needed(limit)?),
        "ProgressiveBitList" => Type::ProgressiveBitList(limit),
        "ByteVector" => Type::ByteVector(needed(length)?),
        "ByteList" => Type::ByteList(needed(limit)?),
        "Vector" => Type::Vector(element(descriptor)?, needed(length)?),
        "List" => Type::List(element(descriptor)?, needed(limit)?),
        "ProgressiveList" => Type::ProgressiveList(element(descriptor)?, limit),
        "Container" => Type::Container(fields(descriptor)?),
        "ProgressiveContainer" => {
            Type::ProgressiveContainer(places(descriptor)?, fields(descriptor)?)
        }
        "CompatibleUnion" => Type::Union(options(descriptor)?),
        _ => match number(get(descriptor, "bits")?) {
            Some(bits) if bits > 0 && bits % 8 == 0 => Type::Uint(bits as usize / 8),
            _ => return Err("UINT_WIDTH".to_string()),
        },
    })
}

fn element(descriptor: &Json) -> Result<Box<Type>, String> {
    match descriptor.get("elementType") {
        Some(element) => Ok(Box::new(build_type(element)?)),
        None => Err("UNDECLARED".to_string()),
    }
}

fn fields(descriptor: &Json) -> Result<Vec<Field>, String> {
    let mut fields = Vec::new();
    for field in get(descriptor, "fields")?.items() {
        fields.push(Field {
            name: text(field, "name")?.to_string(),
            kind: build_type(get(field, "type")?)?,
        });
    }
    Ok(fields)
}

fn places(descriptor: &Json) -> Result<Vec<bool>, String> {
    let mut places = Vec::new();
    let layout = descriptor.get("activeFields").ok_or("UNDECLARED")?;
    for place in layout.items() {
        match number(place) {
            Some(0) => places.push(false),
            Some(1) => places.push(true),
            _ => return Err("LAYOUT_NOT_BITS".to_string()),
        }
    }
    Ok(places)
}

fn options(descriptor: &Json) -> Result<Vec<Choice>, String> {
    let mut options = Vec::new();
    for option in get(descriptor, "options")?.items() {
        let selector = number(get(option, "selector")?).ok_or("a selector isn't a number")?;
        if selector < 0 || selector > 255 {
            return Err("UNION_SELECTOR_RANGE".to_string());
        }
        options.push(Choice {
            selector: selector as u8,
            kind: build_type(get(option, "type")?)?,
        });
    }
    Ok(options)
}

fn encode(kind: &Type, value: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    schema::encode(kind, value, &mut out);
    out
}

fn encoding(test: &Json, kind: &Type, is_valid: bool) -> Outcome {
    let serialized = hex(test, "serialized")?;
    let value = match schema::decode(kind, &serialized) {
        Ok(value) => value,
        Err(_) if is_valid => return Err("refused a valid encoding".to_string()),
        Err(fault) => return expect_reason(test, fault.name()),
    };
    if !is_valid {
        return Err("accepted a bad encoding".to_string());
    }
    if encode(kind, &value) != serialized {
        return Err("wrote other bytes".to_string());
    }
    if !is_same(&write_json(kind, &value), get(test, "value")?) {
        return Err("read another value".to_string());
    }
    if Some(schema::root(kind, &value)) != chunk(get(test, "root")?) {
        return Err("has another root".to_string());
    }
    Ok(())
}

fn read_step(step: &Json) -> Result<Step, String> {
    if let Some(name) = step.text() {
        return Ok(Step::Name(name.to_string()));
    }
    if let Some(position) = number(step) {
        return Ok(Step::Position(if position < 0 {
            None
        } else {
            Some(position as u64)
        }));
    }
    if let Some(field) = step.get("field") {
        return read_step(field);
    }
    if let Some(position) = step.get("position") {
        return read_step(position);
    }
    match text(step, "mixin")? {
        "elementCount" | "__len__" => Ok(Step::Length),
        "fieldLayout" | "__active_fields__" => Ok(Step::ActiveFields),
        "typeSelector" | "__selector__" => Ok(Step::Selector),
        other => Err(format!("no word {other}")),
    }
}

fn read_path(path: &Json) -> Result<Vec<Step>, String> {
    let mut steps = Vec::new();
    for step in path.items() {
        steps.push(read_step(step)?);
    }
    Ok(steps)
}

fn big_number(value: &Json) -> Option<u128> {
    match value {
        Json::Number(digits) => digits.parse().ok(),
        _ => value.text()?.parse().ok(),
    }
}

fn index(test: &Json, kind: &Type, is_valid: bool) -> Outcome {
    if let Some(count) = test.get("chunkCount") {
        let ours = schema::chunk_count(kind).ok_or("has no chunk count")?;
        let width = big_number(get(test, "treeWidth")?);
        if big_number(count) != Some(ours as u128) || width != Some(1 << depth_for(ours)) {
            return Err(format!("has {ours} chunks"));
        }
    } else if schema::chunk_count(kind).is_some() {
        return Err("has a chunk count".to_string());
    }
    match schema::index_of(kind, &read_path(get(test, "path")?)?) {
        Ok(_) if !is_valid => Err("accepted a bad path".to_string()),
        Ok(index) => {
            if big_number(get(test, "gindex")?) != Some(index)
                || big_number(get(test, "depth")?) != Some(depth_of(index) as u128)
            {
                return Err(format!("has index {index}"));
            }
            Ok(())
        }
        Err(_) if is_valid => Err("refused a path".to_string()),
        Err(reason) => expect_reason(test, reason.name()),
    }
}

fn chunks(value: &Json) -> Option<Vec<Root>> {
    let mut chunks = Vec::new();
    for item in value.items() {
        chunks.push(chunk(item)?);
    }
    Some(chunks)
}

/// Reads the value that a proof is about, and checks its root.
fn subject(test: &Json, kind: &Type) -> Result<(Value, Root), String> {
    let value = schema::decode(kind, &hex(test, "serialized")?).map_err(|_| "refused the value")?;
    let root = schema::root(kind, &value);
    if Some(root) != chunk(get(test, "root")?) {
        return Err("has another root".to_string());
    }
    Ok((value, root))
}

/// Checks a proof step by step. The inner error is the name of a refusal, or
/// empty for a proof that leads to another root.
fn check_branch(
    test: &Json,
    kind: &Type,
    value: &Value,
    root: &Root,
) -> Result<Result<(), &'static str>, String> {
    let index = big_number(get(test, "index")?).ok_or("has no index")?;
    if schema::index_of(kind, &read_path(get(test, "path")?)?) != Ok(index) {
        return Err("the path leads elsewhere".to_string());
    }
    if index == 1 {
        return Ok(Err("ROOT_HAS_NO_BRANCH"));
    }
    let node = match schema::node(kind, value, index) {
        Ok(node) => node,
        Err(reason) => return Ok(Err(reason.name())),
    };
    let leaf = match chunk(get(test, "leaf")?) {
        Some(leaf) => leaf,
        None => return Ok(Err("COUNT")),
    };
    let branch = match chunks(get(test, "branch")?) {
        Some(branch) => branch,
        None => return Ok(Err("COUNT")),
    };
    if branch.len() != depth_of(index) {
        return Ok(Err("BRANCH_LENGTH"));
    }
    if root_from_branch(&leaf, &branch, index) != Some(*root) {
        return Ok(Err(""));
    }
    if node != leaf {
        return Err("has another node there".to_string());
    }
    // The siblings that we find ourselves are the same.
    let mut at = index;
    for (i, sibling) in get(test, "branchIndices")?.items().iter().enumerate() {
        if big_number(sibling) != Some(at ^ 1) || schema::node(kind, value, at ^ 1) != Ok(branch[i])
        {
            return Err("has other siblings".to_string());
        }
        at /= 2;
    }
    Ok(Ok(()))
}

fn expect_refusal(test: &Json, result: Result<(), &'static str>, is_valid: bool) -> Outcome {
    match result {
        Ok(()) if is_valid => Ok(()),
        Ok(()) => Err("accepted a bad proof".to_string()),
        Err(reason) if is_valid => Err(format!("refused a proof: {reason}")),
        Err(reason) => match test.get("rejectionReason") {
            Some(_) => expect_reason(test, reason),
            None if reason.is_empty() => Ok(()),
            None => Err(format!("refused as {reason}")),
        },
    }
}

fn branch(test: &Json, kind: &Type, is_valid: bool) -> Outcome {
    let (value, root) = subject(test, kind)?;
    let result = check_branch(test, kind, &value, &root)?;
    expect_refusal(test, result, is_valid)
}

fn check_multiproof(
    test: &Json,
    kind: &Type,
    value: &Value,
    root: &Root,
) -> Result<Result<(), &'static str>, String> {
    let mut indices = Vec::new();
    for index in get(test, "indices")?.items() {
        indices.push(big_number(index).ok_or("an index isn't a number")?);
    }
    for (i, path) in get(test, "paths")?.items().iter().enumerate() {
        if schema::index_of(kind, &read_path(path)?) != Ok(indices[i]) {
            return Err("a path leads elsewhere".to_string());
        }
    }
    let helpers = match multiproof::helper_indices(&indices) {
        Ok(helpers) => helpers,
        Err(BadRequest::Empty) => return Ok(Err("EMPTY_REQUEST")),
        Err(BadRequest::Repeated) => return Ok(Err("REPEATED_INDEX")),
        Err(_) => return Ok(Err("NESTED_INDEX")),
    };
    for (i, index) in get(test, "helperIndices")?.items().iter().enumerate() {
        if big_number(index) != Some(helpers[i]) {
            return Err("needs other nodes".to_string());
        }
    }
    let leaves = chunks(get(test, "leaves")?).ok_or("bad leaves")?;
    let nodes = match chunks(get(test, "proof")?) {
        Some(nodes) => nodes,
        None => return Ok(Err("COUNT")),
    };
    if leaves.len() != indices.len() {
        return Ok(Err("LEAF_COUNT"));
    }
    if nodes.len() != helpers.len() {
        return Ok(Err("PROOF_LENGTH"));
    }
    if multiproof::root_from_multiproof(&leaves, &nodes, &indices) != Ok(*root) {
        return Ok(Err(""));
    }
    for i in 0..helpers.len() {
        if schema::node(kind, value, helpers[i]) != Ok(nodes[i]) {
            return Err("has other nodes".to_string());
        }
    }
    Ok(Ok(()))
}

fn multiproof(test: &Json, kind: &Type, is_valid: bool) -> Outcome {
    let (value, root) = subject(test, kind)?;
    let result = check_multiproof(test, kind, &value, &root)?;
    expect_refusal(test, result, is_valid)
}

/// A little-endian number in decimal.
fn decimal(number: &Root) -> String {
    let mut rest = *number;
    let mut digits = Vec::new();
    loop {
        let mut remainder = 0u32;
        let mut is_zero = true;
        for i in (0..32).rev() {
            let part = remainder << 8 | rest[i] as u32;
            rest[i] = (part / 10) as u8;
            remainder = part % 10;
            is_zero &= rest[i] == 0;
        }
        digits.push(b'0' + remainder as u8);
        if is_zero {
            break;
        }
    }
    digits.reverse();
    let mut text = String::new();
    for digit in digits {
        text.push(digit as char);
    }
    text
}

/// Reads a decimal number of at most `width` bytes.
fn from_decimal(text: &str, width: usize) -> Option<Root> {
    let mut number = [0u8; 32];
    if text.is_empty() {
        return None;
    }
    for digit in text.bytes() {
        if !digit.is_ascii_digit() {
            return None;
        }
        let mut carry = (digit - b'0') as u32;
        for byte in number.iter_mut() {
            let part = *byte as u32 * 10 + carry;
            *byte = part as u8;
            carry = part >> 8;
        }
        if carry != 0 {
            return None;
        }
    }
    for i in width..32 {
        if number[i] != 0 {
            return None;
        }
    }
    Some(number)
}

/// Whether two values say the same.
fn is_same(a: &Json, b: &Json) -> bool {
    json::write(a) == json::write(b)
}

/// Writes a value the way that SSZ maps it to JSON.
fn write_json(kind: &Type, value: &Value) -> Json {
    match (kind, value) {
        (_, Value::Boolean(value)) => Json::Bool(*value),
        (Type::Byte, _) => hex_json(&encode(kind, value)),
        (_, Value::Uint(number)) => Json::Text(decimal(number)),
        (_, Value::Bits(_, _)) | (_, Value::Bytes(_)) => hex_json(&encode(kind, value)),
        (Type::Vector(element, _), Value::Items(items))
        | (Type::List(element, _), Value::Items(items))
        | (Type::ProgressiveList(element, _), Value::Items(items)) => {
            if **element == Type::Byte {
                return hex_json(&encode(kind, value));
            }
            let mut list = Vec::new();
            for item in items {
                list.push(write_json(element, item));
            }
            Json::List(list)
        }
        (Type::Container(fields), Value::Items(items))
        | (Type::ProgressiveContainer(_, fields), Value::Items(items)) => {
            let mut members = Vec::new();
            for i in 0..fields.len() {
                members.push((
                    fields[i].name.clone(),
                    write_json(&fields[i].kind, &items[i]),
                ));
            }
            Json::Object(members)
        }
        (Type::Union(choices), Value::Choice(selector, value)) => {
            match schema::find_choice(choices, *selector) {
                Some(choice) => Json::Object(vec![
                    ("selector".to_string(), Json::Text(selector.to_string())),
                    ("data".to_string(), write_json(&choice.kind, value)),
                ]),
                None => Json::Null,
            }
        }
        _ => Json::Null,
    }
}

fn hex_json(bytes: &[u8]) -> Json {
    Json::Text(json::to_hex(bytes))
}

fn document(test: &Json, kind: &Type, is_valid: bool) -> Outcome {
    let document = get(test, "document")?;
    match read_json(kind, document) {
        Ok(_) if !is_valid => Err("accepted a bad document".to_string()),
        Ok(value) => {
            if !is_same(&write_json(kind, &value), document) {
                return Err("wrote another document".to_string());
            }
            if encode(kind, &value) != hex(test, "serialized")? {
                return Err("wrote other bytes".to_string());
            }
            Ok(())
        }
        Err(reason) if is_valid => Err(format!("refused a document: {reason}")),
        Err(reason) => expect_reason(test, reason),
    }
}

fn read_hex(value: &Json) -> Result<Vec<u8>, &'static str> {
    let text = value.text().ok_or("ELEMENT_KIND")?;
    if !text.starts_with("0x") {
        return Err("HEX_PREFIX");
    }
    for digit in text[2..].bytes() {
        if !digit.is_ascii_hexdigit() {
            return Err("HEX_DIGITS");
        }
    }
    json::hex(text).ok_or("HEX_DIGITS")
}

/// Reads bytes that the type decodes, and renames what it refuses.
fn read_bytes(kind: &Type, value: &Json) -> Result<Value, &'static str> {
    schema::decode(kind, &read_hex(value)?).map_err(|fault| match fault {
        ssz::Fault::Scope => "HEX_LENGTH",
        ssz::Fault::Limit => "OVER_LIMIT",
        ssz::Fault::PaddingBits => "BITFIELD_PADDING",
        ssz::Fault::TrailingZeros => "BITFIELD_TRAILING_ZEROS",
        ssz::Fault::NoDelimiter | ssz::Fault::EmptyEncoding => "BITFIELD_DELIMITER",
        _ => "another fault",
    })
}

fn read_items(
    element: &Type,
    limit: Option<u64>,
    is_vector: bool,
    value: &Json,
) -> Result<Value, &'static str> {
    let list = match value {
        Json::List(list) => list,
        _ => return Err("ELEMENT_KIND"),
    };
    if let Some(limit) = limit {
        if list.len() as u64 > limit || is_vector && list.len() as u64 != limit {
            return Err("OVER_LIMIT");
        }
    }
    let mut items = Vec::new();
    for item in list {
        items.push(read_json(element, item)?);
    }
    Ok(Value::Items(items))
}

fn read_fields(fields: &[Field], value: &Json) -> Result<Value, &'static str> {
    if !matches!(value, Json::Object(_)) {
        return Err("STRUCT_NOT_AN_OBJECT");
    }
    for (name, _) in value.members() {
        if !fields.iter().any(|field| field.name == *name) {
            return Err("UNDECLARED_FIELD");
        }
    }
    let mut items = Vec::new();
    for field in fields {
        let member = value.get(&field.name).ok_or("MISSING_FIELD")?;
        items.push(read_json(&field.kind, member)?);
    }
    Ok(Value::Items(items))
}

/// Reads a value from its JSON form, or gives the name of the rule against it.
fn read_json(kind: &Type, value: &Json) -> Result<Value, &'static str> {
    match kind {
        Type::Boolean => match value {
            Json::Bool(value) => Ok(Value::Boolean(*value)),
            _ => Err("ELEMENT_KIND"),
        },
        Type::Uint(width) => {
            let text = value.text().ok_or("ELEMENT_KIND")?;
            let number = from_decimal(text, *width).ok_or("UINT_RANGE")?;
            Ok(Value::Uint(number))
        }
        Type::Vector(element, _) | Type::List(element, _) | Type::ProgressiveList(element, _)
            if **element == Type::Byte =>
        {
            read_bytes(kind, value)
        }
        Type::Vector(element, length) => read_items(element, Some(*length), true, value),
        Type::List(element, limit) => read_items(element, Some(*limit), false, value),
        Type::ProgressiveList(element, limit) => read_items(element, *limit, false, value),
        Type::Container(fields) | Type::ProgressiveContainer(_, fields) => {
            read_fields(fields, value)
        }
        Type::Union(choices) => {
            if value.members().is_empty() {
                return Err("NO_DEFAULT");
            }
            let selector = value.get("selector").ok_or("MISSING_FIELD")?;
            let selector: u8 = selector
                .text()
                .and_then(|text| text.parse().ok())
                .ok_or("UINT_RANGE")?;
            let choice = schema::find_choice(choices, selector).ok_or("UNDECLARED_SELECTOR")?;
            let data = value.get("data").ok_or("MISSING_FIELD")?;
            Ok(Value::Choice(
                selector,
                Box::new(read_json(&choice.kind, data)?),
            ))
        }
        _ => read_bytes(kind, value),
    }
}
