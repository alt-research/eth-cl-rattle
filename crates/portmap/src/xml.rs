// Just enough of XML for what routers send: the names of elements and the text in them.
// Each byte is looked at once, nothing nests on the stack, and all is limited, since the
// router may send anything. Attributes, comments and declarations are skipped.

/// The longest document that is read, and the most items in it.
pub const MOST_DOCUMENT: usize = 64 << 10;
const MOST_ITEMS: usize = 4096;
/// The longest name and the longest text that are kept.
const MOST_NAME: usize = 64;
const MOST_TEXT: usize = 1024;

/// The parts of a document, in order.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Item {
    /// The start of an element, by its name without a prefix such as `s:`. An empty
    /// element, as `<a/>`, gives a start and an end.
    Start(String),
    End(String),
    /// The text in an element, with its entities read and the spaces around it taken off.
    /// Text of only spaces is left out.
    Text(String),
}

/// Where the scanner is.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Stage {
    Text,
    /// Right after `<`.
    Open,
    Name,
    /// After the name, where attributes are.
    Inside,
    /// In a quoted value, until this quote.
    Quoted(u8),
    /// In `<!..>` or `<?..>`.
    Other,
}

/// What `<` started.
struct Tag {
    name: Vec<u8>,
    is_end: bool,
    is_empty: bool,
    is_long: bool,
}

/// The character of an entity such as `amp` or `#x41`, if it is ASCII.
fn entity(name: &[u8]) -> Option<u8> {
    match name {
        b"lt" => return Some(b'<'),
        b"gt" => return Some(b'>'),
        b"amp" => return Some(b'&'),
        b"quot" => return Some(b'"'),
        b"apos" => return Some(b'\''),
        _ => {}
    }
    let digits = name.strip_prefix(b"#")?;
    let (digits, radix) = match digits.strip_prefix(b"x") {
        Some(hex) => (hex, 16),
        None => (digits, 10),
    };
    if digits.is_empty() || digits.len() > 4 {
        return None;
    }
    let text = core::str::from_utf8(digits).ok()?;
    let number = u32::from_str_radix(text, radix).ok()?;
    if number >= 0x20 && number < 0x7f {
        u8::try_from(number).ok()
    } else {
        None
    }
}

/// Text with its entities read. An entity that isn't known stays as it is.
fn decode(raw: &[u8]) -> String {
    let mut out = Vec::new();
    let mut name: Vec<u8> = Vec::new();
    let mut in_entity = false;
    for &byte in raw {
        if in_entity {
            if byte == b';' {
                match entity(&name) {
                    Some(character) => out.push(character),
                    None => {
                        out.push(b'&');
                        out.extend_from_slice(&name);
                        out.push(b';');
                    }
                }
                in_entity = false;
            } else if name.len() < 8 {
                name.push(byte);
            } else {
                out.push(b'&');
                out.extend_from_slice(&name);
                out.push(byte);
                in_entity = false;
            }
        } else if byte == b'&' {
            in_entity = true;
            name.clear();
        } else {
            out.push(byte);
        }
    }
    if in_entity {
        out.push(b'&');
        out.extend_from_slice(&name);
    }
    String::from_utf8_lossy(&out).trim().to_string()
}

/// Whether a byte may be in a name.
fn is_name_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-' || byte == b'.' || byte == b':'
}

/// The name without its prefix, if it is a name.
fn local_name(name: &[u8]) -> Option<String> {
    if name.is_empty() || name.len() > MOST_NAME {
        return None;
    }
    let mut start = 0;
    for (at, byte) in name.iter().enumerate() {
        if !is_name_byte(*byte) {
            return None;
        }
        if *byte == b':' {
            start = at.saturating_add(1);
        }
    }
    let local = name.get(start..)?;
    if local.is_empty() {
        return None;
    }
    // Its bytes are ASCII.
    String::from_utf8(local.to_vec()).ok()
}

/// Adds the text read so far, if there is some.
fn add_text(items: &mut Vec<Item>, text: &mut Vec<u8>) {
    let decoded = decode(text);
    text.clear();
    if !decoded.is_empty() {
        items.push(Item::Text(decoded));
    }
}

/// Adds a start or an end. Gives nothing if the name isn't one.
fn add_tag(items: &mut Vec<Item>, tag: &Tag) -> Option<()> {
    if tag.is_long {
        return None;
    }
    let name = local_name(&tag.name)?;
    if tag.is_end {
        items.push(Item::End(name));
    } else {
        items.push(Item::Start(name.clone()));
        if tag.is_empty {
            items.push(Item::End(name));
        }
    }
    Some(())
}

/// The items of a document. Gives nothing if it is too long or has too many items, or if a
/// tag isn't as XML has it.
pub fn items(document: &[u8]) -> Option<Vec<Item>> {
    if document.len() > MOST_DOCUMENT {
        return None;
    }
    let mut items = Vec::new();
    let mut stage = Stage::Text;
    let mut text = Vec::new();
    let mut tag = Tag {
        name: Vec::new(),
        is_end: false,
        is_empty: false,
        is_long: false,
    };
    for &byte in document {
        if items.len() >= MOST_ITEMS {
            return None;
        }
        match stage {
            Stage::Text => {
                if byte == b'<' {
                    add_text(&mut items, &mut text);
                    stage = Stage::Open;
                } else if text.len() < MOST_TEXT {
                    text.push(byte);
                }
            }
            Stage::Open => {
                tag.name.clear();
                tag.is_end = false;
                tag.is_empty = false;
                tag.is_long = false;
                if byte == b'!' || byte == b'?' {
                    stage = Stage::Other;
                } else if byte == b'/' {
                    tag.is_end = true;
                    stage = Stage::Name;
                } else if is_name_byte(byte) {
                    tag.name.push(byte);
                    stage = Stage::Name;
                } else {
                    return None;
                }
            }
            Stage::Name => {
                if byte == b'>' {
                    add_tag(&mut items, &tag)?;
                    stage = Stage::Text;
                } else if byte == b'/' {
                    tag.is_empty = true;
                    stage = Stage::Inside;
                } else if byte.is_ascii_whitespace() {
                    stage = Stage::Inside;
                } else if tag.name.len() < MOST_NAME {
                    tag.name.push(byte);
                } else {
                    tag.is_long = true;
                }
            }
            Stage::Inside => {
                if byte == b'>' {
                    add_tag(&mut items, &tag)?;
                    stage = Stage::Text;
                } else if byte == b'"' || byte == b'\'' {
                    tag.is_empty = false;
                    stage = Stage::Quoted(byte);
                } else if byte == b'/' {
                    tag.is_empty = true;
                } else if !byte.is_ascii_whitespace() {
                    tag.is_empty = false;
                }
            }
            Stage::Quoted(quote) => {
                if byte == quote {
                    stage = Stage::Inside;
                }
            }
            Stage::Other => {
                if byte == b'>' {
                    stage = Stage::Text;
                }
            }
        }
    }
    if stage != Stage::Text {
        return None;
    }
    add_text(&mut items, &mut text);
    Some(items)
}

/// The first text of an element with this name, which has no elements in it before that
/// text.
pub fn text_of(items: &[Item], name: &str) -> Option<String> {
    let mut is_in = false;
    for item in items {
        match item {
            Item::Start(start) => is_in = start == name,
            Item::End(_) => is_in = false,
            Item::Text(text) => {
                if is_in {
                    return Some(text.clone());
                }
            }
        }
    }
    None
}
