// Writing JSON.

use crate::hex::put_digits;
use crate::value::Json;

/// Writes a value, without spaces.
pub fn write(value: &Json) -> String {
    let mut out = String::new();
    put(&mut out, value);
    out
}

fn put(out: &mut String, value: &Json) {
    match value {
        Json::Null => out.push_str("null"),
        Json::Bool(true) => out.push_str("true"),
        Json::Bool(false) => out.push_str("false"),
        Json::Number(digits) => out.push_str(digits),
        Json::Text(text) => put_text(out, text),
        Json::List(items) => {
            let mut before = '[';
            for item in items {
                out.push(before);
                put(out, item);
                before = ',';
            }
            if items.is_empty() {
                out.push('[');
            }
            out.push(']');
        }
        Json::Object(members) => {
            let mut before = '{';
            for (name, member) in members {
                out.push(before);
                put_text(out, name);
                out.push(':');
                put(out, member);
                before = ',';
            }
            if members.is_empty() {
                out.push('{');
            }
            out.push('}');
        }
    }
}

fn put_text(out: &mut String, text: &str) {
    out.push('"');
    // Most texts are long and have nothing to escape.
    let mut is_plain = true;
    for byte in text.as_bytes() {
        if *byte < 0x20 || *byte == b'"' || *byte == b'\\' {
            is_plain = false;
        }
    }
    if is_plain {
        out.push_str(text);
    } else {
        for letter in text.chars() {
            let code = letter as u32;
            if code < 0x20 {
                out.push_str("\\u00");
                put_digits(out, code as u8);
            } else {
                if letter == '"' || letter == '\\' {
                    out.push('\\');
                }
                out.push(letter);
            }
        }
    }
    out.push('"');
}
