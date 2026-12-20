use crate::{JsonError, hex, parse, to_hex, write};

/// Reads a text and writes it again.
fn again(text: &str) -> String {
    match parse(text.as_bytes()) {
        Ok(value) => write(&value),
        Err(JsonError(at)) => format!("error at {at}"),
    }
}

#[test]
fn values() {
    assert_eq!(
        again(" { \"a\" : [ 1 , -2.5e+3 , true , false , null ] , \"b\" : { } , \"c\" : [ ] } "),
        r#"{"a":[1,-2.5e+3,true,false,null],"b":{},"c":[]}"#
    );
    assert_eq!(again("0"), "0");
    let value = parse(br#"{"a": "0x0aFf", "b": true, "c": null}"#).unwrap();
    assert_eq!(value.get("a").unwrap().bytes(), Some(vec![10, 255]));
    assert!(value.get("b").unwrap().is_true() && value.get("c").unwrap().is_null());
    assert!(value.get("d").is_none() && value.items().is_empty());
}

#[test]
fn texts() {
    assert_eq!(
        again(r#""\" \\ \/ \n \u0041 é""#),
        "\"\\\" \\\\ / \\u000a A é\""
    );
    // One character that takes two escapes.
    assert_eq!(again(r#""\ud83d\ude00""#), "\"\u{1f600}\"");
    assert_eq!(again(r#""\ud83d""#), "error at 7");
    assert_eq!(again(r#""\ud83dA""#), "error at 7");
    assert_eq!(again(r#""\ude00""#), "error at 7");
}

#[test]
fn what_is_not_json() {
    for text in [
        "",
        "01",
        "1.",
        "-",
        "1e",
        "+1",
        "tru",
        "nul",
        "\"a",
        "\"\\x\"",
        "[1,]",
        "[1 2]",
        "{\"a\"}",
        "{\"a\":1,}",
        "{a:1}",
        "[",
        "{",
        "1 2",
        "\"\n\"",
    ] {
        assert!(parse(text.as_bytes()).is_err(), "{text}");
    }
    assert!(parse(b"\"\xff\"").is_err());
}

#[test]
fn nesting() {
    let nested = |levels: usize| "[".repeat(levels) + &"]".repeat(levels);
    assert!(parse(nested(129).as_bytes()).is_ok());
    assert!(parse(nested(130).as_bytes()).is_err());
    assert!(parse("[".repeat(1_000_000).as_bytes()).is_err());
}

#[test]
fn hexadecimal() {
    assert_eq!(hex("0x"), Some(vec![]));
    assert_eq!(hex("123"), Some(vec![1, 0x23]));
    assert_eq!(hex("0XabCD"), Some(vec![0xab, 0xcd]));
    assert_eq!(hex("0x1g"), None);
    assert_eq!(to_hex(&[0, 0xf1]), "0x00f1");
}
