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
    assert_eq!(hex("0123"), Some(vec![1, 0x23]));
    // A digit got lost.
    for odd in ["123", "0x123", "0", "0x0"] {
        assert_eq!(hex(odd), None, "{odd}");
    }
    assert_eq!(hex("0XabCD"), Some(vec![0xab, 0xcd]));
    assert_eq!(hex("0x1g"), None);
    assert_eq!(to_hex(&[0, 0xf1]), "0x00f1");
}

/// What `hex` did before it read many digits at once.
fn one_by_one(text: &str) -> Option<Vec<u8>> {
    let digits = text
        .strip_prefix("0x")
        .or(text.strip_prefix("0X"))
        .unwrap_or(text);
    let digits: Vec<u8> = digits
        .chars()
        .map(|digit| digit.to_digit(16).map(|value| value as u8))
        .collect::<Option<_>>()?;
    if digits.len() % 2 == 1 {
        return None;
    }
    Some(
        digits
            .chunks(2)
            .map(|pair| pair[0] << 4 | pair[1])
            .collect(),
    )
}

#[test]
fn hexadecimal_digits_anywhere() {
    for byte in 0..=255u8 {
        let other = char::from(byte);
        for text in [
            format!("0x{other}0"),
            format!("0x0{other}"),
            format!("{other}"),
            format!("{other}12"),
            format!("12{other}"),
            format!("0x{other}{other}"),
        ] {
            assert_eq!(hex(&text), one_by_one(&text), "{text:?}");
        }
    }
    let long: String = (0..4099)
        .map(|i| ['0', '7', 'a', 'F', 'c', '9'][i % 6])
        .collect();
    for size in [0, 1, 2, 3, 64, 65, 4098, 4099] {
        let text = format!("0x{}", &long[..size]);
        assert_eq!(hex(&text), one_by_one(&text));
        let count = (size % 2 == 0).then_some(size / 2);
        assert_eq!(hex(&text).map(|bytes| bytes.len()), count);
        for wrong in [0, size / 2, size.saturating_sub(1)] {
            if wrong < size {
                let mut spoiled = text.clone().into_bytes();
                spoiled[2 + wrong] = b'x';
                assert_eq!(hex(&String::from_utf8(spoiled).unwrap()), None);
            }
        }
    }
}
