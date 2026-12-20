use crate::{YamlError, parse};

fn json(text: &str) -> String {
    match parse(text.as_bytes()) {
        Ok(value) => json::write(&value),
        Err(YamlError(at)) => format!("error at {at}"),
    }
}

#[test]
fn blocks() {
    assert_eq!(
        json("# About\na: 1\nb:\n  c: x y # z\n  d:\n  - 1\n  - -2\ne:\nf: 0x01\n"),
        r#"{"a":1,"b":{"c":"x y","d":[1,-2]},"e":null,"f":"0x01"}"#
    );
    assert_eq!(
        json("- a:\n    b: 1\n    c: true\n- {d: 2}\n-\n  e: 'it''s'\n"),
        r#"[{"a":{"b":1,"c":true}},{"d":2},{"e":"it's"}]"#
    );
}

#[test]
fn the_ends_of_a_document() {
    assert_eq!(json("# x\n---\n- a: 1\n"), r#"[{"a":1}]"#);
    assert_eq!(json("true\n...\n"), "true");
    assert_eq!(json("a: 1\n..."), json("a: 1"));
    assert!(parse(b"1\n... 2").is_err());
}

#[test]
fn values_on_the_next_line() {
    assert_eq!(
        json("- {block: \n    block_0x1, \n    valid: true}\n- u:\n    v: \n      w_1\n    x: 3\n"),
        r#"[{"block":"block_0x1","valid":true},{"u":{"v":"w_1","x":3}}]"#
    );
    assert_eq!(json("a: one\n  two\nb: 3\n"), r#"{"a":"one two","b":3}"#);
}

#[test]
fn flows() {
    assert_eq!(json("[]\n"), "[]");
    assert_eq!(
        json("{a: [1, 'b, c', {}], \"d\": null}"),
        r#"{"a":[1,"b, c",{}],"d":null}"#
    );
    assert_eq!(json("5\n"), "5");
    assert_eq!(
        json("- {a: b c \n    d, e: f\n    1}\n"),
        r#"[{"a":"b c d","e":"f 1"}]"#
    );
}

#[test]
fn what_cannot_be_read() {
    assert_eq!(json("{a: 1"), "error at 5");
    assert_eq!(json("'a"), "error at 2");
    assert_eq!(json("a: 1\n b: 2\n"), "error at 6");
    let deep = "[".repeat(100_000);
    assert!(parse(deep.as_bytes()).is_err());
}
