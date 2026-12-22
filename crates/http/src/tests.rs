use crate::{Address, Response, Tls, get, host_name, post, post_to};

/// Reads an answer in pieces of one size.
fn read(answer: &[u8], size: usize) -> Result<Response, &'static str> {
    let mut response = Response::new(1 << 20);
    for piece in answer.chunks(size) {
        response.take(piece)?;
    }
    Ok(response)
}

#[test]
fn requests() {
    let address = Address::parse("http://localhost:8551", 1).unwrap();
    assert_eq!(address.host, "localhost:8551");
    assert_eq!(address.path, "/");
    assert_eq!(Address::parse("http://el/x", 8551).unwrap().host, "el:8551");
    let host = Address::parse("http://[::1]", 5052).unwrap().host;
    assert_eq!(host, "[::1]:5052");
    assert!(Address::parse("ftp://el", 1).is_none());
    assert_eq!(address.tls, None);
    assert!(Address::parse("http://user@el", 1).is_none());

    let request = String::from_utf8(post(&address, "T", "{}")).unwrap();
    assert!(request.starts_with("POST / HTTP/1.1\r\nHost: localhost:8551\r\n"));
    assert!(request.contains("Authorization: Bearer T\r\n"));
    assert!(request.ends_with("Content-Length: 2\r\n\r\n{}"));

    let address = Address::parse("http://cl:1/key", 5052).unwrap();
    let fields = [("Content-Type", "application/octet-stream"), ("X", "y")];
    assert_eq!(
        post_to(&address, "/eth", &fields, &[0, 255]),
        b"POST /key/eth HTTP/1.1\r\nHost: cl:1\r\nContent-Type: application/octet-stream\r\nX: y\r\nContent-Length: 2\r\n\r\n\0\xff"
    );

    for url in ["http://cl:1/key", "http://cl:1/key/"] {
        let address = Address::parse(url, 5052).unwrap();
        let request = String::from_utf8(get(&address, "/eth/v1", "text/plain")).unwrap();
        assert_eq!(
            request,
            "GET /key/eth/v1 HTTP/1.1\r\nHost: cl:1\r\nAccept: text/plain\r\n\r\n"
        );
    }
}

#[test]
fn fields() {
    let answer = b"HTTP/1.1 100 Continue\r\nA: 0\r\n\r\nHTTP/1.1 200 OK\r\nEth-Consensus-Version:  fulu \r\nA:\r\nContent-Length: 0\r\n\r\n";
    let response = read(answer, 7).unwrap();
    assert_eq!(response.field("eth-consensus-version"), Some("fulu"));
    assert_eq!(response.field("a"), Some(""));
    assert_eq!(response.field("b"), None);
}

#[test]
fn answers() {
    let long = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\ncontent-length: 5\r\n\r\nhello";
    let chunked = b"HTTP/1.1 401 Unauthorized\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\na;x=y\r\n0123456789\r\n0\r\nA: b\r\n\r\n";
    let continued = b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
    let empty = b"HTTP/1.1 204 No Content\r\n\r\n";
    for (answer, status, body) in [
        (&long[..], 200, &b"hello"[..]),
        (chunked, 401, b"abc0123456789"),
        (continued, 200, b"ok"),
        (empty, 204, b""),
    ] {
        for size in 1..answer.len() + 1 {
            let response = read(answer, size).unwrap();
            assert_eq!((response.status, &response.body[..]), (status, body));
            assert!(response.is_reusable());
        }
        // No start of it is complete, and closing doesn't make it so.
        for end in 0..answer.len() {
            let mut response = Response::new(100);
            assert_eq!(response.take(&answer[..end]), Ok(false), "{end}");
            assert!(!response.close());
        }
        let mut more = answer.to_vec();
        more.push(b'x');
        assert!(!read(&more, more.len()).unwrap().is_reusable());
    }
}

#[test]
fn answers_that_end_with_the_connection() {
    let mut response = read(b"HTTP/1.1 200 OK\r\n\r\nhello", 3).unwrap();
    assert!(!response.is_reusable());
    assert!(response.close());
    assert_eq!(response.body, b"hello");
    assert!(!response.is_reusable());
    let closing = b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 1\r\n\r\nx";
    assert!(!read(closing, 9).unwrap().is_reusable());
}

#[test]
fn bad_answers() {
    let long_line = [&b"HTTP/1.1 200 "[..], &[b'x'; 1 << 17]].concat();
    for bad in [
        &b"SPDY/3 200 OK\r\n\r\n"[..],
        b"HTTP/1.1 2x0 OK\r\n\r\n",
        b"HTTP/1.1 20000 OK\r\n\r\n",
        b"HTTP/1.1 200 OK\nContent-Length: 1\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Length: x\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Length: +1\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Length: 9999999\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nabc\r\n",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nz\r\n",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nfffffff\r\nabc",
        b"HTTP/1.1 200 OK\r\nno colon\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nA: \xff\r\n\r\n",
        &long_line,
    ] {
        if bad.windows(7).any(|part| part == b"fffffff") {
            // The length alone is no error, but so many bytes would be.
            let mut response = Response::new(2);
            assert!(response.take(bad).is_err());
            continue;
        }
        for size in [1, 7, bad.len()] {
            let text = String::from_utf8_lossy(&bad[..bad.len().min(80)]);
            assert!(read(bad, size).is_err(), "{text}");
        }
    }
}

/// The lines between chunks don't count as its head, however many there are.
#[test]
fn many_small_chunks() {
    let head = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
    let chunks = b"1\r\nx\r\n".repeat(50_000);
    let answer = [&head[..], &chunks, b"0\r\nA: b\r\n\r\n"].concat();
    for size in [1, 1000, answer.len()] {
        assert_eq!(read(&answer, size).unwrap().body, [b'x'; 50_000]);
    }
    // What comes after the last chunk does count.
    let trailer = b"A: b\r\n".repeat(20_000);
    let answer = [&head[..], b"0\r\n", &trailer, b"\r\n"].concat();
    assert_eq!(read(&answer, 1000).err(), Some("its head is too long"));
}

#[test]
fn secure_addresses() {
    let address = Address::parse("https://node.example/x", 5052).unwrap();
    assert_eq!(address.host, "node.example:443");
    assert_eq!(address.path, "/x");
    assert_eq!(address.tls, Some(Tls::of("node.example:443")));
    assert_eq!(address.tls.as_ref().unwrap().name, "node.example");
    let address = Address::parse("https://10.0.0.1:9000", 5052).unwrap();
    assert_eq!(address.host, "10.0.0.1:9000");
    assert_eq!(address.tls.as_ref().unwrap().name, "10.0.0.1");
    let address = Address::parse("https://[::1]:9000", 5052).unwrap();
    assert_eq!(address.tls.as_ref().unwrap().name, "::1");
    let address = Address::parse("https://[::1]", 5052).unwrap();
    assert_eq!(address.host, "[::1]:443");
    assert_eq!(address.tls.as_ref().unwrap().name, "::1");
    assert!(Address::parse("https://user@el", 1).is_none());

    let address = Address::parse("https://el", 1)
        .unwrap()
        .with_roots(Some("ca.pem"))
        .with_identity(Some(("me.pem", "me.key")));
    let tls = address.tls.unwrap();
    assert_eq!(tls.roots.as_deref(), Some("ca.pem"));
    assert_eq!(
        tls.identity,
        Some(("me.pem".to_string(), "me.key".to_string()))
    );
    // Nothing changes for http://
    let plain = Address::parse("http://el", 1)
        .unwrap()
        .with_roots(Some("ca.pem"));
    assert_eq!(plain.tls, None);

    assert_eq!(host_name("el:1"), "el");
    assert_eq!(host_name("el"), "el");
    assert_eq!(host_name("[::1]:2"), "::1");
}
