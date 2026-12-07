//! De openingshandshake: de accept van RFC 6455 §1.3, het verzoek aan de
//! serverkant, en het verzoek en het antwoord aan de clientkant.

use crate::handshake::{
    BuildError, ClientRequest, Key, Refusal, Refused, accept, check_request, check_response,
    head_end, request, response,
};

/// De sleutel van RFC 6455 §1.3 en zijn accept.
const KEY: &str = "dGhlIHNhbXBsZSBub25jZQ==";
const ACCEPT: &str = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=";

/// De nonce achter [`KEY`].
const NONCE: [u8; 16] = *b"the sample nonce";

#[test]
fn accept_of_the_rfc() {
    assert_eq!(accept(KEY).unwrap().as_str(), ACCEPT);
    let k = Key::new(NONCE);
    assert_eq!(k.as_str(), KEY);
    assert_eq!(k.accept().as_str(), ACCEPT);
    // Niet canoniek, niet 16 bytes, geen base64: geweigerd.
    for bad in [
        "dGhlIHNhbXBsZSBub25jZR==",
        "dGhlIHNhbXBsZSBub25jZQ",
        "dGhlIHNhbXBsZSBub25jZWE=",
        "dGhlIHNhbXBsZSBub25jZQ=x",
        "dGhlIHNhbXBsZSBub25jZ*==",
        "not-a-websocket-key",
        "",
    ] {
        assert_eq!(accept(bad), Err(Refusal::Key), "{bad}");
    }
}

/// Base64 van elke nonce gaat heen en terug.
#[test]
fn keys_round_trip() {
    for i in 0..=255u8 {
        let nonce = [
            i,
            i ^ 0x5a,
            0,
            255,
            i,
            1,
            2,
            3,
            4,
            5,
            6,
            7,
            8,
            9,
            i,
            0xff - i,
        ];
        let k = Key::new(nonce);
        assert_eq!(crate::b64::decode16(k.as_str().as_bytes()), Some(nonce));
        assert!(accept(k.as_str()).is_ok());
    }
}

/// Een getter over een lijst koppen, hoofdletterongevoelig.
fn getter<'a>(headers: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<&'a str> {
    move |name| {
        headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| *v)
    }
}

const GOOD: [(&str, &str); 4] = [
    ("upgrade", "WebSocket"),
    ("Connection", "keep-alive, Upgrade"),
    ("Sec-WebSocket-Version", "13"),
    ("sec-websocket-key", KEY),
];

#[test]
fn server_checks_request() {
    let up = check_request("GET", getter(&GOOD)).unwrap();
    assert_eq!(up.accept.as_str(), ACCEPT);
    assert_eq!(up.origin, None);
    assert_eq!(check_request("get", getter(&GOOD)), Err(Refusal::Method));
    assert_eq!(check_request("POST", getter(&GOOD)), Err(Refusal::Method));
    let without = |i: usize| -> Vec<(&str, &str)> {
        GOOD.iter()
            .enumerate()
            .filter(|(j, _)| *j != i)
            .map(|(_, h)| *h)
            .collect()
    };
    let cases = [
        Refusal::Upgrade,
        Refusal::Connection,
        Refusal::Version,
        Refusal::Key,
    ];
    for (i, want) in cases.into_iter().enumerate() {
        let h = without(i);
        assert_eq!(check_request("GET", getter(&h)), Err(want));
    }
    let mut v8 = GOOD;
    v8[2].1 = "8";
    let r = check_request("GET", getter(&v8)).unwrap_err();
    assert_eq!((r, r.status()), (Refusal::Version, 426));
    assert_eq!(Refusal::Key.status(), 400);
    // Een sleutel die twee keer kwam, is gevouwen tot een lijst: geweigerd.
    let mut twice = GOOD;
    let folded = format!("{KEY}, {KEY}");
    twice[3].1 = &folded;
    assert_eq!(check_request("GET", getter(&twice)), Err(Refusal::Key));
}

#[test]
fn server_exposes_origin_and_picks_protocol() {
    let mut h = GOOD.to_vec();
    h.push(("Origin", "https://example.com"));
    h.push(("Sec-WebSocket-Protocol", "chat, superchat"));
    let up = check_request("GET", getter(&h)).unwrap();
    assert_eq!(up.origin, Some("https://example.com"));
    assert_eq!(up.offered().collect::<Vec<_>>(), ["chat", "superchat"]);
    assert_eq!(up.pick(&["superchat", "chat"]), Some("superchat"));
    assert_eq!(up.pick(&["other"]), None);
    let mut out = Vec::new();
    response(&mut out, &up.accept, Some("superchat")).unwrap();
    assert_eq!(
        String::from_utf8(out.clone()).unwrap(),
        format!(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
             Sec-WebSocket-Accept: {ACCEPT}\r\nSec-WebSocket-Protocol: superchat\r\n\r\n"
        )
    );
    let before = out.len();
    assert_eq!(
        response(&mut out, &up.accept, Some("a b")),
        Err(BuildError::Protocol)
    );
    assert_eq!(out.len(), before);
}

#[test]
fn client_request_is_exact() {
    let mut out = Vec::new();
    let req = ClientRequest {
        host: "[::1]:8080",
        path: "/v3/ws?sample_rate=8000",
        origin: Some("http://localhost"),
        protocols: &["chat", "v2.json"],
        headers: &[("Authorization", "the-key")],
    };
    request(&mut out, &req, &Key::new(NONCE)).unwrap();
    assert_eq!(
        String::from_utf8(out).unwrap(),
        format!(
            "GET /v3/ws?sample_rate=8000 HTTP/1.1\r\nHost: [::1]:8080\r\nUpgrade: websocket\r\n\
             Connection: Upgrade\r\nSec-WebSocket-Key: {KEY}\r\nSec-WebSocket-Version: 13\r\n\
             Origin: http://localhost\r\nSec-WebSocket-Protocol: chat, v2.json\r\n\
             Authorization: the-key\r\n\r\n"
        )
    );
}

/// CR, LF en controletekens komen nooit in de kop; de koppen van de
/// handshake zijn van de crate; bij een weigering blijft de buffer leeg.
#[test]
fn client_request_refuses_injection() {
    let key = Key::new(NONCE);
    let base = ClientRequest {
        host: "example.com",
        path: "/",
        ..ClientRequest::default()
    };
    let cases: Vec<(ClientRequest<'_>, BuildError)> = vec![
        (ClientRequest { host: "", ..base }, BuildError::Host),
        (
            ClientRequest {
                host: "a\r\nX: y",
                ..base
            },
            BuildError::Host,
        ),
        (
            ClientRequest {
                host: "user@host",
                ..base
            },
            BuildError::Host,
        ),
        (
            ClientRequest {
                host: "host/path",
                ..base
            },
            BuildError::Host,
        ),
        (ClientRequest { path: "x", ..base }, BuildError::Path),
        (
            ClientRequest {
                path: "/a b",
                ..base
            },
            BuildError::Path,
        ),
        (
            ClientRequest {
                path: "/a\r\nX: y",
                ..base
            },
            BuildError::Path,
        ),
        (
            ClientRequest {
                path: "/a#frag",
                ..base
            },
            BuildError::Path,
        ),
        (
            ClientRequest {
                origin: Some("a\nb"),
                ..base
            },
            BuildError::HeaderValue,
        ),
        (
            ClientRequest {
                protocols: &["a b"],
                ..base
            },
            BuildError::Protocol,
        ),
        (
            ClientRequest {
                headers: &[("X-A", "v\r\nX-B: w")],
                ..base
            },
            BuildError::HeaderValue,
        ),
        (
            ClientRequest {
                headers: &[("X A", "v")],
                ..base
            },
            BuildError::HeaderName,
        ),
        (
            ClientRequest {
                headers: &[("", "v")],
                ..base
            },
            BuildError::HeaderName,
        ),
        (
            ClientRequest {
                headers: &[("host", "evil")],
                ..base
            },
            BuildError::Reserved,
        ),
        (
            ClientRequest {
                headers: &[("Sec-WebSocket-Extensions", "permessage-deflate")],
                ..base
            },
            BuildError::Reserved,
        ),
        (
            ClientRequest {
                headers: &[("Content-Length", "0")],
                ..base
            },
            BuildError::Reserved,
        ),
    ];
    for (req, want) in cases {
        let mut out = Vec::new();
        assert_eq!(request(&mut out, &req, &key), Err(want), "{req:?}");
        assert!(out.is_empty());
    }
}

/// Een goed antwoord, gevonden met `head_end`, en wat erna kwam.
fn ok_head(extra: &str) -> String {
    format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
         Sec-WebSocket-Accept: {ACCEPT}\r\n{extra}\r\n"
    )
}

#[test]
fn client_checks_response() {
    let key = Key::new(NONCE);
    let head = ok_head("");
    let mut bytes = head.clone().into_bytes();
    bytes.extend_from_slice(&[0x81, 0x00]);
    let end = head_end(&bytes).unwrap();
    assert_eq!(end, head.len());
    assert_eq!(check_response(&bytes[..end], &key, &[]), Ok(None));
    let with = ok_head("Sec-WebSocket-Protocol: chat\r\n");
    assert_eq!(
        check_response(with.as_bytes(), &key, &["chat"]),
        Ok(Some("chat"))
    );
    let cases: Vec<(String, Refused)> = vec![
        (
            "HTTP/1.1 401 Unauthorized\r\n\r\n".into(),
            Refused::Status(401),
        ),
        (
            "HTTP/1.1 409 Conflict\r\nContent-Length: 0\r\n\r\n".into(),
            Refused::Status(409),
        ),
        ("HTTP/1.1 200 OK\r\n\r\n".into(), Refused::Status(200)),
        ("HTTP/1.0 101 Switching\r\n\r\n".into(), Refused::Malformed),
        ("HTTP/1.1 101x\r\n\r\n".into(), Refused::Malformed),
        (
            ok_head("").replace("\r\nUpgrade", "\nUpgrade"),
            Refused::Malformed,
        ),
        (ok_head("Bad Name: x\r\n"), Refused::Malformed),
        (
            ok_head("").replace("Upgrade: websocket\r\n", ""),
            Refused::Upgrade,
        ),
        (
            ok_head("").replace("Connection: Upgrade\r\n", ""),
            Refused::Connection,
        ),
        (ok_head("").replace("s3p", "x3p"), Refused::Accept),
        (
            ok_head(&format!("Sec-WebSocket-Accept: {ACCEPT}\r\n")),
            Refused::Accept,
        ),
        (
            ok_head("Sec-WebSocket-Extensions: permessage-deflate\r\n"),
            Refused::Extension,
        ),
        (
            ok_head("Sec-WebSocket-Protocol: chat\r\n"),
            Refused::Protocol,
        ),
        (
            ok_head("Sec-WebSocket-Protocol: a\r\nSec-WebSocket-Protocol: a\r\n"),
            Refused::Protocol,
        ),
    ];
    for (head, want) in cases {
        assert_eq!(
            check_response(head.as_bytes(), &key, &["a"]),
            Err(want),
            "{head:?}"
        );
    }
    // Een ander antwoord op een andere sleutel.
    let other = Key::new([0; 16]);
    assert_eq!(
        check_response(ok_head("").as_bytes(), &other, &[]),
        Err(Refused::Accept)
    );
    assert_eq!(head_end(b"HTTP/1.1 101\r\n"), None);
}
