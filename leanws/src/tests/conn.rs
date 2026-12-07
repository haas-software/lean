//! De eigen gevallen van de verbinding: rollen en maskers, lengtes, splitsen,
//! de rij en haar grens, de pong, de close in alle volgordes, en de
//! voorbeelden van RFC 6455 §5.7.

use super::*;
use crate::frame::{self, Frame, Opcode};
use crate::{Control, MAX_REASON, SendError, State, Why};

/// RFC 6455 §5.7: de voorbeeldframes, beide kanten op.
#[test]
fn rfc_examples() {
    // Een ongemaskeerd "Hello" van een server, gelezen door een client.
    let hello = [0x81, 0x05, 0x48, 0x65, 0x6c, 0x6c, 0x6f];
    assert_eq!(
        frames_as(Role::Client, &hello),
        vec![Frame::Message(Message::Text("Hello".into()))]
    );
    // Gemaskeerd van een client.
    let masked = [
        0x81, 0x85, 0x37, 0xfa, 0x21, 0x3d, 0x7f, 0x9f, 0x4d, 0x51, 0x58,
    ];
    let mut s = server();
    assert_eq!(feed_bytes(&mut s, &masked), (vec![text("Hello")], None));
    let mut out = Vec::new();
    frame::encode(&mut out, Role::Client, Opcode::Text, b"Hello", M).unwrap();
    assert_eq!(out, masked);
    out.clear();
    frame::encode(&mut out, Role::Server, Opcode::Text, b"Hello", M).unwrap();
    assert_eq!(out, hello);
    // Gefragmenteerd: "Hel" en "lo".
    let frags = [0x01, 0x03, 0x48, 0x65, 0x6c, 0x80, 0x02, 0x6c, 0x6f];
    assert_eq!(
        frames_as(Role::Client, &frags),
        vec![Frame::Message(Message::Text("Hello".into()))]
    );
    // Een ongemaskeerde ping "Hello".
    let ping = [0x89, 0x05, 0x48, 0x65, 0x6c, 0x6c, 0x6f];
    assert_eq!(
        frames_as(Role::Client, &ping),
        vec![Frame::Ping(Control::new(b"Hello").unwrap())]
    );
    // 256 bytes en 64 KiB binair.
    let mut s = server();
    s.send_binary(&[0; 256]).unwrap();
    assert_eq!(&drain(&mut s)[..4], &[0x82, 0x7e, 0x01, 0x00]);
    s.send_binary(&vec![0; 65536]).unwrap();
    assert_eq!(&drain(&mut s)[..10], &[0x82, 0x7f, 0, 0, 0, 0, 0, 1, 0, 0]);
}

/// Een server weigert een ongemaskeerd frame, een client een gemaskeerd.
#[test]
fn masks_per_role() {
    let mut s = server();
    let (_, err) = feed(&mut s, &raw(0x81, b"x", None));
    assert_eq!(err, Some(Error::Protocol(Why::Unmasked)));
    let mut cl = Conn::client(wide(), [7; 16]);
    let (_, err) = feed(&mut cl, &raw(0x81, b"x", Some(M)));
    assert_eq!(err, Some(Error::Protocol(Why::Masked)));
    // En de client stuurt zijn close met masker.
    let wire = drain(&mut cl);
    assert_eq!(wire[1] & 0x80, 0x80);
    assert_eq!(
        sent_close(&frames_as(Role::Server, &wire)),
        Some(Some(1002))
    );
}

/// Elke client-frame heeft een ander masker, uit het geheim; een server
/// leest ze allemaal.
#[test]
fn client_masks_are_fresh() {
    let mut cl = Conn::client(wide(), [1; 16]);
    for i in 0..40 {
        cl.send_text(&format!("m{i}")).unwrap();
    }
    cl.ping(b"p").unwrap();
    let wire = drain(&mut cl);
    let mut masks = Vec::new();
    let mut at = 0;
    while at < wire.len() {
        let len = frame::frame_len_at(&wire[at..]).unwrap();
        masks.push(wire[at + 2..at + 6].to_vec());
        at += len;
    }
    assert_eq!(masks.len(), 41);
    let mut unique = masks.clone();
    unique.sort();
    unique.dedup();
    assert_eq!(unique.len(), masks.len(), "een masker kwam twee keer");
    assert!(masks.iter().all(|m| m != &[0, 0, 0, 0]));
    let frames = frames_as(Role::Server, &wire);
    assert_eq!(frames[39], Frame::Message(Message::Text("m39".into())));
    // Een ander geheim geeft andere maskers.
    let mut other = Conn::client(wide(), [2; 16]);
    other.send_text("m0").unwrap();
    assert_ne!(drain(&mut other)[2..6], masks[0][..]);
}

/// Een lengte in een langere vorm dan nodig, en een 64-bits lengte met het
/// hoogste bit, zijn 1002 (RFC 6455 §5.2).
#[test]
fn lengths_minimal_and_top_bit() {
    let cases: [(Vec<u8>, Why); 3] = [
        (vec![0x82, 0x80 | 126, 0, 125], Why::NonMinimalLength),
        (
            vec![0x82, 0x80 | 127, 0, 0, 0, 0, 0, 0, 0xff, 0xff],
            Why::NonMinimalLength,
        ),
        (
            vec![0x82, 0x80 | 127, 0x80, 0, 0, 0, 0, 0, 0, 0],
            Why::LengthTopBit,
        ),
    ];
    for (head, why) in cases {
        let mut bytes = head;
        bytes.extend_from_slice(&M);
        let mut s = server();
        let (_, err) = feed(&mut s, &bytes);
        assert_eq!(err, Some(Error::Protocol(why)));
        assert_eq!(sent_close(&out_frames(&mut s)), Some(Some(1002)));
    }
}

/// Elke splitsing van een bytestroom geeft dezelfde gebeurtenissen.
#[test]
fn any_split_same_events() {
    let mut bytes = c(1, b"one");
    bytes.extend(frag(2, &[1, 2, 3], false));
    bytes.extend(c(9, b"ping"));
    bytes.extend(frag(0, &[4; 300], true));
    bytes.extend(c(10, b"pong"));
    bytes.extend(c(1, "\u{20ac}uro".as_bytes()));
    bytes.extend(close_frame(1001, b"bye"));
    let mut whole = server();
    let (want, err) = feed(&mut whole, &bytes);
    assert_eq!(err, None);
    assert_eq!(want.len(), 5);
    for split in 0..=bytes.len() {
        let mut s = server();
        let (got, err) = feed_in(&mut s, &[&bytes[..split], &bytes[split..]]);
        assert_eq!((got, err), (want.clone(), None), "split {split}");
    }
    let mut s = server();
    assert_eq!(feed_bytes(&mut s, &bytes), (want, None));
}

/// UTF-8 wordt op het hele bericht getoetst: een codepunt over twee
/// fragmenten is goed.
#[test]
fn utf8_across_fragments() {
    let euro = "\u{20ac}".as_bytes();
    let mut bytes = frag(1, &euro[..1], false);
    bytes.extend(frag(0, &euro[1..2], false));
    bytes.extend(frag(0, &euro[2..], true));
    let mut s = server();
    assert_eq!(feed(&mut s, &bytes), (vec![text("\u{20ac}")], None));
    // Maar een half codepunt aan het eind niet.
    let mut bytes = frag(1, b"ok", false);
    bytes.extend(frag(0, &euro[..2], true));
    fails_with(&bytes, 1007);
}

/// De rij is begrensd: wat niet past is `Full`, verandert niets, en past
/// weer zodra er geschreven is.
#[test]
fn queue_is_bounded() {
    let mut s = Conn::server(Limits {
        message: 1024,
        queued: 1000,
    });
    s.send_binary(&[0; 400]).unwrap();
    s.send_binary(&[0; 400]).unwrap();
    assert_eq!(s.queued(), 2 * 404);
    let full = s.send_binary(&[0; 400]);
    assert_eq!(
        full,
        Err(SendError::Full {
            queued: 808,
            limit: 1000
        })
    );
    assert_eq!(s.queued(), 808);
    assert_eq!(s.state(), State::Open);
    let n = s.to_write().len();
    s.wrote(n);
    assert_eq!(s.queued(), 0);
    s.send_binary(&[0; 400]).unwrap();
    // Een ping telt mee, en mag niet boven 125 bytes.
    assert_eq!(s.ping(&[0; 126]), Err(SendError::Control));
}

/// Een rij die nooit helemaal leeg raakt, groeit niet: het geschreven deel
/// wordt weggeschoven.
#[test]
fn queue_compacts() {
    let mut s = Conn::server(Limits {
        message: 1024,
        queued: 10_000,
    });
    let mut wire = Vec::new();
    for _ in 0..1000 {
        s.send_binary(&[7; 96]).unwrap();
        // Schrijf alles behalve de laatste paar bytes.
        let w = s.to_write();
        let n = w.len() - 3;
        wire.extend_from_slice(&w[..n]);
        s.wrote(n);
    }
    assert!(s.queued() <= 200, "{}", s.queued());
    wire.extend(drain(&mut s));
    let frames = frames_as(Role::Client, &wire);
    assert_eq!(frames.len(), 1000);
    assert!(
        frames
            .iter()
            .all(|f| *f == Frame::Message(Message::Binary(vec![7; 96])))
    );
}

/// Een pong wacht niet achter de rij: hij gaat op de eerstvolgende
/// framegrens; tien pings geven hoogstens één wachtende pong, met de
/// laatste payload.
#[test]
fn pong_at_frame_boundary_and_coalesced() {
    let mut s = server();
    s.send_binary(&[1; 1000]).unwrap();
    s.send_binary(&[2; 1000]).unwrap();
    // Het eerste frame is half weg.
    s.wrote(500);
    let pings: Vec<u8> = (0..10u8).flat_map(|i| c(9, &[i])).collect();
    assert_eq!(feed(&mut s, &pings), (vec![], None));
    // Nu eerst de rest van frame één, dan de pong, dan frame twee.
    assert_eq!(s.to_write().len(), 1004 - 500);
    let wire = drain(&mut s);
    let tail = &wire[504..];
    let frames = frames_as(Role::Client, tail);
    assert_eq!(
        frames,
        vec![
            Frame::Pong(Control::new(&[9]).unwrap()),
            Frame::Message(Message::Binary(vec![2; 1000])),
        ]
    );
}

/// Een close van de eigenaar gaat achter de rij; daarna mag er niets meer,
/// pings van de peer krijgen geen pong meer, maar berichten van de peer
/// komen nog aan tot zijn close.
#[test]
fn our_close_after_queue() {
    let mut s = server();
    s.send_text("first").unwrap();
    s.close(1000, "done").unwrap();
    assert_eq!(s.state(), State::Closing);
    assert_eq!(s.send_text("late"), Err(SendError::Closing));
    assert_eq!(s.close(1000, ""), Err(SendError::Closing));
    let mut bytes = c(1, b"still");
    bytes.extend(c(9, b"no pong"));
    assert_eq!(feed(&mut s, &bytes), (vec![text("still")], None));
    let frames = out_frames(&mut s);
    assert_eq!(
        frames,
        vec![
            Frame::Message(Message::Text("first".into())),
            Frame::Close(Some(Close::new(1000, "done").unwrap())),
        ]
    );
    assert_eq!(s.state(), State::Closing);
    let (events, _) = feed(&mut s, &close_frame(1000, b""));
    assert_eq!(events, vec![Event::Closed(Some(Close::code_only(1000)))]);
    assert_eq!(s.state(), State::Closed);
    assert!(drain(&mut s).is_empty(), "geen echo na onze eigen close");
}

/// De echo van een close wacht op het frame dat half weg is, en wat daarna
/// in de rij stond, vervalt; de verbinding is dicht als de echo weg is.
#[test]
fn echo_after_current_frame() {
    let mut s = server();
    s.send_binary(&[1; 300]).unwrap();
    s.send_binary(&[2; 300]).unwrap();
    s.wrote(100);
    let (events, _) = feed(&mut s, &close_frame(1001, b"going"));
    assert_eq!(
        events,
        vec![Event::Closed(Some(Close::new(1001, "going").unwrap()))]
    );
    assert_eq!(s.state(), State::Closing);
    // Eerst de rest van het eerste frame, dan de echo met alleen de code.
    assert_eq!(s.to_write().len(), 304 - 100);
    let wire = drain(&mut s);
    assert_eq!(wire.len(), 204 + 4);
    assert_eq!(&wire[204..], &[0x88, 2, 0x03, 0xe9]);
    assert_eq!(s.state(), State::Closed);
}

/// Een protocolfout midden in het schrijven: de close met de foutcode gaat
/// na het lopende frame, en een close van de eigenaar die nog wachtte,
/// wijkt.
#[test]
fn failure_replaces_pending_close() {
    let mut s = server();
    s.send_binary(&[1; 300]).unwrap();
    s.send_binary(&[2; 300]).unwrap();
    s.close(1000, "").unwrap();
    s.wrote(10);
    let (_, err) = feed(&mut s, &raw(0x81, b"x", None));
    assert_eq!(err, Some(Error::Protocol(Why::Unmasked)));
    let wire = drain(&mut s);
    assert_eq!(wire.len(), 294 + 4);
    assert_eq!(&wire[294..], &[0x88, 2, 0x03, 0xea]);
    assert_eq!(s.state(), State::Closed);
    // Daarna neemt hij alles en levert niets.
    assert_eq!(feed(&mut s, &c(1, b"x")), (vec![], None));
}

/// Einde van de stroom: dicht, niets meer te schrijven.
#[test]
fn peer_left() {
    let mut s = server();
    s.send_text("x").unwrap();
    s.peer_left();
    assert_eq!(s.state(), State::Closed);
    assert!(s.to_write().is_empty());
    assert_eq!(s.send_text("y"), Err(SendError::Closing));
}

/// Onze eigen close: alleen codes die op de draad mogen, en een reden die
/// op een tekengrens wordt afgekapt.
#[test]
fn close_code_and_reason() {
    let mut s = server();
    for bad in [0, 999, 1005, 1006, 1015, 2000, 5000] {
        assert_eq!(s.close(bad, ""), Err(SendError::Code(bad)));
    }
    assert_eq!(s.state(), State::Open);
    let reason = "\u{e9}".repeat(62);
    assert_eq!(reason.len(), 124);
    s.close(4000, &reason).unwrap();
    let frames = out_frames(&mut s);
    let Some(Frame::Close(Some(c))) = frames.last() else {
        panic!("{frames:?}");
    };
    assert_eq!(c.code(), 4000);
    assert_eq!(c.reason().len(), 122);
    assert!(c.reason().len() <= MAX_REASON);
}

/// `frame::encode` stuurt alleen wat deze kant mag sturen.
#[test]
fn encode_refuses() {
    let mut out = Vec::new();
    let r = Role::Server;
    assert_eq!(
        frame::encode(&mut out, r, Opcode::Continuation, b"", M),
        Err(SendError::Invalid)
    );
    assert_eq!(
        frame::encode(&mut out, r, Opcode::Text, b"\xff", M),
        Err(SendError::Invalid)
    );
    assert_eq!(
        frame::encode(&mut out, r, Opcode::Ping, &[0; 126], M),
        Err(SendError::Control)
    );
    assert_eq!(
        frame::encode(&mut out, r, Opcode::Close, b"x", M),
        Err(SendError::Invalid)
    );
    assert_eq!(
        frame::encode(&mut out, r, Opcode::Close, &1005u16.to_be_bytes(), M),
        Err(SendError::Invalid)
    );
    assert!(out.is_empty());
    frame::encode(&mut out, r, Opcode::Close, &1000u16.to_be_bytes(), M).unwrap();
    assert_eq!(out, [0x88, 2, 0x03, 0xe8]);
}

/// De decoder alleen: een fout blijft, een close sluit hem af.
#[test]
fn decoder_errors_stick() {
    let mut d = frame::Decoder::new(Role::Server, 100);
    let bad = raw(0x81 | 0x40, b"x", Some(M));
    let mut rest = &bad[..];
    let e = d.decode(&mut rest).unwrap_err();
    assert_eq!(e, Error::Protocol(Why::Reserved));
    let more = c(1, b"x");
    let mut rest = &more[..];
    assert_eq!(d.decode(&mut rest), Err(e));
    let mut d = frame::Decoder::new(Role::Server, 100);
    let mut bytes = close_frame(1000, b"");
    bytes.extend(c(1, b"after"));
    let mut rest = &bytes[..];
    assert!(matches!(d.decode(&mut rest), Ok(Some(Frame::Close(_)))));
    assert_eq!(d.decode(&mut rest), Ok(None));
    assert!(rest.is_empty());
}

/// Een leeg groot bericht geeft zijn geheugen terug.
#[test]
fn large_queue_gives_memory_back() {
    let mut s = server();
    s.send_binary(&vec![0; 1 << 20]).unwrap();
    drain(&mut s);
    assert_eq!(s.queued(), 0);
    s.send_text("small").unwrap();
    assert_eq!(drain(&mut s).len(), 7);
}
