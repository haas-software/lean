//! De Autobahn-groepen 1-7 en 9, overgezet als bytes tegen een server-`Conn`.
//!
//! De nummers volgen de Autobahn-testsuite (fuzzingclient); per geval
//! dezelfde invoer en dezelfde verwachting, zonder netwerk. De echte
//! fuzzingclient tegen een voorbeeldserver is de releasegate (KAM.md).

use super::*;
use crate::frame::Frame;
use crate::{Control, Message, State};

/// Payloadgroottes van 1.1 en 1.2.
const SIZES: [usize; 7] = [0, 125, 126, 127, 128, 65535, 65536];

/// 1.1.1-1.1.8: tekst van elke grootte, in één keer en in stukken van 997
/// bytes, en terug van de server in de juiste lengtevorm.
#[test]
fn case_1_1_text() {
    for n in SIZES {
        let payload = "*".repeat(n);
        let bytes = c(1, payload.as_bytes());
        for chunk in [bytes.len(), 997, 1] {
            if chunk == 1 && n > 128 {
                continue;
            }
            let mut s = server();
            let pieces: Vec<&[u8]> = bytes.chunks(chunk.max(1)).collect();
            let (events, err) = feed_in(&mut s, &pieces);
            assert_eq!(
                (events, err),
                (vec![text(&payload)], None),
                "{n} per {chunk}"
            );
            s.send_text(&payload).unwrap();
            let frames = out_frames(&mut s);
            assert_eq!(frames, vec![Frame::Message(Message::Text(payload.clone()))]);
        }
    }
}

/// 1.2.1-1.2.8: hetzelfde binair.
#[test]
fn case_1_2_binary() {
    for n in SIZES {
        let payload = vec![0xfe; n];
        let mut s = server();
        let (events, err) = feed(&mut s, &c(2, &payload));
        assert_eq!((events, err), (vec![binary(&payload)], None));
        s.send_binary(&payload).unwrap();
        let wire = drain(&mut s);
        let head = match n {
            0..=125 => 2,
            126..=65535 => 4,
            _ => 10,
        };
        assert_eq!(wire.len(), head + n, "minimale lengtevorm voor {n}");
        assert_eq!(
            frames_as(Role::Client, &wire),
            vec![Frame::Message(Message::Binary(payload))]
        );
    }
}

/// De pongs die een server schreef.
fn pongs(frames: &[Frame]) -> Vec<Vec<u8>> {
    frames
        .iter()
        .filter_map(|f| match f {
            Frame::Pong(p) => Some(p.as_bytes().to_vec()),
            _ => None,
        })
        .collect()
}

/// 2.1-2.4, 2.6: een ping met 0 en 125 bytes (tekst en binair, ook byte
/// voor byte) krijgt een pong met dezelfde payload.
#[test]
fn case_2_ping_answered() {
    let payloads: [&[u8]; 4] = [
        b"",
        b"Hello, world!",
        &[0, 0xff, 0xfe, 0xfd, 0xfc, 0xfb, 0, 0xff],
        &[0xfe; 125],
    ];
    for p in payloads {
        for bytewise in [false, true] {
            let mut s = server();
            let bytes = c(9, p);
            let (events, err) = if bytewise {
                feed_bytes(&mut s, &bytes)
            } else {
                feed(&mut s, &bytes)
            };
            assert_eq!((events, err), (vec![], None));
            assert_eq!(pongs(&out_frames(&mut s)), vec![p.to_vec()]);
        }
    }
}

/// 2.5: een ping met 126 bytes is 1002.
#[test]
fn case_2_5_ping_too_long() {
    let mut bytes = vec![0x89, 0x80 | 126, 0, 126];
    bytes.extend_from_slice(&M);
    bytes.extend_from_slice(&[0; 126]);
    fails_with(&bytes, 1002);
}

/// 2.7-2.9: een ongevraagde pong is alleen een levensteken; een ping erna
/// krijgt zijn pong.
#[test]
fn case_2_7_unsolicited_pong() {
    let mut s = server();
    let mut bytes = c(10, b"");
    bytes.extend(c(10, b"unsolicited pong payload"));
    bytes.extend(c(9, b"ping payload"));
    let (events, err) = feed(&mut s, &bytes);
    assert_eq!(err, None);
    assert_eq!(
        events,
        vec![
            Event::Pong(Control::new(b"").unwrap()),
            Event::Pong(Control::new(b"unsolicited pong payload").unwrap()),
        ]
    );
    assert_eq!(pongs(&out_frames(&mut s)), vec![b"ping payload".to_vec()]);
}

/// 2.10, 2.11: tien pings in één read (en byte voor byte) geven een
/// begrensd aantal pongs, en de laatste draagt de laatste payload (RFC
/// 6455 §5.5.3 staat toe alleen de laatste te beantwoorden).
#[test]
fn case_2_10_ten_pings() {
    for bytewise in [false, true] {
        let mut s = server();
        let bytes: Vec<u8> = (0..10u8)
            .flat_map(|i| c(9, format!("payload-{i}").as_bytes()))
            .collect();
        let (_, err) = if bytewise {
            feed_bytes(&mut s, &bytes)
        } else {
            feed(&mut s, &bytes)
        };
        assert_eq!(err, None);
        let got = pongs(&out_frames(&mut s));
        assert!(!got.is_empty() && got.len() <= 2, "{got:?}");
        assert_eq!(got.last().unwrap(), b"payload-9");
    }
}

/// 3.1-3.7: elke RSV-waarde, op tekst, binair, ping en close, ook midden
/// in de stroom na een geldig bericht (dat dan wel aankomt): 1002.
#[test]
fn case_3_reserved_bits() {
    for rsv in 1..=7u8 {
        for op in [1u8, 2, 9, 8] {
            let mut bytes = c(1, b"Hello, world!");
            let payload: &[u8] = if op == 8 { &[3, 0xe8] } else { b"Hello" };
            bytes.extend(raw(0x80 | (rsv << 4) | op, payload, Some(M)));
            bytes.extend(c(9, b""));
            let events = fails_with(&bytes, 1002);
            assert_eq!(events, vec![text("Hello, world!")], "rsv {rsv} op {op}");
        }
    }
}

/// 4.1.x en 4.2.x: de gereserveerde opcodes 3-7 en 11-15, leeg, met
/// payload, en na een geldig bericht: 1002.
#[test]
fn case_4_reserved_opcodes() {
    for op in (3..=7u8).chain(11..=15) {
        fails_with(&c(op, b""), 1002);
        fails_with(&c(op, b"reserved opcode payload"), 1002);
        let mut bytes = c(1, b"Hello, world!");
        bytes.extend(c(op, b""));
        bytes.extend(c(9, b""));
        assert_eq!(fails_with(&bytes, 1002), vec![text("Hello, world!")]);
    }
}

/// 5.1, 5.2: een gefragmenteerde ping of pong is 1002.
#[test]
fn case_5_1_fragmented_control() {
    for op in [9u8, 10] {
        let mut bytes = frag(op, b"fragment1", false);
        bytes.extend(frag(0, b"fragment2", true));
        fails_with(&bytes, 1002);
    }
}

/// 5.3-5.8: tekst in twee fragmenten, in één keer, in stukken, en met een
/// ping (5.6-5.8) ertussen die zijn pong krijgt.
#[test]
fn case_5_3_fragments_joined() {
    let mut plain = frag(1, b"fragment1", false);
    plain.extend(frag(0, b"fragment2", true));
    let mut with_ping = frag(1, b"fragment1", false);
    with_ping.extend(c(9, b"ping payload"));
    with_ping.extend(frag(0, b"fragment2", true));
    for bytes in [&plain, &with_ping] {
        for bytewise in [false, true] {
            let mut s = server();
            let (events, err) = if bytewise {
                feed_bytes(&mut s, bytes)
            } else {
                feed(&mut s, bytes)
            };
            assert_eq!((events, err), (vec![text("fragment1fragment2")], None));
            let want: Vec<Vec<u8>> = if bytes == &with_ping {
                vec![b"ping payload".to_vec()]
            } else {
                vec![]
            };
            assert_eq!(pongs(&out_frames(&mut s)), want);
        }
    }
}

/// 5.9-5.18: vervolgframes zonder begin en een nieuw bericht midden in een
/// gefragmenteerd bericht zijn 1002; wat ervoor heel was, komt aan.
#[test]
fn case_5_9_bad_continuations() {
    // 5.9, 5.10: een vervolgframe zonder begin, met en zonder FIN.
    for fin in [true, false] {
        let mut bytes = frag(0, b"non-continuation payload", fin);
        bytes.extend(c(1, b"Hello, world!"));
        assert_eq!(fails_with(&bytes, 1002), vec![]);
    }
    // 5.15: een heel bericht, dan een vervolg zonder begin.
    let mut bytes = frag(1, b"fragment1", false);
    bytes.extend(frag(0, b"fragment2", true));
    bytes.extend(frag(0, b"fragment3", false));
    bytes.extend(frag(1, b"fragment4", true));
    assert_eq!(fails_with(&bytes, 1002), vec![text("fragment1fragment2")]);
    // 5.17, 5.18: een nieuw tekstframe in een gefragmenteerd bericht.
    for fin in [true, false] {
        let mut bytes = frag(1, b"fragment1", false);
        bytes.extend(frag(1, b"fragment2", fin));
        assert_eq!(fails_with(&bytes, 1002), vec![]);
    }
}

/// 5.19, 5.20: fragmenten met pings ertussen, in stukjes: één bericht en
/// een pong per ping (of de laatste).
#[test]
fn case_5_19_pings_between_fragments() {
    let mut bytes = Vec::new();
    for i in 1..=5 {
        bytes.extend(frag(
            if i == 1 { 1 } else { 0 },
            format!("fragment{i}").as_bytes(),
            i == 5,
        ));
        if i != 5 {
            bytes.extend(c(9, format!("pongme {i}!").as_bytes()));
        }
    }
    let mut s = server();
    let pieces: Vec<&[u8]> = bytes.chunks(3).collect();
    let (events, err) = feed_in(&mut s, &pieces);
    assert_eq!(
        (events, err),
        (
            vec![text("fragment1fragment2fragment3fragment4fragment5")],
            None
        )
    );
    let got = pongs(&out_frames(&mut s));
    assert_eq!(got.last().unwrap(), b"pongme 4!");
}

/// 6.1: lege fragmenten rond een bericht, en een leeg bericht.
#[test]
fn case_6_1_empty_fragments() {
    let mut s = server();
    let (events, _) = feed(&mut s, &c(1, b""));
    assert_eq!(events, vec![text("")]);
    let mut bytes = frag(1, b"", false);
    bytes.extend(frag(0, b"", false));
    bytes.extend(frag(0, b"", true));
    let (events, _) = feed(&mut s, &bytes);
    assert_eq!(events, vec![text("")]);
    let mut bytes = frag(1, b"", false);
    bytes.extend(frag(0, b"middle", false));
    bytes.extend(frag(0, b"", true));
    let (events, err) = feed(&mut s, &bytes);
    assert_eq!((events, err), (vec![text("middle")], None));
}

/// Geeft `bytes` als tekst in fragmenten van `size` bytes.
fn fragmented(bytes: &[u8], size: usize) -> Vec<u8> {
    let parts: Vec<&[u8]> = bytes.chunks(size.max(1)).collect();
    let mut out = Vec::new();
    if parts.is_empty() {
        return c(1, b"");
    }
    for (i, p) in parts.iter().enumerate() {
        let op = if i == 0 { 1 } else { 0 };
        out.extend(frag(op, p, i + 1 == parts.len()));
    }
    out
}

/// 6.2-6.3, 6.5-6.23: geldige UTF-8 komt aan, ook met een codepunt dat over
/// fragmenten (tot byte voor byte) verdeeld is.
#[test]
fn case_6_valid_utf8() {
    let valid = [
        "Hello-\u{b5}@\u{df}\u{f6}\u{e4}\u{fc}\u{e0}\u{e1}-UTF-8!!",
        "\u{3ba}\u{1f79}\u{3c3}\u{3bc}\u{3b5}",
        "\u{0}",
        "\u{80}",
        "\u{800}",
        "\u{10000}",
        "\u{7f}",
        "\u{7ff}",
        "\u{ffff}",
        "\u{10ffff}",
        "\u{d7ff}",
        "\u{e000}",
        "\u{fffd}",
        "\u{fffe}",
        "\u{1fffe}",
    ];
    for s in valid {
        for size in [s.len().max(1), 1, 2, 3] {
            let mut conn = server();
            let (events, err) = feed(&mut conn, &fragmented(s.as_bytes(), size));
            assert_eq!((events, err), (vec![text(s)], None), "{s:?} per {size}");
        }
    }
}

/// 6.3, 6.4, 6.6-6.21: ongeldige UTF-8 (losse vervolgbytes, overlong,
/// surrogaten, boven U+10FFFF, afgekapt, 0xfe en 0xff) is 1007, in één
/// frame en verdeeld over fragmenten.
#[test]
fn case_6_invalid_utf8() {
    let invalid: [&[u8]; 18] = [
        b"\xce\xba\xe1\xbd\xb9\xcf\x83\xce\xbc\xce\xb5\xed\xa0\x80\x65\x64\x69\x74\x65\x64",
        b"\x80",
        b"\xbf",
        b"\x80\xbf\x80",
        b"\xc0\xaf",
        b"\xe0\x80\xaf",
        b"\xf0\x80\x80\xaf",
        b"\xf8\x80\x80\x80\xaf",
        b"\xc1\xbf",
        b"\xed\xa0\x80",
        b"\xed\xbf\xbf",
        b"\xed\xa0\x80\xed\xb0\x80",
        b"\xf4\x90\x80\x80",
        b"\xfe",
        b"\xff",
        b"\xce\xba\xe1",
        b"\xc2",
        b"\xe0\xa0",
    ];
    for bad in invalid {
        for size in [bad.len(), 1] {
            fails_with(&fragmented(bad, size), 1007);
        }
    }
}

/// Een client die schrijft wat een server terugstuurt, leest zijn close.
fn closes(bytes: &[u8]) -> (Vec<Event>, Vec<Frame>, Conn) {
    let mut s = server();
    let (events, err) = feed(&mut s, bytes);
    assert_eq!(err, None);
    let frames = out_frames(&mut s);
    (events, frames, s)
}

/// 7.1.1-7.1.6: na een close komt niets meer aan en gaat niets meer weg;
/// wat ervoor heel was, wel.
#[test]
fn case_7_1_after_close() {
    let mut bytes = c(1, b"Hello World!");
    bytes.extend(close_frame(1000, b""));
    bytes.extend(c(9, b"ping after close"));
    bytes.extend(c(1, b"text after close"));
    let (events, frames, mut s) = closes(&bytes);
    assert_eq!(
        events,
        vec![
            text("Hello World!"),
            Event::Closed(Some(Close::new(1000, "").unwrap()))
        ]
    );
    assert_eq!(frames, vec![Frame::Close(Some(Close::code_only(1000)))]);
    assert_eq!(s.state(), State::Closed);
    assert_eq!(s.send_text("late"), Err(crate::SendError::Closing));
    assert_eq!(s.close(1000, ""), Err(crate::SendError::Closing));
    // 7.1.5: een gefragmenteerd bericht dat de close niet haalt.
    let mut bytes = frag(1, b"fragment1", false);
    bytes.extend(close_frame(1000, b""));
    bytes.extend(frag(0, b"fragment2", true));
    let (events, frames, _) = closes(&bytes);
    assert_eq!(events, vec![Event::Closed(Some(Close::code_only(1000)))]);
    assert_eq!(sent_close(&frames), Some(Some(1000)));
}

/// 7.3.1-7.3.6: een lege close krijgt een lege echo; één byte is 1002; een
/// code met een reden tot 123 bytes is goed; 124 bytes reden is een
/// controleframe van 126 bytes, dus 1002.
#[test]
fn case_7_3_close_payloads() {
    let (events, frames, _) = closes(&c(8, b""));
    assert_eq!(events, vec![Event::Closed(None)]);
    assert_eq!(sent_close(&frames), Some(None));
    fails_with(&c(8, b"a"), 1002);
    let (events, frames, _) = closes(&close_frame(1000, b"Hello World!"));
    assert_eq!(
        events,
        vec![Event::Closed(Some(
            Close::new(1000, "Hello World!").unwrap()
        ))]
    );
    assert_eq!(sent_close(&frames), Some(Some(1000)));
    let reason = "*".repeat(123);
    let (events, _, _) = closes(&close_frame(1000, reason.as_bytes()));
    assert!(matches!(&events[..], [Event::Closed(Some(c))] if c.reason() == reason));
    let mut bytes = vec![0x88, 0x80 | 126, 0, 126];
    bytes.extend_from_slice(&M);
    bytes.extend_from_slice(&[0; 126]);
    fails_with(&bytes, 1002);
}

/// 7.5.1: een sluitreden die geen UTF-8 is, is 1007.
#[test]
fn case_7_5_close_reason_utf8() {
    let reason =
        b"\xce\xba\xe1\xbd\xb9\xcf\x83\xce\xbc\xce\xb5\xed\xa0\x80\x65\x64\x69\x74\x65\x64";
    fails_with(&close_frame(1000, reason), 1007);
}

/// 7.7.x: elke geldige code wordt geëchood; 7.9.x en 7.13.x: codes die
/// niet op de draad mogen, zijn 1002.
#[test]
fn case_7_7_close_codes() {
    for code in [
        1000, 1001, 1002, 1003, 1007, 1008, 1009, 1010, 1011, 3000, 3999, 4000, 4999,
    ] {
        let (events, frames, _) = closes(&close_frame(code, b""));
        assert_eq!(events, vec![Event::Closed(Some(Close::code_only(code)))]);
        assert_eq!(sent_close(&frames), Some(Some(code)), "{code}");
    }
    for code in [
        0, 999, 1004, 1005, 1006, 1015, 1016, 1100, 2000, 2999, 5000, 65535,
    ] {
        fails_with(&close_frame(code, b""), 1002);
    }
}

/// 9.1, 9.2: berichten precies op de grens komen aan, ook in stukken van
/// 4 KiB en gefragmenteerd; één byte meer is 1009, al op de kop.
#[test]
fn case_9_limits() {
    let limit = 1 << 20;
    let limits = Limits {
        message: limit,
        queued: 4 << 20,
    };
    let exact = vec![b'*'; limit];
    for bytes in [c(1, &exact), fragmented(&exact, 64 << 10), c(2, &exact)] {
        let mut s = Conn::server(limits);
        let pieces: Vec<&[u8]> = bytes.chunks(4096).collect();
        let (events, err) = feed_in(&mut s, &pieces);
        assert_eq!(err, None);
        assert_eq!(events.len(), 1);
    }
    // Eén byte te veel, alleen de kop: de fout is er voor de payload.
    let over = c(2, &vec![0; limit + 1]);
    let mut s = Conn::server(limits);
    let (_, err) = feed(&mut s, &over[..14]);
    assert_eq!(err, Some(Error::TooLarge { limit }));
    assert_eq!(sent_close(&out_frames(&mut s)), Some(Some(1009)));
    // En over de fragmenten samen.
    let mut bytes = frag(2, &vec![0; limit], false);
    bytes.extend(frag(0, b"x", true));
    let mut s = Conn::server(limits);
    let (_, err) = feed(&mut s, &bytes);
    assert_eq!(err, Some(Error::TooLarge { limit }));
}
