//! De toetsen van leanws: de Autobahn-groepen die het waard zijn
//! (`autobahn.rs`), de verbinding (`conn.rs`) en de handshake
//! (`handshake.rs`). Elke toets is bytes erin, gebeurtenissen en bytes eruit.

mod autobahn;
mod conn;
mod handshake;

use crate::frame::{Decoder, Frame};
use crate::{Close, Conn, Error, Event, Limits, Message, Role};

/// Het masker van de testclient.
pub(super) const M: [u8; 4] = [0x37, 0xfa, 0x21, 0x3d];

/// Een frame met kopbyte `b0` (FIN, RSV, opcode), minimaal gecodeerde
/// lengte en, als `mask`, gemaskeerd.
pub(super) fn raw(b0: u8, payload: &[u8], mask: Option<[u8; 4]>) -> Vec<u8> {
    let flag = if mask.is_some() { 0x80 } else { 0 };
    let mut out = vec![b0];
    match payload.len() {
        n @ 0..=125 => out.push(flag | n as u8),
        n @ 126..=0xffff => {
            out.push(flag | 126);
            out.extend_from_slice(&(n as u16).to_be_bytes());
        }
        n => {
            out.push(flag | 127);
            out.extend_from_slice(&(n as u64).to_be_bytes());
        }
    }
    match mask {
        Some(m) => {
            out.extend_from_slice(&m);
            out.extend(payload.iter().enumerate().map(|(i, b)| b ^ m[i % 4]));
        }
        None => out.extend_from_slice(payload),
    }
    out
}

/// Een gemaskeerd frame met FIN van de testclient: `op` met `payload`.
pub(super) fn c(op: u8, payload: &[u8]) -> Vec<u8> {
    raw(0x80 | op, payload, Some(M))
}

/// Een gemaskeerd fragment van de testclient, met of zonder FIN.
pub(super) fn frag(op: u8, payload: &[u8], fin: bool) -> Vec<u8> {
    raw(if fin { 0x80 } else { 0 } | op, payload, Some(M))
}

/// Een close van de testclient met `code` en `reason`.
pub(super) fn close_frame(code: u16, reason: &[u8]) -> Vec<u8> {
    let mut p = code.to_be_bytes().to_vec();
    p.extend_from_slice(reason);
    c(8, &p)
}

/// Ruime grenzen, zodat alleen de toets zelf een grens raakt.
pub(super) fn wide() -> Limits {
    Limits {
        message: 16 << 20,
        queued: 16 << 20,
    }
}

/// Een server met ruime grenzen.
pub(super) fn server() -> Conn {
    Conn::server(wide())
}

/// Geeft `bytes` in één keer; de gebeurtenissen en een eventuele fout.
pub(super) fn feed(conn: &mut Conn, bytes: &[u8]) -> (Vec<Event>, Option<Error>) {
    feed_in(conn, &[bytes])
}

/// Geeft de stukken één voor één.
pub(super) fn feed_in(conn: &mut Conn, pieces: &[&[u8]]) -> (Vec<Event>, Option<Error>) {
    let mut events = Vec::new();
    for piece in pieces {
        let mut rest = *piece;
        loop {
            match conn.receive(&mut rest) {
                Ok(Some(e)) => events.push(e),
                Ok(None) => break,
                Err(e) => return (events, Some(e)),
            }
        }
        assert!(rest.is_empty(), "receive liet bytes liggen");
    }
    (events, None)
}

/// Geeft `bytes` byte voor byte.
pub(super) fn feed_bytes(conn: &mut Conn, bytes: &[u8]) -> (Vec<Event>, Option<Error>) {
    let pieces: Vec<&[u8]> = bytes.chunks(1).collect();
    feed_in(conn, &pieces)
}

/// Schrijft alles wat wacht weg en geeft de bytes.
pub(super) fn drain(conn: &mut Conn) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let w = conn.to_write();
        if w.is_empty() {
            return out;
        }
        out.extend_from_slice(w);
        let n = w.len();
        conn.wrote(n);
    }
}

/// De frames in `bytes` zoals de peer met `role` ze leest.
pub(super) fn frames_as(role: Role, bytes: &[u8]) -> Vec<Frame> {
    let mut d = Decoder::new(role, 16 << 20);
    let mut rest = bytes;
    let mut out = Vec::new();
    while let Some(f) = d.decode(&mut rest).unwrap() {
        out.push(f);
    }
    out
}

/// Wat een server schreef, gelezen door een client.
pub(super) fn out_frames(conn: &mut Conn) -> Vec<Frame> {
    let bytes = drain(conn);
    frames_as(Role::Client, &bytes)
}

/// Tekst als gebeurtenis.
pub(super) fn text(s: &str) -> Event {
    Event::Message(Message::Text(s.into()))
}

/// Bytes als gebeurtenis.
pub(super) fn binary(b: &[u8]) -> Event {
    Event::Message(Message::Binary(b.to_vec()))
}

/// De code van de close die een server schreef: `Some(None)` voor een
/// lege close, `None` als er geen close is.
pub(super) fn sent_close(frames: &[Frame]) -> Option<Option<u16>> {
    frames.iter().find_map(|f| match f {
        Frame::Close(c) => Some(c.map(|c: Close| c.code())),
        _ => None,
    })
}

/// Een server krijgt `bytes`; de fout moet `code` dragen, die close moet
/// als laatste frame op de draad, en daarna is de verbinding dicht.
pub(super) fn fails_with(bytes: &[u8], code: u16) -> Vec<Event> {
    let mut s = server();
    let (events, err) = feed(&mut s, bytes);
    let err = err.unwrap_or_else(|| panic!("geen fout, events {events:?}"));
    assert_eq!(err.close_code(), code, "{err:?}");
    assert_eq!(s.failure(), Some(err));
    let frames = out_frames(&mut s);
    assert!(
        matches!(frames.last(), Some(Frame::Close(Some(c))) if c.code() == code),
        "{frames:?}"
    );
    assert_eq!(s.state(), crate::State::Closed);
    events
}
