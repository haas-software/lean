//! Het frameformaat (RFC 6455 §5.2): de kop, de lengtes, het masker, en de
//! decoder die frames tot berichten samenvoegt.
//!
//! Wie alleen de codec wil en zijn eigen beleid voert (pings, de close),
//! neemt [`Decoder`] en [`encode`]; [`crate::Conn`] staat erop en voert dat
//! beleid. De decoder heeft geen leesbuffer: een payload gaat direct, in de
//! plaats ontmaskerd, in de buffer van zijn bericht, zodat een frame nooit
//! twee keer gekopieerd wordt en een lange rij kleine frames geen geheugen
//! verschuift.

use alloc::string::String;
use alloc::vec::Vec;

use crate::{Close, Control, Error, MAX_CONTROL, Message, Role, SendError, Why, is_valid_code};

/// Wat een frame is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Opcode {
    /// Het vervolg van een gefragmenteerd bericht.
    Continuation,
    /// Tekst.
    Text,
    /// Bytes.
    Binary,
    /// De close.
    Close,
    /// Vraagt om een pong.
    Ping,
    /// Het antwoord op een ping.
    Pong,
}

impl Opcode {
    /// De code op de draad.
    pub const fn code(self) -> u8 {
        match self {
            Self::Continuation => 0,
            Self::Text => 1,
            Self::Binary => 2,
            Self::Close => 8,
            Self::Ping => 9,
            Self::Pong => 10,
        }
    }

    /// De opcode van `code`; `None` voor de gereserveerde 3-7 en 11-15.
    pub const fn of(code: u8) -> Option<Self> {
        Some(match code {
            0 => Self::Continuation,
            1 => Self::Text,
            2 => Self::Binary,
            8 => Self::Close,
            9 => Self::Ping,
            10 => Self::Pong,
            _ => return None,
        })
    }

    /// Of dit een controleframe is (close, ping, pong).
    pub const fn is_control(self) -> bool {
        matches!(self, Self::Close | Self::Ping | Self::Pong)
    }
}

/// De langste kop: twee bytes, acht bytes lengte, vier bytes masker.
const MAX_HEAD: usize = 14;

/// Het grootste controleframe op de draad: kop met masker plus payload.
pub(crate) const MAX_CONTROL_FRAME: usize = 2 + 4 + MAX_CONTROL;

/// De lengte van een frame met `payload` bytes, met of zonder masker.
pub(crate) const fn frame_len(payload: usize, masked: bool) -> usize {
    let ext = if payload < 126 {
        0
    } else if payload <= 0xffff {
        2
    } else {
        8
    };
    let mask = if masked { 4 } else { 0 };
    (2 + ext + mask) + payload
}

/// De lengte van het frame dat in `bytes` begint, zoals deze crate het
/// schreef; `None` als de kop niet heel is.
pub(crate) fn frame_len_at(bytes: &[u8]) -> Option<usize> {
    let b1 = *bytes.get(1)?;
    let masked = b1 & 0x80 != 0;
    let payload = match b1 & 0x7f {
        126 => usize::from(u16::from_be_bytes([*bytes.get(2)?, *bytes.get(3)?])),
        127 => {
            let mut l = [0; 8];
            l.copy_from_slice(bytes.get(2..10)?);
            usize::try_from(u64::from_be_bytes(l)).ok()?
        }
        n => usize::from(n),
    };
    Some(frame_len(payload, masked))
}

/// Schrijft één frame met FIN achter `out`; `mask` maskeert (een client).
///
/// Geen toetsen: de aanroeper binnen de crate heeft opcode en payload al
/// gecontroleerd.
pub(crate) fn put(
    out: &mut Vec<u8>,
    op: Opcode,
    payload: &[u8],
    mask: Option<[u8; 4]>,
) -> Result<(), SendError> {
    let len = frame_len(payload.len(), mask.is_some());
    out.try_reserve(len)
        .map_err(|_| SendError::Alloc { bytes: len })?;
    let flag = if mask.is_some() { 0x80 } else { 0 };
    out.push(0x80 | op.code());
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
    if let Some(m) = mask {
        out.extend_from_slice(&m);
    }
    let start = out.len();
    out.extend_from_slice(payload);
    if let Some(m) = mask {
        apply_mask(out.get_mut(start..).unwrap_or(&mut []), m, 0);
    }
    Ok(())
}

/// XOR't `bytes` met `mask`, beginnend bij positie `at` van de payload.
pub(crate) fn apply_mask(bytes: &mut [u8], mask: [u8; 4], at: usize) {
    for (i, b) in bytes.iter_mut().enumerate() {
        *b ^= mask[(at + i) % 4];
    }
}

/// Een controleframe in een vaste buffer, zonder heap.
pub(crate) fn put_control(
    buf: &mut [u8; MAX_CONTROL_FRAME],
    op: Opcode,
    payload: &[u8],
    mask: Option<[u8; 4]>,
) -> usize {
    let len = payload.len().min(MAX_CONTROL);
    buf[0] = 0x80 | op.code();
    let mut at = 2;
    buf[1] = len as u8;
    if let Some(m) = mask {
        buf[1] |= 0x80;
        buf[2..6].copy_from_slice(&m);
        at = 6;
    }
    let dst = &mut buf[at..at + len];
    dst.copy_from_slice(payload.get(..len).unwrap_or(&[]));
    if let Some(m) = mask {
        apply_mask(dst, m, 0);
    }
    at + len
}

/// Schrijft één frame met FIN achter `out`, zoals `role` het moet sturen:
/// een client maskeert met `mask`, een server negeert het.
///
/// Uitgaande berichten worden nooit gefragmenteerd, dus een vervolgframe is
/// [`SendError::Invalid`], net als tekst die geen UTF-8 is en een
/// close-payload die [`Conn`](crate::Conn) niet zou sturen (één byte, een
/// code die niet op de draad mag, een reden die geen UTF-8 is). Een
/// controlepayload boven 125 bytes is [`SendError::Control`].
pub fn encode(
    out: &mut Vec<u8>,
    role: Role,
    op: Opcode,
    payload: &[u8],
    mask: [u8; 4],
) -> Result<(), SendError> {
    match op {
        Opcode::Continuation => return Err(SendError::Invalid),
        Opcode::Text if core::str::from_utf8(payload).is_err() => {
            return Err(SendError::Invalid);
        }
        _ if op.is_control() && payload.len() > MAX_CONTROL => return Err(SendError::Control),
        Opcode::Close if parse_close(payload).is_err() => return Err(SendError::Invalid),
        _ => {}
    }
    let mask = match role {
        Role::Client => Some(mask),
        Role::Server => None,
    };
    put(out, op, payload, mask)
}

/// Wat de decoder oplevert.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Frame {
    /// Een heel bericht.
    Message(Message),
    /// Een ping; het antwoord is aan de aanroeper.
    Ping(Control),
    /// Een pong.
    Pong(Control),
    /// Een close, getoetst; daarna levert de decoder niets meer.
    Close(Option<Close>),
}

/// Een tekst- of binair bericht in wording.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Text,
    Binary,
}

/// Het frame waarvan de payload nu binnenkomt.
#[derive(Debug, Clone, Copy)]
struct Current {
    fin: bool,
    op: Opcode,
    /// Payloadbytes die nog moeten komen.
    left: usize,
    mask: Option<[u8; 4]>,
    /// Payloadbytes die al kwamen, voor de fase van het masker.
    at: usize,
}

/// Frames uit bytes zoals ze komen, voor één [`Role`].
///
/// # Invariants
///
/// `have <= MAX_HEAD`; `kind` is `Some` precies als een gefragmenteerd
/// bericht loopt, en `msg` houdt dan zijn bytes tot nu toe;
/// `msg.len() <= max`.
pub struct Decoder {
    role: Role,
    max: usize,
    head: [u8; MAX_HEAD],
    have: usize,
    cur: Option<Current>,
    msg: Vec<u8>,
    kind: Option<Kind>,
    ctrl: Control,
    /// Na een fout of een close levert de decoder niets meer.
    done: Option<Result<(), Error>>,
}

impl Decoder {
    /// Een decoder voor `role` met berichten tot `max_message` bytes,
    /// fragmenten samen.
    pub fn new(role: Role, max_message: usize) -> Self {
        Self {
            role,
            max: max_message,
            head: [0; MAX_HEAD],
            have: 0,
            cur: None,
            msg: Vec::new(),
            kind: None,
            ctrl: Control::empty(),
            done: None,
        }
    }

    /// Leest uit `input` tot er een frame af is of `input` op is, en schuift
    /// `input` voorbij wat het nam.
    ///
    /// `Ok(None)`: alles is verbruikt en er is nog niets af. Een fout is
    /// blijvend: daarna geeft elke aanroep dezelfde fout. Na een close neemt
    /// de decoder alles en levert niets meer (data na een close telt niet).
    pub fn decode(&mut self, input: &mut &[u8]) -> Result<Option<Frame>, Error> {
        match self.done {
            Some(Err(e)) => return Err(e),
            Some(Ok(())) => {
                *input = &[];
                return Ok(None);
            }
            None => {}
        }
        let r = self.step(input);
        if let Err(e) = r {
            self.done = Some(Err(e));
            self.msg = Vec::new();
        }
        if let Ok(Some(Frame::Close(_))) = r {
            self.done = Some(Ok(()));
            self.msg = Vec::new();
        }
        r
    }

    /// Of er een gefragmenteerd bericht loopt.
    pub fn in_message(&self) -> bool {
        self.kind.is_some()
    }

    fn step(&mut self, input: &mut &[u8]) -> Result<Option<Frame>, Error> {
        loop {
            let Some(mut cur) = self.cur else {
                if !self.read_head(input)? {
                    return Ok(None);
                }
                continue;
            };
            if cur.left > 0 {
                if input.is_empty() {
                    return Ok(None);
                }
                let n = cur.left.min(input.len());
                let (chunk, rest) = input.split_at(n);
                *input = rest;
                self.take_payload(&cur, chunk);
                cur.left -= n;
                cur.at += n;
                self.cur = Some(cur);
            }
            if cur.left == 0 {
                self.cur = None;
                if let Some(frame) = self.finish(cur)? {
                    return Ok(Some(frame));
                }
            }
        }
    }

    /// Leest de kop; `Ok(true)` als hij heel en getoetst is.
    fn read_head(&mut self, input: &mut &[u8]) -> Result<bool, Error> {
        loop {
            let need = self.head_len();
            if self.have >= need {
                break;
            }
            let Some((&b, rest)) = input.split_first() else {
                return Ok(false);
            };
            *input = rest;
            self.head[self.have] = b;
            self.have += 1;
            if self.have == 2 {
                self.check_start()?;
            }
        }
        let cur = self.parse_head()?;
        self.have = 0;
        self.ctrl = Control::empty();
        if !cur.op.is_control() {
            self.msg
                .try_reserve(cur.left)
                .map_err(|_| Error::Alloc { bytes: cur.left })?;
        }
        self.cur = Some(cur);
        Ok(true)
    }

    /// Hoe lang de kop is, voor zover de eerste twee bytes dat zeggen.
    fn head_len(&self) -> usize {
        if self.have < 2 {
            return 2;
        }
        let b1 = self.head[1];
        let ext = match b1 & 0x7f {
            126 => 2,
            127 => 8,
            _ => 0,
        };
        let mask = if b1 & 0x80 != 0 { 4 } else { 0 };
        2 + ext + mask
    }

    /// Toetst wat de eerste twee bytes al zeggen, zodat een fout er meteen
    /// is en niet pas na de payload.
    fn check_start(&self) -> Result<(), Error> {
        let (b0, b1) = (self.head[0], self.head[1]);
        if b0 & 0x70 != 0 {
            return Err(Error::Protocol(Why::Reserved));
        }
        let code = b0 & 0x0f;
        let op = Opcode::of(code).ok_or(Error::Protocol(Why::Opcode(code)))?;
        let masked = b1 & 0x80 != 0;
        match (self.role, masked) {
            (Role::Server, false) => return Err(Error::Protocol(Why::Unmasked)),
            (Role::Client, true) => return Err(Error::Protocol(Why::Masked)),
            _ => {}
        }
        let fin = b0 & 0x80 != 0;
        if op.is_control() {
            if !fin {
                return Err(Error::Protocol(Why::ControlFragmented));
            }
            if usize::from(b1 & 0x7f) > MAX_CONTROL {
                return Err(Error::Protocol(Why::ControlTooLong));
            }
        }
        match op {
            Opcode::Continuation if self.kind.is_none() => Err(Error::Protocol(Why::Continuation)),
            Opcode::Text | Opcode::Binary if self.kind.is_some() => {
                Err(Error::Protocol(Why::Interleaved))
            }
            _ => Ok(()),
        }
    }

    /// De hele kop: lengte (minimaal gecodeerd) en masker, en de grens.
    fn parse_head(&self) -> Result<Current, Error> {
        let (b0, b1) = (self.head[0], self.head[1]);
        let code = b0 & 0x0f;
        let op = Opcode::of(code).ok_or(Error::Protocol(Why::Opcode(code)))?;
        let (len, at): (u64, usize) = match b1 & 0x7f {
            126 => {
                let n = u16::from_be_bytes([self.head[2], self.head[3]]);
                if n < 126 {
                    return Err(Error::Protocol(Why::NonMinimalLength));
                }
                (u64::from(n), 4)
            }
            127 => {
                let mut l = [0; 8];
                l.copy_from_slice(&self.head[2..10]);
                let n = u64::from_be_bytes(l);
                if n >> 63 != 0 {
                    return Err(Error::Protocol(Why::LengthTopBit));
                }
                if n < 0x1_0000 {
                    return Err(Error::Protocol(Why::NonMinimalLength));
                }
                (n, 10)
            }
            n => (u64::from(n), 2),
        };
        let too_large = Error::TooLarge { limit: self.max };
        let len = usize::try_from(len).map_err(|_| too_large)?;
        if !op.is_control() && len > self.max.saturating_sub(self.msg.len()) {
            return Err(too_large);
        }
        let mask = if b1 & 0x80 != 0 {
            let mut m = [0; 4];
            m.copy_from_slice(&self.head[at..at + 4]);
            Some(m)
        } else {
            None
        };
        Ok(Current {
            fin: b0 & 0x80 != 0,
            op,
            left: len,
            mask,
            at: 0,
        })
    }

    /// Legt payloadbytes in de buffer van hun bericht of controleframe en
    /// ontmaskert ze daar.
    fn take_payload(&mut self, cur: &Current, chunk: &[u8]) {
        if cur.op.is_control() {
            let start = usize::from(self.ctrl.len);
            self.ctrl.extend(chunk);
            if let Some(m) = cur.mask {
                let bytes = self.ctrl.as_mut_bytes();
                apply_mask(bytes.get_mut(start..).unwrap_or(&mut []), m, cur.at);
            }
        } else {
            let start = self.msg.len();
            // INVARIANT: read_head reserveerde de hele payload, dus dit
            // alloceert niet.
            self.msg.extend_from_slice(chunk);
            if let Some(m) = cur.mask {
                apply_mask(self.msg.get_mut(start..).unwrap_or(&mut []), m, cur.at);
            }
        }
    }

    /// Een frame is binnen: een controleframe gaat meteen naar boven, een
    /// datafragment pas als zijn bericht af is.
    fn finish(&mut self, cur: Current) -> Result<Option<Frame>, Error> {
        let kind = match cur.op {
            Opcode::Ping => return Ok(Some(Frame::Ping(self.ctrl))),
            Opcode::Pong => return Ok(Some(Frame::Pong(self.ctrl))),
            Opcode::Close => {
                return parse_close(self.ctrl.as_bytes()).map(|c| Some(Frame::Close(c)));
            }
            Opcode::Text => Kind::Text,
            Opcode::Binary => Kind::Binary,
            Opcode::Continuation => self.kind.ok_or(Error::Protocol(Why::Continuation))?,
        };
        if !cur.fin {
            self.kind = Some(kind);
            return Ok(None);
        }
        self.kind = None;
        let bytes = core::mem::take(&mut self.msg);
        let message = match kind {
            Kind::Text => Message::Text(String::from_utf8(bytes).map_err(|_| Error::Utf8)?),
            Kind::Binary => Message::Binary(bytes),
        };
        Ok(Some(Frame::Message(message)))
    }
}

/// Toetst een close-payload (RFC 6455 §5.5.1, §7.4): leeg, of een code die
/// op de draad mag plus een UTF-8-reden.
pub(crate) fn parse_close(body: &[u8]) -> Result<Option<Close>, Error> {
    let Some((code, reason)) = body.split_first_chunk::<2>() else {
        return if body.is_empty() {
            Ok(None)
        } else {
            Err(Error::Protocol(Why::CloseLength))
        };
    };
    let code = u16::from_be_bytes(*code);
    if !is_valid_code(code) {
        return Err(Error::Protocol(Why::CloseCode(code)));
    }
    let reason = core::str::from_utf8(reason).map_err(|_| Error::Utf8)?;
    // De reden past: de payload was hoogstens 125 bytes.
    Close::new(code, reason)
        .map(Some)
        .map_err(|_| Error::Protocol(Why::CloseCode(code)))
}
