//! WebSocket (RFC 6455, versie 13) zonder I/O: frames, berichten, de
//! sluithandshake en de openingshandshake, voor server en client.
//!
//! # Alleen als SSE het niet doet
//!
//! **Gebruik deze crate alleen als SSE het niet doet.** Een server die een
//! client dingen vertelt, gebruikt server-sent events
//! (`leanhttp::Exchange::stream`), en de client antwoordt met gewone
//! verzoeken. Dat is gewoon HTTP: het komt door elke proxy, verbindt zelf
//! opnieuw met `Last-Event-ID`, heeft geen toestandsmachine, geen masker en
//! geen sluithandshake nodig, en een lezer die wegging vindt `reader_gone`.
//!
//! Een WebSocket is er voor precies drie gevallen:
//!
//! 1. **De andere kant schrijft hem voor.** Een protocol dat niet van jou is,
//!    spreekt alleen WebSocket (Twilio Media Streams, de streaming van
//!    AssemblyAI).
//! 2. **Een doorlopende stroom van client naar server** die geen requestbody
//!    is: live audio, waar een verzoek per stuk een rondgang kost en de
//!    volgorde verliest.
//! 3. **Binair in beide richtingen met weinig vertraging** over één
//!    verbinding.
//!
//! Geen reden: meldingen, voortgang, een chat, een levende lijst, "het voelt
//! meer realtime". Dat is SSE plus een POST.
//!
//! Wat je op je neemt met een WebSocket: een verbinding die geheugen
//! vasthoudt zolang ze leeft ([`Limits`]: zet ze op wat het protocol nodig
//! heeft, niet op de standaard), geen automatisch opnieuw verbinden, je eigen
//! levensteken ([`Conn::ping`], de stiltetermijn van `leanwshttp`), je eigen
//! `Origin`-controle als de route op een cookie authenticeert, en proxy's die
//! een stille socket kunnen afkappen.
//!
//! # Wat de crate bezit
//!
//! - [`Conn`]: de toestand van één verbinding. Bytes erin
//!   ([`Conn::receive`]), gebeurtenissen eruit ([`Event`]), en wat naar de
//!   draad moet ([`Conn::to_write`], [`Conn::wrote`]). Hij voegt fragmenten
//!   samen tot de grens van de aanroeper, toetst tekst en sluitreden als
//!   UTF-8 en de sluitcode, beantwoordt een ping (hoogstens één pong wacht),
//!   echoot een close, stuurt bij een protocolfout zelf een close met de
//!   juiste code (1002, 1007, 1009), stuurt niets meer na een close, en
//!   begrenst wat wacht.
//! - [`handshake`]: de openingshandshake van beide kanten, zonder HTTP-type:
//!   de server leest koppen via een getter, de client schrijft zijn verzoek
//!   in een buffer en toetst de kop van het antwoord.
//! - [`frame`]: alleen de codec ([`frame::Decoder`], [`frame::encode`]), voor
//!   wie de rest zelf doet.
//!
//! Wat hij niet bezit: een socket, een klok, entropie. De klok en de
//! termijnen (schrijven, sluiten, stilte) zijn van de eigenaar; `leanwshttp`
//! legt ze over een `leanhttp`-verbinding. Entropie komt van de aanroeper:
//! een client krijgt bij [`Conn::client`] een geheim van 16 bytes waaruit
//! hij per frame een vers masker afleidt (SHA-256 over geheim en teller), en
//! zonder dat geheim bestaat er geen client. Nooit een vast masker van nullen.
//!
//! # Geheugen
//!
//! Inkomend: één bericht tot [`Limits::message`], direct in zijn eigen buffer
//! ontmaskerd (geen leesbuffer die frames kopieert), plus 14 bytes kop en 125
//! bytes controle-payload. Uitgaand: hoogstens [`Limits::queued`] aan frames,
//! plus één controleframe van 131 bytes. Elke allocatie is faalbaar
//! ([`Error::Alloc`], [`SendError::Alloc`]).
//!
//! # Bewuste grenzen
//!
//! KAM.md, leanws. Geen extensies (permessage-deflate niet; een RSV-bit is
//! 1002), geen gedeeltelijke berichten naar boven, uitgaande berichten nooit
//! gefragmenteerd, geen WebSocket over HTTP/2 (RFC 8441), geen automatische
//! pings, geen `Origin`-beleid (de server geeft `Origin` door; de aanroeper
//! beslist). UTF-8 wordt op het hele bericht getoetst, niet per fragment.

#![cfg_attr(not(test), no_std)]
#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]
#![forbid(unsafe_code)]

extern crate alloc;

mod b64;
mod conn;
pub mod frame;
pub mod handshake;
mod mask;

#[cfg(test)]
mod tests;

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

pub use conn::Conn;

/// De grootste payload van een controleframe (RFC 6455 §5.5).
pub const MAX_CONTROL: usize = 125;

/// De langste sluitreden: een controleframe min de twee bytes van de code.
pub const MAX_REASON: usize = MAX_CONTROL - 2;

/// De kant van de verbinding: die bepaalt wie maskeert.
///
/// Een client maskeert elk frame en weigert een gemaskeerd frame; een
/// server andersom (RFC 6455 §5.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// De kant die de upgrade aannam.
    Server,
    /// De kant die de upgrade vroeg.
    Client,
}

/// De grenzen van één verbinding.
///
/// Zet ze op wat het protocol nodig heeft: de JSON-frames van Twilio passen
/// in 64 KiB, een audiowachtrij meet je in seconden. De standaard is een
/// begin, geen advies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Het grootste bericht, fragmenten samen; groter is 1009 en een
    /// gesloten verbinding, getoetst op de kop van het frame, vóór de
    /// payload binnen is.
    pub message: usize,
    /// Zoveel bytes aan frames mogen hoogstens wachten om geschreven te
    /// worden; meer is [`SendError::Full`].
    pub queued: usize,
}

impl Default for Limits {
    /// 64 KiB per bericht, 256 KiB in de wachtrij.
    fn default() -> Self {
        Self {
            message: 64 << 10,
            queued: 256 << 10,
        }
    }
}

/// Waarom bytes van de peer geen WebSocket van deze kant zijn.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Why {
    /// Een RSV-bit stond aan; er is nooit een extensie onderhandeld.
    Reserved,
    /// Een opcode die RFC 6455 niet kent.
    Opcode(u8),
    /// Een server kreeg een frame zonder masker.
    Unmasked,
    /// Een client kreeg een frame met masker.
    Masked,
    /// Een controleframe zonder FIN.
    ControlFragmented,
    /// Een controleframe met meer dan 125 bytes.
    ControlTooLong,
    /// Een lengte in een langere vorm dan nodig (RFC 6455 §5.2).
    NonMinimalLength,
    /// Een 64-bits lengte met het hoogste bit aan.
    LengthTopBit,
    /// Een vervolgframe zonder begonnen bericht.
    Continuation,
    /// Een nieuw tekst- of binair frame midden in een gefragmenteerd bericht.
    Interleaved,
    /// Een close met precies één byte payload.
    CloseLength,
    /// Een sluitcode die niet op de draad mag (RFC 6455 §7.4).
    CloseCode(u16),
}

/// Waarom de verbinding faalt; de close met [`Error::close_code`] staat dan
/// al in de wachtrij.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// De peer brak het protocol.
    Protocol(Why),
    /// Een bericht groter dan [`Limits::message`].
    TooLarge {
        /// De grens.
        limit: usize,
    },
    /// Een tekstbericht of sluitreden is geen UTF-8.
    Utf8,
    /// Een allocatie van zoveel bytes mislukte.
    Alloc {
        /// Gevraagde bytes.
        bytes: usize,
    },
}

impl Error {
    /// De sluitcode die bij deze fout hoort (RFC 6455 §7.4.1).
    pub const fn close_code(&self) -> u16 {
        match self {
            Self::Protocol(_) => 1002,
            Self::TooLarge { .. } => 1009,
            Self::Utf8 => 1007,
            Self::Alloc { .. } => 1011,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Protocol(why) => write!(f, "leanws: protocol error: {why:?}"),
            Self::TooLarge { limit } => write!(f, "leanws: message over {limit} bytes"),
            Self::Utf8 => f.write_str("leanws: text is not UTF-8"),
            Self::Alloc { bytes } => write!(f, "leanws: allocation of {bytes} bytes failed"),
        }
    }
}

impl core::error::Error for Error {}

/// Waarom iets niet verstuurd wordt; de verbinding blijft zoals ze was.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SendError {
    /// Er ging al een close uit of kwam er al een binnen, of de verbinding
    /// faalde of is weg: na een close gaat er niets meer.
    Closing,
    /// De wachtrij zou boven [`Limits::queued`] komen. Een peer die niet
    /// leest, laat de rij vollopen; wat dan, beslist de eigenaar (weggooien,
    /// sluiten).
    Full {
        /// Wat nu wacht.
        queued: usize,
        /// De grens.
        limit: usize,
    },
    /// Een controlepayload langer dan [`MAX_CONTROL`].
    Control,
    /// Een sluitcode die niet op de draad mag.
    Code(u16),
    /// Geen frame dat deze kant mag sturen: een vervolgframe, tekst die geen
    /// UTF-8 is, een kapotte close-payload.
    Invalid,
    /// Een allocatie van zoveel bytes mislukte.
    Alloc {
        /// Gevraagde bytes.
        bytes: usize,
    },
}

impl fmt::Display for SendError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Closing => f.write_str("leanws: closing"),
            Self::Full { queued, limit } => {
                write!(f, "leanws: queue full ({queued} of {limit} bytes)")
            }
            Self::Control => f.write_str("leanws: control payload over 125 bytes"),
            Self::Code(code) => write!(f, "leanws: close code {code} may not be sent"),
            Self::Invalid => f.write_str("leanws: not a frame this side may send"),
            Self::Alloc { bytes } => write!(f, "leanws: allocation of {bytes} bytes failed"),
        }
    }
}

impl core::error::Error for SendError {}

/// Eén heel bericht, fragmenten samengevoegd.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Message {
    /// Tekst, getoetst als UTF-8.
    Text(String),
    /// Bytes.
    Binary(Vec<u8>),
}

/// De payload van een ping of pong: hoogstens 125 bytes, zonder heap.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Control {
    buf: [u8; MAX_CONTROL],
    len: u8,
}

impl Control {
    /// Een payload van `bytes`; `None` boven [`MAX_CONTROL`].
    pub fn new(bytes: &[u8]) -> Option<Self> {
        let mut c = Self::empty();
        let dst = c.buf.get_mut(..bytes.len())?;
        dst.copy_from_slice(bytes);
        c.len = u8::try_from(bytes.len()).ok()?;
        Some(c)
    }

    /// Een lege payload.
    pub(crate) const fn empty() -> Self {
        Self {
            buf: [0; MAX_CONTROL],
            len: 0,
        }
    }

    /// De bytes.
    pub fn as_bytes(&self) -> &[u8] {
        self.buf.get(..usize::from(self.len)).unwrap_or(&[])
    }

    /// Legt `bytes` erachter; de decoder heeft de lengte al getoetst.
    pub(crate) fn extend(&mut self, bytes: &[u8]) {
        let at = usize::from(self.len);
        if let Some(dst) = self.buf.get_mut(at..at + bytes.len()) {
            dst.copy_from_slice(bytes);
            // INVARIANT: len blijft hoogstens MAX_CONTROL, want dst paste.
            self.len = u8::try_from(at + bytes.len()).unwrap_or(self.len);
        }
    }

    /// De bytes, om in de plaats te ontmaskeren.
    pub(crate) fn as_mut_bytes(&mut self) -> &mut [u8] {
        let len = usize::from(self.len);
        self.buf.get_mut(..len).unwrap_or(&mut [])
    }
}

impl fmt::Debug for Control {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Control").field(&self.as_bytes()).finish()
    }
}

/// Een close van de peer: een geldige code en een UTF-8-reden.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Close {
    code: u16,
    reason: [u8; MAX_REASON],
    len: u8,
}

impl Close {
    /// Een close met `code` en `reason`; de reden wordt op een tekengrens
    /// afgekapt tot [`MAX_REASON`] bytes, zodat er nooit een half teken op
    /// de draad komt.
    pub fn new(code: u16, reason: &str) -> Result<Self, SendError> {
        if !is_valid_code(code) {
            return Err(SendError::Code(code));
        }
        let mut end = reason.len().min(MAX_REASON);
        while !reason.is_char_boundary(end) {
            end -= 1;
        }
        let bytes = reason.as_bytes().get(..end).unwrap_or(&[]);
        let mut c = Self {
            code,
            reason: [0; MAX_REASON],
            len: 0,
        };
        if let Some(dst) = c.reason.get_mut(..end) {
            dst.copy_from_slice(bytes);
        }
        c.len = u8::try_from(end).unwrap_or(0);
        Ok(c)
    }

    /// Alleen een code, zonder reden.
    pub(crate) const fn code_only(code: u16) -> Self {
        Self {
            code,
            reason: [0; MAX_REASON],
            len: 0,
        }
    }

    /// De sluitcode.
    pub const fn code(&self) -> u16 {
        self.code
    }

    /// De reden; leeg als er geen was.
    pub fn reason(&self) -> &str {
        // De reden is bij binnenkomst of in `new` als UTF-8 getoetst.
        core::str::from_utf8(self.reason_bytes()).unwrap_or("")
    }

    fn reason_bytes(&self) -> &[u8] {
        self.reason.get(..usize::from(self.len)).unwrap_or(&[])
    }

    /// De payload op de draad: twee bytes code, dan de reden.
    pub(crate) fn payload(&self) -> Control {
        let mut c = Control::empty();
        c.extend(&self.code.to_be_bytes());
        c.extend(self.reason_bytes());
        c
    }
}

impl fmt::Debug for Close {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Close")
            .field("code", &self.code)
            .field("reason", &self.reason())
            .finish()
    }
}

/// Of `code` op de draad mag (RFC 6455 §7.4.1 en §7.4.2, plus 1012-1014 uit
/// het IANA-register).
///
/// 1004, 1005, 1006 en 1015 zijn gereserveerd of alleen voor lokaal
/// gebruik; 0-999 en 1016-2999 zijn niet toegekend of voor latere RFC's.
pub const fn is_valid_code(code: u16) -> bool {
    matches!(code, 1000..=1003 | 1007..=1014 | 3000..=4999)
}

/// Wat [`Conn::receive`] oplevert.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// Een heel bericht.
    Message(Message),
    /// Een pong: het antwoord op een ping van ons, of ongevraagd (dan is het
    /// alleen een levensteken).
    Pong(Control),
    /// De peer sluit; `None` als zijn close geen code had. Onze close is al
    /// in de rij, of was al weg.
    Closed(Option<Close>),
}

/// Waar de verbinding staat.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// Berichten gaan beide kanten op.
    Open,
    /// Een close is gestuurd of ontvangen, of de verbinding faalde; wat nog
    /// in de rij staat, moet de draad op.
    Closing,
    /// De sluithandshake is af, of de peer is weg: sluit het transport.
    Closed,
}
