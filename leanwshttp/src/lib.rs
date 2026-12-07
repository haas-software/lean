//! Een compositie: `leanws` over `leanhttp`, en niets anders.
//!
//! **Alleen als SSE het niet doet** (de crate-doc van `leanws` zegt wanneer
//! wel). Een server die een client dingen vertelt, gebruikt
//! `leanhttp::Exchange::stream`; een WebSocket is voor een protocol dat hem
//! voorschrijft, een doorlopende stroom van client naar server, of binair
//! beide kanten op met weinig vertraging.
//!
//! - **Server**: de handler toetst de upgrade ([`upgrade`], of [`refuse`]
//!   met 400 of 426), neemt de verbinding over (`Exchange::hijack`) en
//!   geeft haar na de handler, met `Hijacked::buffered`, aan
//!   [`Socket::accept`] op de plek waar de eigenaar zijn sockets houdt. De
//!   `101` is de eerste write van de socket; een open socket houdt zo geen
//!   HTTP-werker en geen verzoektermijn vast.
//! - **Client**: [`connect`] doet dial, TLS, verzoek en de `101` binnen één
//!   termijn op de klok van de aanroeper. TLS komt van de [`leanhttp::Dial`]
//!   die de aanroeper geeft (`leanhttps::WebDial` is er een); deze crate
//!   kent geen TLS.
//! - **De pomp**: [`Socket::pump`] schrijft wat kan, leest wat kwam, en
//!   wacht nooit. Hij draagt de termijnen ([`Terms`]): schrijven (vanaf de
//!   eerste byte die niet weg kan, niet vanaf de laatste poll), sluiten, en
//!   een stiltetermijn naar keuze. Een flush die nog moest, probeert hij
//!   elke pomp opnieuw, zodat het laatste TLS-record niet blijft hangen.
//!
//! De klok is van de eigenaar: elke pomp krijgt `now`, en
//! [`Socket::next_deadline`] zegt wanneer de volgende pomp uiterlijk moet.
//!
//! # Een verplichting van de gebruiker
//!
//! De verbinding onder een [`Socket`] blokkeert niet: een poll geeft
//! `Pending` of een uitkomst, nooit een wachtende thread. Op HopOS is dat
//! de applib-socket, op een host `leanhttp::host::TcpConn` met een reactor
//! die niet blokkeert. Een blokkerende socket met een leestermijn van een
//! milliseconde kost elke stille socket een milliseconde per ronde (review
//! van 07-12-2026, R4: dertig sockets en de tik van 5 ms is op).
//!
//! # Bewuste grenzen
//!
//! KAM.md, leanws. Geen redirects of nieuwe pogingen in [`connect`], geen
//! opnieuw verbinden, geen automatische pings, geen `Origin`-beleid: een
//! route die op een cookie authenticeert, vergelijkt `Origin` zelf in de
//! handler, vóór de hijack.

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

mod client;
mod socket;

#[cfg(test)]
mod tests;

use core::fmt;
use core::time::Duration;

use leanhttp::{Exchange, IoError, Request};
use leanws::handshake::{self, Accept, Refusal};

pub use client::{Clock, ConnectError, Options, connect};
pub use socket::Socket;

/// De termijnen van één [`Socket`], op de klok van de eigenaar.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Terms {
    /// Zo lang mag wat wacht om geschreven te worden niet vooruitkomen; dan
    /// leest de peer niet meer ([`Gone::WriteTerm`]). Elke geschreven byte
    /// zet hem opnieuw: een trage lezer is geen dode lezer.
    pub write: Duration,
    /// Zo lang mag de sluithandshake duren, vanaf de eerste close (van ons
    /// of van de peer) of de fout ([`Gone::CloseTerm`]).
    pub close: Duration,
    /// Zo lang mag de peer niets sturen; dan sturen wij een close met 1001
    /// ([`Gone::Idle`]). `None`: geen stiltetermijn.
    pub idle: Option<Duration>,
}

impl Default for Terms {
    /// 10 s schrijven, 5 s sluiten, geen stiltetermijn.
    fn default() -> Self {
        Self {
            write: Duration::from_secs(10),
            close: Duration::from_secs(5),
            idle: None,
        }
    }
}

/// Waarom een socket klaar is: één reden, voor één logregel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Gone {
    /// De sluithandshake is af.
    Closed,
    /// De peer ging weg zonder close (1006).
    PeerLeft,
    /// De peer brak het protocol; onze close met de code ging eruit, of
    /// haalde de termijn niet.
    Protocol(leanws::Error),
    /// Wat wachtte, kwam [`Terms::write`] lang niet vooruit.
    WriteTerm,
    /// De sluithandshake haalde [`Terms::close`] niet.
    CloseTerm,
    /// De peer zweeg [`Terms::idle`] lang; wij sloten.
    Idle,
    /// De verbinding gaf een fout.
    Io(IoError),
}

impl fmt::Display for Gone {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Closed => f.write_str("leanwshttp: closed"),
            Self::PeerLeft => f.write_str("leanwshttp: peer left without a close"),
            Self::Protocol(e) => write!(f, "leanwshttp: {e}"),
            Self::WriteTerm => f.write_str("leanwshttp: peer stopped reading (write term)"),
            Self::CloseTerm => f.write_str("leanwshttp: close handshake timed out"),
            Self::Idle => f.write_str("leanwshttp: peer idle"),
            Self::Io(e) => write!(f, "leanwshttp: connection {e}"),
        }
    }
}

/// Waar een [`Socket`] staat na een pomp.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    /// Berichten gaan beide kanten op.
    Open,
    /// De close loopt; blijf pompen tot [`Status::Gone`].
    Closing,
    /// Klaar: sluit de verbinding ([`Socket::shut`]).
    Gone(Gone),
}

/// Een aangenomen upgrade, los van het verzoek: de accept en het gekozen
/// subprotocol. De verbinding komt pas na de handler, dus dit moet het
/// verzoek overleven.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Upgrade {
    accept: Accept,
    protocol: Option<&'static str>,
}

impl Upgrade {
    /// Het subprotocol dat de server koos, als hij er een koos.
    pub fn protocol(&self) -> Option<&'static str> {
        self.protocol
    }
}

/// Toetst de upgrade van `req` en kiest het eerste subprotocol uit
/// `protocols` (de voorkeur van de server) dat de client aanbiedt.
///
/// Geen `Origin`-controle: authenticeert de route op een cookie, dan
/// vergelijkt de handler `req.header.get("Origin")` zelf, vóór de hijack.
pub fn upgrade(req: &Request, protocols: &[&'static str]) -> Result<Upgrade, Refusal> {
    let up = handshake::check_request(&req.method, |name| req.header.get(name))?;
    Ok(Upgrade {
        accept: up.accept,
        protocol: up.pick(protocols),
    })
}

/// Weigert een upgrade met de status van `why`: 426 met
/// `Sec-WebSocket-Version: 13` voor een andere versie (RFC 6455 §4.2.2),
/// anders 400.
pub async fn refuse<C: leanhttp::Conn>(ex: &mut Exchange<'_, C>, why: Refusal) -> leanhttp::Result {
    if why == Refusal::Version {
        ex.header_mut().set("Sec-WebSocket-Version", "13")?;
    }
    let mut msg = [0u8; 64];
    let text = refusal_text(why, &mut msg);
    ex.error(why.status(), text).await
}

/// De uitleg van een weigering, zonder heap.
fn refusal_text(why: Refusal, buf: &mut [u8; 64]) -> &str {
    let mut w = Fixed { buf, len: 0 };
    let _ = fmt::Write::write_fmt(&mut w, format_args!("{why}"));
    let len = w.len;
    core::str::from_utf8(buf.get(..len).unwrap_or(&[])).unwrap_or("leanws: refused")
}

/// Een `fmt::Write` in een vaste buffer; wat niet past, valt weg.
struct Fixed<'a> {
    buf: &'a mut [u8; 64],
    len: usize,
}

impl fmt::Write for Fixed<'_> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let end = (self.len + s.len()).min(self.buf.len());
        let n = end - self.len;
        if let (Some(dst), Some(src)) = (self.buf.get_mut(self.len..end), s.as_bytes().get(..n)) {
            dst.copy_from_slice(src);
        }
        self.len = end;
        Ok(())
    }
}
