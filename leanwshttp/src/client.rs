//! De client: een `ws://`- of `wss://`-URL openen binnen één termijn.
//!
//! Eén termijn voor alles (B13 uit de review van 07-12-2026): de dial, de
//! TLS-handshake van de dialer, het verzoek en de `101` vallen samen onder
//! [`Options::deadline`] op de klok van de aanroeper. Wie de termijn haalt
//! noch mist, blijft niet hangen: de future valt en de verbinding gaat mee.
//! Naamopzoeken en verbinden zijn van de [`Dial`]; een dialer die daarvoor
//! blokkeert (een host met `to_socket_addrs`), blokkeert ook hier.

use alloc::vec::Vec;
use core::fmt;
use core::future::{Future, poll_fn};
use core::pin::pin;
use core::task::Poll;
use core::time::Duration;

use leanhttp::{Dial, IoError, Target};
use leanws::Limits;
use leanws::handshake::{self, BuildError, ClientRequest, Key, Refused};

use crate::{Socket, Terms};

/// De kop van het antwoord is hoogstens zo lang.
const MAX_HEAD: usize = 16 << 10;

/// De klok van de aanroeper.
pub trait Clock {
    /// Monotone tijd sinds een vast punt.
    fn now(&self) -> Duration;
    /// Wacht `duration`.
    fn sleep(&self, duration: Duration) -> impl Future<Output = ()>;
}

/// Hoe [`connect`] opent.
#[derive(Debug, Clone, Copy)]
pub struct Options<'a> {
    /// Overige koppen (`Authorization`, ...); getoetst, zonder CR of LF.
    pub headers: &'a [(&'a str, &'a str)],
    /// De subprotocollen die we aanbieden; de server mag er een kiezen.
    pub protocols: &'a [&'a str],
    /// `Origin`, voor een server die erom vraagt.
    pub origin: Option<&'a str>,
    /// De grenzen van de socket.
    pub limits: Limits,
    /// De termijnen van de socket.
    pub terms: Terms,
    /// Dial, TLS, verzoek en `101` samen.
    pub deadline: Duration,
}

impl Default for Options<'_> {
    /// Geen koppen of protocollen, de standaardgrenzen en -termijnen, en
    /// 10 s om te openen.
    fn default() -> Self {
        Self {
            headers: &[],
            protocols: &[],
            origin: None,
            limits: Limits::default(),
            terms: Terms::default(),
            deadline: Duration::from_secs(10),
        }
    }
}

/// Waarom [`connect`] geen socket gaf.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectError {
    /// Geen `ws://` of `wss://`-URL met een host, of met gebruikersinfo, een
    /// fragment of een poort die niet kan.
    Url,
    /// `wss://` met een dialer die niet versleutelt.
    NotEncrypted,
    /// Geen entropie: geen sleutel en geen maskers, dus geen verbinding. Er
    /// is niets gedialed.
    Entropy,
    /// Het verzoek kon niet gebouwd worden (een kop met CR of LF, een kop
    /// van de handshake zelf, geen geheugen).
    Request(BuildError),
    /// De dialer gaf geen verbinding; hij weet zelf waarom.
    Dial(leanhttp::Error),
    /// De verbinding gaf een fout.
    Io(IoError),
    /// De verbinding sloot voor de kop van het antwoord heel was.
    Closed,
    /// De kop van het antwoord is langer dan 16 KiB.
    HeadTooLarge,
    /// De server antwoordde, maar niet met een geldige `101`.
    Refused(Refused),
    /// [`Options::deadline`] verliep.
    TimedOut,
}

impl fmt::Display for ConnectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Url => f.write_str("leanwshttp: not a ws:// or wss:// URL"),
            Self::NotEncrypted => f.write_str("leanwshttp: wss:// needs an encrypting dialer"),
            Self::Entropy => f.write_str("leanwshttp: no entropy for the key and masks"),
            Self::Request(e) => write!(f, "leanwshttp: {e}"),
            Self::Dial(e) => write!(f, "leanwshttp: dial: {e}"),
            Self::Io(e) => write!(f, "leanwshttp: handshake: {e}"),
            Self::Closed => f.write_str("leanwshttp: closed during the handshake"),
            Self::HeadTooLarge => f.write_str("leanwshttp: response head over 16 KiB"),
            Self::Refused(e) => write!(f, "leanwshttp: {e}"),
            Self::TimedOut => f.write_str("leanwshttp: handshake timed out"),
        }
    }
}

/// Een URL in de delen die de dial en het verzoek nodig hebben.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Url<'a> {
    pub(crate) https: bool,
    /// De host zonder poort en haken, voor de dial en SNI.
    pub(crate) host: &'a str,
    pub(crate) port: u16,
    /// Host en poort zoals in de URL, voor `Host`.
    pub(crate) authority: &'a str,
    /// Pad en query; leeg als de URL er geen had.
    pub(crate) path: &'a str,
}

/// Leest een `ws://`- of `wss://`-URL. Een fragment is er nooit
/// (RFC 6455 §3); gebruikersinfo ook niet.
pub(crate) fn parse_url(url: &str) -> Result<Url<'_>, ConnectError> {
    let (https, rest) = match url.split_once("://") {
        Some((s, r)) if s.eq_ignore_ascii_case("wss") => (true, r),
        Some((s, r)) if s.eq_ignore_ascii_case("ws") => (false, r),
        _ => return Err(ConnectError::Url),
    };
    if rest.contains('#') {
        return Err(ConnectError::Url);
    }
    let end = rest.find(['/', '?']).unwrap_or(rest.len());
    let (authority, path) = rest.split_at(end);
    if authority.is_empty() || authority.contains('@') {
        return Err(ConnectError::Url);
    }
    let (host, port) = match authority.strip_prefix('[') {
        Some(v6) => {
            let (host, after) = v6.split_once(']').ok_or(ConnectError::Url)?;
            let port = match after {
                "" => None,
                p => Some(p.strip_prefix(':').ok_or(ConnectError::Url)?),
            };
            (host, port)
        }
        None => match authority.rsplit_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (authority, None),
        },
    };
    if host.is_empty() || (host.contains([':', '[', ']']) && !authority.starts_with('[')) {
        return Err(ConnectError::Url);
    }
    let port = match port {
        None => {
            if https {
                443
            } else {
                80
            }
        }
        Some(p) if !p.is_empty() && p.bytes().all(|c| c.is_ascii_digit()) => {
            p.parse::<u16>().map_err(|_| ConnectError::Url)?
        }
        Some(_) => return Err(ConnectError::Url),
    };
    if port == 0 {
        return Err(ConnectError::Url);
    }
    Ok(Url {
        https,
        host,
        port,
        authority,
        path,
    })
}

/// Opent een WebSocket naar `url` over `dial`, binnen `opts.deadline` op
/// `clock`; geeft de socket en het subprotocol dat de server koos.
///
/// `entropy` geeft 32 bytes echte entropie: 16 voor de sleutel, 16 als het
/// geheim waaruit elk masker komt. Zonder entropie wordt er niets gedialed
/// ([`ConnectError::Entropy`]); er bestaat geen client met een vast masker.
///
/// Geen redirect, geen tweede poging, geen authenticatie-ronde: een 3xx of
/// 401 komt terug als [`Refused::Status`].
pub async fn connect<'a, D: Dial, K: Clock>(
    dial: &mut D,
    clock: &K,
    url: &str,
    opts: &Options<'a>,
    entropy: impl FnOnce() -> Option<[u8; 32]>,
) -> Result<(Socket<D::Conn>, Option<&'a str>), ConnectError> {
    let u = parse_url(url)?;
    if u.https && !dial.is_encrypted() {
        return Err(ConnectError::NotEncrypted);
    }
    let bytes = entropy().ok_or(ConnectError::Entropy)?;
    let (nonce, seed) = bytes.split_at(16);
    let key = Key::new(<[u8; 16]>::try_from(nonce).map_err(|_| ConnectError::Entropy)?);
    let seed = <[u8; 16]>::try_from(seed).map_err(|_| ConnectError::Entropy)?;
    let mut slash = Vec::new();
    let path = if u.path.is_empty() || u.path.starts_with('?') {
        // `ws://host?x=1`: het pad is dan `/`, met de query erachter.
        slash.try_reserve(u.path.len() + 1).map_err(|_| {
            ConnectError::Request(BuildError::Alloc {
                bytes: u.path.len() + 1,
            })
        })?;
        slash.push(b'/');
        slash.extend_from_slice(u.path.as_bytes());
        core::str::from_utf8(&slash).map_err(|_| ConnectError::Url)?
    } else {
        u.path
    };
    let mut head = Vec::new();
    let req = ClientRequest {
        host: u.authority,
        path,
        origin: opts.origin,
        protocols: opts.protocols,
        headers: opts.headers,
    };
    handshake::request(&mut head, &req, &key).map_err(ConnectError::Request)?;
    let target = Target {
        https: u.https,
        host: u.host,
        port: u.port,
    };
    let mut opening = pin!(open(dial, target, &head, &key, opts.protocols));
    let mut sleep = pin!(clock.sleep(opts.deadline));
    let (conn, got, end, protocol) = poll_fn(|cx| {
        if let Poll::Ready(r) = opening.as_mut().poll(cx) {
            return Poll::Ready(r);
        }
        match sleep.as_mut().poll(cx) {
            Poll::Ready(()) => Poll::Ready(Err(ConnectError::TimedOut)),
            Poll::Pending => Poll::Pending,
        }
    })
    .await?;
    let ws = leanws::Conn::client(opts.limits, seed);
    let extra = got.get(end..).unwrap_or(&[]);
    let socket =
        Socket::client(conn, ws, extra, opts.terms, clock.now()).map_err(ConnectError::Request)?;
    Ok((socket, protocol))
}

/// Wat [`open`] geeft: de verbinding, wat er gelezen is, waar de kop
/// eindigt, en het gekozen subprotocol.
type Opened<'a, C> = (C, Vec<u8>, usize, Option<&'a str>);

/// Dial, verzoek en de kop van het antwoord.
async fn open<'a, D: Dial>(
    dial: &mut D,
    target: Target<'_>,
    head: &[u8],
    key: &Key,
    protocols: &[&'a str],
) -> Result<Opened<'a, D::Conn>, ConnectError> {
    let mut conn = dial.dial(target).await.map_err(ConnectError::Dial)?;
    leanhttp::write_all(&mut conn, head)
        .await
        .map_err(ConnectError::Io)?;
    leanhttp::flush(&mut conn).await.map_err(ConnectError::Io)?;
    let mut got = Vec::new();
    let mut buf = [0u8; 1024];
    let end = loop {
        let n = leanhttp::read(&mut conn, &mut buf)
            .await
            .map_err(ConnectError::Io)?;
        if n == 0 {
            return Err(ConnectError::Closed);
        }
        got.try_reserve(n)
            .map_err(|_| ConnectError::Request(BuildError::Alloc { bytes: n }))?;
        got.extend_from_slice(buf.get(..n).unwrap_or(&[]));
        if let Some(end) = handshake::head_end(&got) {
            break end;
        }
        if got.len() > MAX_HEAD {
            return Err(ConnectError::HeadTooLarge);
        }
    };
    if end > MAX_HEAD {
        return Err(ConnectError::HeadTooLarge);
    }
    let chosen = handshake::check_response(got.get(..end).unwrap_or(&[]), key, protocols)
        .map_err(ConnectError::Refused)?;
    let protocol = chosen.and_then(|c| protocols.iter().find(|p| **p == c).copied());
    Ok((conn, got, end, protocol))
}
