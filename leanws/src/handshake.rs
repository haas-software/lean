//! De openingshandshake (RFC 6455 §4), zonder HTTP-type.
//!
//! De server leest de koppen van het verzoek via een getter
//! ([`check_request`]) en schrijft de `101` ([`response`]); de client
//! schrijft zijn verzoek ([`request`]) en toetst de kop van het antwoord
//! ([`check_response`]). Wat de aanroeper in een kop zet, wordt getoetst
//! voordat het in een buffer komt: geen CR, LF of controlebyte, namen als
//! token, en de koppen van de handshake zelf zijn van deze crate.

use alloc::vec::Vec;
use core::fmt;

use leancrypto::sha1::Sha1;

use crate::b64;

/// De GUID van de accept (RFC 6455 §1.3).
const GUID: &[u8] = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

/// De waarde van `Sec-WebSocket-Accept`: 28 tekens, zonder heap.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Accept([u8; 28]);

impl Accept {
    /// De accept van een sleutel die als canoniek getoetst is.
    fn of(key: &[u8; 24]) -> Self {
        let mut h = Sha1::new();
        h.update(key);
        h.update(GUID);
        Self(b64::encode20(&h.finish()))
    }

    /// De tekst.
    pub fn as_str(&self) -> &str {
        // Base64 is ASCII.
        core::str::from_utf8(&self.0).unwrap_or("")
    }
}

impl fmt::Debug for Accept {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Accept").field(&self.as_str()).finish()
    }
}

/// De accept van `key`, de `Sec-WebSocket-Key` van een client.
///
/// De sleutel moet 16 bytes zijn in canonieke base64 (24 tekens, `==` aan
/// het eind, ongebruikte bits nul); anders [`Refusal::Key`].
pub fn accept(key: &str) -> Result<Accept, Refusal> {
    b64::decode16(key.as_bytes()).ok_or(Refusal::Key)?;
    let key = <&[u8; 24]>::try_from(key.as_bytes()).map_err(|_| Refusal::Key)?;
    Ok(Accept::of(key))
}

/// Waarom een verzoek geen upgrade is die deze server aanneemt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// Geen `GET` (hoofdlettergevoelig, RFC 9110 §9.1).
    Method,
    /// Geen `Upgrade: websocket`.
    Upgrade,
    /// Geen `Connection: Upgrade`.
    Connection,
    /// Geen `Sec-WebSocket-Version: 13`.
    Version,
    /// Geen geldige `Sec-WebSocket-Key`.
    Key,
}

impl Refusal {
    /// De status van het antwoord: 426 voor een andere versie, met
    /// `Sec-WebSocket-Version: 13` erbij (RFC 6455 §4.2.2), anders 400.
    pub const fn status(&self) -> u16 {
        match self {
            Self::Version => 426,
            _ => 400,
        }
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Method => "leanws: upgrade is not a GET",
            Self::Upgrade => "leanws: no Upgrade: websocket",
            Self::Connection => "leanws: no Connection: Upgrade",
            Self::Version => "leanws: not Sec-WebSocket-Version: 13",
            Self::Key => "leanws: no valid Sec-WebSocket-Key",
        })
    }
}

impl core::error::Error for Refusal {}

/// Een aangenomen upgrade: de accept en wat de client meegaf.
///
/// Deze crate toetst geen `Origin`. Authenticeert de route op een cookie,
/// dan kan een webpagina van een andere oorsprong de socket openen; de
/// aanroeper vergelijkt [`Upgrade::origin`] dan zelf.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Upgrade<'a> {
    /// De waarde voor `Sec-WebSocket-Accept`.
    pub accept: Accept,
    /// `Origin`, als de client die stuurde (een browser doet dat altijd).
    pub origin: Option<&'a str>,
    /// `Sec-WebSocket-Protocol` zoals de client hem stuurde: een kommalijst.
    pub protocols: Option<&'a str>,
}

impl<'a> Upgrade<'a> {
    /// De subprotocollen die de client aanbiedt, in zijn volgorde.
    pub fn offered(&self) -> impl Iterator<Item = &'a str> + 'a {
        self.protocols
            .unwrap_or("")
            .split(',')
            .map(trim_ows)
            .filter(|p| !p.is_empty())
    }

    /// Het eerste protocol uit `supported` (de voorkeur van de server) dat
    /// de client aanbiedt.
    pub fn pick<'p>(&self, supported: &[&'p str]) -> Option<&'p str> {
        supported
            .iter()
            .find(|s| self.offered().any(|o| o == **s))
            .copied()
    }
}

/// Toetst een upgradeverzoek: `GET`, `Upgrade: websocket`,
/// `Connection: Upgrade`, versie 13 en een sleutel van 16 bytes.
///
/// `header` geeft de waarde van een kop bij zijn naam
/// (hoofdletterongevoelig), met herhaalde velden tot een kommalijst
/// gevouwen, zoals `leanhttp::Header::get`. Een sleutel die twee keer kwam,
/// is zo geen geldige sleutel.
pub fn check_request<'a>(
    method: &str,
    header: impl Fn(&str) -> Option<&'a str>,
) -> Result<Upgrade<'a>, Refusal> {
    if method != "GET" {
        return Err(Refusal::Method);
    }
    if !has_token(header("Upgrade"), "websocket") {
        return Err(Refusal::Upgrade);
    }
    if !has_token(header("Connection"), "upgrade") {
        return Err(Refusal::Connection);
    }
    if header("Sec-WebSocket-Version").map(trim_ows) != Some("13") {
        return Err(Refusal::Version);
    }
    let accept = accept(trim_ows(header("Sec-WebSocket-Key").unwrap_or("")))?;
    Ok(Upgrade {
        accept,
        origin: header("Origin").map(trim_ows),
        protocols: header("Sec-WebSocket-Protocol"),
    })
}

/// Waarom een handshake niet in de buffer kan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BuildError {
    /// De host is leeg, of bevat iets anders dan zichtbaar ASCII zonder
    /// `/`, `?`, `#` en `@`.
    Host,
    /// Het pad begint niet met `/`, of bevat iets anders dan zichtbaar ASCII
    /// zonder `#`.
    Path,
    /// Een kopnaam is geen token.
    HeaderName,
    /// Een kopwaarde bevat CR, LF of een ander controleteken.
    HeaderValue,
    /// Een kop die deze crate zelf zet (`Host`, `Upgrade`, `Connection`,
    /// `Origin`, `Sec-WebSocket-*`) of die een upgrade niet hoort te hebben
    /// (`Content-Length`, `Transfer-Encoding`).
    Reserved,
    /// Een subprotocol is geen token.
    Protocol,
    /// Een allocatie van zoveel bytes mislukte.
    Alloc {
        /// Gevraagde bytes.
        bytes: usize,
    },
}

impl fmt::Display for BuildError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Host => f.write_str("leanws: invalid host"),
            Self::Path => f.write_str("leanws: invalid path"),
            Self::HeaderName => f.write_str("leanws: header name is not a token"),
            Self::HeaderValue => f.write_str("leanws: header value has a control byte"),
            Self::Reserved => f.write_str("leanws: header is set by the handshake"),
            Self::Protocol => f.write_str("leanws: subprotocol is not a token"),
            Self::Alloc { bytes } => write!(f, "leanws: allocation of {bytes} bytes failed"),
        }
    }
}

impl core::error::Error for BuildError {}

/// Schrijft de `101 Switching Protocols` achter `out`, met `protocol` als
/// de server er een koos (een token; kies met [`Upgrade::pick`]).
pub fn response(
    out: &mut Vec<u8>,
    accept: &Accept,
    protocol: Option<&str>,
) -> Result<(), BuildError> {
    if protocol.is_some_and(|p| !is_token(p)) {
        return Err(BuildError::Protocol);
    }
    whole(out, |out| write_response(out, accept, protocol))
}

fn write_response(
    out: &mut Vec<u8>,
    accept: &Accept,
    protocol: Option<&str>,
) -> Result<(), BuildError> {
    let parts: [&[u8]; 3] = [
        b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ",
        &accept.0,
        b"\r\n",
    ];
    for p in parts {
        extend(out, p)?;
    }
    if let Some(p) = protocol {
        for part in [
            b"Sec-WebSocket-Protocol: ".as_slice(),
            p.as_bytes(),
            b"\r\n",
        ] {
            extend(out, part)?;
        }
    }
    extend(out, b"\r\n")
}

/// De sleutel van een client en de accept die erbij hoort.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Key {
    key: [u8; 24],
    accept: Accept,
}

impl Key {
    /// De sleutel van `nonce`: 16 bytes echte entropie van de aanroeper,
    /// vers per handshake (RFC 6455 §4.1).
    pub fn new(nonce: [u8; 16]) -> Self {
        let key = b64::encode16(&nonce);
        Self {
            key,
            accept: Accept::of(&key),
        }
    }

    /// De tekst voor `Sec-WebSocket-Key`.
    pub fn as_str(&self) -> &str {
        core::str::from_utf8(&self.key).unwrap_or("")
    }

    /// De accept die de server moet terugsturen.
    pub fn accept(&self) -> Accept {
        self.accept
    }
}

impl fmt::Debug for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Key").field(&self.as_str()).finish()
    }
}

/// Het upgradeverzoek van een client.
#[derive(Debug, Clone, Copy, Default)]
pub struct ClientRequest<'a> {
    /// De waarde van `Host`: host en, als die niet de standaard is, poort
    /// (`example.com`, `[::1]:8080`).
    pub host: &'a str,
    /// Pad en query (`/v3/ws?sample_rate=8000`); nooit een fragment.
    pub path: &'a str,
    /// `Origin`, voor een server die erom vraagt.
    pub origin: Option<&'a str>,
    /// De subprotocollen die de client aanbiedt, in volgorde van voorkeur.
    pub protocols: &'a [&'a str],
    /// Overige koppen (`Authorization`, ...), getoetst.
    pub headers: &'a [(&'a str, &'a str)],
}

/// Koppen die de handshake zelf zet of die een upgrade niet heeft.
const OWNED: &[&str] = &[
    "host",
    "upgrade",
    "connection",
    "origin",
    "sec-websocket-key",
    "sec-websocket-version",
    "sec-websocket-protocol",
    "sec-websocket-extensions",
    "sec-websocket-accept",
    "content-length",
    "transfer-encoding",
];

/// Schrijft het upgradeverzoek van `req` met `key` achter `out`.
///
/// Alles wordt getoetst voordat er iets in `out` komt: wat van buiten komt
/// (een pad, een sleutel uit de omgeving), kan zo geen kop smokkelen.
pub fn request(out: &mut Vec<u8>, req: &ClientRequest<'_>, key: &Key) -> Result<(), BuildError> {
    let host_ok = !req.host.is_empty()
        && req
            .host
            .bytes()
            .all(|c| c.is_ascii_graphic() && !b"/?#@".contains(&c));
    if !host_ok {
        return Err(BuildError::Host);
    }
    let path_ok =
        req.path.starts_with('/') && req.path.bytes().all(|c| c.is_ascii_graphic() && c != b'#');
    if !path_ok {
        return Err(BuildError::Path);
    }
    if req.origin.is_some_and(|o| o.is_empty() || !valid_value(o)) {
        return Err(BuildError::HeaderValue);
    }
    if req.protocols.iter().any(|p| !is_token(p)) {
        return Err(BuildError::Protocol);
    }
    for (name, value) in req.headers {
        if !is_token(name) {
            return Err(BuildError::HeaderName);
        }
        if OWNED.iter().any(|o| o.eq_ignore_ascii_case(name)) {
            return Err(BuildError::Reserved);
        }
        if !valid_value(value) {
            return Err(BuildError::HeaderValue);
        }
    }
    whole(out, |out| write_request(out, req, key))
}

fn write_request(out: &mut Vec<u8>, req: &ClientRequest<'_>, key: &Key) -> Result<(), BuildError> {
    for part in [
        b"GET ".as_slice(),
        req.path.as_bytes(),
        b" HTTP/1.1\r\nHost: ",
        req.host.as_bytes(),
        b"\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: ",
        &key.key,
        b"\r\nSec-WebSocket-Version: 13\r\n",
    ] {
        extend(out, part)?;
    }
    if let Some(origin) = req.origin {
        for part in [b"Origin: ".as_slice(), origin.as_bytes(), b"\r\n"] {
            extend(out, part)?;
        }
    }
    for (i, p) in req.protocols.iter().enumerate() {
        let lead: &[u8] = if i == 0 {
            b"Sec-WebSocket-Protocol: "
        } else {
            b", "
        };
        extend(out, lead)?;
        extend(out, p.as_bytes())?;
    }
    if !req.protocols.is_empty() {
        extend(out, b"\r\n")?;
    }
    for (name, value) in req.headers {
        for part in [name.as_bytes(), b": ", value.as_bytes(), b"\r\n"] {
            extend(out, part)?;
        }
    }
    extend(out, b"\r\n")
}

/// Waar de kop van een antwoord eindigt: de index na de eerste lege regel.
pub fn head_end(bytes: &[u8]) -> Option<usize> {
    bytes
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|i| i + 4)
}

/// Waarom een client het antwoord op zijn upgrade weigert (RFC 6455 §4.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    /// Een andere status dan 101, zoals 401 of 409.
    Status(u16),
    /// Geen HTTP/1.1-kop met strikte CRLF-regels, tokens en geldige waarden.
    Malformed,
    /// Geen `Upgrade: websocket`.
    Upgrade,
    /// Geen `Connection: Upgrade`.
    Connection,
    /// Geen of een verkeerde `Sec-WebSocket-Accept`, of twee.
    Accept,
    /// Een extensie, en de client bood er geen aan.
    Extension,
    /// Een subprotocol dat de client niet aanbood, of meer dan één.
    Protocol,
}

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Status(s) => write!(f, "leanws: upgrade answered with status {s}"),
            Self::Malformed => f.write_str("leanws: malformed upgrade response"),
            Self::Upgrade => f.write_str("leanws: response without Upgrade: websocket"),
            Self::Connection => f.write_str("leanws: response without Connection: Upgrade"),
            Self::Accept => f.write_str("leanws: wrong Sec-WebSocket-Accept"),
            Self::Extension => f.write_str("leanws: response names an extension"),
            Self::Protocol => f.write_str("leanws: response names a subprotocol not offered"),
        }
    }
}

impl core::error::Error for Refused {}

/// Toetst de kop van het antwoord (tot en met de lege regel, zie
/// [`head_end`]) tegen `key` en de aangeboden subprotocollen; `Ok` geeft
/// het gekozen subprotocol, als de server er een koos.
pub fn check_response<'a>(
    head: &'a [u8],
    key: &Key,
    offered: &[&str],
) -> Result<Option<&'a str>, Refused> {
    let text = core::str::from_utf8(head).map_err(|_| Refused::Malformed)?;
    let text = text.strip_suffix("\r\n\r\n").ok_or(Refused::Malformed)?;
    let mut lines = text.split("\r\n");
    let status = parse_status(lines.next().unwrap_or(""))?;
    if status != 101 {
        return Err(Refused::Status(status));
    }
    let (mut upgrade, mut connection) = (false, false);
    let (mut accept, mut protocol) = (None, None);
    for line in lines {
        let (name, value) = line.split_once(':').ok_or(Refused::Malformed)?;
        if !is_token(name) || !valid_value(value) {
            return Err(Refused::Malformed);
        }
        let value = trim_ows(value);
        let is = |n: &str| name.eq_ignore_ascii_case(n);
        if is("Upgrade") {
            upgrade |= has_token(Some(value), "websocket");
        } else if is("Connection") {
            connection |= has_token(Some(value), "upgrade");
        } else if is("Sec-WebSocket-Accept") {
            if accept.replace(value).is_some() {
                return Err(Refused::Accept);
            }
        } else if is("Sec-WebSocket-Extensions") {
            if !value.is_empty() {
                return Err(Refused::Extension);
            }
        } else if is("Sec-WebSocket-Protocol") && protocol.replace(value).is_some() {
            return Err(Refused::Protocol);
        }
    }
    if !upgrade {
        return Err(Refused::Upgrade);
    }
    if !connection {
        return Err(Refused::Connection);
    }
    if accept != Some(key.accept.as_str()) {
        return Err(Refused::Accept);
    }
    match protocol {
        Some(p) if !offered.contains(&p) => Err(Refused::Protocol),
        p => Ok(p),
    }
}

/// De status uit `HTTP/1.1 SSS reden`.
fn parse_status(line: &str) -> Result<u16, Refused> {
    if !valid_value(line) {
        return Err(Refused::Malformed);
    }
    let rest = line.strip_prefix("HTTP/1.1 ").ok_or(Refused::Malformed)?;
    let code = rest.get(..3).ok_or(Refused::Malformed)?;
    if !code.bytes().all(|c| c.is_ascii_digit())
        || !matches!(rest.as_bytes().get(3), None | Some(b' '))
    {
        return Err(Refused::Malformed);
    }
    code.parse().map_err(|_| Refused::Malformed)
}

/// Of een kommalijst `token` bevat, hoofdletterongevoelig.
fn has_token(value: Option<&str>, token: &str) -> bool {
    value.is_some_and(|v| {
        v.split(',')
            .any(|t| trim_ows(t).eq_ignore_ascii_case(token))
    })
}

/// Een token (RFC 9110 §5.6.2).
fn is_token(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&c))
}

/// Een veldwaarde zonder controletekens behalve HTAB (RFC 9110 §5.5).
fn valid_value(s: &str) -> bool {
    s.bytes().all(|c| (c >= 0x20 || c == b'\t') && c != 0x7f)
}

/// Haalt SP en HTAB weg, geen bredere witruimte.
fn trim_ows(s: &str) -> &str {
    s.trim_matches(|c| c == ' ' || c == '\t')
}

/// Schrijft met `write` achter `out`, alles of niets: bij een fout staat
/// `out` weer zoals het was.
fn whole(
    out: &mut Vec<u8>,
    write: impl FnOnce(&mut Vec<u8>) -> Result<(), BuildError>,
) -> Result<(), BuildError> {
    let start = out.len();
    let r = write(out);
    if r.is_err() {
        out.truncate(start);
    }
    r
}

/// Legt `bytes` faalbaar achter `out`.
fn extend(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), BuildError> {
    out.try_reserve(bytes.len())
        .map_err(|_| BuildError::Alloc { bytes: bytes.len() })?;
    out.extend_from_slice(bytes);
    Ok(())
}
