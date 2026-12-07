//! De pomp: één [`Socket`] over één `leanhttp`-verbinding, met de termijnen.
//!
//! Wat de pomp van EasySupport deed, met de bevindingen uit de review van
//! 07-12-2026 erin: de echo van een close wordt ook na een `Pending`
//! geschreven (B4), een flush die nog moest wordt elke pomp opnieuw
//! geprobeerd (B5), de schrijftermijn loopt vanaf de eerste byte die niet
//! weg kan en niet vanaf de laatste poll (B8), en wat binnenkwam voor een
//! schrijffout komt nog aan (R5).

use alloc::vec::Vec;
use core::task::{Context, Poll};
use core::time::Duration;

use leanhttp::IoError;
use leanws::handshake::{self, BuildError};
use leanws::{Event, Limits, SendError, State};

use crate::{Gone, Status, Terms, Upgrade};

/// Zoveel bytes leest één pomp hoogstens, zodat één drukke socket de
/// andere van zijn eigenaar niet ophoudt.
const READ_PER_PUMP: usize = 64 << 10;

/// De leesbuffer op de stack, per read.
const READ_BUF: usize = 4 << 10;

/// Eén open WebSocket op `C`, geschreven en gelezen zonder wachten.
///
/// Eén eigenaar pompt hem ([`Socket::pump`]) wanneer de verbinding hem wekt,
/// na een eigen send, en uiterlijk op [`Socket::next_deadline`]. Bij
/// [`Status::Gone`] sluit de eigenaar de verbinding met [`Socket::shut`].
pub struct Socket<C> {
    conn: C,
    ws: leanws::Conn,
    terms: Terms,
    /// De `101` van een server, vóór alle frames.
    head: Vec<u8>,
    head_sent: usize,
    /// Bytes die al binnen waren (na de kop van het verzoek of de `101`).
    early: Vec<u8>,
    flush_owed: bool,
    eof: bool,
    peer_closed: bool,
    /// Sinds wanneer er iets wacht dat niet vooruitkomt.
    stall: Option<Duration>,
    /// Sinds wanneer de close loopt.
    closing_since: Option<Duration>,
    last_read: Duration,
    /// De eerste oorzaak, voor als de socket klaar is.
    ending: Option<Gone>,
    gone: Option<Gone>,
}

impl<C: leanhttp::Conn> Socket<C> {
    /// De serverkant van een overgenomen verbinding: de `101` voor `up` is
    /// de eerste write. `buffered` is `Hijacked::buffered`: bytes die de
    /// client na zijn verzoek al stuurde.
    pub fn accept(
        conn: C,
        up: &Upgrade,
        buffered: &[u8],
        limits: Limits,
        terms: Terms,
        now: Duration,
    ) -> Result<Self, BuildError> {
        let mut head = Vec::new();
        handshake::response(&mut head, &up.accept, up.protocol)?;
        Self::new(
            conn,
            leanws::Conn::server(limits),
            head,
            buffered,
            terms,
            now,
        )
    }

    /// De clientkant na de handshake van [`crate::connect`].
    pub(crate) fn client(
        conn: C,
        ws: leanws::Conn,
        extra: &[u8],
        terms: Terms,
        now: Duration,
    ) -> Result<Self, BuildError> {
        Self::new(conn, ws, Vec::new(), extra, terms, now)
    }

    fn new(
        conn: C,
        ws: leanws::Conn,
        head: Vec<u8>,
        early: &[u8],
        terms: Terms,
        now: Duration,
    ) -> Result<Self, BuildError> {
        let mut copy = Vec::new();
        copy.try_reserve_exact(early.len())
            .map_err(|_| BuildError::Alloc { bytes: early.len() })?;
        copy.extend_from_slice(early);
        Ok(Self {
            conn,
            ws,
            terms,
            head,
            head_sent: 0,
            early: copy,
            flush_owed: false,
            eof: false,
            peer_closed: false,
            stall: None,
            closing_since: None,
            last_read: now,
            ending: None,
            gone: None,
        })
    }

    /// Zet een tekstbericht in de rij; de volgende pomp schrijft het.
    pub fn send_text(&mut self, text: &str) -> Result<(), SendError> {
        self.open()?;
        self.ws.send_text(text)
    }

    /// Zet een binair bericht in de rij.
    pub fn send_binary(&mut self, bytes: &[u8]) -> Result<(), SendError> {
        self.open()?;
        self.ws.send_binary(bytes)
    }

    /// Zet een ping in de rij; het antwoord komt als [`Event::Pong`].
    pub fn ping(&mut self, payload: &[u8]) -> Result<(), SendError> {
        self.open()?;
        self.ws.ping(payload)
    }

    /// Zet onze close achter de rij; blijf pompen tot [`Status::Gone`].
    pub fn close(&mut self, code: u16, reason: &str) -> Result<(), SendError> {
        self.open()?;
        self.ws.close(code, reason)
    }

    /// Hoeveel bytes er wachten om geschreven te worden.
    pub fn queued(&self) -> usize {
        self.ws.queued() + (self.head.len() - self.head_sent)
    }

    /// De status zonder te pompen.
    pub fn status(&self) -> Status {
        if let Some(g) = self.gone {
            return Status::Gone(g);
        }
        match self.ws.state() {
            State::Open => Status::Open,
            _ => Status::Closing,
        }
    }

    /// Wanneer de volgende pomp uiterlijk moet, voor een termijn; `None` als
    /// alleen de verbinding nog kan wekken.
    pub fn next_deadline(&self) -> Option<Duration> {
        if self.gone.is_some() {
            return None;
        }
        let write = self.stall.map(|s| s.saturating_add(self.terms.write));
        let close = self
            .closing_since
            .map(|s| s.saturating_add(self.terms.close));
        let idle = match (self.ws.state(), self.terms.idle) {
            (State::Open, Some(t)) => Some(self.last_read.saturating_add(t)),
            _ => None,
        };
        [write, close, idle].into_iter().flatten().min()
    }

    /// Leest wat kwam, schrijft wat kan, en wacht nooit; elke gebeurtenis
    /// gaat naar `each`. `now` is de monotone klok van de eigenaar.
    ///
    /// Een verbinding die niets heeft, registreert de waker van `cx`; een
    /// termijn wekt niemand, daarvoor is [`Socket::next_deadline`].
    pub fn pump(
        &mut self,
        cx: &mut Context<'_>,
        now: Duration,
        mut each: impl FnMut(Event),
    ) -> Status {
        if let Some(g) = self.gone {
            return Status::Gone(g);
        }
        if !self.early.is_empty() {
            let early = core::mem::take(&mut self.early);
            self.take_in(&early, now, &mut each);
        }
        self.read(cx, now, &mut each);
        self.idle(now);
        if self.gone.is_none() {
            self.write(cx, now);
        }
        self.settle(now)
    }

    /// Sluit de verbinding zelf (een FIN, bij TLS eerst een close_notify),
    /// na [`Status::Gone`] of om op te geven.
    pub async fn shut(mut self) {
        let _ = leanhttp::close(&mut self.conn).await;
    }

    fn open(&self) -> Result<(), SendError> {
        match self.gone {
            Some(_) => Err(SendError::Closing),
            None => Ok(()),
        }
    }

    /// Geeft gelezen bytes aan de verbinding.
    fn take_in(&mut self, bytes: &[u8], now: Duration, each: &mut impl FnMut(Event)) {
        if !bytes.is_empty() {
            self.last_read = now;
        }
        let mut rest = bytes;
        loop {
            match self.ws.receive(&mut rest) {
                Ok(Some(e)) => {
                    if matches!(e, Event::Closed(_)) {
                        self.peer_closed = true;
                    }
                    each(e);
                }
                Ok(None) => return,
                Err(e) => {
                    self.ending.get_or_insert(Gone::Protocol(e));
                    return;
                }
            }
        }
    }

    fn read(&mut self, cx: &mut Context<'_>, now: Duration, each: &mut impl FnMut(Event)) {
        let mut buf = [0u8; READ_BUF];
        let mut taken = 0;
        while taken < READ_PER_PUMP && !self.eof && self.ws.failure().is_none() {
            match self.conn.poll_read(cx, &mut buf) {
                Poll::Ready(Ok(0)) => {
                    self.eof = true;
                    if !self.peer_closed {
                        self.ending.get_or_insert(Gone::PeerLeft);
                    }
                    self.ws.peer_left();
                }
                Poll::Ready(Ok(n)) => {
                    taken += n;
                    self.take_in(buf.get(..n).unwrap_or(&[]), now, each);
                }
                Poll::Pending => return,
                Poll::Ready(Err(e)) => {
                    self.broken(e);
                    return;
                }
            }
        }
    }

    /// De stiltetermijn: wij sluiten met 1001.
    fn idle(&mut self, now: Duration) {
        let Some(t) = self.terms.idle else {
            return;
        };
        if self.gone.is_none()
            && self.ws.state() == State::Open
            && now.saturating_sub(self.last_read) >= t
            && self.ws.close(1001, "idle").is_ok()
        {
            self.ending.get_or_insert(Gone::Idle);
        }
    }

    fn write(&mut self, cx: &mut Context<'_>, now: Duration) {
        let mut progressed = false;
        loop {
            let bytes = match self.head.get(self.head_sent..) {
                Some(h) if !h.is_empty() => h,
                _ => self.ws.to_write(),
            };
            if bytes.is_empty() {
                break;
            }
            let in_head = self.head_sent < self.head.len();
            match self.conn.poll_write(cx, bytes) {
                Poll::Ready(Ok(0)) => return self.broken(IoError::Closed),
                Poll::Ready(Ok(n)) => {
                    if in_head {
                        self.head_sent = (self.head_sent + n).min(self.head.len());
                    } else {
                        self.ws.wrote(n);
                    }
                    progressed = true;
                    self.flush_owed = true;
                }
                Poll::Pending => break,
                Poll::Ready(Err(e)) => return self.broken(e),
            }
        }
        if self.flush_owed {
            match self.conn.poll_flush(cx) {
                Poll::Ready(Ok(())) => self.flush_owed = false,
                Poll::Pending => {}
                Poll::Ready(Err(e)) => return self.broken(e),
            }
        }
        let waiting = self.flush_owed || self.queued() > 0;
        self.stall = match (waiting, progressed) {
            (false, _) => None,
            (true, true) => Some(now),
            (true, false) => Some(self.stall.unwrap_or(now)),
        };
    }

    /// De verbinding brak: klaar, met de eerste oorzaak.
    fn broken(&mut self, e: IoError) {
        self.gone = Some(self.ending.unwrap_or(Gone::Io(e)));
    }

    /// De termijnen en de status na een pomp.
    fn settle(&mut self, now: Duration) -> Status {
        if let Some(g) = self.gone {
            return Status::Gone(g);
        }
        let past = |since: Option<Duration>, term: Duration| {
            since.is_some_and(|s| now.saturating_sub(s) >= term)
        };
        if past(self.stall, self.terms.write) {
            return self.end(self.ending.unwrap_or(Gone::WriteTerm));
        }
        let state = self.ws.state();
        if state == State::Open {
            return Status::Open;
        }
        let since = *self.closing_since.get_or_insert(now);
        if state == State::Closed {
            // Een server sluit de TCP-verbinding als eerste; een client wacht
            // daar binnen de sluittermijn op (RFC 6455 §7.1.1); na een fout
            // niet, want dan leest hij niet meer.
            let server = self.ws.role() == leanws::Role::Server;
            let failed = self.ws.failure().is_some();
            if server || failed || self.eof || past(Some(since), self.terms.close) {
                return self.end(self.ending.unwrap_or(Gone::Closed));
            }
            return Status::Closing;
        }
        if past(Some(since), self.terms.close) {
            return self.end(self.ending.unwrap_or(Gone::CloseTerm));
        }
        Status::Closing
    }

    fn end(&mut self, why: Gone) -> Status {
        self.gone = Some(why);
        Status::Gone(why)
    }
}
