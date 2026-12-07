//! De toestand van één verbinding: wat binnenkomt, wat wacht, en de close.
//!
//! Wat drie gebruikers elk zelf schreven (Spin, Stulp, EasySupport), staat
//! hier één keer: een ping beantwoorden met hoogstens één wachtende pong,
//! een close echoën en daarna niets meer sturen, bij een protocolfout zelf
//! een close met de juiste code sturen, en begrenzen wat wacht.
//!
//! De uitgaande kant is één rij frames plus één controleframe dat ertussen
//! mag. Een pong en een echo-close gaan op de eerstvolgende framegrens, niet
//! achter megabytes audio; een close van de eigenaar gaat achter wat al in
//! de rij stond.

use alloc::vec::Vec;

use crate::frame::{self, Decoder, Frame, MAX_CONTROL_FRAME, Opcode};
use crate::mask::Masker;
use crate::{Close, Control, Error, Event, Limits, MAX_CONTROL, Role, SendError, State};

/// Boven deze capaciteit geeft een lege rij haar geheugen terug.
///
/// Een uitbarsting (een seconde audio die even niet weg kon) houdt anders
/// zijn piek vast zolang de verbinding leeft.
const KEEP_CAPACITY: usize = 64 << 10;

/// Een controleframe dat op de draad gaat, of al half ging.
struct Flight {
    buf: [u8; MAX_CONTROL_FRAME],
    len: usize,
    sent: usize,
    /// Dit is onze close.
    close: bool,
}

/// Onze close, nog niet op de draad.
#[derive(Clone, Copy)]
struct Closing {
    /// `None`: een lege close (de echo van een lege close).
    close: Option<Close>,
    /// Een echo of een fout: op de eerstvolgende framegrens, en wat daarna
    /// in de rij stond, vervalt. Anders achter de rij.
    urgent: bool,
}

/// Eén WebSocket-verbinding zonder I/O: bytes erin, gebeurtenissen en bytes
/// eruit. Eén eigenaar; `&mut self` is het slot.
///
/// De eigenaar leest van zijn transport en geeft de bytes aan
/// [`Conn::receive`]; hij schrijft [`Conn::to_write`] en meldt met
/// [`Conn::wrote`] hoeveel weg is. Bij [`State::Closed`] sluit hij het
/// transport.
///
/// # Invariants
///
/// `sent <= frame_end <= out.len()`; `out[..frame_end]` en `out[frame_end..]`
/// bestaan uit hele frames, en `frame_end` is de kleinste framegrens die
/// niet voor `sent` ligt. Na `close_written` staat er niets meer in de rij.
pub struct Conn {
    decoder: Decoder,
    limits: Limits,
    masker: Option<Masker>,
    out: Vec<u8>,
    sent: usize,
    frame_end: usize,
    flight: Option<Flight>,
    pong: Option<Control>,
    closing: Option<Closing>,
    /// Er is een close van ons gevraagd (in de rij, onderweg of weg).
    close_queued: bool,
    close_written: bool,
    peer_closed: bool,
    failed: Option<Error>,
    left: bool,
}

impl Conn {
    /// De serverkant: frames van de client moeten gemaskeerd zijn, de onze
    /// niet.
    pub fn server(limits: Limits) -> Self {
        Self::new(Role::Server, limits, None)
    }

    /// De clientkant, met `seed`: 16 bytes echte entropie waaruit elk
    /// masker komt (zie de crate-doc).
    pub fn client(limits: Limits, seed: [u8; 16]) -> Self {
        Self::new(Role::Client, limits, Some(Masker::new(seed)))
    }

    fn new(role: Role, limits: Limits, masker: Option<Masker>) -> Self {
        Self {
            decoder: Decoder::new(role, limits.message),
            limits,
            masker,
            out: Vec::new(),
            sent: 0,
            frame_end: 0,
            flight: None,
            pong: None,
            closing: None,
            close_queued: false,
            close_written: false,
            peer_closed: false,
            failed: None,
            left: false,
        }
    }

    /// De kant van deze verbinding.
    pub fn role(&self) -> Role {
        if self.masker.is_some() {
            Role::Client
        } else {
            Role::Server
        }
    }

    /// De grenzen.
    pub fn limits(&self) -> Limits {
        self.limits
    }

    /// Waar de verbinding staat.
    pub fn state(&self) -> State {
        let ended = self.peer_closed || self.failed.is_some();
        if self.left || (self.close_written && ended) {
            State::Closed
        } else if self.close_queued || ended {
            State::Closing
        } else {
            State::Open
        }
    }

    /// De fout waarop de verbinding faalde, als dat zo was.
    pub fn failure(&self) -> Option<Error> {
        self.failed
    }

    /// Leest bytes van de peer uit `input` tot er een gebeurtenis is, en
    /// schuift `input` voorbij wat het nam.
    ///
    /// `Ok(None)`: alles is verbruikt. Herhaal tot dat zo is:
    ///
    /// ```
    /// # use leanws::{Conn, Limits};
    /// # let mut conn = Conn::server(Limits::default());
    /// # let read: &[u8] = &[];
    /// let mut rest = read;
    /// while let Some(event) = conn.receive(&mut rest)? {
    ///     // ...
    /// #   let _ = event;
    /// }
    /// # Ok::<(), leanws::Error>(())
    /// ```
    ///
    /// Een ping wordt hier beantwoord (een nieuwere ping vervangt een pong
    /// die nog niet onderweg is, RFC 6455 §5.5.3), een close geëchood. Een
    /// fout zet de close met [`Error::close_code`] in de rij en komt één keer
    /// terug; daarna, en na een close of [`Conn::peer_left`], neemt dit alle
    /// bytes en levert het niets meer.
    pub fn receive(&mut self, input: &mut &[u8]) -> Result<Option<Event>, Error> {
        loop {
            if self.left || self.peer_closed || self.failed.is_some() {
                *input = &[];
                return Ok(None);
            }
            let frame = match self.decoder.decode(input) {
                Ok(Some(frame)) => frame,
                Ok(None) => return Ok(None),
                Err(e) => {
                    self.fail(e);
                    return Err(e);
                }
            };
            match frame {
                Frame::Message(m) => return Ok(Some(Event::Message(m))),
                Frame::Pong(p) => return Ok(Some(Event::Pong(p))),
                Frame::Ping(p) => {
                    if !self.close_queued {
                        self.pong = Some(p);
                        self.settle();
                    }
                }
                Frame::Close(c) => {
                    self.peer_closed = true;
                    if !self.close_queued {
                        // De echo draagt de code van de peer (RFC 6455 §5.5.1).
                        let echo = c.map(|c| Close::code_only(c.code()));
                        self.queue_close(echo, true);
                    }
                    return Ok(Some(Event::Closed(c)));
                }
            }
        }
    }

    /// Het transport gaf einde van de stroom of brak: er komt niets meer, en
    /// er gaat niets meer heen.
    pub fn peer_left(&mut self) {
        self.left = true;
        self.drop_queue();
        self.flight = None;
        self.pong = None;
        self.closing = None;
    }

    /// Zet een tekstbericht in de rij.
    pub fn send_text(&mut self, text: &str) -> Result<(), SendError> {
        self.send(Opcode::Text, text.as_bytes())
    }

    /// Zet een binair bericht in de rij.
    pub fn send_binary(&mut self, bytes: &[u8]) -> Result<(), SendError> {
        self.send(Opcode::Binary, bytes)
    }

    /// Zet een ping in de rij; het antwoord komt als [`Event::Pong`].
    ///
    /// Deze crate pingt nooit uit zichzelf: de eigenaar kiest wanneer, en
    /// wat stilte betekent.
    pub fn ping(&mut self, payload: &[u8]) -> Result<(), SendError> {
        if payload.len() > MAX_CONTROL {
            return Err(SendError::Control);
        }
        self.send(Opcode::Ping, payload)
    }

    /// Zet onze close in de rij, achter wat er al stond; daarna gaat er geen
    /// bericht meer uit.
    ///
    /// `code` moet op de draad mogen ([`crate::is_valid_code`]), anders
    /// [`SendError::Code`] en verandert er niets. `reason` wordt op een
    /// tekengrens afgekapt tot [`crate::MAX_REASON`] bytes.
    pub fn close(&mut self, code: u16, reason: &str) -> Result<(), SendError> {
        if self.is_closing() {
            return Err(SendError::Closing);
        }
        let close = Close::new(code, reason)?;
        self.queue_close(Some(close), false);
        Ok(())
    }

    /// De bytes die nu naar de draad moeten; leeg als er niets wacht.
    pub fn to_write(&self) -> &[u8] {
        if let Some(f) = &self.flight {
            return f.buf.get(f.sent..f.len).unwrap_or(&[]);
        }
        // Wacht er een controleframe, dan alleen tot de framegrens.
        let end = if self.pong.is_some() || self.closing.is_some_and(|c| c.urgent) {
            self.frame_end
        } else {
            self.out.len()
        };
        self.out.get(self.sent..end).unwrap_or(&[])
    }

    /// Meldt dat `n` bytes van [`Conn::to_write`] weg zijn.
    pub fn wrote(&mut self, n: usize) {
        if let Some(f) = &mut self.flight {
            f.sent = f.sent.saturating_add(n).min(f.len);
            if f.sent == f.len {
                if f.close {
                    self.close_written = true;
                    self.drop_queue();
                    self.pong = None;
                }
                self.flight = None;
            }
        } else {
            self.sent = self.sent.saturating_add(n).min(self.out.len());
            while self.frame_end < self.sent {
                let len = frame::frame_len_at(self.out.get(self.frame_end..).unwrap_or(&[]));
                // Een kop die deze crate schreef, is altijd heel; zonder kop
                // is de rest één frame.
                self.frame_end = len
                    .map_or(self.out.len(), |l| self.frame_end.saturating_add(l))
                    .min(self.out.len());
            }
            if self.sent == self.out.len() {
                self.drop_queue();
            }
        }
        self.settle();
    }

    /// Hoeveel bytes er wachten om geschreven te worden.
    pub fn queued(&self) -> usize {
        let flight = self.flight.as_ref().map_or(0, |f| f.len - f.sent);
        self.out.len() - self.sent + flight
    }

    /// Of er geen bericht meer uit mag.
    fn is_closing(&self) -> bool {
        self.close_queued || self.peer_closed || self.failed.is_some() || self.left
    }

    fn send(&mut self, op: Opcode, payload: &[u8]) -> Result<(), SendError> {
        if self.is_closing() {
            return Err(SendError::Closing);
        }
        let len = frame::frame_len(payload.len(), self.masker.is_some());
        let queued = self.out.len() - self.sent;
        if queued.saturating_add(len) > self.limits.queued {
            return Err(SendError::Full {
                queued,
                limit: self.limits.queued,
            });
        }
        self.compact();
        let mask = self.masker.as_mut().map(Masker::next);
        frame::put(&mut self.out, op, payload, mask)
    }

    /// Schuift het ongeschreven deel naar voren als het geschreven deel de
    /// helft is; zo kost een rij die nooit leeg raakt geen groeiend geheugen.
    fn compact(&mut self) {
        if self.sent == 0 || self.sent < self.out.len() / 2 {
            return;
        }
        // INVARIANT: sent en frame_end schuiven even ver; sent <= frame_end.
        self.out.copy_within(self.sent.., 0);
        self.out.truncate(self.out.len() - self.sent);
        self.frame_end -= self.sent;
        self.sent = 0;
    }

    /// Leegt de rij en geeft een groot geheugen terug.
    fn drop_queue(&mut self) {
        if self.out.capacity() > KEEP_CAPACITY {
            self.out = Vec::new();
        } else {
            self.out.clear();
        }
        self.sent = 0;
        self.frame_end = 0;
    }

    /// De verbinding faalt: een close met de code van `e`, zo snel als kan.
    fn fail(&mut self, e: Error) {
        self.failed = Some(e);
        let close = Some(Close::code_only(e.close_code()));
        let in_flight = self.flight.as_ref().is_some_and(|f| f.close);
        if self.close_written || in_flight {
            return;
        }
        // Een close van de eigenaar die nog niet onderweg is, wijkt voor
        // de foutcode.
        self.close_queued = false;
        self.closing = None;
        self.queue_close(close, true);
    }

    /// Zet onze close klaar: dringend op de eerstvolgende framegrens (dan
    /// vervalt de rest van de rij en de pong), of achter de rij.
    fn queue_close(&mut self, close: Option<Close>, urgent: bool) {
        if self.close_queued {
            return;
        }
        self.close_queued = true;
        self.closing = Some(Closing { close, urgent });
        if urgent {
            self.out.truncate(self.frame_end);
            self.pong = None;
        }
        self.settle();
    }

    /// Zet een wachtend controleframe onderweg als de draad op een
    /// framegrens staat: een pong eerst, de close als de rij leeg is.
    fn settle(&mut self) {
        if self.flight.is_some() || self.close_written || self.sent < self.frame_end {
            return;
        }
        if let Some(p) = self.pong.take() {
            self.flight = Some(self.control(Opcode::Pong, p.as_bytes(), false));
            return;
        }
        if self.sent == self.out.len()
            && let Some(c) = self.closing.take()
        {
            let payload = c.close.map_or(Control::empty(), |c| c.payload());
            self.flight = Some(self.control(Opcode::Close, payload.as_bytes(), true));
        }
    }

    fn control(&mut self, op: Opcode, payload: &[u8], close: bool) -> Flight {
        let mask = self.masker.as_mut().map(Masker::next);
        let mut buf = [0; MAX_CONTROL_FRAME];
        let len = frame::put_control(&mut buf, op, payload, mask);
        Flight {
            buf,
            len,
            sent: 0,
            close,
        }
    }
}
