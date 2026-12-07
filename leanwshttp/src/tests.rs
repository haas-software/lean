//! De compositie tegen een verbinding in het geheugen die `Pending` kan
//! zeggen, half kan schrijven en een flush kan ophouden, met een klok die
//! de toets zelf verzet; en één keer over echte TCP op localhost.

use super::*;
use alloc::collections::VecDeque;
use alloc::rc::Rc;
use alloc::string::String;
use alloc::vec::Vec;
use core::cell::{Cell, RefCell};
use core::future::{Future, poll_fn};
use core::pin::pin;
use core::task::{Context, Poll, Waker};

use leanhttp::{AsyncRead, AsyncWrite, Close, Dial, Outcome, Target};
use leanws::frame::{self, Decoder, Frame, Opcode};
use leanws::handshake::Refused;
use leanws::{Event, Limits, Message, Role, SendError};

/// De kant van de draad die de toets bespeelt.
#[derive(Default)]
struct Pipe {
    input: VecDeque<u8>,
    eof: bool,
    reset: bool,
    /// Wat op de draad staat.
    out: Vec<u8>,
    /// Geschreven maar nog niet geflusht (als bij TLS), met `buffered`.
    held: Vec<u8>,
    buffered: bool,
    /// Zoveel bytes neemt de verbinding nog; daarna `Pending`.
    budget: Option<usize>,
    flush_blocked: bool,
    closed: bool,
}

#[derive(Clone, Default)]
struct Mem(Rc<RefCell<Pipe>>);

impl Mem {
    fn with_input(bytes: &[u8]) -> Self {
        let m = Mem::default();
        m.0.borrow_mut().input.extend(bytes);
        m
    }

    fn push(&self, bytes: &[u8]) {
        self.0.borrow_mut().input.extend(bytes);
    }

    fn take_out(&self) -> Vec<u8> {
        core::mem::take(&mut self.0.borrow_mut().out)
    }
}

impl AsyncRead for Mem {
    fn poll_read(&mut self, _: &mut Context<'_>, buf: &mut [u8]) -> Poll<Result<usize, IoError>> {
        let mut p = self.0.borrow_mut();
        if !p.input.is_empty() {
            let n = buf.len().min(p.input.len());
            for (i, b) in p.input.drain(..n).enumerate() {
                buf[i] = b;
            }
            return Poll::Ready(Ok(n));
        }
        if p.reset {
            Poll::Ready(Err(IoError::Reset))
        } else if p.eof {
            Poll::Ready(Ok(0))
        } else {
            Poll::Pending
        }
    }
}

impl AsyncWrite for Mem {
    fn poll_write(&mut self, _: &mut Context<'_>, buf: &[u8]) -> Poll<Result<usize, IoError>> {
        let mut p = self.0.borrow_mut();
        if p.reset {
            return Poll::Ready(Err(IoError::Reset));
        }
        let n = match p.budget {
            Some(0) => return Poll::Pending,
            Some(b) => b.min(buf.len()),
            None => buf.len(),
        };
        if let Some(b) = p.budget.as_mut() {
            *b -= n;
        }
        if p.buffered {
            p.held.extend_from_slice(&buf[..n]);
        } else {
            p.out.extend_from_slice(&buf[..n]);
        }
        Poll::Ready(Ok(n))
    }

    fn poll_flush(&mut self, _: &mut Context<'_>) -> Poll<Result<(), IoError>> {
        let mut p = self.0.borrow_mut();
        if p.flush_blocked {
            return Poll::Pending;
        }
        let held = core::mem::take(&mut p.held);
        p.out.extend(held);
        Poll::Ready(Ok(()))
    }
}

impl Close for Mem {
    fn poll_close(&mut self, _: &mut Context<'_>) -> Poll<Result<(), IoError>> {
        self.0.borrow_mut().closed = true;
        Poll::Ready(Ok(()))
    }
}

/// De sleutel van RFC 6455 §1.3.
const KEY: &str = "dGhlIHNhbXBsZSBub25jZQ==";
const ACCEPT: &str = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=";

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

fn secs(n: u64) -> Duration {
    Duration::from_secs(n)
}

/// Een frame zoals een client het stuurt.
fn from_client(op: Opcode, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    frame::encode(&mut out, Role::Client, op, payload, [1, 2, 3, 4]).unwrap();
    out
}

/// Een frame zoals een server het stuurt.
fn from_server(op: Opcode, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    frame::encode(&mut out, Role::Server, op, payload, [0; 4]).unwrap();
    out
}

/// De frames in `bytes`, gelezen door `role`.
fn frames(role: Role, bytes: &[u8]) -> Vec<Frame> {
    let mut d = Decoder::new(role, 1 << 24);
    let mut rest = bytes;
    let mut out = Vec::new();
    while let Some(f) = d.decode(&mut rest).unwrap() {
        out.push(f);
    }
    out
}

/// Splitst wat een server schreef in de `101` en de frames.
fn server_out(bytes: &[u8]) -> (String, Vec<Frame>) {
    match handshake::head_end(bytes) {
        Some(end) if bytes.starts_with(b"HTTP/1.1 ") => (
            String::from_utf8(bytes[..end].to_vec()).unwrap(),
            frames(Role::Client, &bytes[end..]),
        ),
        _ => (String::new(), frames(Role::Client, bytes)),
    }
}

/// Een goed upgradeverzoek.
fn request(version: &str) -> leanhttp::Request {
    let mut req = leanhttp::Request::new("GET", "/ws").unwrap();
    for (k, v) in [
        ("Host", "example.com"),
        ("Upgrade", "websocket"),
        ("Connection", "Upgrade"),
        ("Sec-WebSocket-Version", version),
        ("Sec-WebSocket-Key", KEY),
        ("Sec-WebSocket-Protocol", "v1, v2"),
    ] {
        req.header.set(k, v).unwrap();
    }
    req
}

/// Een server-socket over `mem`, met de 101 nog in de rij.
fn accepted(mem: &Mem, terms: Terms) -> Socket<Mem> {
    let up = upgrade(&request("13"), &[]).unwrap();
    Socket::accept(
        mem.clone(),
        &up,
        &[],
        Limits::default(),
        terms,
        Duration::ZERO,
    )
    .unwrap()
}

/// Eén pomp op `now`; de status en de gebeurtenissen.
fn pump(s: &mut Socket<Mem>, now: Duration) -> (Status, Vec<Event>) {
    let mut cx = Context::from_waker(Waker::noop());
    let mut events = Vec::new();
    let status = s.pump(&mut cx, now, |e| events.push(e));
    (status, events)
}

fn block_on<F: Future>(future: F) -> F::Output {
    let mut future = pin!(future);
    let mut cx = Context::from_waker(Waker::noop());
    for _ in 0..10_000 {
        if let Poll::Ready(v) = future.as_mut().poll(&mut cx) {
            return v;
        }
    }
    panic!("future hangs");
}

/// De upgrade zelf: een goed verzoek geeft de accept en het eerste
/// subprotocol van de server dat de client aanbiedt.
#[test]
fn upgrade_checks_request() {
    let up = upgrade(&request("13"), &["v2", "v1"]).unwrap();
    assert_eq!(up.protocol(), Some("v2"));
    assert_eq!(up.accept.as_str(), ACCEPT);
    assert_eq!(upgrade(&request("8"), &[]), Err(Refusal::Version));
    let mut post = request("13");
    post.method = "POST".into();
    assert_eq!(upgrade(&post, &[]), Err(Refusal::Method));
}

/// Speelt `input` door `leanhttp::serve` met een handler die upgradet of
/// weigert; geeft de uitkomst en de upgrade.
fn serve(input: &[u8]) -> (Outcome<Mem>, Mem, Option<Upgrade>) {
    let mem = Mem::with_input(input);
    let got = RefCell::new(None);
    let outcome = block_on(leanhttp::serve(
        mem.clone(),
        async |ex: &mut leanhttp::Exchange<'_, Mem>| match upgrade(&ex.req, &["v1"]) {
            Ok(up) => {
                *got.borrow_mut() = Some(up);
                ex.hijack()?;
                Ok(())
            }
            Err(why) => refuse(ex, why).await,
        },
    ))
    .unwrap();
    (outcome, mem, got.into_inner())
}

/// De naad met leanhttp: een verzoek door `serve`, de hijack, en de socket
/// die de `101` als eerste schrijft en de bytes van na het verzoek
/// (`Hijacked::buffered`) als eerste leest.
#[test]
fn serve_hijack_accept() {
    let mut input = format!(
        "GET /ws HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: keep-alive, Upgrade\r\n\
         Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: {KEY}\r\nSec-WebSocket-Protocol: v1\r\n\r\n"
    )
    .into_bytes();
    input.extend(from_client(Opcode::Text, b"early"));
    let (outcome, mem, up) = serve(&input);
    let Outcome::Hijacked(h) = outcome else {
        panic!("geen hijack");
    };
    let up = up.unwrap();
    assert!(!h.buffered.is_empty(), "het frame kwam met het verzoek mee");
    let mut s = Socket::accept(
        h.conn,
        &up,
        &h.buffered,
        Limits::default(),
        Terms::default(),
        ms(0),
    )
    .unwrap();
    let (status, events) = pump(&mut s, ms(0));
    assert_eq!(status, Status::Open);
    assert_eq!(events, vec![Event::Message(Message::Text("early".into()))]);
    s.send_text("hi").unwrap();
    pump(&mut s, ms(1));
    let (head, frames) = server_out(&mem.take_out());
    assert!(
        head.starts_with("HTTP/1.1 101 Switching Protocols\r\n"),
        "{head}"
    );
    assert!(head.contains(&format!("Sec-WebSocket-Accept: {ACCEPT}\r\n")));
    assert!(head.contains("Sec-WebSocket-Protocol: v1\r\n"));
    assert_eq!(frames, vec![Frame::Message(Message::Text("hi".into()))]);
}

/// Een andere versie krijgt 426 met `Sec-WebSocket-Version: 13`, een kapot
/// verzoek 400.
#[test]
fn serve_refuses() {
    let head = |version: &str, key: &str| {
        format!(
            "GET /ws HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
             Sec-WebSocket-Version: {version}\r\nSec-WebSocket-Key: {key}\r\nConnection: close\r\n\r\n"
        )
    };
    let (_, mem, up) = serve(head("8", KEY).as_bytes());
    assert!(up.is_none());
    let out = String::from_utf8(mem.take_out()).unwrap();
    assert!(out.starts_with("HTTP/1.1 426 "), "{out}");
    assert!(out.contains("Sec-WebSocket-Version: 13\r\n"), "{out}");
    let (_, mem, _) = serve(head("13", "short").as_bytes());
    let out = String::from_utf8(mem.take_out()).unwrap();
    assert!(out.starts_with("HTTP/1.1 400 "), "{out}");
}

/// B4: de echo van een close komt er ook als de verbinding eerst `Pending`
/// zegt; daarna is de socket klaar.
#[test]
fn close_echo_after_pending_write() {
    let mem = Mem::default();
    let mut s = accepted(&mem, Terms::default());
    mem.0.borrow_mut().budget = Some(0);
    let mut close = 1000u16.to_be_bytes().to_vec();
    close.extend_from_slice(b"bye");
    mem.push(&from_client(Opcode::Close, &close));
    let (status, events) = pump(&mut s, ms(0));
    assert_eq!(status, Status::Closing);
    assert!(matches!(&events[..], [Event::Closed(Some(c))] if c.code() == 1000));
    assert!(mem.take_out().is_empty());
    mem.0.borrow_mut().budget = None;
    let (status, _) = pump(&mut s, ms(10));
    assert_eq!(status, Status::Gone(Gone::Closed));
    let (_, frames) = server_out(&mem.take_out());
    assert!(matches!(&frames[..], [Frame::Close(Some(c))] if c.code() == 1000));
}

/// B5: een flush die `Pending` gaf, wordt de volgende pomp opnieuw
/// geprobeerd, ook zonder nieuwe write.
#[test]
fn owed_flush_is_retried() {
    let mem = Mem::default();
    {
        let mut p = mem.0.borrow_mut();
        p.buffered = true;
        p.flush_blocked = true;
    }
    let mut s = accepted(&mem, Terms::default());
    s.send_text("last words").unwrap();
    pump(&mut s, ms(0));
    assert!(mem.take_out().is_empty(), "nog in het record");
    assert_eq!(
        s.next_deadline(),
        Some(secs(10)),
        "een flush die moet, telt als wachtend"
    );
    mem.0.borrow_mut().flush_blocked = false;
    pump(&mut s, ms(5));
    let (_, frames) = server_out(&mem.take_out());
    assert_eq!(
        frames,
        vec![Frame::Message(Message::Text("last words".into()))]
    );
    assert_eq!(s.next_deadline(), None);
}

/// B8: de schrijftermijn loopt vanaf de eerste byte die niet weg kan, niet
/// vanaf de laatste poll; elke byte die wel weg kan, zet hem opnieuw.
#[test]
fn write_term_from_first_stuck_byte() {
    let mem = Mem::default();
    let terms = Terms {
        write: secs(10),
        ..Terms::default()
    };
    let mut s = accepted(&mem, terms);
    mem.0.borrow_mut().budget = Some(0);
    s.send_binary(&[0; 1000]).unwrap();
    for t in [0, 1000, 5000, 9999] {
        assert_eq!(pump(&mut s, ms(t)).0, Status::Open, "{t} ms");
    }
    assert_eq!(s.next_deadline(), Some(secs(10)));
    assert_eq!(pump(&mut s, secs(10)).0, Status::Gone(Gone::WriteTerm));
    // Een trage lezer die elke pomp iets neemt, is geen dode lezer.
    let mem = Mem::default();
    let mut s = accepted(&mem, terms);
    s.send_binary(&[0; 1000]).unwrap();
    for t in 0..30 {
        mem.0.borrow_mut().budget = Some(50);
        assert_eq!(pump(&mut s, secs(t * 5)).0, Status::Open, "{t}");
    }
}

/// De sluittermijn: een peer die onze close niet beantwoordt.
#[test]
fn close_term() {
    let mem = Mem::default();
    let mut s = accepted(&mem, Terms::default());
    s.close(1000, "done").unwrap();
    assert_eq!(pump(&mut s, secs(1)).0, Status::Closing);
    assert_eq!(s.next_deadline(), Some(secs(6)));
    assert_eq!(pump(&mut s, secs(5)).0, Status::Closing);
    assert_eq!(pump(&mut s, secs(6)).0, Status::Gone(Gone::CloseTerm));
    assert_eq!(s.send_text("x"), Err(SendError::Closing));
    // Met een antwoord binnen de termijn: dicht.
    let mem = Mem::default();
    let mut s = accepted(&mem, Terms::default());
    s.close(1000, "").unwrap();
    pump(&mut s, secs(1));
    mem.push(&from_client(Opcode::Close, &1000u16.to_be_bytes()));
    assert_eq!(pump(&mut s, secs(2)).0, Status::Gone(Gone::Closed));
}

/// De stiltetermijn: wij sluiten met 1001, en de reden blijft Idle.
#[test]
fn idle_term() {
    let mem = Mem::default();
    let terms = Terms {
        idle: Some(secs(30)),
        ..Terms::default()
    };
    let mut s = accepted(&mem, terms);
    assert_eq!(pump(&mut s, secs(0)).0, Status::Open);
    mem.push(&from_client(Opcode::Ping, b"alive"));
    assert_eq!(pump(&mut s, secs(20)).0, Status::Open);
    assert_eq!(s.next_deadline(), Some(secs(50)));
    mem.take_out();
    assert_eq!(pump(&mut s, secs(50)).0, Status::Closing);
    let (_, frames) = server_out(&mem.take_out());
    assert!(matches!(&frames[..], [Frame::Close(Some(c))] if c.code() == 1001));
    mem.push(&from_client(Opcode::Close, &1001u16.to_be_bytes()));
    assert_eq!(pump(&mut s, secs(51)).0, Status::Gone(Gone::Idle));
}

/// Een protocolfout: de close met 1002 gaat de draad op, dan klaar.
#[test]
fn protocol_error_closes() {
    let mem = Mem::default();
    let mut s = accepted(&mem, Terms::default());
    mem.push(&from_server(Opcode::Text, b"unmasked"));
    let (status, _) = pump(&mut s, ms(0));
    assert_eq!(
        status,
        Status::Gone(Gone::Protocol(leanws::Error::Protocol(
            leanws::Why::Unmasked
        )))
    );
    let (_, frames) = server_out(&mem.take_out());
    assert!(matches!(&frames[..], [Frame::Close(Some(c))] if c.code() == 1002));
}

/// Einde van de stroom zonder close is PeerLeft; na de close van de peer
/// is het een gewone sluiting.
#[test]
fn eof() {
    let mem = Mem::default();
    let mut s = accepted(&mem, Terms::default());
    mem.0.borrow_mut().eof = true;
    assert_eq!(pump(&mut s, ms(0)).0, Status::Gone(Gone::PeerLeft));
    let mem = Mem::default();
    let mut s = accepted(&mem, Terms::default());
    mem.push(&from_client(Opcode::Close, b""));
    mem.0.borrow_mut().eof = true;
    assert_eq!(pump(&mut s, ms(0)).0, Status::Gone(Gone::Closed));
}

/// R5: wat binnenkwam voor een reset, komt nog aan.
#[test]
fn messages_before_reset_arrive() {
    let mem = Mem::default();
    let mut s = accepted(&mem, Terms::default());
    mem.push(&from_client(Opcode::Text, b"stop"));
    mem.0.borrow_mut().reset = true;
    let (status, events) = pump(&mut s, ms(0));
    assert_eq!(events, vec![Event::Message(Message::Text("stop".into()))]);
    assert_eq!(status, Status::Gone(Gone::Io(IoError::Reset)));
    block_on(s.shut());
    assert!(mem.0.borrow().closed);
}

/// Eén pomp leest begrensd, zodat een drukke socket de andere niet ophoudt;
/// de rest komt de volgende pompen.
#[test]
fn read_is_bounded_per_pump() {
    let mem = Mem::default();
    let mut s = accepted(&mem, Terms::default());
    let one = from_client(Opcode::Binary, &[7; 1000]);
    for _ in 0..300 {
        mem.push(&one);
    }
    let (_, first) = pump(&mut s, ms(0));
    assert!(first.len() < 100, "{}", first.len());
    let mut total = first.len();
    for t in 1..10 {
        total += pump(&mut s, ms(t)).1.len();
    }
    assert_eq!(total, 300);
}

/// Een dialer in het geheugen.
#[derive(Default)]
struct Fake {
    conns: VecDeque<Mem>,
    dials: Rc<Cell<u32>>,
    targets: Rc<RefCell<Vec<(bool, String, u16)>>>,
    encrypted: bool,
    hang: bool,
}

impl Dial for Fake {
    type Conn = Mem;

    async fn dial(&mut self, t: Target<'_>) -> leanhttp::Result<Mem> {
        self.dials.set(self.dials.get() + 1);
        self.targets
            .borrow_mut()
            .push((t.https, t.host.into(), t.port));
        if self.hang {
            poll_fn(|_| Poll::<()>::Pending).await;
        }
        self.conns.pop_front().ok_or(leanhttp::Error::Dial)
    }

    fn is_encrypted(&self) -> bool {
        self.encrypted
    }
}

/// Een klok die de toets verzet; slapen is klaar als de tijd er is.
#[derive(Clone, Default)]
struct Hand(Rc<Cell<Duration>>);

impl Clock for Hand {
    fn now(&self) -> Duration {
        self.0.get()
    }
    fn sleep(&self, d: Duration) -> impl Future<Output = ()> {
        let until = self.0.get() + d;
        let now = self.0.clone();
        poll_fn(move |_| {
            if now.get() >= until {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        })
    }
}

/// De entropie van de toetsen: de nonce van RFC 6455 §1.3 en een geheim.
fn entropy() -> Option<[u8; 32]> {
    let mut e = [9u8; 32];
    e[..16].copy_from_slice(b"the sample nonce");
    Some(e)
}

/// Een antwoord op de sleutel van [`entropy`], met wat erachter.
fn answer(extra: &str, after: &[u8]) -> Vec<u8> {
    let mut a = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
         Sec-WebSocket-Accept: {ACCEPT}\r\n{extra}\r\n"
    )
    .into_bytes();
    a.extend_from_slice(after);
    a
}

/// De client: het verzoek zoals hij het schrijft, het gekozen protocol, het
/// frame dat met de `101` meekwam, en gemaskeerde frames terug.
#[test]
fn connect_handshake() {
    let mem = Mem::with_input(&answer(
        "Sec-WebSocket-Protocol: v2\r\n",
        &from_server(Opcode::Text, b"Begin"),
    ));
    let mut dial = Fake::default();
    dial.conns.push_back(mem.clone());
    let clock = Hand::default();
    let opts = Options {
        headers: &[("Authorization", "the-key")],
        protocols: &["v1", "v2"],
        ..Options::default()
    };
    let (mut s, protocol) = block_on(connect(
        &mut dial,
        &clock,
        "ws://example.com:8080?sample_rate=8000",
        &opts,
        entropy,
    ))
    .unwrap();
    assert_eq!(protocol, Some("v2"));
    assert_eq!(
        dial.targets.borrow()[0],
        (false, "example.com".into(), 8080)
    );
    let req = String::from_utf8(mem.take_out()).unwrap();
    assert!(
        req.starts_with("GET /?sample_rate=8000 HTTP/1.1\r\nHost: example.com:8080\r\n"),
        "{req}"
    );
    assert!(req.contains(&format!("Sec-WebSocket-Key: {KEY}\r\n")));
    assert!(req.contains("Authorization: the-key\r\n"));
    let (status, events) = pump(&mut s, ms(0));
    assert_eq!(status, Status::Open);
    assert_eq!(events, vec![Event::Message(Message::Text("Begin".into()))]);
    s.send_binary(&[0xff; 800]).unwrap();
    pump(&mut s, ms(1));
    let wire = mem.take_out();
    assert_eq!(wire[1] & 0x80, 0x80, "een client maskeert");
    assert_ne!(&wire[4..8], &[0, 0, 0, 0]);
    assert_eq!(
        frames(Role::Server, &wire),
        vec![Frame::Message(Message::Binary(vec![0xff; 800]))]
    );
    // Sluiten: de client wacht na de handshake op het einde van de stroom.
    s.close(1000, "").unwrap();
    pump(&mut s, ms(2));
    mem.push(&from_server(Opcode::Close, &1000u16.to_be_bytes()));
    assert_eq!(pump(&mut s, ms(3)).0, Status::Closing);
    mem.0.borrow_mut().eof = true;
    assert_eq!(pump(&mut s, ms(4)).0, Status::Gone(Gone::Closed));
}

/// Zonder entropie, of `wss://` met een kale dialer, wordt er niets
/// gedialed; een kapotte URL ook niet.
#[test]
fn connect_refuses_before_dial() {
    let clock = Hand::default();
    let opts = Options::default();
    let mut dial = Fake::default();
    let r = block_on(connect(&mut dial, &clock, "ws://h/", &opts, || None));
    assert_eq!(r.err(), Some(ConnectError::Entropy));
    let r = block_on(connect(&mut dial, &clock, "wss://h/", &opts, entropy));
    assert_eq!(r.err(), Some(ConnectError::NotEncrypted));
    for bad in [
        "http://h/",
        "ws://",
        "ws:///x",
        "ws://u@h/",
        "ws://h/#frag",
        "ws://h:0/",
        "ws://h:99999/",
        "ws://h:/",
        "ws://h:x/",
        "ws://[::1/",
        "ws://[::1]x/",
        "ws://a:b:c/",
    ] {
        let r = block_on(connect(&mut dial, &clock, bad, &opts, entropy));
        assert_eq!(r.err(), Some(ConnectError::Url), "{bad}");
    }
    let header = Options {
        headers: &[("X-Bad", "a\r\nInjected: yes")],
        ..Options::default()
    };
    let r = block_on(connect(&mut dial, &clock, "ws://h/", &header, entropy));
    assert_eq!(
        r.err(),
        Some(ConnectError::Request(
            leanws::handshake::BuildError::HeaderValue
        ))
    );
    assert_eq!(dial.dials.get(), 0);
}

/// De URL-vormen: IPv6 met haken, een query zonder pad, het standaardpoort.
#[test]
fn urls() {
    let u = client::parse_url("wss://[::1]:8443/p?q=1").unwrap();
    assert_eq!(
        (u.https, u.host, u.port, u.authority, u.path),
        (true, "::1", 8443, "[::1]:8443", "/p?q=1")
    );
    let u = client::parse_url("WS://host?x=1").unwrap();
    assert_eq!(
        (u.https, u.host, u.port, u.path),
        (false, "host", 80, "?x=1")
    );
    let u = client::parse_url("wss://host").unwrap();
    assert_eq!((u.port, u.path), (443, ""));
}

/// Een antwoord dat geen goede `101` is, komt terug als weigering.
#[test]
fn connect_refused_answers() {
    let cases: Vec<(Vec<u8>, ConnectError)> = vec![
        (
            b"HTTP/1.1 401 Unauthorized\r\n\r\n".to_vec(),
            ConnectError::Refused(Refused::Status(401)),
        ),
        (
            answer("Sec-WebSocket-Extensions: permessage-deflate\r\n", b""),
            ConnectError::Refused(Refused::Extension),
        ),
        (
            answer("Sec-WebSocket-Protocol: v9\r\n", b""),
            ConnectError::Refused(Refused::Protocol),
        ),
        (b"HTTP/1.1 101 Switching".to_vec(), ConnectError::Closed),
        (
            format!("HTTP/1.1 101 x\r\nX: {}\r\n", "a".repeat(17 << 10)).into_bytes(),
            ConnectError::HeadTooLarge,
        ),
    ];
    for (input, want) in cases {
        let mem = Mem::with_input(&input);
        mem.0.borrow_mut().eof = true;
        let mut dial = Fake::default();
        dial.conns.push_back(mem);
        let r = block_on(connect(
            &mut dial,
            &Hand::default(),
            "ws://h/",
            &Options::default(),
            entropy,
        ));
        assert_eq!(r.err(), Some(want));
    }
}

/// B13: dial, verzoek en antwoord vallen onder één termijn.
#[test]
fn connect_one_deadline() {
    for hang in [true, false] {
        let clock = Hand::default();
        let mut dial = Fake {
            hang,
            ..Fake::default()
        };
        // Een verbinding die het verzoek neemt en nooit antwoordt.
        dial.conns.push_back(Mem::default());
        let opts = Options {
            deadline: secs(3),
            ..Options::default()
        };
        let mut fut = pin!(connect(&mut dial, &clock, "ws://h/", &opts, entropy));
        let mut cx = Context::from_waker(Waker::noop());
        let mut polls = 0;
        let r = loop {
            if let Poll::Ready(r) = fut.as_mut().poll(&mut cx) {
                break r;
            }
            polls += 1;
            assert!(polls < 100);
            clock.0.set(clock.0.get() + ms(500));
        };
        assert_eq!(r.err(), Some(ConnectError::TimedOut));
        assert_eq!(clock.now(), secs(3));
    }
}

/// Een std-TCP-verbinding zonder blokkeren, als leanhttp-verbinding.
struct Tcp(std::net::TcpStream);

impl Tcp {
    fn poll<T>(r: std::io::Result<T>) -> Poll<Result<T, IoError>> {
        match r {
            Ok(v) => Poll::Ready(Ok(v)),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => Poll::Pending,
            Err(_) => Poll::Ready(Err(IoError::Other)),
        }
    }
}

impl AsyncRead for Tcp {
    fn poll_read(&mut self, _: &mut Context<'_>, buf: &mut [u8]) -> Poll<Result<usize, IoError>> {
        Self::poll(std::io::Read::read(&mut self.0, buf))
    }
}

impl AsyncWrite for Tcp {
    fn poll_write(&mut self, _: &mut Context<'_>, buf: &[u8]) -> Poll<Result<usize, IoError>> {
        Self::poll(std::io::Write::write(&mut self.0, buf))
    }
}

impl Close for Tcp {
    fn poll_close(&mut self, _: &mut Context<'_>) -> Poll<Result<(), IoError>> {
        let _ = self.0.shutdown(std::net::Shutdown::Both);
        Poll::Ready(Ok(()))
    }
}

/// Dialt localhost.
struct Local;

impl Dial for Local {
    type Conn = Tcp;

    async fn dial(&mut self, t: Target<'_>) -> leanhttp::Result<Tcp> {
        let tcp =
            std::net::TcpStream::connect((t.host, t.port)).map_err(|_| leanhttp::Error::Dial)?;
        tcp.set_nonblocking(true)
            .map_err(|_| leanhttp::Error::Dial)?;
        Ok(Tcp(tcp))
    }
}

/// Wacht op een future met echte tijd ertussen.
fn spin_on<F: Future>(future: F) -> F::Output {
    let mut future = pin!(future);
    let mut cx = Context::from_waker(Waker::noop());
    let until = std::time::Instant::now() + secs(10);
    loop {
        if let Poll::Ready(v) = future.as_mut().poll(&mut cx) {
            return v;
        }
        assert!(std::time::Instant::now() < until, "timed out");
        std::thread::sleep(ms(1));
    }
}

/// De echte klok van de toets.
#[derive(Clone)]
struct Wall(std::time::Instant);

impl Clock for Wall {
    fn now(&self) -> Duration {
        self.0.elapsed()
    }
    fn sleep(&self, d: Duration) -> impl Future<Output = ()> {
        let until = self.0.elapsed() + d;
        let start = self.0;
        poll_fn(move |_| {
            if start.elapsed() >= until {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        })
    }
}

/// Pompt tot `done` zegt dat het genoeg is.
fn pump_until<C: leanhttp::Conn>(
    s: &mut Socket<C>,
    clock: &Wall,
    mut done: impl FnMut(&Status, &[Event]) -> bool,
) -> (Status, Vec<Event>) {
    let mut cx = Context::from_waker(Waker::noop());
    let mut events = Vec::new();
    let until = std::time::Instant::now() + secs(10);
    loop {
        let status = s.pump(&mut cx, clock.now(), |e| events.push(e));
        if done(&status, &events) {
            return (status, events);
        }
        assert!(
            std::time::Instant::now() < until,
            "timed out: {status:?} {events:?}"
        );
        std::thread::sleep(ms(1));
    }
}

/// Over echte TCP: onze client tegen onze server achter `leanhttp::serve`,
/// een bericht elke kant op, en de sluithandshake tot beide klaar zijn.
#[test]
fn over_tcp() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        let clock = Wall(std::time::Instant::now());
        let (tcp, _) = listener.accept().unwrap();
        tcp.set_nonblocking(true).unwrap();
        let got = RefCell::new(None);
        let outcome = spin_on(leanhttp::serve(
            Tcp(tcp),
            async |ex: &mut leanhttp::Exchange<'_, Tcp>| {
                let up = upgrade(&ex.req, &["v1"]).map_err(|_| leanhttp::Error::BadTarget)?;
                *got.borrow_mut() = Some(up);
                ex.hijack()?;
                Ok(())
            },
        ))
        .unwrap();
        let Outcome::Hijacked(h) = outcome else {
            panic!("geen hijack");
        };
        let up = got.into_inner().unwrap();
        let mut s = Socket::accept(
            h.conn,
            &up,
            &h.buffered,
            Limits::default(),
            Terms::default(),
            clock.now(),
        )
        .unwrap();
        let (_, events) = pump_until(&mut s, &clock, |_, e| !e.is_empty());
        let Event::Message(Message::Binary(b)) = &events[0] else {
            panic!("{events:?}");
        };
        s.send_text(&format!("got {}", b.len())).unwrap();
        let (status, _) = pump_until(&mut s, &clock, |st, _| matches!(st, Status::Gone(_)));
        spin_on(s.shut());
        status
    });
    let clock = Wall(std::time::Instant::now());
    let opts = Options {
        protocols: &["v1"],
        ..Options::default()
    };
    let url = format!("ws://127.0.0.1:{port}/media");
    let (mut s, protocol) = spin_on(connect(&mut Local, &clock, &url, &opts, entropy)).unwrap();
    assert_eq!(protocol, Some("v1"));
    s.send_binary(&vec![1; 60_000]).unwrap();
    let (_, events) = pump_until(&mut s, &clock, |_, e| !e.is_empty());
    assert_eq!(
        events,
        vec![Event::Message(Message::Text("got 60000".into()))]
    );
    s.close(1000, "done").unwrap();
    let (status, events) = pump_until(&mut s, &clock, |st, _| matches!(st, Status::Gone(_)));
    assert_eq!(status, Status::Gone(Gone::Closed));
    assert!(matches!(&events[..], [Event::Closed(Some(c))] if c.code() == 1000));
    assert_eq!(server.join().unwrap(), Status::Gone(Gone::Closed));
}
