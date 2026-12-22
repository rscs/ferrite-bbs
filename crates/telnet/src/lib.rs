//! Telnet (RFC 854) as a mailbox [`Terminal`].
//!
//! Only what a line-oriented BBS needs:
//! - Option negotiation is answered so clients settle. Nothing is offered at
//!   the start, so clients stay in line mode: they edit and echo the line
//!   themselves and send it whole. (Offering suppress-go-ahead puts Linux
//!   `telnet` into character mode with local echo, where Enter shows as `^M`,
//!   so it's refused even when the client asks.) Echo (RFC 857) is offered
//!   only while a password is typed, so the client stops echoing it locally.
//!   Everything else is refused. Subnegotiations are skipped.
//! - Lines end at CR LF, CR NUL, or a bare LF. Backspace and DEL edit the line.
//! - 0xFF in output is doubled (IAC IAC). Output lines end in CR LF.

use std::io;

use ferrite_mailbox::Terminal;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufStream};

const IAC: u8 = 255;
const DONT: u8 = 254;
const DO: u8 = 253;
const WONT: u8 = 252;
const WILL: u8 = 251;
const SB: u8 = 250;
const SE: u8 = 240;
/// Erase Character and Erase Line (RFC 854): what a line-mode client such as
/// Linux `telnet` (its `localchars`) sends for the erase and kill keys.
const EC: u8 = 247;
const EL: u8 = 248;
const OPT_ECHO: u8 = 1;
#[cfg(test)]
const OPT_SGA: u8 = 3;
/// Negotiate About Window Size (RFC 1073): the client reports its screen.
const OPT_NAWS: u8 = 31;

pub use ferrite_mailbox::terminal::MAX_LINE;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Data,
    Iac,
    Option(u8),
    Sub,
    SubIac,
}

#[derive(Debug)]
pub struct TelnetTerminal<S> {
    stream: BufStream<S>,
    peer: String,
    state: State,
    after_cr: bool,
    /// The line being received.
    line: Vec<u8>,
    /// The line went past [`MAX_LINE`]; the rest of it is being dropped.
    overflow: bool,
    /// Options we have agreed to perform.
    will_echo: bool,
    /// We asked the client for its window size (DO NAWS).
    naws_asked: bool,
    /// The client's screen, `(columns, rows)`, from NAWS.
    size: Option<(u16, u16)>,
    /// The subnegotiation being received.
    sub: Vec<u8>,
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send> TelnetTerminal<S> {
    pub fn new(stream: S, peer: impl Into<String>) -> Self {
        Self {
            stream: BufStream::new(stream),
            peer: peer.into(),
            state: State::Data,
            after_cr: false,
            line: Vec::new(),
            overflow: false,
            will_echo: false,
            naws_asked: false,
            size: None,
            sub: Vec::new(),
        }
    }

    /// For a session we answered: asks the client to report its window size,
    /// so long output can be paged to fit. Clients that don't do NAWS refuse,
    /// and nothing changes.
    pub async fn start(&mut self) -> io::Result<()> {
        self.naws_asked = true;
        self.send(&[IAC, DO, OPT_NAWS]).await
    }

    /// One byte of a subnegotiation (after IAC SB). A NAWS report sets the
    /// window size; anything else is skipped.
    fn sub_byte(&mut self, b: u8) {
        match self.state {
            State::Sub if b == IAC => self.state = State::SubIac,
            State::Sub => {
                if self.sub.len() < 64 {
                    self.sub.push(b);
                }
            }
            State::SubIac if b == SE => {
                self.state = State::Data;
                if let [OPT_NAWS, w1, w0, h1, h0, ..] = self.sub[..] {
                    let (cols, rows) = (u16::from_be_bytes([w1, w0]), u16::from_be_bytes([h1, h0]));
                    self.size = (cols > 0 && rows > 0).then_some((cols, rows));
                }
                self.sub.clear();
            }
            State::SubIac => {
                // IAC IAC is a data byte 255; anything else is malformed and
                // skipped.
                if b == IAC && self.sub.len() < 64 {
                    self.sub.push(IAC);
                }
                self.state = State::Sub;
            }
            _ => {}
        }
    }

    /// Reads until one of `needles` appears (compared without regard to ASCII
    /// case), for prompts that don't end in a newline, such as `login: `.
    /// Returns which needle, or `None` if the connection closed first. Telnet
    /// commands are handled as usual meanwhile.
    pub async fn expect(&mut self, needles: &[&str]) -> io::Result<Option<usize>> {
        let needles: Vec<Vec<u8>> =
            needles.iter().map(|n| n.to_ascii_lowercase().into_bytes()).collect();
        let mut seen: Vec<u8> = Vec::new();
        loop {
            let buf = self.stream.fill_buf().await?;
            let Some(&b) = buf.first() else { return Ok(None) };
            self.stream.consume(1);
            match self.state {
                State::Data if b == IAC => self.state = State::Iac,
                State::Data => {
                    seen.push(b.to_ascii_lowercase());
                    if seen.len() > 1024 {
                        seen.drain(..512);
                    }
                    if let Some(i) = needles.iter().position(|n| seen.ends_with(n)) {
                        return Ok(Some(i));
                    }
                }
                State::Iac => {
                    self.state = match b {
                        WILL | WONT | DO | DONT => State::Option(b),
                        SB => {
                            self.sub.clear();
                            State::Sub
                        }
                        _ => State::Data,
                    }
                }
                State::Option(verb) => {
                    self.state = State::Data;
                    self.negotiate(verb, b).await?;
                }
                State::Sub | State::SubIac => self.sub_byte(b),
            }
        }
    }

    async fn send(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.stream.write_all(bytes).await?;
        self.stream.flush().await
    }

    /// Answers a negotiation request, only when it changes something, so two
    /// ends can't loop.
    async fn negotiate(&mut self, verb: u8, opt: u8) -> io::Result<()> {
        match (verb, opt) {
            // Suppress-go-ahead is refused like everything else: agreeing puts
            // Linux `telnet` into character mode with local echo.
            (DO, OPT_ECHO) if self.will_echo => Ok(()),
            (DO, o) => self.send(&[IAC, WONT, o]).await,
            (DONT, OPT_ECHO) if self.will_echo => {
                self.will_echo = false;
                self.send(&[IAC, WONT, OPT_ECHO]).await
            }
            (DONT, _) => Ok(()),
            // The client will report its window size: welcome, and if we
            // didn't ask, say yes.
            (WILL, OPT_NAWS) if self.naws_asked => Ok(()),
            (WILL, OPT_NAWS) => {
                self.naws_asked = true;
                self.send(&[IAC, DO, OPT_NAWS]).await
            }
            // The client offers to do something else: refuse it.
            (WILL, o) => self.send(&[IAC, DONT, o]).await,
            (WONT, _) => Ok(()),
            _ => Ok(()),
        }
    }
}

fn decode(bytes: &[u8]) -> String {
    match std::str::from_utf8(bytes) {
        Ok(s) => s.to_string(),
        Err(_) => bytes.iter().map(|&b| char::from(b)).collect(),
    }
}

/// Doubles IAC bytes, and turns `\n` into CR LF when `text` is set.
fn escape(bytes: &[u8], text: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len() + 8);
    for &b in bytes {
        match b {
            IAC => out.extend_from_slice(&[IAC, IAC]),
            b'\n' if text => out.extend_from_slice(b"\r\n"),
            _ => out.push(b),
        }
    }
    out
}

impl<S> TelnetTerminal<S> {
    /// Adds a byte to the line, or drops it once the line is full.
    fn push(&mut self, b: u8) {
        if self.line.len() < MAX_LINE {
            self.line.push(b);
        } else {
            self.overflow = true;
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send> Terminal for TelnetTerminal<S> {
    async fn read_line(&mut self) -> io::Result<Option<String>> {
        Ok(self.read_line_bytes().await?.map(|l| decode(&l)))
    }

    async fn read_line_bytes(&mut self) -> io::Result<Option<Vec<u8>>> {
        // One byte at a time, consumed before anything is awaited, and the
        // line so far kept in `self`: dropping this future loses nothing.
        loop {
            let buf = self.stream.fill_buf().await?;
            let Some(&b) = buf.first() else {
                // Connection closed. A partial last line still counts.
                self.overflow = false;
                let line = std::mem::take(&mut self.line);
                return Ok((!line.is_empty()).then_some(line));
            };
            self.stream.consume(1);
            let mut done = false;
            match self.state {
                State::Data => match b {
                    IAC => self.state = State::Iac,
                    b'\r' => {
                        self.after_cr = true;
                        done = true;
                    }
                    b'\n' | 0 if self.after_cr => self.after_cr = false,
                    b'\n' => done = true,
                    8 | 127 => {
                        self.after_cr = false;
                        if !self.overflow {
                            ferrite_mailbox::terminal::erase_char(&mut self.line);
                        }
                    }
                    _ => {
                        self.after_cr = false;
                        self.push(b);
                    }
                },
                State::Iac => {
                    self.state = State::Data;
                    match b {
                        IAC => self.push(IAC),
                        WILL | WONT | DO | DONT => self.state = State::Option(b),
                        SB => {
                            self.sub.clear();
                            self.state = State::Sub;
                        }
                        EC if !self.overflow => {
                            ferrite_mailbox::terminal::erase_char(&mut self.line)
                        }
                        EL if !self.overflow => self.line.clear(),
                        _ => {} // NOP, AYT, and the rest: ignored
                    }
                }
                State::Option(verb) => {
                    self.state = State::Data;
                    self.negotiate(verb, b).await?;
                }
                State::Sub | State::SubIac => self.sub_byte(b),
            }
            if done {
                if std::mem::take(&mut self.overflow) {
                    tracing::warn!(peer = %self.peer, "telnet: line over {MAX_LINE} bytes cut short");
                }
                return Ok(Some(std::mem::take(&mut self.line)));
            }
        }
    }

    async fn write_text(&mut self, text: &str) -> io::Result<()> {
        let bytes = escape(text.as_bytes(), true);
        self.send(&bytes).await
    }

    async fn write_raw(&mut self, bytes: &[u8]) -> io::Result<()> {
        let bytes = escape(bytes, false);
        self.send(&bytes).await
    }

    async fn set_echo(&mut self, echo: bool) -> io::Result<()> {
        // "Server echoes" (WILL ECHO) makes the client stop echoing locally. The
        // server then doesn't echo either, so the password stays hidden.
        match (echo, self.will_echo) {
            (false, false) => {
                self.will_echo = true;
                self.send(&[IAC, WILL, OPT_ECHO]).await
            }
            (true, true) => {
                self.will_echo = false;
                self.send(&[IAC, WONT, OPT_ECHO]).await
            }
            _ => Ok(()),
        }
    }

    fn size(&self) -> Option<(u16, u16)> {
        self.size
    }

    async fn bridge(&mut self, mut remote: tokio::net::TcpStream) -> io::Result<()> {
        // Telnet to telnet: pass bytes through untouched, including anything
        // already buffered.
        match tokio::io::copy_bidirectional(&mut self.stream, &mut remote).await {
            Ok(_) => Ok(()),
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::ConnectionReset | io::ErrorKind::BrokenPipe
                ) =>
            {
                Ok(())
            }
            Err(e) => Err(e),
        }
    }

    fn peer(&self) -> String {
        self.peer.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, duplex};

    async fn lines_from(input: &[u8]) -> (Vec<String>, Vec<u8>) {
        let (client, server) = duplex(4096);
        let mut t = TelnetTerminal::new(server, "test");
        let (mut cr, mut cw) = tokio::io::split(client);
        cw.write_all(input).await.unwrap();
        cw.shutdown().await.unwrap();
        let mut lines = Vec::new();
        while let Some(l) = t.read_line().await.unwrap() {
            lines.push(l);
        }
        drop(t);
        let mut replies = Vec::new();
        cr.read_to_end(&mut replies).await.unwrap();
        (lines, replies)
    }

    #[tokio::test]
    async fn a_dropped_read_keeps_the_partial_line() {
        let (client, server) = duplex(4096);
        let mut t = TelnetTerminal::new(server, "test");
        let (_cr, mut cw) = tokio::io::split(client);
        cw.write_all(b"hel").await.unwrap();
        let r = tokio::time::timeout(std::time::Duration::from_millis(50), t.read_line()).await;
        assert!(r.is_err(), "no full line yet");
        cw.write_all(b"lo\r\n").await.unwrap();
        assert_eq!(t.read_line().await.unwrap().as_deref(), Some("hello"));
    }

    #[tokio::test]
    async fn line_endings_and_editing() {
        let (lines, _) = lines_from(b"one\r\ntwo\r\x00three\nfoo\x08\x08x\r\nlast").await;
        assert_eq!(lines, vec!["one", "two", "three", "fx", "last"]);
    }

    #[tokio::test]
    async fn negotiation_is_stripped_and_answered() {
        // DO TTYPE (24), WILL NAWS (31), a subnegotiation, IAC IAC data, DO SGA.
        let input = [
            &[IAC, DO, 24][..],
            &[IAC, WILL, 31],
            b"he",
            &[IAC, SB, 24, 0, b'x', IAC, SE],
            b"llo",
            &[IAC, IAC],
            b"\r\n",
            &[IAC, DO, OPT_SGA],
        ]
        .concat();
        let (lines, replies) = lines_from(&input).await;
        assert_eq!(lines, vec!["hello\u{ff}"]);
        // Refused TTYPE and SGA; NAWS accepted.
        assert_eq!(replies, [IAC, WONT, 24, IAC, DO, OPT_NAWS, IAC, WONT, OPT_SGA]);
    }

    #[tokio::test]
    async fn naws_reports_the_window_size() {
        // 80 x 255: the 255 is doubled inside the subnegotiation.
        let input = [
            &[IAC, WILL, OPT_NAWS][..],
            &[IAC, SB, OPT_NAWS, 0, 80, 0, IAC, IAC, IAC, SE],
            b"hi\r\n",
            &[IAC, SB, OPT_NAWS, 0, 120, 0, 40, IAC, SE],
            b"again\r\n",
        ]
        .concat();
        let (client, server) = duplex(4096);
        let mut t = TelnetTerminal::new(server, "test");
        let (mut cr, mut cw) = tokio::io::split(client);
        cw.write_all(&input).await.unwrap();
        assert_eq!(t.read_line().await.unwrap().as_deref(), Some("hi"));
        assert_eq!(t.size(), Some((80, 255)));
        assert_eq!(t.read_line().await.unwrap().as_deref(), Some("again"));
        assert_eq!(t.size(), Some((120, 40)), "a resize");
        let mut reply = [0u8; 3];
        tokio::io::AsyncReadExt::read_exact(&mut cr, &mut reply).await.unwrap();
        assert_eq!(reply, [IAC, DO, OPT_NAWS]);
    }

    #[tokio::test]
    async fn output_escaping_and_echo_control() {
        let (client, server) = duplex(4096);
        let mut t = TelnetTerminal::new(server, "test");
        t.write_text("a\nb").await.unwrap();
        t.write_raw(&[b'x', IAC, b'\r', b'\n']).await.unwrap();
        t.set_echo(false).await.unwrap();
        t.set_echo(false).await.unwrap(); // no duplicate negotiation
        t.set_echo(true).await.unwrap();
        drop(t);
        let mut out = Vec::new();
        let (mut cr, _cw) = tokio::io::split(client);
        cr.read_to_end(&mut out).await.unwrap();
        let expected = [
            &b"a\r\nb"[..],
            &[b'x', IAC, IAC, b'\r', b'\n'],
            &[IAC, WILL, OPT_ECHO],
            &[IAC, WONT, OPT_ECHO],
        ]
        .concat();
        assert_eq!(out, expected);
    }

    #[tokio::test]
    async fn backspace_removes_a_character() {
        let (lines, _) = lines_from("café\x08e\r\n".as_bytes()).await;
        assert_eq!(lines, vec!["cafe"], "UTF-8: the whole character");
        let (lines, _) = lines_from(b"10\xb0\x08C\r\n").await;
        assert_eq!(lines, vec!["10C"], "Latin-1: one byte");
        let (lines, _) = lines_from(b"abd\x7fc\r\n").await;
        assert_eq!(lines, vec!["abc"], "DEL, as most keyboards send");
    }

    /// The Telnet erase commands, as a line-mode client sends its erase and
    /// kill keys: IAC EC removes a character (a whole UTF-8 one), IAC EL the
    /// line so far.
    #[tokio::test]
    async fn telnet_erase_commands() {
        let (lines, _) = lines_from(&[b"abd".as_slice(), &[IAC, EC], b"c\r\n"].concat()).await;
        assert_eq!(lines, vec!["abc"]);
        let (lines, _) = lines_from(&["café".as_bytes(), &[IAC, EC], b"e\r\n"].concat()).await;
        assert_eq!(lines, vec!["cafe"]);
        let (lines, _) =
            lines_from(&[b"wrong".as_slice(), &[IAC, EL], b"right\r\n"].concat()).await;
        assert_eq!(lines, vec!["right"]);
    }

    /// A line exactly the limit long is one line; a longer one is cut short
    /// and its rest dropped, not made into another line. Line endings split
    /// across reads change nothing.
    #[tokio::test]
    async fn long_lines() {
        for (len, crlf_split) in [
            (MAX_LINE - 1, false),
            (MAX_LINE, false),
            (MAX_LINE, true),
            (MAX_LINE + 1, true),
            (MAX_LINE * 3, false),
        ] {
            let (mut client, server) = duplex(64);
            let mut t = TelnetTerminal::new(server, "test");
            let writer = tokio::spawn(async move {
                client.write_all(&vec![b'x'; len]).await.unwrap();
                client.write_all(b"\r").await.unwrap();
                if crlf_split {
                    client.flush().await.unwrap();
                    tokio::task::yield_now().await;
                }
                client.write_all(b"\nnext\r\n").await.unwrap();
                client
            });
            let first = t.read_line().await.unwrap().unwrap();
            assert_eq!(first.len(), len.min(MAX_LINE), "len {len}");
            assert_eq!(t.read_line().await.unwrap().as_deref(), Some("next"), "len {len}");
            drop(writer.await.unwrap());
        }
    }
}
