//! Telnet (RFC 854) as a mailbox [`Terminal`].
//!
//! Only what a line-oriented BBS needs:
//! - Option negotiation is answered so clients settle. Suppress-go-ahead
//!   (RFC 858) is accepted. Echo (RFC 857) is offered only while a password is
//!   typed, so the client stops echoing it locally. Everything else is refused.
//!   Subnegotiations are skipped.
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
const OPT_ECHO: u8 = 1;
const OPT_SGA: u8 = 3;

/// The longest input line kept, in bytes. Longer input is split.
pub const MAX_LINE: usize = 4096;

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
    /// Options we have agreed to perform.
    will_echo: bool,
    will_sga: bool,
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send> TelnetTerminal<S> {
    pub fn new(stream: S, peer: impl Into<String>) -> Self {
        Self {
            stream: BufStream::new(stream),
            peer: peer.into(),
            state: State::Data,
            after_cr: false,
            line: Vec::new(),
            will_echo: false,
            will_sga: false,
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
                        SB => State::Sub,
                        _ => State::Data,
                    }
                }
                State::Option(verb) => {
                    self.state = State::Data;
                    self.negotiate(verb, b).await?;
                }
                State::Sub => {
                    if b == IAC {
                        self.state = State::SubIac;
                    }
                }
                State::SubIac => self.state = if b == SE { State::Data } else { State::Sub },
            }
        }
    }

    /// Offers suppress-go-ahead, which most clients expect from a BBS.
    pub async fn start(&mut self) -> io::Result<()> {
        self.will_sga = true;
        self.send(&[IAC, WILL, OPT_SGA]).await
    }

    async fn send(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.stream.write_all(bytes).await?;
        self.stream.flush().await
    }

    /// Answers a negotiation request, only when it changes something, so two
    /// ends can't loop.
    async fn negotiate(&mut self, verb: u8, opt: u8) -> io::Result<()> {
        match (verb, opt) {
            (DO, OPT_SGA) if !self.will_sga => {
                self.will_sga = true;
                self.send(&[IAC, WILL, OPT_SGA]).await
            }
            (DO, OPT_SGA) | (DO, OPT_ECHO) if opt == OPT_SGA || self.will_echo => Ok(()),
            (DO, o) => self.send(&[IAC, WONT, o]).await,
            (DONT, OPT_ECHO) if self.will_echo => {
                self.will_echo = false;
                self.send(&[IAC, WONT, OPT_ECHO]).await
            }
            (DONT, OPT_SGA) if self.will_sga => {
                self.will_sga = false;
                self.send(&[IAC, WONT, OPT_SGA]).await
            }
            (DONT, _) => Ok(()),
            // The client offers to do something: accept SGA, refuse the rest.
            (WILL, OPT_SGA) => Ok(()),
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
                        self.line.pop();
                    }
                    _ => {
                        self.after_cr = false;
                        self.line.push(b);
                        if self.line.len() >= MAX_LINE {
                            done = true;
                        }
                    }
                },
                State::Iac => {
                    self.state = State::Data;
                    match b {
                        IAC => self.line.push(IAC),
                        WILL | WONT | DO | DONT => self.state = State::Option(b),
                        SB => self.state = State::Sub,
                        _ => {} // NOP, AYT, and the rest: ignored
                    }
                }
                State::Option(verb) => {
                    self.state = State::Data;
                    self.negotiate(verb, b).await?;
                }
                State::Sub => {
                    if b == IAC {
                        self.state = State::SubIac;
                    }
                }
                State::SubIac => self.state = if b == SE { State::Data } else { State::Sub },
            }
            if done {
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
        // Refused TTYPE and NAWS, agreed to SGA.
        assert_eq!(replies, [IAC, WONT, 24, IAC, DONT, 31, IAC, WILL, OPT_SGA]);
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
}
