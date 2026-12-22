//! A plain TCP connection as a [`Terminal`]: no telnet commands, no
//! escaping, bytes exactly as sent. That makes it binary-clean, so FBB
//! compressed forwarding (B1) can run over it, as LinBPQ's FBB port and FBB
//! stations forward over the internet. Lines end at CR, LF, or CR LF, and go
//! out ending in CR, as over a NET/ROM circuit.

use std::io;

use ferrite_mailbox::Terminal;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use ferrite_mailbox::terminal::MAX_LINE;

#[derive(Debug)]
pub struct RawTerminal<S> {
    stream: S,
    peer: String,
    /// What's arrived and not been read yet.
    buf: Vec<u8>,
    /// The last line ended in a CR that ended what had arrived: an LF that
    /// comes next belongs to it.
    after_cr: bool,
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send> RawTerminal<S> {
    pub fn new(stream: S, peer: impl Into<String>) -> Self {
        Self { stream, peer: peer.into(), buf: Vec::new(), after_cr: false }
    }

    /// More bytes into `buf`; false at end of stream. Cancel-safe: a read
    /// that's dropped took nothing.
    async fn fill(&mut self) -> io::Result<bool> {
        let mut chunk = [0u8; 4096];
        let n = self.stream.read(&mut chunk).await?;
        self.buf.extend_from_slice(&chunk[..n]);
        Ok(n > 0)
    }

    async fn send(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.stream.write_all(bytes).await?;
        self.stream.flush().await
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send> Terminal for RawTerminal<S> {
    async fn read_line(&mut self) -> io::Result<Option<String>> {
        Ok(self.read_line_bytes().await?.map(|b| match String::from_utf8(b) {
            Ok(s) => s,
            Err(e) => e.into_bytes().iter().map(|&c| char::from(c)).collect(),
        }))
    }

    async fn read_line_bytes(&mut self) -> io::Result<Option<Vec<u8>>> {
        loop {
            // The LF of a CR LF split across reads ends nothing.
            if self.after_cr && !self.buf.is_empty() {
                self.after_cr = false;
                if self.buf[0] == b'\n' {
                    self.buf.remove(0);
                }
            }
            if let Some(i) = self.buf.iter().position(|&b| b == b'\r' || b == b'\n') {
                let mut line = self.buf[..i].to_vec();
                line.truncate(MAX_LINE);
                let mut end = i + 1;
                if self.buf[i] == b'\r' {
                    match self.buf.get(end) {
                        Some(b'\n') => end += 1,
                        None => self.after_cr = true,
                        Some(_) => {}
                    }
                }
                self.buf.drain(..end);
                return Ok(Some(line));
            }
            if self.buf.len() > MAX_LINE * 4 {
                // No line end in sight: hand over what there is.
                return Ok(Some(std::mem::take(&mut self.buf)));
            }
            if !self.fill().await? {
                return Ok((!self.buf.is_empty()).then(|| std::mem::take(&mut self.buf)));
            }
        }
    }

    async fn write_text(&mut self, text: &str) -> io::Result<()> {
        self.send(text.replace('\n', "\r").as_bytes()).await
    }

    async fn write_raw(&mut self, bytes: &[u8]) -> io::Result<()> {
        // Stored text has CR LF; on the wire a line ends in CR.
        let mut out = Vec::with_capacity(bytes.len());
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'\r' && bytes.get(i + 1) == Some(&b'\n') {
                out.push(b'\r');
                i += 2;
            } else {
                out.push(if bytes[i] == b'\n' { b'\r' } else { bytes[i] });
                i += 1;
            }
        }
        self.send(&out).await
    }

    fn binary(&self) -> bool {
        true
    }

    async fn read_bytes(&mut self, n: usize) -> io::Result<Option<Vec<u8>>> {
        // Binary data is taken exactly, an LF after the last line included.
        self.after_cr = false;
        while self.buf.len() < n {
            if !self.fill().await? {
                return Ok(None);
            }
        }
        Ok(Some(self.buf.drain(..n).collect()))
    }

    async fn write_bytes(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.send(bytes).await
    }

    fn peer(&self) -> String {
        self.peer.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;

    /// Lines end at CR, LF, or CR LF (even split across reads); binary bytes
    /// come through exactly, 0xFF and all; text goes out ending in CR.
    #[tokio::test]
    async fn lines_and_binary() {
        let (mut far, near) = duplex(4096);
        let mut t = RawTerminal::new(near, "test");
        far.write_all(b"one\rtwo\nthree\r").await.unwrap();
        assert_eq!(t.read_line().await.unwrap().as_deref(), Some("one"));
        assert_eq!(t.read_line().await.unwrap().as_deref(), Some("two"));
        assert_eq!(t.read_line().await.unwrap().as_deref(), Some("three"));
        far.write_all(b"\nfour\r\n\x01\xff\x00\r\n").await.unwrap();
        assert_eq!(
            t.read_line().await.unwrap().as_deref(),
            Some("four"),
            "the split LF ends nothing"
        );
        assert_eq!(t.read_bytes(5).await.unwrap().unwrap(), b"\x01\xff\x00\r\n");
        t.write_text("a\nb\n").await.unwrap();
        t.write_raw(b"c\r\nd\r\n").await.unwrap();
        t.write_bytes(&[0xff, 0x0d, 0x0a]).await.unwrap();
        drop(t);
        let mut got = Vec::new();
        far.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"a\rb\rc\rd\r\xff\r\n");
    }
}
