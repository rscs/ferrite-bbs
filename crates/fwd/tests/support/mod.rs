//! A binary-clean test terminal, like a NET/ROM circuit: CR line endings out,
//! CR, LF, or CR LF in, and raw bytes both ways.

#![allow(dead_code)]

use std::io;

use ferrite_mailbox::Terminal;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub struct Pipe<S> {
    pub stream: S,
    buf: Vec<u8>,
    /// Everything written, for checking afterwards.
    pub written: Vec<u8>,
}

impl<S> Pipe<S> {
    pub fn new(stream: S) -> Self {
        Self { stream, buf: Vec::new(), written: Vec::new() }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send> Pipe<S> {
    async fn fill(&mut self) -> io::Result<bool> {
        let mut chunk = [0u8; 4096];
        let n = self.stream.read(&mut chunk).await?;
        self.buf.extend_from_slice(&chunk[..n]);
        Ok(n > 0)
    }

    async fn send(&mut self, b: &[u8]) -> io::Result<()> {
        self.written.extend_from_slice(b);
        self.stream.write_all(b).await
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send> Terminal for Pipe<S> {
    async fn read_line(&mut self) -> io::Result<Option<String>> {
        Ok(self.read_line_bytes().await?.map(|b| String::from_utf8_lossy(&b).into_owned()))
    }

    async fn read_line_bytes(&mut self) -> io::Result<Option<Vec<u8>>> {
        loop {
            if let Some(i) = self.buf.iter().position(|&b| b == b'\r' || b == b'\n') {
                let line = self.buf[..i].to_vec();
                let mut end = i + 1;
                if self.buf[i] == b'\r' && self.buf.get(end) == Some(&b'\n') {
                    end += 1;
                }
                self.buf.drain(..end);
                return Ok(Some(line));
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
        let s = String::from_utf8_lossy(bytes).replace("\r\n", "\r").replace('\n', "\r");
        self.send(s.as_bytes()).await
    }

    fn binary(&self) -> bool {
        true
    }

    async fn read_bytes(&mut self, n: usize) -> io::Result<Option<Vec<u8>>> {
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
        "pipe".into()
    }
}

/// A terminal that plays recorded input and records what's written. The
/// connection closes when the input runs out.
pub struct Script {
    input: std::collections::VecDeque<u8>,
    pub written: Vec<u8>,
}

impl Script {
    pub fn new(input: &[u8]) -> Self {
        Self { input: input.iter().copied().collect(), written: Vec::new() }
    }
}

impl Terminal for Script {
    async fn read_line(&mut self) -> io::Result<Option<String>> {
        Ok(self.read_line_bytes().await?.map(|b| String::from_utf8_lossy(&b).into_owned()))
    }

    async fn read_line_bytes(&mut self) -> io::Result<Option<Vec<u8>>> {
        if self.input.is_empty() {
            return Ok(None);
        }
        let mut line = Vec::new();
        while let Some(b) = self.input.pop_front() {
            if b == b'\r' || b == b'\n' {
                if b == b'\r' && self.input.front() == Some(&b'\n') {
                    self.input.pop_front();
                }
                break;
            }
            line.push(b);
        }
        Ok(Some(line))
    }

    async fn write_text(&mut self, text: &str) -> io::Result<()> {
        self.written.extend_from_slice(text.replace('\n', "\r").as_bytes());
        Ok(())
    }

    async fn write_raw(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.written.extend_from_slice(bytes);
        Ok(())
    }

    fn binary(&self) -> bool {
        true
    }

    async fn read_bytes(&mut self, n: usize) -> io::Result<Option<Vec<u8>>> {
        if self.input.len() < n {
            return Ok(None);
        }
        Ok(Some(self.input.drain(..n).collect()))
    }

    async fn write_bytes(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.written.extend_from_slice(bytes);
        Ok(())
    }

    fn peer(&self) -> String {
        "script".into()
    }
}
