//! A mailbox [`Terminal`] over an SSH session channel.
//!
//! With a pty the client's terminal is in raw mode, so this end echoes and
//! edits the line. Without one, it only splits lines.

use std::collections::VecDeque;
use std::io;

use ferrite_mailbox::Terminal;
use russh::ChannelId;
use russh::server::Handle;
use tokio::sync::mpsc;

pub struct SshTerminal {
    rx: mpsc::Receiver<Vec<u8>>,
    pending: VecDeque<u8>,
    /// The line being edited.
    line: Vec<u8>,
    handle: Handle,
    channel: ChannelId,
    pty: bool,
    echo: bool,
    peer: String,
    /// The last byte ended a line with CR: a following LF is the same break.
    after_cr: bool,
    /// Inside an escape sequence (arrow keys and the like), which is ignored.
    escape: Escape,
    /// The pty size, `cols << 16 | rows`, updated on window changes.
    size: std::sync::Arc<std::sync::atomic::AtomicU32>,
}

impl std::fmt::Debug for SshTerminal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SshTerminal").field("peer", &self.peer).field("pty", &self.pty).finish()
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Escape {
    None,
    /// Saw ESC.
    Start,
    /// Saw ESC [ or ESC O: up to a final byte.
    Csi,
}

impl SshTerminal {
    pub fn new(
        rx: mpsc::Receiver<Vec<u8>>,
        handle: Handle,
        channel: ChannelId,
        pty: bool,
        peer: String,
    ) -> Self {
        Self {
            rx,
            pending: VecDeque::new(),
            line: Vec::new(),
            handle,
            channel,
            pty,
            echo: true,
            peer,
            after_cr: false,
            escape: Escape::None,
            size: Default::default(),
        }
    }

    /// Shares the pty size the connection keeps up to date.
    pub fn with_size(mut self, size: std::sync::Arc<std::sync::atomic::AtomicU32>) -> Self {
        self.size = size;
        self
    }

    async fn send(&self, data: Vec<u8>) -> io::Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        self.handle
            .data(self.channel, data)
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "ssh channel closed"))
    }

    fn echoing(&self) -> bool {
        self.pty && self.echo
    }
}

/// What one input byte does to the line being edited.
#[derive(Debug, PartialEq, Eq)]
enum Step {
    Continue,
    Done,
    /// Ctrl-D on an empty line.
    End,
}

/// Applies one byte. `echo` collects what to show; `pty` turns on editing.
fn edit(
    b: u8,
    line: &mut Vec<u8>,
    echo: &mut Vec<u8>,
    show: bool,
    pty: bool,
    after_cr: &mut bool,
    escape: &mut Escape,
) -> Step {
    let was_cr = std::mem::take(after_cr);
    match *escape {
        Escape::Start => {
            *escape = if b == b'[' || b == b'O' { Escape::Csi } else { Escape::None };
            return Step::Continue;
        }
        Escape::Csi => {
            if (0x40..=0x7e).contains(&b) {
                *escape = Escape::None;
            }
            return Step::Continue;
        }
        Escape::None => {}
    }
    match b {
        b'\r' => {
            *after_cr = true;
            if show {
                echo.extend_from_slice(b"\r\n");
            }
            Step::Done
        }
        b'\n' if was_cr => Step::Continue,
        b'\n' => {
            if show {
                echo.extend_from_slice(b"\r\n");
            }
            Step::Done
        }
        0x1b if pty => {
            *escape = Escape::Start;
            Step::Continue
        }
        0x7f | 0x08 if pty => {
            ferrite_mailbox::terminal::erase_char(line);
            if show {
                echo.extend_from_slice(b"\x08 \x08");
            }
            Step::Continue
        }
        0x15 if pty => {
            // Ctrl-U: erase the line.
            let chars = String::from_utf8_lossy(line).chars().count();
            line.clear();
            if show {
                for _ in 0..chars {
                    echo.extend_from_slice(b"\x08 \x08");
                }
            }
            Step::Continue
        }
        0x03 if pty => {
            // Ctrl-C: abandon the line.
            line.clear();
            echo.extend_from_slice(b"^C\r\n");
            Step::Done
        }
        0x04 if line.is_empty() => Step::End,
        _ if line.len() >= ferrite_mailbox::terminal::MAX_LINE => Step::Continue,
        b'\t' => {
            line.push(b);
            if show {
                echo.push(b);
            }
            Step::Continue
        }
        // Ctrl-Z ends a message: the mailbox looks for it (F37).
        0x1a => {
            line.push(b);
            if show {
                echo.extend_from_slice(b"^Z");
            }
            Step::Continue
        }
        b if b < 0x20 => Step::Continue,
        b => {
            line.push(b);
            if show {
                echo.push(b);
            }
            Step::Continue
        }
    }
}

impl Terminal for SshTerminal {
    async fn read_line(&mut self) -> io::Result<Option<String>> {
        Ok(self.read_line_bytes().await?.map(|b| match String::from_utf8(b) {
            Ok(s) => s,
            Err(e) => e.into_bytes().iter().map(|&b| b as char).collect(),
        }))
    }

    async fn read_line_bytes(&mut self) -> io::Result<Option<Vec<u8>>> {
        // The line so far lives in `self`, so dropping this future loses
        // nothing (at worst some echo).
        loop {
            let mut echo = Vec::new();
            let mut step = Step::Continue;
            while step == Step::Continue {
                let Some(b) = self.pending.pop_front() else { break };
                let show = self.echoing();
                step = edit(
                    b,
                    &mut self.line,
                    &mut echo,
                    show,
                    self.pty,
                    &mut self.after_cr,
                    &mut self.escape,
                );
            }
            self.send(echo).await?;
            match step {
                Step::Done => return Ok(Some(std::mem::take(&mut self.line))),
                Step::End => return Ok(None),
                Step::Continue => {}
            }
            match self.rx.recv().await {
                Some(data) => self.pending.extend(data),
                // The client closed its side: a partial line still counts.
                None => {
                    let line = std::mem::take(&mut self.line);
                    return Ok((!line.is_empty()).then_some(line));
                }
            }
        }
    }

    async fn write_text(&mut self, text: &str) -> io::Result<()> {
        let out = if self.pty { text.replace('\n', "\r\n") } else { text.to_string() };
        self.send(out.into_bytes()).await
    }

    async fn write_raw(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.send(bytes.to_vec()).await
    }

    async fn set_echo(&mut self, echo: bool) -> io::Result<()> {
        self.echo = echo;
        Ok(())
    }

    fn size(&self) -> Option<(u16, u16)> {
        let v = self.size.load(std::sync::atomic::Ordering::Relaxed);
        let (cols, rows) = ((v >> 16) as u16, (v & 0xffff) as u16);
        (cols > 0 && rows > 0).then_some((cols, rows))
    }

    fn peer(&self) -> String {
        self.peer.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Feeds bytes; returns the finished lines (None for Ctrl-D) and the echo.
    fn run(input: &[u8], pty: bool) -> (Vec<Option<String>>, String) {
        let (mut line, mut echo, mut cr, mut esc) = (Vec::new(), Vec::new(), false, Escape::None);
        let mut out = Vec::new();
        for &b in input {
            match edit(b, &mut line, &mut echo, pty, pty, &mut cr, &mut esc) {
                Step::Done => out.push(Some(String::from_utf8(std::mem::take(&mut line)).unwrap())),
                Step::End => out.push(None),
                Step::Continue => {}
            }
        }
        (out, String::from_utf8_lossy(&echo).into_owned())
    }

    #[test]
    fn line_editing() {
        let (lines, echo) = run(b"lx\x7f\r", true);
        assert_eq!(lines, vec![Some("l".into())]);
        assert_eq!(echo, "lx\x08 \x08\r\n");
        let (lines, _) = run(b"r 1\r\n2\n", true);
        assert_eq!(lines, vec![Some("r 1".into()), Some("2".into())], "CRLF is one break");
        let (lines, _) = run("é\x7fa\r".as_bytes(), true);
        assert_eq!(lines, vec![Some("a".into())], "backspace removes a whole character");
        let (lines, _) = run(b"ab\x1b[Dc\x15z\r", true);
        assert_eq!(lines, vec![Some("z".into())], "arrows ignored, Ctrl-U erases");
        let (lines, _) = run(b"\x04", true);
        assert_eq!(lines, vec![None]);
        let (lines, echo) = run(b"list\n", false);
        assert_eq!((lines, echo), (vec![Some("list".into())], String::new()), "no pty: no echo");
    }

    #[test]
    fn ctrl_z_ends_a_message() {
        for pty in [true, false] {
            let (lines, _) = run(b"\x1a\r", pty);
            assert_eq!(lines, vec![Some("\x1a".to_string())], "pty={pty}");
        }
        let (_, echo) = run(b"\x1a\r", true);
        assert_eq!(echo, "^Z\r\n");
    }

    #[test]
    fn backspace_after_latin1() {
        let (mut line, mut echo, mut cr, mut esc) = (Vec::new(), Vec::new(), false, Escape::None);
        for &b in b"10\xb0\x7f" {
            edit(b, &mut line, &mut echo, true, true, &mut cr, &mut esc);
        }
        assert_eq!(line, b"10", "one byte, not the digits before it");
    }

    #[test]
    fn long_lines_are_cut_short() {
        let mut input = vec![b'x'; ferrite_mailbox::terminal::MAX_LINE + 10];
        input.extend_from_slice(b"\rnext\r");
        let (lines, _) = run(&input, false);
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0].as_ref().unwrap().len(), ferrite_mailbox::terminal::MAX_LINE);
        assert_eq!(lines[1].as_deref(), Some("next"));
    }
}
