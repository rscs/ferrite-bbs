//! The line-oriented connection a mailbox session runs over. Telnet implements it
//! now; AX.25 and NET/ROM circuits will too, so the mailbox never knows how the
//! user arrived.

use std::future::Future;
use std::io;

/// A user's connection, one line at a time.
pub trait Terminal: Send {
    /// The next line from the user without its line ending, or `None` when the
    /// connection has closed. Bytes that aren't UTF-8 are decoded as Latin-1.
    ///
    /// Must be cancel-safe (as must `read_line_bytes`): chat waits for a line
    /// and for chat traffic at once, and drops the read when traffic comes
    /// first. A partial line has to survive that.
    fn read_line(&mut self) -> impl Future<Output = io::Result<Option<String>>> + Send;

    /// The next line as the bytes received, without its line ending. Message
    /// bodies are read this way so they're stored exactly. Transports that only
    /// have text fall back to its UTF-8 encoding.
    fn read_line_bytes(&mut self) -> impl Future<Output = io::Result<Option<Vec<u8>>>> + Send {
        async { Ok(self.read_line().await?.map(String::into_bytes)) }
    }

    /// Sends text. `\n` becomes the transport's line ending.
    fn write_text(&mut self, text: &str) -> impl Future<Output = io::Result<()>> + Send;

    /// Sends stored message bytes as they are. Their line endings are already
    /// CRLF.
    fn write_raw(&mut self, bytes: &[u8]) -> impl Future<Output = io::Result<()>> + Send;

    /// Asks the far end to stop (or resume) echoing what the user types, for
    /// password entry. Transports without echo control ignore it.
    fn set_echo(&mut self, _echo: bool) -> impl Future<Output = io::Result<()>> + Send {
        async { Ok(()) }
    }

    /// Joins this connection to a TCP stream until either side closes, for
    /// gateway commands. Transports that can't do this return `Unsupported`.
    fn bridge(
        &mut self,
        _remote: tokio::net::TcpStream,
    ) -> impl Future<Output = io::Result<()>> + Send {
        async { Err(io::Error::new(io::ErrorKind::Unsupported, "not on this connection")) }
    }

    /// Whether bytes pass unchanged both ways, with no escaping or line-ending
    /// translation. FBB compressed forwarding needs it. NET/ROM circuits are;
    /// telnet isn't (IAC doubling, CR NUL).
    fn binary(&self) -> bool {
        false
    }
    /// Reads exactly `n` bytes, or `None` if the connection closes first.
    /// Bytes already buffered by line reads come first. Only for
    /// [`binary`](Self::binary) transports. Must be cancel-safe.
    fn read_bytes(
        &mut self,
        _n: usize,
    ) -> impl Future<Output = io::Result<Option<Vec<u8>>>> + Send {
        async { Err(io::Error::new(io::ErrorKind::Unsupported, "not a binary connection")) }
    }
    /// Sends bytes exactly as given. Only for [`binary`](Self::binary)
    /// transports.
    fn write_bytes(&mut self, _bytes: &[u8]) -> impl Future<Output = io::Result<()>> + Send {
        async { Err(io::Error::new(io::ErrorKind::Unsupported, "not a binary connection")) }
    }
    /// The client's screen, `(columns, rows)`, if it reports it (telnet NAWS,
    /// the SSH pty). It may change during the session.
    fn size(&self) -> Option<(u16, u16)> {
        None
    }
    /// Lines per page when neither the user nor the client says: 24, or 0
    /// (no paging) where pausing costs a round trip over the air.
    fn default_page_lines(&self) -> u16 {
        24
    }
    /// Paging controls, for the pager the session runs on (see
    /// `crate::paging`); other terminals ignore them. The user's page length
    /// (`None` automatic, `Some(0)` off).
    fn set_page_lines(&mut self, _lines: Option<u16>) {}
    /// The user's setting and the page length in effect (0 for off).
    fn page_lines(&self) -> (Option<u16>, usize) {
        (None, 0)
    }
    /// Turns paging off while something else owns the screen (chat).
    fn suspend_paging(&mut self, _suspended: bool) {}
    /// A new page starts here (the session's prompt).
    fn reset_paging(&mut self) {}
    /// Where the user is connected from, for logs, e.g. `telnet 44.68.41.2:51000`.
    fn peer(&self) -> String;
}
