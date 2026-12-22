//! Pagination for interactive sessions: a [`Terminal`] wrapper that stops
//! after a screenful and asks before going on.
//!
//! The session runs on the wrapper, so every command's output is paged
//! without each one knowing. Any input starts a fresh page, as does the
//! session's prompt ([`Terminal::reset_paging`]). At the more-prompt, Enter
//! continues and Q drops the rest of that output, up to the next prompt.
//!
//! The page length is the user's setting if they've made one (`PAGE n`, 0 for
//! off); otherwise the terminal's height, if the client reports it (telnet
//! NAWS, the SSH pty); otherwise the transport's default (24 lines, or off on
//! NET/ROM, where each pause costs a round trip over the air). With the width
//! known, a long line counts as the screen lines it wraps to.

use std::io;
use std::time::Duration;

use crate::terminal::Terminal;

const MORE: &str = "-- more: Enter continues, Q stops --";

pub struct Paged<'a, T> {
    inner: &'a mut T,
    /// The user's setting: `None` for automatic, `Some(0)` for off.
    setting: Option<u16>,
    /// Off while something else owns the screen (chat).
    suspended: bool,
    /// Screen lines shown since the last input.
    shown: usize,
    /// Q at the more-prompt: output is dropped until the next prompt.
    stopped: bool,
    /// How long the more-prompt waits before giving up on the rest.
    idle: Duration,
}

impl<T> std::fmt::Debug for Paged<'_, T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Paged")
            .field("setting", &self.setting)
            .field("suspended", &self.suspended)
            .field("shown", &self.shown)
            .finish_non_exhaustive()
    }
}

impl<'a, T: Terminal> Paged<'a, T> {
    pub fn new(inner: &'a mut T, setting: Option<u16>, idle: Duration) -> Self {
        Self { inner, setting, suspended: false, shown: 0, stopped: false, idle }
    }

    /// Lines per page now, or 0 for no paging.
    fn page(&self) -> usize {
        if self.suspended {
            return 0;
        }
        match self.setting {
            Some(n) => usize::from(n),
            None => match self.inner.size() {
                Some((_, rows)) if rows > 1 => usize::from(rows),
                Some(_) => 0,
                None => usize::from(self.inner.default_page_lines()),
            },
        }
    }

    /// Screen lines a line of `chars` characters takes.
    fn rows(&self, chars: usize) -> usize {
        match self.inner.size() {
            Some((cols, _)) if cols > 0 => chars.div_ceil(usize::from(cols)).max(1),
            _ => 1,
        }
    }

    /// Before another line goes out: if the page is full, ask. Returns false
    /// if the user stopped (or went away).
    async fn room(&mut self) -> io::Result<bool> {
        let page = self.page();
        if self.stopped {
            return Ok(false);
        }
        if page == 0 || self.shown + 1 < page {
            return Ok(true);
        }
        self.inner.write_text(MORE).await?;
        let answer = tokio::time::timeout(self.idle, self.inner.read_line()).await;
        self.shown = 0;
        match answer {
            Ok(Ok(Some(a))) if !a.trim().to_ascii_uppercase().starts_with('Q') => Ok(true),
            Ok(Err(e)) => Err(e),
            _ => {
                self.stopped = true;
                Ok(false)
            }
        }
    }

    /// Writes `data` a line at a time, paging between lines. `text` says
    /// whether it goes out with `write_text` (`\n` endings) or `write_raw`.
    async fn paged(&mut self, data: &[u8], text: bool) -> io::Result<()> {
        if self.page() == 0 && !self.stopped {
            return self.send(data, text).await;
        }
        let mut rest = data;
        while !rest.is_empty() {
            let (line, more) = match rest.iter().position(|&b| b == b'\n') {
                Some(i) => (&rest[..=i], &rest[i + 1..]),
                None => (rest, &rest[rest.len()..]),
            };
            if !self.room().await? {
                return Ok(());
            }
            self.send(line, text).await?;
            if line.ends_with(b"\n") {
                let chars = String::from_utf8_lossy(line).trim_end().chars().count();
                self.shown += self.rows(chars);
            }
            rest = more;
        }
        Ok(())
    }

    async fn send(&mut self, data: &[u8], text: bool) -> io::Result<()> {
        if text {
            self.inner.write_text(&String::from_utf8_lossy(data)).await
        } else {
            self.inner.write_raw(data).await
        }
    }
}

impl<T: Terminal> Terminal for Paged<'_, T> {
    async fn read_line(&mut self) -> io::Result<Option<String>> {
        let line = self.inner.read_line().await;
        self.shown = 0;
        self.stopped = false;
        line
    }

    async fn read_line_bytes(&mut self) -> io::Result<Option<Vec<u8>>> {
        let line = self.inner.read_line_bytes().await;
        self.shown = 0;
        self.stopped = false;
        line
    }

    async fn write_text(&mut self, text: &str) -> io::Result<()> {
        self.paged(text.as_bytes(), true).await
    }

    async fn write_raw(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.paged(bytes, false).await
    }

    async fn set_echo(&mut self, echo: bool) -> io::Result<()> {
        self.inner.set_echo(echo).await
    }

    async fn bridge(&mut self, remote: tokio::net::TcpStream) -> io::Result<()> {
        self.inner.bridge(remote).await
    }

    fn binary(&self) -> bool {
        self.inner.binary()
    }

    fn allow_binary(&mut self) -> bool {
        self.inner.allow_binary()
    }

    async fn read_bytes(&mut self, n: usize) -> io::Result<Option<Vec<u8>>> {
        self.inner.read_bytes(n).await
    }

    async fn write_bytes(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.inner.write_bytes(bytes).await
    }

    fn size(&self) -> Option<(u16, u16)> {
        self.inner.size()
    }

    fn default_page_lines(&self) -> u16 {
        self.inner.default_page_lines()
    }

    fn set_page_lines(&mut self, lines: Option<u16>) {
        self.setting = lines;
    }

    fn page_lines(&self) -> (Option<u16>, usize) {
        (self.setting, self.page())
    }

    fn suspend_paging(&mut self, suspended: bool) {
        self.suspended = suspended;
        self.shown = 0;
    }

    fn reset_paging(&mut self) {
        self.shown = 0;
        self.stopped = false;
    }

    fn output_stopped(&self) -> bool {
        self.stopped
    }

    fn peer(&self) -> String {
        self.inner.peer()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    /// Lines in, everything written out, and a size.
    struct Screen {
        input: VecDeque<String>,
        out: String,
        size: Option<(u16, u16)>,
    }

    impl Terminal for Screen {
        async fn read_line(&mut self) -> io::Result<Option<String>> {
            Ok(self.input.pop_front())
        }
        async fn write_text(&mut self, text: &str) -> io::Result<()> {
            self.out.push_str(text);
            Ok(())
        }
        async fn write_raw(&mut self, bytes: &[u8]) -> io::Result<()> {
            self.out.push_str(&String::from_utf8_lossy(bytes));
            Ok(())
        }
        fn size(&self) -> Option<(u16, u16)> {
            self.size
        }
        fn peer(&self) -> String {
            "screen".into()
        }
    }

    fn screen(input: &[&str], size: Option<(u16, u16)>) -> Screen {
        Screen { input: input.iter().map(|s| s.to_string()).collect(), out: String::new(), size }
    }

    fn lines(n: usize) -> String {
        (1..=n).map(|i| format!("line {i}\n")).collect()
    }

    #[tokio::test]
    async fn stops_each_screenful_and_continues_on_enter() {
        let mut s = screen(&["", ""], Some((80, 5)));
        let mut p = Paged::new(&mut s, None, Duration::from_secs(5));
        p.write_text(&lines(10)).await.unwrap();
        // Four lines, then the prompt as the fifth; twice; then the rest.
        assert_eq!(s.out.matches(MORE).count(), 2, "{}", s.out);
        assert!(s.out.starts_with("line 1\nline 2\nline 3\nline 4\n-- more"), "{}", s.out);
        assert!(s.out.ends_with("line 9\nline 10\n"), "{}", s.out);
    }

    #[tokio::test]
    async fn q_drops_the_rest_until_the_next_prompt() {
        let mut s = screen(&["q"], Some((80, 5)));
        let mut p = Paged::new(&mut s, None, Duration::from_secs(5));
        p.write_text(&lines(10)).await.unwrap();
        p.write_raw(b"more of the message\r\n").await.unwrap();
        p.reset_paging();
        p.write_text("prompt >").await.unwrap();
        assert!(!s.out.contains("line 5"), "{}", s.out);
        assert!(!s.out.contains("more of the message"));
        assert!(s.out.ends_with("prompt >"), "{}", s.out);
    }

    #[tokio::test]
    async fn the_users_setting_wins_and_zero_is_off() {
        let mut s = screen(&[], Some((80, 5)));
        let mut p = Paged::new(&mut s, Some(0), Duration::from_secs(5));
        p.write_text(&lines(50)).await.unwrap();
        assert!(!s.out.contains(MORE));

        let mut s = screen(&[""], None);
        let mut p = Paged::new(&mut s, Some(3), Duration::from_secs(5));
        p.write_text(&lines(4)).await.unwrap();
        assert!(s.out.starts_with("line 1\nline 2\n-- more"), "{}", s.out);
    }

    #[tokio::test]
    async fn long_lines_count_as_the_rows_they_wrap_to() {
        let mut s = screen(&[""], Some((10, 4)));
        let mut p = Paged::new(&mut s, None, Duration::from_secs(5));
        // 25 characters on a 10-column screen: three rows, so the next line
        // already needs a new page.
        p.write_text(&format!("{}\nnext\n", "x".repeat(25))).await.unwrap();
        assert!(s.out.contains(&format!("{}\n-- more", "x".repeat(25))), "{}", s.out);
    }

    #[tokio::test]
    async fn input_starts_a_new_page_and_suspend_turns_it_off() {
        let mut s = screen(&["cmd"], Some((80, 4)));
        let mut p = Paged::new(&mut s, None, Duration::from_secs(5));
        p.write_text(&lines(2)).await.unwrap();
        p.read_line().await.unwrap();
        p.write_text(&lines(3)).await.unwrap();
        p.suspend_paging(true);
        p.write_text(&lines(20)).await.unwrap();
        assert!(!s.out.contains(MORE), "{}", s.out);
    }
}
