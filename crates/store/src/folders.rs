//! A user's own mail folders beyond the BBS areas, for IMAP: Sent, a view of
//! the messages they sent here, and Drafts, which mail clients save.
//!
//! Both list as [`ListEntry`] so IMAP treats them like areas. In Sent, `uid`
//! and `message_id` are the message's id; in Drafts, `uid` is the draft's id
//! and `message_id` is 0.

use rusqlite::{OptionalExtension, params};

use crate::{ListEntry, Result, Store, Tx};

/// The services that record who posted, as `service:LOGIN` in `origin`.
/// `imap` is a message a mail client uploaded to Sent (and isn't a copy of
/// one sent here): stored, filed nowhere, never routed.
const SERVICES: [&str; 5] = ["mailbox", "web", "nntp", "smtp", "imap"];

fn origins(login: &str) -> [String; 5] {
    SERVICES.map(|s| format!("{s}:{login}"))
}

impl Store {
    /// What `login` sent from this station, oldest first: one entry per send
    /// (a send to several recipients is stored once per recipient, with the
    /// same bytes), minus what they removed. All read.
    pub fn sent_by(&self, user_id: i64, login: &str) -> Result<Vec<ListEntry>> {
        let [a, b, c, d, e] = origins(login);
        let mut stmt = self.conn.prepare(
            "SELECT MIN(m.id), m.bid, m.kind, length(m.raw), m.to_addr, m.from_addr, m.subject,
                    m.date_sent, m.received_at
             FROM messages m
             WHERE m.origin IN (?2, ?3, ?4, ?5, ?6)
               AND NOT EXISTS (SELECT 1 FROM sent_hidden h
                               WHERE h.user_id = ?1 AND h.message_id = m.id)
             -- One send is one entry: copies of it (an SMTP message's
             -- recipients) are stored with the same bytes, and only the same
             -- bytes make the same send. The Message-ID and size come first
             -- in the key so the bytes are compared only on a tie; a reused
             -- ID on different bytes is a different send (F139). hide_sent
             -- uses the same rule.
             GROUP BY COALESCE(m.msgid, ''), length(m.raw), m.raw
             ORDER BY 1",
        )?;
        let rows = stmt.query_map(params![user_id, a, b, c, d, e], |r| {
            let id: i64 = r.get(0)?;
            Ok(ListEntry {
                uid: id,
                message_id: id,
                bid: r.get(1)?,
                kind: r.get::<_, Option<String>>(2)?.and_then(|k| k.chars().next()),
                size: r.get(3)?,
                to_addr: r.get(4)?,
                from_addr: r.get(5)?,
                subject: r.get(6)?,
                date_sent: r.get(7)?,
                received_at: r.get(8)?,
                held: None,
                read: true,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Whether a message in `login`'s Sent, as they see it, has `message_id`
    /// (e.g. `<abc@example.org>`) as its own Message-ID: a mail client's copy
    /// of a message it sent through this station. Only the header field
    /// counts, not a mention in References or a quoted body (F40), and not
    /// a message they removed from Sent (F41); anything less certain keeps
    /// the upload.
    pub fn sent_has_message_id(&self, user_id: i64, login: &str, message_id: &str) -> Result<bool> {
        let [a, b, c, d, e] = origins(login);
        let want = message_id.trim();
        if want.is_empty() {
            return Ok(false);
        }
        // By the indexed header field, not a search of every body (F95).
        Ok(self.conn.query_row(
            "SELECT EXISTS (SELECT 1 FROM messages m
                            -- `msgid <> ''` lets SQLite use the partial index.
                            WHERE m.msgid = ?7 AND m.msgid <> '' AND origin IN (?2, ?3, ?4, ?5, ?6)
                              AND NOT EXISTS (SELECT 1 FROM sent_hidden h
                                              WHERE h.user_id = ?1 AND h.message_id = m.id))",
            params![user_id, a, b, c, d, e, want],
            |r| r.get(0),
        )?)
    }

    /// The UID the next sent message will have: above every message id.
    pub fn sent_next_uid(&self) -> Result<i64> {
        Ok(self
            .conn
            .query_row("SELECT COALESCE(MAX(id), 0) + 1 FROM messages", [], |r| r.get(0))?)
    }

    /// A stored message's bytes, by id.
    pub fn message_raw(&self, id: i64) -> Result<Option<Vec<u8>>> {
        Ok(self
            .conn
            .query_row("SELECT raw FROM messages WHERE id = ?1", [id], |r| r.get(0))
            .optional()?)
    }

    /// A user's drafts, oldest first.
    pub fn drafts(&self, user_id: i64) -> Result<Vec<ListEntry>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, length(raw), seen, added_at FROM drafts WHERE user_id = ?1 ORDER BY id",
        )?;
        let rows = stmt.query_map([user_id], |r| {
            Ok(ListEntry {
                uid: r.get(0)?,
                message_id: 0,
                bid: None,
                kind: None,
                size: r.get(1)?,
                to_addr: None,
                from_addr: None,
                subject: None,
                date_sent: None,
                received_at: r.get(3)?,
                held: None,
                read: r.get(2)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn draft_raw(&self, user_id: i64, id: i64) -> Result<Option<Vec<u8>>> {
        Ok(self
            .conn
            .query_row(
                "SELECT raw FROM drafts WHERE user_id = ?1 AND id = ?2",
                [user_id, id],
                |r| r.get(0),
            )
            .optional()?)
    }

    /// The UID the next draft will have (ids are never reused).
    pub fn drafts_next_uid(&self) -> Result<i64> {
        let seq: Option<i64> = self
            .conn
            .query_row("SELECT seq FROM sqlite_sequence WHERE name = 'drafts'", [], |r| r.get(0))
            .optional()?;
        Ok(seq.unwrap_or(0) + 1)
    }
}

impl Tx<'_> {
    /// Removes a message from the user's Sent view, with any other stored
    /// copies of the same send: by the rule `sent_by` groups with, the same
    /// bytes from the same sender (F139). Another user's identical message
    /// is theirs, and stays in their Sent.
    pub fn hide_sent(&self, user_id: i64, message_id: i64) -> Result<()> {
        self.tx.execute(
            "INSERT OR IGNORE INTO sent_hidden (user_id, message_id)
             SELECT ?1, other.id FROM messages m JOIN messages other
                 ON other.origin = m.origin
                AND COALESCE(other.msgid, '') = COALESCE(m.msgid, '')
                AND length(other.raw) = length(m.raw)
                AND other.raw = m.raw
             WHERE m.id = ?2",
            params![user_id, message_id],
        )?;
        Ok(())
    }

    /// Saves a draft; returns its id.
    pub fn add_draft(&self, user_id: i64, raw: &[u8], seen: bool) -> Result<i64> {
        self.tx.execute(
            "INSERT INTO drafts (user_id, raw, seen, added_at)
             VALUES (?1, ?2, ?3, CAST(strftime('%s', 'now') AS INTEGER))",
            params![user_id, raw, seen],
        )?;
        Ok(self.tx.last_insert_rowid())
    }

    /// Returns false if there was no such draft.
    pub fn delete_draft(&self, user_id: i64, id: i64) -> Result<bool> {
        Ok(self.tx.execute("DELETE FROM drafts WHERE user_id = ?1 AND id = ?2", [user_id, id])? > 0)
    }

    pub fn set_draft_seen(&self, user_id: i64, id: i64, seen: bool) -> Result<()> {
        self.tx.execute(
            "UPDATE drafts SET seen = ?3 WHERE user_id = ?1 AND id = ?2",
            params![user_id, id, seen],
        )?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use crate::{AreaKind, NewMessage, Store, UserRecord};

    #[test]
    fn sent_and_drafts() {
        let mut s = Store::open_in_memory().unwrap();
        let (me, ids) = s
            .transaction(|tx| {
                let me =
                    tx.upsert_user(&UserRecord { login: "Q1ABC".into(), ..Default::default() })?;
                let area = tx.ensure_area("q3def", None, AreaKind::Private, false)?;
                let mut ids = Vec::new();
                // One send to two recipients (same bytes), one other send, and
                // someone else's message.
                for (origin, raw) in [
                    ("smtp:Q1ABC", "Subject: a\r\n\r\nto two\r\n"),
                    ("smtp:Q1ABC", "Subject: a\r\n\r\nto two\r\n"),
                    ("mailbox:Q1ABC", "Subject: b\r\n\r\nanother\r\n"),
                    ("mailbox:Q3DEF", "Subject: c\r\n\r\nnot mine\r\n"),
                ] {
                    let id = tx.insert_message(&NewMessage {
                        kind: Some('P'),
                        raw: raw.as_bytes().to_vec(),
                        origin: origin.into(),
                        ..Default::default()
                    })?;
                    tx.add_to_area(id, area, None)?;
                    ids.push(id);
                }
                Ok((me, ids))
            })
            .unwrap();
        let sent = s.sent_by(me, "Q1ABC").unwrap();
        assert_eq!(sent.iter().map(|e| e.uid).collect::<Vec<_>>(), [ids[0], ids[2]]);
        assert!(sent.iter().all(|e| e.read));
        assert!(s.sent_next_uid().unwrap() > ids[3]);
        assert_eq!(s.message_raw(ids[2]).unwrap().unwrap(), b"Subject: b\r\n\r\nanother\r\n");
        // Hiding a send hides every copy of it.
        s.transaction(|tx| tx.hide_sent(me, ids[0])).unwrap();
        assert_eq!(
            s.sent_by(me, "Q1ABC").unwrap().iter().map(|e| e.uid).collect::<Vec<_>>(),
            [ids[2]]
        );

        assert_eq!(s.drafts_next_uid().unwrap(), 1);
        let d1 =
            s.transaction(|tx| tx.add_draft(me, b"Subject: draft\r\n\r\nx\r\n", true)).unwrap();
        let d2 =
            s.transaction(|tx| tx.add_draft(me, b"Subject: draft 2\r\n\r\ny\r\n", false)).unwrap();
        assert_eq!(
            s.drafts(me).unwrap().iter().map(|e| (e.uid, e.read)).collect::<Vec<_>>(),
            [(d1, true), (d2, false)]
        );
        assert!(s.transaction(|tx| tx.delete_draft(me, d2)).unwrap());
        assert!(!s.transaction(|tx| tx.delete_draft(me, d2)).unwrap());
        assert_eq!(s.drafts_next_uid().unwrap(), d2 + 1, "ids aren't reused");
        assert_eq!(s.draft_raw(me, d1).unwrap().unwrap(), b"Subject: draft\r\n\r\nx\r\n");
        assert_eq!(s.draft_raw(me + 1, d1).unwrap(), None, "only the owner's");
        s.transaction(|tx| tx.set_draft_seen(me, d1, false)).unwrap();
        assert!(!s.drafts(me).unwrap()[0].read);
    }
}

/// A message's own Message-ID as stored in `messages.msgid`: the header
/// field, unfolded and trimmed, or `""` if it has none.
pub(crate) fn msgid_of(raw: &[u8]) -> String {
    header_field(raw, "message-id").unwrap_or_default()
}

/// A header field's value, unfolded and trimmed: the first field named `name`
/// (without regard to case) before the blank line that ends the header.
fn header_field(raw: &[u8], name: &str) -> Option<String> {
    let text = String::from_utf8_lossy(raw);
    let mut found: Option<String> = None;
    for line in text.split('\n') {
        let line = line.strip_suffix('\r').unwrap_or(line);
        if line.is_empty() {
            break;
        }
        if line.starts_with([' ', '\t']) {
            if let Some(v) = found.as_mut() {
                v.push(' ');
                v.push_str(line.trim());
            }
            continue;
        }
        if found.is_some() {
            break;
        }
        if let Some((n, v)) = line.split_once(':')
            && n.trim().eq_ignore_ascii_case(name)
        {
            found = Some(v.trim().to_string());
        }
    }
    found.map(|v| v.trim().to_string()).filter(|v| !v.is_empty())
}

#[cfg(test)]
mod header_tests {
    use super::header_field;

    #[test]
    fn header_fields() {
        let raw = b"Message-ID:\r\n <a@example.org>\r\nReferences: <b@example.org>\r\n\r\nMessage-ID: <c@example.org>\r\n";
        assert_eq!(header_field(raw, "message-id").as_deref(), Some("<a@example.org>"), "folded");
        assert_eq!(header_field(raw, "references").as_deref(), Some("<b@example.org>"));
        assert_eq!(
            header_field(b"Subject: x\n\nMessage-ID: <c@example.org>\n", "message-id"),
            None,
            "not the body"
        );
    }
}
