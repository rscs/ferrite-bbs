//! Storage for one-time code (TOTP) secrets: a setup that waits for its
//! first code, the secret in use, and what keeps each code single-use and
//! guessing slow. The codes themselves are made and checked in
//! `ferrite_mailbox::totp`.

use rusqlite::{OptionalExtension, params};

use crate::{Result, Store, Tx};

/// An account's one-time code state.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Totp {
    /// The secret in use; `None` if codes aren't set up.
    pub secret: Option<Vec<u8>>,
    pub confirmed_at: Option<i64>,
    /// A setup waiting for its first code.
    pub pending: Option<Vec<u8>>,
    /// The last time step accepted.
    pub last_step: i64,
    /// Wrong codes in a row.
    pub failures: i64,
    pub locked_until: Option<i64>,
}

/// After this many wrong codes in a row, codes are refused for
/// [`LOCKOUT_SECONDS`].
pub const MAX_FAILURES: i64 = 5;
pub const LOCKOUT_SECONDS: i64 = 15 * 60;

impl Store {
    /// An account's one-time code state; `None` if it has never had one.
    pub fn totp(&self, user_id: i64) -> Result<Option<Totp>> {
        Ok(self
            .conn
            .query_row(
                "SELECT secret, confirmed_at, pending, last_step, failures, locked_until
                 FROM totp WHERE user_id = ?1",
                [user_id],
                totp_row,
            )
            .optional()?)
    }

    /// The ids of the accounts with codes in use.
    pub fn totp_users(&self) -> Result<Vec<i64>> {
        let mut stmt = self.conn.prepare("SELECT user_id FROM totp WHERE secret IS NOT NULL")?;
        let rows = stmt.query_map([], |r| r.get(0))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }
}

fn totp_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<Totp> {
    Ok(Totp {
        secret: r.get(0)?,
        confirmed_at: r.get(1)?,
        pending: r.get(2)?,
        last_step: r.get(3)?,
        failures: r.get(4)?,
        locked_until: r.get(5)?,
    })
}

impl Tx<'_> {
    /// The same as [`Store::totp`], inside the transaction.
    pub fn totp(&self, user_id: i64) -> Result<Option<Totp>> {
        Ok(self
            .tx
            .query_row(
                "SELECT secret, confirmed_at, pending, last_step, failures, locked_until
                 FROM totp WHERE user_id = ?1",
                [user_id],
                totp_row,
            )
            .optional()?)
    }

    /// Starts a setup with `secret`, replacing any setup still pending. A
    /// secret already in use stays in use until the new one is confirmed.
    pub fn totp_begin(&self, user_id: i64, secret: &[u8]) -> Result<()> {
        self.tx.execute(
            "INSERT INTO totp (user_id, pending) VALUES (?1, ?2)
             ON CONFLICT (user_id) DO UPDATE SET pending = excluded.pending",
            params![user_id, secret],
        )?;
        Ok(())
    }

    /// The pending setup becomes the secret in use, `step` being the time
    /// step of the code that confirmed it (so that code can't be used again).
    /// False if there was no pending setup.
    pub fn totp_confirm(&self, user_id: i64, step: i64, now: i64) -> Result<bool> {
        Ok(self.tx.execute(
            "UPDATE totp SET secret = pending, pending = NULL, confirmed_at = ?3,
                    last_step = ?2, failures = 0, locked_until = NULL
             WHERE user_id = ?1 AND pending IS NOT NULL",
            params![user_id, step, now],
        )? > 0)
    }

    /// A code was accepted at `step`.
    pub fn totp_accepted(&self, user_id: i64, step: i64) -> Result<()> {
        self.tx.execute(
            "UPDATE totp SET last_step = ?2, failures = 0, locked_until = NULL WHERE user_id = ?1",
            params![user_id, step],
        )?;
        Ok(())
    }

    /// A wrong code. Returns when codes are refused until, if this one
    /// brought on a lockout.
    pub fn totp_refused(&self, user_id: i64, now: i64) -> Result<Option<i64>> {
        let failures: i64 = self.tx.query_row(
            "UPDATE totp SET failures = failures + 1 WHERE user_id = ?1 RETURNING failures",
            [user_id],
            |r| r.get(0),
        )?;
        if failures < MAX_FAILURES {
            return Ok(None);
        }
        let until = now + LOCKOUT_SECONDS;
        self.tx.execute(
            "UPDATE totp SET failures = 0, locked_until = ?2 WHERE user_id = ?1",
            params![user_id, until],
        )?;
        Ok(Some(until))
    }

    /// Removes the account's codes, pending setup included. False if it had
    /// none.
    pub fn totp_remove(&self, user_id: i64) -> Result<bool> {
        Ok(self.tx.execute("DELETE FROM totp WHERE user_id = ?1", [user_id])? > 0)
    }
}

#[cfg(test)]
mod tests {
    use crate::{Store, UserRecord};

    #[test]
    fn setup_confirm_lockout_and_removal() {
        let mut s = Store::open_in_memory().unwrap();
        let id = s
            .transaction(|tx| {
                tx.upsert_user(&UserRecord { login: "Q1ABC".into(), ..Default::default() })
            })
            .unwrap();
        assert_eq!(s.totp(id).unwrap(), None);

        // A pending setup doesn't replace nothing with something yet.
        s.transaction(|tx| tx.totp_begin(id, b"first")).unwrap();
        let t = s.totp(id).unwrap().unwrap();
        assert_eq!((t.secret, t.pending.as_deref()), (None, Some(&b"first"[..])));
        assert!(s.totp_users().unwrap().is_empty());
        assert!(s.transaction(|tx| tx.totp_confirm(id, 100, 3000)).unwrap());
        let t = s.totp(id).unwrap().unwrap();
        assert_eq!((t.secret.as_deref(), t.pending, t.last_step), (Some(&b"first"[..]), None, 100));
        assert_eq!(s.totp_users().unwrap(), [id]);
        assert!(!s.transaction(|tx| tx.totp_confirm(id, 101, 3030)).unwrap(), "nothing pending");

        // A new setup leaves the old secret in use until it's confirmed.
        s.transaction(|tx| tx.totp_begin(id, b"second")).unwrap();
        assert_eq!(s.totp(id).unwrap().unwrap().secret.as_deref(), Some(&b"first"[..]));

        // Wrong codes: a lockout on the fifth, and the count starts again.
        for _ in 1..super::MAX_FAILURES {
            assert_eq!(s.transaction(|tx| tx.totp_refused(id, 5000)).unwrap(), None);
        }
        let until = s.transaction(|tx| tx.totp_refused(id, 5000)).unwrap();
        assert_eq!(until, Some(5000 + super::LOCKOUT_SECONDS));
        let t = s.totp(id).unwrap().unwrap();
        assert_eq!((t.failures, t.locked_until), (0, until));
        s.transaction(|tx| tx.totp_accepted(id, 200)).unwrap();
        let t = s.totp(id).unwrap().unwrap();
        assert_eq!((t.last_step, t.failures, t.locked_until), (200, 0, None));

        assert!(s.transaction(|tx| tx.totp_remove(id)).unwrap());
        assert_eq!(s.totp(id).unwrap(), None);
        assert!(!s.transaction(|tx| tx.totp_remove(id)).unwrap());
    }
}
