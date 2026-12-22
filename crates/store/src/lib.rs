//! The SQLite message store.
//!
//! One message is one row, however many areas or mailboxes it appears in. Its
//! headers and body are stored byte for byte as received, so forwarding never
//! alters a message. The parsed columns (`bid`, `to_addr`, and so on) are an index
//! over that, not a replacement for it.
//!
//! This API is synchronous. Async services (from milestone M4) reach it through a
//! dedicated writer thread rather than calling it on the async runtime.

pub mod auth;
mod folders;
mod handle;
mod mailbox;
mod schema;
mod totp;

pub use handle::{DEFAULT_CAPACITY, StoreBusy, StoreGone, StoreHandle, StoreStats};
pub use mailbox::{
    AreaPage, AreaSummary, DeliveryRow, ListEntry, Purge, QueueKey, QueueListing, QueuedMessage,
    Refiled, Requeue, Requeued, StorageReport, Unresolved, User,
};
pub use totp::{LOCKOUT_SECONDS, MAX_FAILURES, Totp};

use std::path::Path;

use rusqlite::{Connection, OptionalExtension, params};

pub use rusqlite;

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("database error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("database schema version {found} is newer than this program supports ({supported})")]
    TooNew { found: i64, supported: i64 },
    /// Something the store refuses to write.
    #[error("{0}")]
    Invalid(String),
    /// The file isn't a ferrite-bbs database, or not one this program can
    /// trust: it was left as it was (F132, F133).
    #[error("{0}")]
    NotOurs(String),
}

/// How search text is folded, on both sides of a comparison: Unicode lower
/// case, so `ÉCHO`, `écho`, and `Écho` are one word (F96).
pub fn fold(s: &str) -> String {
    s.to_lowercase()
}

/// Gives a connection the functions the store's SQL uses: `ferrite_fold`,
/// [`fold`] for stored text.
fn add_functions(conn: &Connection) -> Result<()> {
    use rusqlite::functions::FunctionFlags;
    conn.create_scalar_function(
        "ferrite_fold",
        1,
        FunctionFlags::SQLITE_UTF8 | FunctionFlags::SQLITE_DETERMINISTIC,
        |ctx| Ok(ctx.get::<Option<String>>(0)?.map(|s| fold(&s))),
    )?;
    Ok(())
}

/// The schema migrations, in order: for tests that build an older station.
#[doc(hidden)]
pub fn schema_migrations() -> &'static [&'static str] {
    schema::MIGRATIONS
}

/// `PRAGMA application_id` of a ferrite-bbs database ("FERB"). Files from
/// before it was set are recognized by their schema.
pub const APPLICATION_ID: i32 = 0x4645_5242;

pub type Result<T> = std::result::Result<T, StoreError>;

/// Area kinds. Private areas are personal mailboxes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AreaKind {
    Public,
    Private,
    Hold,
}

impl AreaKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Public => "public",
            Self::Private => "private",
            Self::Hold => "hold",
        }
    }
}

/// Why a message is held.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Hold {
    Age,
    Loop,
    /// A routing rule held it; the text says which.
    Rule(String),
    Manual,
    /// A reason this version doesn't recognize, in the source's words.
    Other(String),
}

impl Hold {
    fn columns(&self) -> (&'static str, Option<&str>) {
        match self {
            Self::Age => ("age", None),
            Self::Loop => ("loop", None),
            Self::Rule(detail) => ("rule", Some(detail)),
            Self::Manual => ("manual", None),
            Self::Other(detail) => ("other", Some(detail)),
        }
    }
}

/// A message to insert.
#[derive(Debug, Clone, Default)]
pub struct NewMessage {
    pub bid: Option<String>,
    /// `P`, `B`, or `T`.
    pub kind: Option<char>,
    pub to_addr: Option<String>,
    pub from_addr: Option<String>,
    pub subject: Option<String>,
    pub date_sent: Option<i64>,
    pub date_sent_raw: Option<String>,
    pub received_at: Option<i64>,
    pub envelope: Option<Vec<u8>>,
    pub raw: Vec<u8>,
    pub origin: String,
}

/// A user record to insert or update, keyed by login.
#[derive(Debug, Clone, Default)]
pub struct UserRecord {
    pub login: String,
    pub callsign: Option<String>,
    pub name: Option<String>,
    pub home_bbs: Option<String>,
    pub email: Option<String>,
    pub last_login_at: Option<i64>,
    pub imported_extra: Option<String>,
}

/// A message's stored bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawMessage {
    /// The source's mailbox separator line, if it had one.
    pub envelope: Option<Vec<u8>>,
    /// Headers and body, as received.
    pub raw: Vec<u8>,
}

/// Area, user, and White Pages names, for routing.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DirectorySnapshot {
    pub areas: Vec<String>,
    pub users: Vec<String>,
    /// (user callsign, home BBS callsign)
    pub wp_users: Vec<(String, String)>,
    /// (BBS callsign, full hierarchical address)
    pub wp_bbs: Vec<(String, String)>,
}

/// A stored message as routing sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CorpusMessage {
    pub id: i64,
    pub bid: Option<String>,
    pub kind: Option<char>,
    pub to_addr: Option<String>,
    pub from_addr: Option<String>,
    /// Areas it is filed in (live), lower case.
    pub areas: Vec<String>,
    /// The queues it was put in for forwarding, upper case.
    pub forwarded: Vec<String>,
}

/// Messages a routing replay leaves out, and why (F79).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CorpusLeftOut {
    /// Filed once, killed everywhere since, and not queued.
    pub killed: i64,
    /// Never filed or queued: uploads to Sent, White Pages updates.
    pub unfiled: i64,
}

/// Per-area counts, for reports and listings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AreaCount {
    pub name: String,
    pub listed: bool,
    pub messages: i64,
    pub held: i64,
    /// The newest message there (the highest UID still present): its BID,
    /// or its subject in quotes without one. For comparing a snapshot with
    /// its source.
    pub last: Option<String>,
}

#[derive(Debug)]
pub struct Store {
    conn: Connection,
}

impl Store {
    /// Opens (creating if needed) the database at `path` and brings its schema up
    /// to date.
    ///
    /// Before anything in the file changes (even its journal mode, which is
    /// stored in it), the file must be new and empty, or a ferrite-bbs
    /// database whose tables match its version; anything else is refused
    /// untouched (F53, F132, F133). An existing station that needs upgrading
    /// is first copied beside itself (`ferrite.db.before-v12`, say), and all
    /// its migrations commit together or not at all (F134).
    pub fn open(path: &Path) -> Result<Self> {
        let conn = Connection::open(path)?;
        let found = identify(&conn, &path.display().to_string())?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        if let Found::Ferrite(version) = found
            && version < schema::MIGRATIONS.len() as i64
        {
            keep_original(&conn, path, version)?;
        }
        Self::init(conn)
    }

    /// Opens an existing database read-only, for diagnostics such as a
    /// routing rehearsal: nothing is created, migrated, or changed. It must
    /// be at this program's schema version (F78).
    pub fn open_existing(path: &Path) -> Result<Self> {
        if !path.is_file() {
            return Err(StoreError::Invalid(format!("{}: no such database", path.display())));
        }
        let conn = Connection::open_with_flags(
            path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        let version = match identify(&conn, &path.display().to_string())? {
            Found::Ferrite(v) => v,
            Found::New => {
                return Err(StoreError::NotOurs(format!("{}: an empty database", path.display())));
            }
        };
        let supported = schema::MIGRATIONS.len() as i64;
        if version < supported {
            return Err(StoreError::Invalid(format!(
                "{}: schema version {version}, older than this program's {supported}; \
                 open it with the daemon (or a fresh import) first",
                path.display()
            )));
        }
        add_functions(&conn)?;
        Ok(Self { conn })
    }

    /// An in-memory database, for tests.
    pub fn open_in_memory() -> Result<Self> {
        Self::init(Connection::open_in_memory()?)
    }

    fn init(mut conn: Connection) -> Result<Self> {
        add_functions(&conn)?;
        conn.pragma_update(None, "foreign_keys", true)?;
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        migrate(&mut conn)?;
        fill_msgids(&mut conn)?;
        Ok(Self { conn })
    }

    /// Keeps an exact copy of the database beside it, named
    /// `<file>.<label>-<UTC time>`, and returns its path: a restorable
    /// original before a purge, say (F138).
    pub fn keep_copy(&self, label: &str) -> Result<std::path::PathBuf> {
        let path =
            self.conn.path().filter(|p| !p.is_empty()).map(std::path::PathBuf::from).ok_or_else(
                || StoreError::Invalid("an in-memory database has no file to copy".into()),
            )?;
        let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        let stamp: String =
            self.conn.query_row("SELECT strftime('%Y%m%dT%H%M%SZ', 'now')", [], |r| r.get(0))?;
        let mut copy = path.with_file_name(format!("{name}.{label}-{stamp}"));
        let mut n = 1;
        while copy.exists() {
            n += 1;
            copy = path.with_file_name(format!("{name}.{label}-{stamp}.{n}"));
        }
        self.conn.execute("VACUUM INTO ?1", [copy.to_string_lossy()])?;
        Ok(copy)
    }

    /// Folds the write-ahead log into the file and empties it.
    pub fn checkpoint(&self) -> Result<()> {
        self.conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))?;
        Ok(())
    }

    /// The schema version in effect.
    pub fn schema_version(&self) -> Result<i64> {
        Ok(self.conn.pragma_query_value(None, "user_version", |r| r.get(0))?)
    }

    /// Runs `f` in a transaction, committing if it returns `Ok`.
    pub fn transaction<T>(&mut self, f: impl FnOnce(&Tx<'_>) -> Result<T>) -> Result<T> {
        let tx = self.conn.transaction()?;
        let value = f(&Tx { tx: &tx })?;
        tx.commit()?;
        Ok(value)
    }

    pub fn area_counts(&self) -> Result<Vec<AreaCount>> {
        let mut stmt = self.conn.prepare(
            "SELECT a.name, a.listed,
                    COUNT(ma.message_id),
                    COUNT(ma.hold_reason),
                    (SELECT COALESCE(m.bid, '\"' || COALESCE(m.subject, '') || '\"')
                       FROM message_areas l JOIN messages m ON m.id = l.message_id
                      WHERE l.area_id = a.id AND l.killed_at IS NULL
                      ORDER BY l.uid DESC LIMIT 1)
             FROM areas a LEFT JOIN message_areas ma
               ON ma.area_id = a.id AND ma.killed_at IS NULL
             GROUP BY a.id ORDER BY a.name",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(AreaCount {
                name: r.get(0)?,
                listed: r.get(1)?,
                messages: r.get(2)?,
                held: r.get(3)?,
                last: r.get(4)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// The envelope and raw bytes of each message in an area, in UID order.
    pub fn area_messages_raw(&self, area: &str) -> Result<Vec<RawMessage>> {
        let mut stmt = self.conn.prepare(
            "SELECT m.envelope, m.raw FROM messages m
             JOIN message_areas ma ON ma.message_id = m.id
             JOIN areas a ON a.id = ma.area_id
             WHERE a.name = ?1 ORDER BY ma.uid",
        )?;
        let rows =
            stmt.query_map([area], |r| Ok(RawMessage { envelope: r.get(0)?, raw: r.get(1)? }))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Everything routing needs to know: area names, user logins, and White Pages.
    /// Names are lower case.
    pub fn directory(&self) -> Result<DirectorySnapshot> {
        let strings = |sql: &str| -> Result<Vec<String>> {
            let mut stmt = self.conn.prepare(sql)?;
            let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        };
        let pairs = |sql: &str| -> Result<Vec<(String, String)>> {
            let mut stmt = self.conn.prepare(sql)?;
            let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        };
        Ok(DirectorySnapshot {
            areas: strings("SELECT lower(name) FROM areas")?,
            users: strings("SELECT lower(login) FROM users")?,
            wp_users: pairs("SELECT lower(callsign), lower(home_bbs) FROM wp_users")?,
            wp_bbs: pairs("SELECT lower(callsign), lower(hierarchy) FROM wp_bbs")?,
        })
    }

    /// Every message routing placed somewhere, with the addressing fields it
    /// uses, the areas it's filed in, and the queues it went to, for replaying
    /// routing over stored mail. Mail that was only forwarded is included (with
    /// no areas); see [`corpus_left_out`](Self::corpus_left_out) for the rest.
    pub fn corpus(&self) -> Result<Vec<CorpusMessage>> {
        let mut stmt = self.conn.prepare(
            "SELECT m.id, m.bid, m.kind, m.to_addr, m.from_addr,
                    (SELECT group_concat(a.name, ' ') FROM message_areas ma
                     JOIN areas a ON a.id = ma.area_id
                     WHERE ma.message_id = m.id AND ma.killed_at IS NULL),
                    (SELECT group_concat(DISTINCT q.partner) FROM forward_queue q
                     WHERE q.message_id = m.id)
             FROM messages m
             WHERE EXISTS (SELECT 1 FROM message_areas ma
                           WHERE ma.message_id = m.id AND ma.killed_at IS NULL)
                OR EXISTS (SELECT 1 FROM forward_queue q WHERE q.message_id = m.id)
             ORDER BY m.id",
        )?;
        let list = |s: Option<String>, sep: char, f: fn(&str) -> String| -> Vec<String> {
            s.map(|s| s.split(sep).filter(|x| !x.is_empty()).map(f).collect()).unwrap_or_default()
        };
        let rows = stmt.query_map([], |r| {
            Ok(CorpusMessage {
                id: r.get(0)?,
                bid: r.get(1)?,
                kind: r.get::<_, Option<String>>(2)?.and_then(|k| k.chars().next()),
                to_addr: r.get(3)?,
                from_addr: r.get(4)?,
                areas: list(r.get(5)?, ' ', |a| a.to_lowercase()),
                forwarded: list(r.get(6)?, ',', |q| q.to_uppercase()),
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// What [`corpus`](Self::corpus) leaves out, by reason.
    pub fn corpus_left_out(&self) -> Result<CorpusLeftOut> {
        let (killed, unfiled) = self.conn.query_row(
            "SELECT
                 SUM(EXISTS (SELECT 1 FROM message_areas ma WHERE ma.message_id = m.id)),
                 SUM(NOT EXISTS (SELECT 1 FROM message_areas ma WHERE ma.message_id = m.id))
             FROM messages m
             WHERE NOT EXISTS (SELECT 1 FROM message_areas ma
                               WHERE ma.message_id = m.id AND ma.killed_at IS NULL)
               AND NOT EXISTS (SELECT 1 FROM forward_queue q WHERE q.message_id = m.id)",
            [],
            |r| Ok((r.get::<_, Option<i64>>(0)?, r.get::<_, Option<i64>>(1)?)),
        )?;
        Ok(CorpusLeftOut { killed: killed.unwrap_or(0), unfiled: unfiled.unwrap_or(0) })
    }

    /// True if this BID is in the history or on a stored message.
    pub fn bid_seen(&self, bid: &str) -> Result<bool> {
        Ok(self.conn.query_row(
            "SELECT EXISTS (SELECT 1 FROM bid_history WHERE bid = ?1)
                 OR EXISTS (SELECT 1 FROM messages WHERE bid = ?1)",
            [bid],
            |r| r.get(0),
        )?)
    }

    /// A single count, for tests and reports: `SELECT COUNT(*) FROM <table>`.
    pub fn count(&self, table: Table) -> Result<i64> {
        let sql = format!("SELECT COUNT(*) FROM {}", table.name());
        Ok(self.conn.query_row(&sql, [], |r| r.get(0))?)
    }
}

/// Tables that [`Store::count`] can count.
#[derive(Debug, Clone, Copy)]
pub enum Table {
    Users,
    Areas,
    Messages,
    MessageAreas,
    BidHistory,
    ForwardQueue,
    WpUsers,
    WpBbs,
}

impl Table {
    fn name(self) -> &'static str {
        match self {
            Self::Users => "users",
            Self::Areas => "areas",
            Self::Messages => "messages",
            Self::MessageAreas => "message_areas",
            Self::BidHistory => "bid_history",
            Self::ForwardQueue => "forward_queue",
            Self::WpUsers => "wp_users",
            Self::WpBbs => "wp_bbs",
        }
    }
}

/// Write operations, available inside [`Store::transaction`].
#[derive(Debug)]
pub struct Tx<'a> {
    tx: &'a rusqlite::Transaction<'a>,
}

impl Tx<'_> {
    /// Creates the area if it doesn't exist and returns its id. An existing area
    /// keeps its kind; its description is filled in if it had none, and it
    /// becomes listed if `listed` is true.
    pub fn ensure_area(
        &self,
        name: &str,
        description: Option<&str>,
        kind: AreaKind,
        listed: bool,
    ) -> Result<i64> {
        let existing: Option<i64> = self
            .tx
            .query_row("SELECT id FROM areas WHERE name = ?1", [name], |r| r.get(0))
            .optional()?;
        if let Some(id) = existing {
            self.tx.execute(
                "UPDATE areas SET description = COALESCE(description, ?2),
                                  listed = MAX(listed, ?3)
                 WHERE id = ?1",
                params![id, description, listed],
            )?;
            return Ok(id);
        }
        self.tx.execute(
            "INSERT INTO areas (name, description, kind, listed, uid_validity)
             VALUES (?1, ?2, ?3, ?4, CAST(strftime('%s', 'now') AS INTEGER))",
            params![name, description, kind.as_str(), listed],
        )?;
        Ok(self.tx.last_insert_rowid())
    }

    pub fn insert_message(&self, m: &NewMessage) -> Result<i64> {
        self.tx.execute(
            "INSERT INTO messages (bid, kind, to_addr, from_addr, subject, date_sent,
                                   date_sent_raw, received_at, envelope, raw, origin, msgid)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            params![
                m.bid,
                m.kind.map(String::from),
                m.to_addr,
                m.from_addr,
                m.subject,
                m.date_sent,
                m.date_sent_raw,
                m.received_at,
                m.envelope,
                m.raw,
                m.origin,
                folders::msgid_of(&m.raw)
            ],
        )?;
        Ok(self.tx.last_insert_rowid())
    }

    /// The id of the message with this BID, if any.
    pub fn message_by_bid(&self, bid: &str) -> Result<Option<(i64, Vec<u8>)>> {
        Ok(self
            .tx
            .query_row("SELECT id, raw FROM messages WHERE bid = ?1", [bid], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .optional()?)
    }

    /// A message's stored envelope (mailbox separator line), if it has one.
    pub fn message_envelope(&self, id: i64) -> Result<Option<Vec<u8>>> {
        Ok(self.tx.query_row("SELECT envelope FROM messages WHERE id = ?1", [id], |r| r.get(0))?)
    }

    /// Places a message in an area with the area's next UID, and returns the UID.
    pub fn add_to_area(&self, message_id: i64, area_id: i64, hold: Option<&Hold>) -> Result<i64> {
        let uid: i64 = self.tx.query_row(
            "UPDATE areas SET next_uid = next_uid + 1 WHERE id = ?1 RETURNING next_uid - 1",
            [area_id],
            |r| r.get(0),
        )?;
        let (reason, detail) = match hold {
            Some(h) => {
                let (r, d) = h.columns();
                (Some(r), d)
            }
            None => (None, None),
        };
        self.tx.execute(
            "INSERT INTO message_areas (message_id, area_id, uid, hold_reason, hold_detail)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![message_id, area_id, uid, reason, detail],
        )?;
        Ok(uid)
    }

    /// Records a BID, keeping the earliest first-seen time if it is already known.
    pub fn record_bid(&self, bid: &str, first_seen: i64, source: &str) -> Result<()> {
        self.tx.execute(
            "INSERT INTO bid_history (bid, first_seen, source) VALUES (?1, ?2, ?3)
             ON CONFLICT (bid) DO UPDATE SET first_seen = MIN(first_seen, excluded.first_seen)",
            params![bid, first_seen, source],
        )?;
        Ok(())
    }

    /// Inserts or updates a user by login, and returns the user's id.
    pub fn upsert_user(&self, u: &UserRecord) -> Result<i64> {
        Ok(self.tx.query_row(
            "INSERT INTO users (login, callsign, name, home_bbs, email, created_at,
                                last_login_at, imported_extra)
             VALUES (?1, ?2, ?3, ?4, ?5, CAST(strftime('%s', 'now') AS INTEGER), ?6, ?7)
             ON CONFLICT (login) DO UPDATE SET
                 callsign = excluded.callsign, name = excluded.name,
                 home_bbs = excluded.home_bbs, email = excluded.email,
                 last_login_at = excluded.last_login_at,
                 imported_extra = excluded.imported_extra
             RETURNING id",
            params![
                u.login,
                u.callsign,
                u.name,
                u.home_bbs,
                u.email,
                u.last_login_at,
                u.imported_extra
            ],
            |r| r.get(0),
        )?)
    }

    /// Marks read, for `user_id`, the live messages in `area_id` the user can
    /// see: all of them with `held_too`, otherwise those not held. A held
    /// message keeps its state, so once released it shows as new (F35).
    /// Returns how many were marked.
    pub fn mark_visible_read(&self, user_id: i64, area_id: i64, held_too: bool) -> Result<usize> {
        let uids: Vec<i64> = {
            let mut stmt = self.tx.prepare(
                "SELECT uid FROM message_areas
                 WHERE area_id = ?1 AND killed_at IS NULL AND (?2 OR hold_reason IS NULL)
                 ORDER BY uid",
            )?;
            let rows = stmt.query_map(params![area_id, held_too], |r| r.get(0))?;
            rows.collect::<rusqlite::Result<_>>()?
        };
        for &uid in &uids {
            self.mark_read(user_id, area_id, uid)?;
        }
        Ok(uids.len())
    }

    /// Marks every message currently in `area_id` as read for `user_id`, held
    /// or not: for the importer, carrying over what was read in JNOS.
    pub fn mark_area_read(&self, user_id: i64, area_id: i64) -> Result<()> {
        self.tx.execute(
            "INSERT INTO read_marks (user_id, area_id, high_water_uid)
             SELECT ?1, id, next_uid - 1 FROM areas WHERE id = ?2
             ON CONFLICT (user_id, area_id) DO UPDATE SET high_water_uid = excluded.high_water_uid",
            params![user_id, area_id],
        )?;
        // Everything is at or below the mark now; an unread exception would
        // keep a message unread.
        self.tx.execute(
            "DELETE FROM read_exceptions WHERE user_id = ?1 AND area_id = ?2",
            params![user_id, area_id],
        )?;
        Ok(())
    }

    /// The ids of every area.
    pub fn area_ids(&self) -> Result<Vec<i64>> {
        let mut stmt = self.tx.prepare("SELECT id FROM areas")?;
        let rows = stmt.query_map([], |r| r.get(0))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Records where a user lives, as of `at` (epoch seconds: when the
    /// information is from, e.g. a WP update's date). The newer record wins,
    /// and on the same date the later arrival (F49). A record inferred from a
    /// message's sender (`source` "message") only fills in: it never replaces
    /// one a WP update or the import gave, and they always replace it.
    pub fn upsert_wp_user(&self, call: &str, home_bbs: &str, at: i64, source: &str) -> Result<()> {
        self.tx.execute(
            "INSERT INTO wp_users (callsign, home_bbs, updated_at, source) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT (callsign) DO UPDATE SET home_bbs = excluded.home_bbs,
                 updated_at = excluded.updated_at, source = excluded.source
             WHERE CASE
                 WHEN excluded.source <> 'message' AND wp_users.source = 'message' THEN 1
                 WHEN excluded.source = 'message' AND wp_users.source <> 'message' THEN 0
                 ELSE excluded.updated_at >= wp_users.updated_at
             END",
            params![call, home_bbs, at, source],
        )?;
        Ok(())
    }

    /// Keeps what a held message would teach White Pages until it's released
    /// (then [`upsert_wp_user`](Self::upsert_wp_user) applies it) or killed
    /// (then it's dropped) (F50).
    pub fn defer_wp_user(
        &self,
        message_id: i64,
        call: &str,
        home_bbs: &str,
        at: i64,
        source: &str,
    ) -> Result<()> {
        self.defer_wp(message_id, "user", call, home_bbs, at, source)
    }

    /// Like [`defer_wp_user`](Self::defer_wp_user), for a BBS's hierarchy.
    pub fn defer_wp_bbs(
        &self,
        message_id: i64,
        call: &str,
        hierarchy: &str,
        at: i64,
        source: &str,
    ) -> Result<()> {
        self.defer_wp(message_id, "bbs", call, hierarchy, at, source)
    }

    fn defer_wp(
        &self,
        message_id: i64,
        kind: &str,
        call: &str,
        value: &str,
        at: i64,
        source: &str,
    ) -> Result<()> {
        self.tx.execute(
            "INSERT INTO wp_pending (message_id, kind, callsign, value, updated_at, source)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![message_id, kind, call, value, at, source],
        )?;
        Ok(())
    }

    /// Applies (or, if `refused`, drops) what a message's release was
    /// waiting for White Pages to learn.
    pub(crate) fn settle_wp(&self, message_id: i64, refused: bool) -> Result<()> {
        if !refused {
            let rows: Vec<(String, String, String, i64, String)> = {
                let mut stmt = self.tx.prepare(
                    "SELECT kind, callsign, value, updated_at, source FROM wp_pending
                     WHERE message_id = ?1 ORDER BY rowid",
                )?;
                let rows = stmt.query_map([message_id], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
                })?;
                rows.collect::<rusqlite::Result<_>>()?
            };
            for (kind, call, value, at, source) in rows {
                if kind == "user" {
                    self.upsert_wp_user(&call, &value, at, &source)?;
                } else {
                    self.upsert_wp_bbs(&call, &value, at, &source)?;
                }
            }
        }
        self.tx.execute("DELETE FROM wp_pending WHERE message_id = ?1", [message_id])?;
        Ok(())
    }

    /// Forgets White Pages entries not refreshed since `cutoff` (epoch seconds).
    pub fn expire_wp(&self, cutoff: i64) -> Result<usize> {
        let users = self.tx.execute("DELETE FROM wp_users WHERE updated_at < ?1", [cutoff])?;
        let bbs = self.tx.execute("DELETE FROM wp_bbs WHERE updated_at < ?1", [cutoff])?;
        Ok(users + bbs)
    }

    pub fn upsert_wp_bbs(&self, call: &str, hierarchy: &str, at: i64, source: &str) -> Result<()> {
        self.tx.execute(
            "INSERT INTO wp_bbs (callsign, hierarchy, updated_at, source) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT (callsign) DO UPDATE SET hierarchy = excluded.hierarchy,
                 updated_at = excluded.updated_at, source = excluded.source
             WHERE CASE
                 WHEN excluded.source <> 'message' AND wp_bbs.source = 'message' THEN 1
                 WHEN excluded.source = 'message' AND wp_bbs.source <> 'message' THEN 0
                 ELSE excluded.updated_at >= wp_bbs.updated_at
             END",
            params![call, hierarchy, at, source],
        )?;
        Ok(())
    }
}

/// Gives every message stored before migration 10 its Message-ID column,
/// once (in batches, so a large spool isn't held in memory).
fn fill_msgids(conn: &mut Connection) -> Result<()> {
    loop {
        let tx = conn.transaction()?;
        let rows: Vec<(i64, Vec<u8>)> = {
            let mut stmt =
                tx.prepare("SELECT id, raw FROM messages WHERE msgid IS NULL LIMIT 500")?;
            let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
            rows.collect::<rusqlite::Result<_>>()?
        };
        if rows.is_empty() {
            return Ok(());
        }
        for (id, raw) in rows {
            tx.execute(
                "UPDATE messages SET msgid = ?2 WHERE id = ?1",
                params![id, folders::msgid_of(&raw)],
            )?;
        }
        tx.commit()?;
    }
}

/// What a file turned out to be.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Found {
    /// No tables, no version: a new station.
    New,
    /// A ferrite-bbs database at this schema version, its shape checked.
    Ferrite(i64),
}

/// Says what the database behind `conn` is, changing nothing: a new empty
/// file, or a ferrite-bbs database (by its application id, or from before
/// that by its version) whose tables, columns, and indexes are all those
/// its version's migrations make. Anything else is `NotOurs`, naming `path`.
fn identify(conn: &Connection, path: &str) -> Result<Found> {
    let version = too_new(conn)?;
    let app: i32 = conn.pragma_query_value(None, "application_id", |r| r.get(0))?;
    let objects: Vec<String> = {
        let mut st = conn.prepare(
            "SELECT name FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%' ORDER BY name",
        )?;
        st.query_map([], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?
    };
    if app != 0 && app != APPLICATION_ID {
        return Err(StoreError::NotOurs(format!(
            "{path}: belongs to another application (application_id {app:#x}); nothing was changed"
        )));
    }
    if version == 0 {
        if objects.is_empty() {
            return Ok(Found::New);
        }
        let shown: Vec<&str> = objects.iter().take(5).map(String::as_str).collect();
        return Err(StoreError::NotOurs(format!(
            "{path}: not a ferrite-bbs database (it has {}{}, and no ferrite schema version); \
             nothing was changed",
            shown.join(", "),
            if objects.len() > 5 { ", ..." } else { "" }
        )));
    }
    if let Some(missing) = missing_schema(conn, version)? {
        return Err(StoreError::NotOurs(format!(
            "{path}: says it's ferrite-bbs schema version {version}, but {missing}; \
             nothing was changed"
        )));
    }
    Ok(Found::Ferrite(version))
}

/// The first table, column, or index that schema `version` has and the
/// database behind `conn` lacks, if any. The reference is the migrations
/// themselves, run on an empty database.
fn missing_schema(conn: &Connection, version: i64) -> Result<Option<String>> {
    let reference = Connection::open_in_memory()?;
    for sql in &schema::MIGRATIONS[..version as usize] {
        reference.execute_batch(sql)?;
    }
    let objects = |c: &Connection| -> Result<Vec<(String, String)>> {
        let mut st = c.prepare(
            "SELECT type, name FROM sqlite_schema
             WHERE type IN ('table', 'index') AND name NOT LIKE 'sqlite_%' ORDER BY name",
        )?;
        Ok(st.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<rusqlite::Result<_>>()?)
    };
    let columns = |c: &Connection, table: &str| -> Result<Vec<String>> {
        let mut st = c.prepare("SELECT name FROM pragma_table_info(?1)")?;
        Ok(st.query_map([table], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?)
    };
    let have = objects(conn)?;
    for (kind, name) in objects(&reference)? {
        if !have.iter().any(|(k, n)| *k == kind && *n == name) {
            return Ok(Some(format!("it has no {kind} {name}")));
        }
        if kind == "table" {
            let present = columns(conn, &name)?;
            if let Some(col) =
                columns(&reference, &name)?.into_iter().find(|c| !present.contains(c))
            {
                return Ok(Some(format!("its table {name} has no column {col}")));
            }
        }
    }
    Ok(None)
}

/// Before upgrading an existing station from `version`, keeps an exact copy
/// of it beside the file, so a bad upgrade can be undone by hand whichever
/// command ran it (F134). An existing copy is kept, under a new name.
fn keep_original(conn: &Connection, path: &Path, version: i64) -> Result<()> {
    let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let mut copy = path.with_file_name(format!("{name}.before-v{}", schema::MIGRATIONS.len()));
    let mut n = 1;
    while copy.exists() {
        n += 1;
        copy = path.with_file_name(format!("{name}.before-v{}.{n}", schema::MIGRATIONS.len()));
    }
    conn.execute("VACUUM INTO ?1", [copy.to_string_lossy()])?;
    tracing::info!(
        database = %path.display(),
        from = version,
        to = schema::MIGRATIONS.len(),
        copy = %copy.display(),
        "store: upgrading the schema; the original is kept"
    );
    Ok(())
}

/// The schema version, or `TooNew` if this program can't use it.
fn too_new(conn: &Connection) -> Result<i64> {
    let supported = schema::MIGRATIONS.len() as i64;
    let current: i64 = conn.pragma_query_value(None, "user_version", |r| r.get(0))?;
    if current > supported {
        return Err(StoreError::TooNew { found: current, supported });
    }
    Ok(current)
}

/// Brings the schema up to date in one transaction: every pending step and
/// the application id commit together, or none does (F134).
fn migrate(conn: &mut Connection) -> Result<()> {
    let current = too_new(conn)?;
    let supported = schema::MIGRATIONS.len() as i64;
    let app: i32 = conn.pragma_query_value(None, "application_id", |r| r.get(0))?;
    if current == supported && app == APPLICATION_ID {
        return Ok(());
    }
    let tx = conn.transaction()?;
    for sql in &schema::MIGRATIONS[current as usize..] {
        tx.execute_batch(sql)?;
    }
    tx.pragma_update(None, "user_version", supported)?;
    tx.pragma_update(None, "application_id", APPLICATION_ID)?;
    tx.commit()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn msg(bid: &str) -> NewMessage {
        NewMessage {
            bid: Some(bid.into()),
            kind: Some('B'),
            raw: format!("Subject: {bid}\r\n\r\nbody\r\n").into_bytes(),
            origin: "test".into(),
            ..Default::default()
        }
    }

    /// F53: a database newer than this program is refused untouched: its
    /// journal mode stays as it was.
    #[test]
    fn a_newer_database_is_left_alone() {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join("future.db");
        let conn = Connection::open(&path).unwrap();
        conn.pragma_update(None, "journal_mode", "DELETE").unwrap();
        conn.pragma_update(None, "user_version", schema::MIGRATIONS.len() as i64 + 1).unwrap();
        drop(conn);
        assert!(matches!(Store::open(&path), Err(StoreError::TooNew { .. })));
        let conn = Connection::open(&path).unwrap();
        let mode: String = conn.pragma_query_value(None, "journal_mode", |r| r.get(0)).unwrap();
        assert_eq!(mode, "delete");
        assert!(!d.path().join("future.db-wal").exists());
    }

    /// Every older schema, with data in it, upgrades to the current one: the
    /// message bytes and UIDs survive, numbering carries on, and SQLite finds
    /// the file sound. (From the fourth review's controls.)
    #[test]
    fn every_older_schema_upgrades() {
        for version in 1..schema::MIGRATIONS.len() {
            let d = tempfile::tempdir().unwrap();
            let path = d.path().join("old.db");
            let conn = Connection::open(&path).unwrap();
            for sql in &schema::MIGRATIONS[..version] {
                conn.execute_batch(sql).unwrap();
            }
            conn.pragma_update(None, "user_version", version as i64).unwrap();
            conn.execute_batch(
                "INSERT INTO areas (id, name, kind, uid_validity, next_uid)
                     VALUES (1, 'tech', 'public', 88, 12);
                 INSERT INTO messages (id, bid, kind, raw, origin)
                     VALUES (1, 'Q1_TEST', 'B', X'80FF00', 'test');
                 INSERT INTO message_areas (message_id, area_id, uid) VALUES (1, 1, 11);",
            )
            .unwrap();
            drop(conn);
            let mut s = Store::open(&path).unwrap();
            assert_eq!(s.schema_version().unwrap(), schema::MIGRATIONS.len() as i64);
            assert_eq!(s.read_message(1, 11, 0).unwrap().unwrap().1.raw, [128, 255, 0]);
            let uid = s
                .transaction(|tx| {
                    let id = tx.insert_message(&msg("Q2_TEST"))?;
                    tx.add_to_area(id, 1, None)
                })
                .unwrap();
            assert_eq!(uid, 12, "from version {version}");
            drop(s);
            let s = Store::open(&path).unwrap();
            assert_eq!(s.list_area(1, 0).unwrap().len(), 2);
            let ok: String = s.conn.query_row("PRAGMA integrity_check", [], |r| r.get(0)).unwrap();
            assert_eq!(ok, "ok", "from version {version}");
        }
    }

    /// F95: messages stored before migration 10 get their Message-ID when
    /// the store opens, so lookups find them.
    #[test]
    fn older_messages_get_their_message_ids() {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join("v9.db");
        {
            let c = Connection::open(&path).unwrap();
            for (i, sql) in schema::MIGRATIONS[..9].iter().enumerate() {
                c.execute_batch(sql).unwrap();
                c.pragma_update(None, "user_version", i as i64 + 1).unwrap();
            }
            c.execute_batch(
                "INSERT INTO messages (id, raw, origin)
                     VALUES (1, CAST('Message-ID:' || char(13,10) || ' <old@example.org>' ||
                                     char(13,10,13,10) || 'x' AS BLOB), 'imap:Q3DEF');
                 INSERT INTO messages (id, raw, origin) VALUES (2, x'00', 'imap:Q3DEF');",
            )
            .unwrap();
        }
        let s = Store::open(&path).unwrap();
        assert!(
            s.sent_has_message_id(1, "Q3DEF", "<old@example.org>").unwrap(),
            "folded, and found"
        );
        let ids: Vec<String> = {
            let mut st = s.conn.prepare("SELECT msgid FROM messages ORDER BY id").unwrap();
            st.query_map([], |r| r.get(0)).unwrap().map(|x| x.unwrap()).collect()
        };
        assert_eq!(ids, ["<old@example.org>", ""]);
    }

    /// F96: a page of an area in SQL: newest first, held hidden unless asked,
    /// filtered, with totals; and search, newest first with stable ties.
    #[test]
    fn pages_and_search_in_sql() {
        let mut s = Store::open_in_memory().unwrap();
        let (user, tech, misc) = s
            .transaction(|tx| {
                let user =
                    tx.upsert_user(&UserRecord { login: "Q3DEF".into(), ..Default::default() })?;
                let tech = tx.ensure_area("tech", None, AreaKind::Public, true)?;
                let misc = tx.ensure_area("misc", None, AreaKind::Public, true)?;
                for i in 1..=30 {
                    let subject =
                        if i % 3 == 0 { format!("Antenna {i}") } else { format!("Note {i}") };
                    let m = tx.insert_message(&NewMessage {
                        subject: Some(subject),
                        received_at: Some(1_000 + i),
                        raw: format!("Subject: {i}\r\n\r\nx\r\n").into_bytes(),
                        origin: "test".into(),
                        ..Default::default()
                    })?;
                    tx.add_to_area(m, if i <= 20 { tech } else { misc }, None)?;
                }
                tx.set_hold(tech, 20, Some(&Hold::Manual))?;
                tx.mark_read(user, tech, 19)?;
                Ok((user, tech, misc))
            })
            .unwrap();
        let p = s.list_area_page(tech, user, false, None, 0, 5).unwrap();
        assert_eq!(
            p.entries.iter().map(|e| e.uid).collect::<Vec<_>>(),
            [19, 18, 17, 16, 15],
            "held 20 hidden"
        );
        assert_eq!((p.total, p.unread), (19, 18));
        let p = s.list_area_page(tech, user, true, None, 0, 1).unwrap();
        assert_eq!((p.entries[0].uid, p.total), (20, 20), "a sysop sees it");
        let p = s.list_area_page(tech, user, false, Some("ANTENNA"), 5, 5).unwrap();
        assert_eq!(p.total, 6, "3, 6, ... 18");
        assert_eq!(p.entries.iter().map(|e| e.uid).collect::<Vec<_>>(), [3], "the second page");

        let (hits, total) = s.search(user, &[tech, misc], false, "antenna", 4).unwrap();
        assert_eq!(total, 10);
        let got: Vec<(i64, i64)> = hits.iter().map(|(a, e)| (*a, e.uid)).collect();
        assert_eq!(
            got,
            [(misc, 10), (misc, 7), (misc, 4), (misc, 1)],
            "newest first, across areas"
        );
    }

    /// The sysop's queue listing: waiting deliveries only, by partner, with
    /// where each is filed (if anywhere live); one message's deliveries in
    /// every state.
    #[test]
    fn the_queue_is_listed_for_the_sysop() {
        let mut s = Store::open_in_memory().unwrap();
        let (bulletin, passing, sent) = s
            .transaction(|tx| {
                let all = tx.ensure_area("all", None, AreaKind::Public, true)?;
                let tech = tx.ensure_area("tech", None, AreaKind::Public, true)?;
                let b = tx.insert_message(&NewMessage {
                    to_addr: Some("TECH@WW".into()),
                    from_addr: Some("Q1ABC".into()),
                    subject: Some("Antennas".into()),
                    ..msg("1_Q1ABC")
                })?;
                tx.add_to_area(b, tech, None)?;
                tx.add_to_area(b, all, None)?;
                tx.kill(all, 1)?;
                tx.queue_forward(b, "Q2XYZ")?;
                tx.queue_forward(b, "Q3DEF")?;
                // Personal mail passing through: filed nowhere here.
                let p = tx.insert_message(&NewMessage {
                    kind: Some('P'),
                    to_addr: Some("Q4GHI@Q2XYZ".into()),
                    ..msg("2_Q1ABC")
                })?;
                tx.queue_forward(p, "Q2XYZ")?;
                tx.set_delivery_state(&QueueKey::new(p, "Q2XYZ", None), "deferred", Some(9_000))?;
                let gone = tx.insert_message(&msg("3_Q1ABC"))?;
                tx.queue_forward(gone, "Q2XYZ")?;
                tx.set_delivery_state(&QueueKey::new(gone, "Q2XYZ", None), "sent", None)?;
                Ok((b, p, gone))
            })
            .unwrap();

        let all = s.forward_listing(None, 100).unwrap();
        let rows: Vec<_> = all.iter().map(|l| (l.partner.as_str(), l.message_id)).collect();
        assert_eq!(rows, [("Q2XYZ", bulletin), ("Q2XYZ", passing), ("Q3DEF", bulletin)]);
        let b = &all[0];
        assert_eq!(
            (b.to(), b.subject.as_deref(), b.kind),
            ("TECH@WW", Some("Antennas"), Some('B'))
        );
        assert_eq!(b.filed, Some(("tech".into(), 1)), "the killed filing in all isn't offered");
        assert!(b.size > 0);
        let p = &all[1];
        assert_eq!(
            (p.state.as_str(), p.next_attempt_at, p.filed.clone()),
            ("deferred", Some(9_000), None)
        );

        let one = s.forward_listing(Some("q3def"), 100).unwrap();
        assert_eq!(one.len(), 1);
        assert_eq!(s.forward_listing(None, 1).unwrap().len(), 1);

        let states: Vec<_> =
            s.message_queue(sent).unwrap().into_iter().map(|l| (l.partner, l.state)).collect();
        assert_eq!(states, [("Q2XYZ".to_string(), "sent".to_string())]);
        assert!(s.message_queue(9999).unwrap().is_empty());
    }

    /// F97: queue keys in serving order without bodies; one delivery loaded
    /// when it's tried; existence without either.
    #[test]
    fn queue_keys_and_loading() {
        let mut s = Store::open_in_memory().unwrap();
        assert!(!s.has_queued("SMTP").unwrap());
        let ids: Vec<i64> = s
            .transaction(|tx| {
                let mut ids = Vec::new();
                for _ in 0..3 {
                    let m = tx.insert_message(&msg_without_bid())?;
                    tx.queue_delivery(m, "SMTP", Some("a@example.org"), false)?;
                    ids.push(m);
                }
                tx.set_delivery_state(
                    &QueueKey::new(ids[0], "SMTP", Some("a@example.org")),
                    "deferred",
                    Some(5_000),
                )?;
                Ok(ids)
            })
            .unwrap();
        assert!(s.has_queued("SMTP").unwrap());
        let keys = s.queue_keys("SMTP", Some(1_000), 10).unwrap();
        assert_eq!(
            keys.iter().map(|k| k.message_id).collect::<Vec<_>>(),
            [ids[1], ids[2]],
            "the deferred one isn't due"
        );
        let all = s.queue_keys("SMTP", None, 10).unwrap();
        assert_eq!(all.len(), 3);
        let m = s.queued_one(&keys[0]).unwrap().unwrap();
        assert_eq!((m.message_id, m.recipient.as_deref()), (ids[1], Some("a@example.org")));
        s.transaction(|tx| {
            tx.set_delivery_state(
                &QueueKey::new(ids[1], "SMTP", Some("a@example.org")),
                "sent",
                None,
            )
        })
        .unwrap();
        assert!(s.queued_one(&keys[0]).unwrap().is_none(), "sent meanwhile: skipped");
    }

    fn msg_without_bid() -> NewMessage {
        NewMessage {
            raw: b"Subject: q\r\n\r\nx\r\n".to_vec(),
            origin: "test".into(),
            ..Default::default()
        }
    }

    #[test]
    fn queue_rows_survive_migration_8() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v7.db");
        {
            let c = Connection::open(&path).unwrap();
            for (i, sql) in schema::MIGRATIONS[..7].iter().enumerate() {
                c.execute_batch(sql).unwrap();
                c.pragma_update(None, "user_version", i as i64 + 1).unwrap();
            }
            c.execute_batch(
                "INSERT INTO messages (id, raw, origin) VALUES (1, x'00', 'test');
                 INSERT INTO forward_queue (message_id, partner, state, attempts, updated_at,
                                            next_attempt_at)
                     VALUES (1, 'Q2XYZ', 'deferred', 3, 100, 200);",
            )
            .unwrap();
        }
        let store = Store::open(&path).unwrap();
        assert_eq!(store.schema_version().unwrap(), schema::MIGRATIONS.len() as i64);
        assert_eq!(
            store.deliveries(1).unwrap(),
            [DeliveryRow { partner: "Q2XYZ".into(), recipient: None, state: "deferred".into() }]
        );
        let q = store.forward_queue("Q2XYZ", 10).unwrap();
        assert_eq!((q[0].attempts, q[0].recipient.clone()), (3, None));
    }

    #[test]
    fn migrates_and_reopens() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("t.db");
        let store = Store::open(&path).unwrap();
        assert_eq!(store.schema_version().unwrap(), schema::MIGRATIONS.len() as i64);
        drop(store);
        // Reopening applies nothing new and keeps the version.
        let store = Store::open(&path).unwrap();
        assert_eq!(store.schema_version().unwrap(), schema::MIGRATIONS.len() as i64);
    }

    #[test]
    fn uids_increase_per_area_and_bids_are_unique() {
        let mut s = Store::open_in_memory().unwrap();
        s.transaction(|tx| {
            let a = tx.ensure_area("tech", Some("Technical"), AreaKind::Public, true)?;
            let b = tx.ensure_area("hold", None, AreaKind::Hold, true)?;
            let m1 = tx.insert_message(&msg("1_Q2XYZ"))?;
            let m2 = tx.insert_message(&msg("2_Q2XYZ"))?;
            assert_eq!(tx.add_to_area(m1, a, None)?, 1);
            assert_eq!(tx.add_to_area(m2, a, Some(&Hold::Age))?, 2);
            // Each area has its own sequence.
            assert_eq!(tx.add_to_area(m2, b, None)?, 1);
            // A duplicate BID fails, and propagating it aborts the whole transaction.
            tx.insert_message(&msg("1_Q2XYZ"))?;
            Ok(())
        })
        .unwrap_err();
        assert_eq!(s.count(Table::Messages).unwrap(), 0, "rolled back");

        s.transaction(|tx| {
            let a = tx.ensure_area("tech", None, AreaKind::Public, true)?;
            let m1 = tx.insert_message(&msg("1_Q2XYZ"))?;
            let m2 = tx.insert_message(&msg("2_Q2XYZ"))?;
            tx.add_to_area(m1, a, None)?;
            tx.add_to_area(m2, a, Some(&Hold::Other("Odd".into())))?;
            Ok(())
        })
        .unwrap();
        let counts = s.area_counts().unwrap();
        assert_eq!(
            counts,
            vec![AreaCount {
                name: "tech".into(),
                listed: true,
                messages: 2,
                held: 1,
                last: Some("2_Q2XYZ".into())
            }]
        );
        assert_eq!(s.area_messages_raw("tech").unwrap().len(), 2);
    }

    #[test]
    fn bid_history_keeps_the_earliest_time() {
        let mut s = Store::open_in_memory().unwrap();
        s.transaction(|tx| {
            tx.record_bid("1_Q2XYZ", 200, "a")?;
            tx.record_bid("1_Q2XYZ", 100, "b")?;
            tx.record_bid("1_Q2XYZ", 300, "c")?;
            Ok(())
        })
        .unwrap();
        let first: i64 =
            s.conn.query_row("SELECT first_seen FROM bid_history", [], |r| r.get(0)).unwrap();
        assert_eq!(first, 100);
    }

    #[test]
    fn users_upsert_by_login_and_read_marks() {
        let mut s = Store::open_in_memory().unwrap();
        s.transaction(|tx| {
            let u = UserRecord { login: "Q1ABC".into(), ..Default::default() };
            let id1 = tx.upsert_user(&u)?;
            let id2 = tx.upsert_user(&UserRecord { name: Some("Pat".into()), ..u })?;
            assert_eq!(id1, id2);
            let a = tx.ensure_area("tech", None, AreaKind::Public, true)?;
            let m = tx.insert_message(&msg("1_Q2XYZ"))?;
            tx.add_to_area(m, a, None)?;
            tx.mark_area_read(id1, a)?;
            Ok(())
        })
        .unwrap();
        assert_eq!(s.count(Table::Users).unwrap(), 1);
        let hw: i64 =
            s.conn.query_row("SELECT high_water_uid FROM read_marks", [], |r| r.get(0)).unwrap();
        assert_eq!(hw, 1);
    }

    #[test]
    fn wp_keeps_the_newest_entry() {
        let mut s = Store::open_in_memory().unwrap();
        s.transaction(|tx| {
            tx.upsert_wp_user("Q3DEF", "Q2XYZ", 200, "a")?;
            tx.upsert_wp_user("Q3DEF", "Q4GHI", 100, "b")?;
            Ok(())
        })
        .unwrap();
        let home: String =
            s.conn.query_row("SELECT home_bbs FROM wp_users", [], |r| r.get(0)).unwrap();
        assert_eq!(home, "Q2XYZ");
    }
}
