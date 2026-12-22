//! Schema migrations, applied in order and tracked with `PRAGMA user_version`.
//!
//! Never edit a migration that has shipped. Add a new one.

pub(crate) const MIGRATIONS: &[&str] = &[
    // 1: initial schema.
    r#"
    CREATE TABLE users (
        id             INTEGER PRIMARY KEY,
        -- Normalized login (upper case for callsigns), unique without regard to case.
        login          TEXT NOT NULL UNIQUE COLLATE NOCASE,
        callsign       TEXT,
        name           TEXT,
        -- Hierarchical home BBS address, as registered.
        home_bbs       TEXT,
        email          TEXT,
        -- Argon2id PHC string; NULL until a password is set or imported.
        password_hash  TEXT,
        -- Comma-separated roles: user, sysop, bbs.
        roles          TEXT NOT NULL DEFAULT 'user',
        created_at     INTEGER NOT NULL,
        last_login_at  INTEGER,
        -- Fields from the source system this version doesn't interpret, verbatim.
        imported_extra TEXT
    );

    CREATE TABLE areas (
        id           INTEGER PRIMARY KEY,
        name         TEXT NOT NULL UNIQUE COLLATE NOCASE,
        description  TEXT,
        kind         TEXT NOT NULL CHECK (kind IN ('public', 'private', 'hold')),
        -- Shown in the area list. Areas that exist only as message files aren't.
        listed       INTEGER NOT NULL DEFAULT 1,
        -- IMAP-style UIDs: strictly increasing within an area, never reused.
        uid_validity INTEGER NOT NULL,
        next_uid     INTEGER NOT NULL DEFAULT 1
    );

    -- One row per message, however many areas or mailboxes it is in. Immutable
    -- except for administrative fields.
    CREATE TABLE messages (
        id            INTEGER PRIMARY KEY,
        bid           TEXT,
        kind          TEXT CHECK (kind IN ('P', 'B', 'T')),
        to_addr       TEXT,
        from_addr     TEXT,
        subject       TEXT,
        date_sent     INTEGER,
        date_sent_raw TEXT,
        received_at   INTEGER,
        -- The source's mailbox separator line (mbox "From "), byte for byte.
        envelope      BLOB,
        -- Headers and body exactly as received. Never re-encoded.
        raw           BLOB NOT NULL,
        -- Where it came from, e.g. "import:jnos".
        origin        TEXT NOT NULL
    );
    CREATE UNIQUE INDEX messages_bid ON messages (bid) WHERE bid IS NOT NULL;

    -- A message's presence in one area or mailbox. Holds and kills live here, so
    -- one recipient killing a message doesn't kill it for the others.
    CREATE TABLE message_areas (
        message_id  INTEGER NOT NULL REFERENCES messages (id),
        area_id     INTEGER NOT NULL REFERENCES areas (id),
        uid         INTEGER NOT NULL,
        hold_reason TEXT CHECK (hold_reason IN ('age', 'loop', 'rule', 'manual', 'other')),
        -- The source's wording, when it isn't one of the reasons above.
        hold_detail TEXT,
        killed_at   INTEGER,
        PRIMARY KEY (area_id, uid),
        UNIQUE (message_id, area_id)
    );

    -- Read state: everything at or below the high-water UID is read, except
    -- exceptions marked unread; above it, exceptions marked read.
    CREATE TABLE read_marks (
        user_id        INTEGER NOT NULL REFERENCES users (id),
        area_id        INTEGER NOT NULL REFERENCES areas (id),
        high_water_uid INTEGER NOT NULL,
        PRIMARY KEY (user_id, area_id)
    );
    CREATE TABLE read_exceptions (
        user_id INTEGER NOT NULL REFERENCES users (id),
        area_id INTEGER NOT NULL REFERENCES areas (id),
        uid     INTEGER NOT NULL,
        is_read INTEGER NOT NULL,
        PRIMARY KEY (user_id, area_id, uid)
    );

    -- Every BID seen, kept longer than the messages themselves.
    CREATE TABLE bid_history (
        bid        TEXT PRIMARY KEY,
        first_seen INTEGER NOT NULL,
        source     TEXT
    );

    -- White Pages: a user's home BBS, and a BBS's full hierarchical address.
    CREATE TABLE wp_users (
        callsign   TEXT PRIMARY KEY,
        home_bbs   TEXT NOT NULL,
        updated_at INTEGER NOT NULL,
        source     TEXT
    );
    CREATE TABLE wp_bbs (
        callsign   TEXT PRIMARY KEY,
        hierarchy  TEXT NOT NULL,
        updated_at INTEGER NOT NULL,
        source     TEXT
    );
    "#,
    // 2: mailbox support.
    r#"
    -- Named sequences, such as the local BID number.
    CREATE TABLE counters (
        name  TEXT PRIMARY KEY,
        value INTEGER NOT NULL
    );
    -- Expert mode: short prompts, no menus.
    ALTER TABLE users ADD COLUMN expert INTEGER NOT NULL DEFAULT 0;
    CREATE INDEX message_areas_message ON message_areas (message_id);
    "#,
    // 3: forwarding queue.
    r#"
    -- One row per message per partner it must reach.
    CREATE TABLE forward_queue (
        message_id INTEGER NOT NULL REFERENCES messages (id),
        partner    TEXT NOT NULL,
        state      TEXT NOT NULL DEFAULT 'pending'
                   CHECK (state IN ('pending', 'offered', 'sent', 'rejected', 'deferred')),
        attempts   INTEGER NOT NULL DEFAULT 0,
        updated_at INTEGER NOT NULL,
        PRIMARY KEY (message_id, partner)
    );
    CREATE INDEX forward_queue_partner ON forward_queue (partner, state);
    "#,
    // 4: SSH public keys.
    r#"
    -- A user's SSH public keys, in OpenSSH one-line form (`ssh-ed25519 AAAA...`).
    CREATE TABLE ssh_keys (
        user_id  INTEGER NOT NULL REFERENCES users (id),
        key      TEXT NOT NULL,
        added_at INTEGER NOT NULL,
        PRIMARY KEY (user_id, key)
    );
    "#,
    // 5: IMAP personal folders: drafts, and what a user removed from Sent.
    r#"
    -- Drafts a mail client saved. Never routed, filed, or forwarded.
    -- AUTOINCREMENT, so a deleted draft's id (its IMAP UID) isn't reused.
    CREATE TABLE drafts (
        id       INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id  INTEGER NOT NULL REFERENCES users (id),
        raw      BLOB NOT NULL,
        seen     INTEGER NOT NULL DEFAULT 0,
        added_at INTEGER NOT NULL
    );
    CREATE INDEX drafts_user ON drafts (user_id);

    -- Messages a user deleted from their Sent view. The message itself stays.
    CREATE TABLE sent_hidden (
        user_id    INTEGER NOT NULL REFERENCES users (id),
        message_id INTEGER NOT NULL REFERENCES messages (id),
        PRIMARY KEY (user_id, message_id)
    );

    -- Sent is found by origin ("mailbox:LOGIN", "smtp:LOGIN", ...).
    CREATE INDEX messages_origin ON messages (origin);
    "#,
    // 6: a user's page length at the BBS prompt. NULL: automatic; 0: off.
    r#"
    ALTER TABLE users ADD COLUMN page_lines INTEGER;
    "#,
    // 7: when a deferred message may be tried again, so the queue can ask for
    // what's due before limiting the batch.
    r#"
    ALTER TABLE forward_queue ADD COLUMN next_attempt_at INTEGER;
    CREATE INDEX forward_queue_due ON forward_queue (partner, state, next_attempt_at);
    "#,
    // 8: a delivery per recipient (an alias can name several internet
    // addresses; a rewrite changes where it goes), and deliveries that wait
    // for a hold to be released.
    r#"
    CREATE TABLE forward_queue_8 (
        message_id      INTEGER NOT NULL REFERENCES messages (id),
        partner         TEXT NOT NULL,
        -- Where it goes, when not the message's own To; '' when it is.
        recipient       TEXT NOT NULL DEFAULT '',
        state           TEXT NOT NULL DEFAULT 'pending'
                        CHECK (state IN ('held', 'pending', 'offered', 'sent', 'rejected',
                                         'deferred')),
        attempts        INTEGER NOT NULL DEFAULT 0,
        updated_at      INTEGER NOT NULL,
        next_attempt_at INTEGER,
        PRIMARY KEY (message_id, partner, recipient)
    );
    INSERT INTO forward_queue_8 (message_id, partner, state, attempts, updated_at, next_attempt_at)
        SELECT message_id, partner, state, attempts, updated_at, next_attempt_at
        FROM forward_queue;
    DROP TABLE forward_queue;
    ALTER TABLE forward_queue_8 RENAME TO forward_queue;
    CREATE INDEX forward_queue_partner ON forward_queue (partner, state);
    CREATE INDEX forward_queue_due ON forward_queue (partner, state, next_attempt_at);
    "#,
    // 9: what a held message would teach White Pages, applied when it's
    // released and dropped if it's killed.
    r#"
    CREATE TABLE wp_pending (
        message_id INTEGER NOT NULL REFERENCES messages (id),
        -- 'user': callsign -> home BBS; 'bbs': BBS callsign -> hierarchy.
        kind       TEXT NOT NULL CHECK (kind IN ('user', 'bbs')),
        callsign   TEXT NOT NULL,
        value      TEXT NOT NULL,
        updated_at INTEGER NOT NULL,
        source     TEXT NOT NULL
    );
    CREATE INDEX wp_pending_message ON wp_pending (message_id);
    "#,
    // 10: each message's own Message-ID, parsed from its header ('' if it
    // has none), so Sent can find a client's copy without reading bodies.
    // Filled for new messages on insert, and for older ones when the store
    // opens.
    r#"
    ALTER TABLE messages ADD COLUMN msgid TEXT;
    CREATE INDEX messages_msgid ON messages (msgid) WHERE msgid <> '';
    "#,
    // 11: a delivery whose message went all the way to the end of data with
    // no final reply: the peer may have it. What happened (peer and phase)
    // and when; kept once set, whatever happens next.
    r#"
    ALTER TABLE forward_queue ADD COLUMN unconfirmed TEXT;
    ALTER TABLE forward_queue ADD COLUMN unconfirmed_at INTEGER;
    "#,
    // 12: when a delivery became eligible to go (queued not held, released,
    // or requeued by a sysop): the start of its retry window, apart from the
    // message's age and its last change. Existing ones count from their last
    // change.
    r#"
    ALTER TABLE forward_queue ADD COLUMN eligible_at INTEGER;
    UPDATE forward_queue SET eligible_at = updated_at WHERE state <> 'held';
    "#,
    // 13: one-time codes (TOTP, RFC 6238) that let a sysop who connected by
    // callsign alone use sysop commands. The secret has to be kept as it is:
    // the codes are made from it.
    r#"
    CREATE TABLE totp (
        user_id      INTEGER PRIMARY KEY REFERENCES users (id),
        -- In use; NULL while only a setup is pending.
        secret       BLOB,
        confirmed_at INTEGER,
        -- A setup waiting for its first code.
        pending      BLOB,
        -- The last time step accepted, so each code works once.
        last_step    INTEGER NOT NULL DEFAULT 0,
        -- Wrong codes in a row, and the lockout they led to.
        failures     INTEGER NOT NULL DEFAULT 0,
        locked_until INTEGER
    );
    "#,
];
