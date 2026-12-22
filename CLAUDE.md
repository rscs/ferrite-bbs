# ferrite-bbs

A packet radio BBS and NET/ROM node in Rust. It replaces JNOS and interoperates with
unmodified JNOS peers. The design document and the phased plan (milestones M0–M9)
are kept outside this repo by the author.

## Layout

Cargo workspace; crates live in `crates/`:

| Crate | Package | Contents |
|---|---|---|
| `core` | `ferrite-core` | Callsign, BID, message type, destination address classifier. No I/O. |
| `net` | `ferrite-net` | Outgoing TCP from a chosen source address (each outgoing service's `source`, and each partner's); never falls back to another address. |
| `config` | `ferrite-config` | TOML schema, strict parsing with file:line:column errors, secrets file. |
| `store` | `ferrite-store` | SQLite schema and migrations. Messages are stored byte for byte; per-area UIDs, holds, and kills; read marks; BID history; White Pages. Synchronous API, and an async handle with bounded admission (`read` jobs are skipped once abandoned; `call` jobs always finish). |
| `routing` | `ferrite-routing` | Routing engine (classify, then per-class rule sections; aliases; partner queues; forward sets; trace), `routes.toml` schema, JNOS `rewrite`/`alias`/`forward.bbs` translator. |
| `mailbox` | `ferrite-mailbox` | BBS session (login, MBL/JNOS-style commands, sysop commands, gateways, `CONV` chat) over a transport-neutral `Terminal`; over radio, sysop commands wait for `SYSOP` and a one-time code (`totp.rs`, RFC 6238); `deliver::post`, the one path for posting (route, file, forward queue, BID). |
| `telnet` | `ferrite-telnet` | RFC 854 transport implementing `Terminal` (and `RawTerminal`, plain TCP, binary-clean, for B1 over the internet, calling out with `connect = "tcp host:port"` or called on `[telnet] listen_raw`): line mode, and once a person (not a forwarding partner) has logged in, character mode with server echo and line editing, if the client agrees. For a partner with `b1_over_telnet` (LinFBB), binary as FBB does it: 0xFF doubled, nothing else changed. |
| `ssh` | `ferrite-ssh` | SSH server (russh with ring): the mailbox by BBS password or Ed25519 key (`user key add`), pty line editing; host key made on first start. |
| `smtp` | `ferrite-smtp` | SMTP server (local delivery, `%` source routes, relay list, per-RCPT routing) and the client that drains the `SMTP` forward queue (MX via hickory-resolver, or a smarthost). A message's recipients are stored all or nothing (`deliver::post_all`). |
| `imap` | `ferrite-imap` | IMAP4rev1: INBOX is the personal mailbox, areas are folders; `\Seen` is BBS read state, EXPUNGE kills; Sent (a view of what you sent, plus uploads that aren't copies), Drafts (stored), Trash (moving there kills; no COPY or APPEND); MOVE, sysop refiling in one transaction; IDLE, STARTTLS. |
| `tls` | `ferrite-tls` | rustls (ring) with certificate files reloaded on change; the type-erased stream used for STARTTLS. |
| `nntp` | `ferrite-nntp` | NNTP reader: public areas as newsgroups, AUTHINFO, OVER/HDR, POST files a bulletin through routing; STARTTLS. |
| `convers` | `ferrite-convers` | Convers chat: the hub every front end shares (channels 0 to 32767, topics, who may send), the host protocol, and the host link to a convers hub with reconnects. |
| `irc` | `ferrite-irc` | IRC server for the hub: `#9090` is convers channel 9090; BBS logins by SASL PLAIN or `PASS`; IRCv3 `sasl`, `server-time`, `echo-message`, `multi-prefix`. |
| `pop3` | `ferrite-pop3` | POP3 for a user's personal mailbox; deletions kill in the BBS. STLS and port 995; one session per mailbox. Passwords in the clear (SMTP, POP3, IMAP, NNTP) follow `mailbox::auth::password_allowed`: always without `[tls]`, otherwise only with the service's `plaintext_auth`. |
| `aprs` | `ferrite-aprs` | APRS-IS client: login with filter, position (with ambiguity) and status beacons, rotated packet log, reconnect backoff. |
| `web` | `ferrite-web` | axum web UI: login (BBS accounts, cookie sessions), areas (filter, pages, mark read), search, read (reply, kill, prev/next), send, settings (registration, password, SSH keys, one-time codes over HTTPS), sysop hold queue, users and roles, forward queue, `/health`, Atom feeds (`/feed/{area}`, Basic auth too); HTTPS. |
| `ax25` | `ferrite-ax25` | AX.25 frames (address, control, PID, FCS) and the sans-IO connected-mode link (window, T1/N2, REJ, RNR). |
| `axip` | `ferrite-axip` | AXIP (raw IP protocol 93) and AXUDP transports, plus the `axip-bridge` binary. Ports on one local address share a socket; the node hands each frame to its sender's port. |
| `netrom` | `ferrite-netrom` | Sans-IO NET/ROM: NODES encode/decode, node table (quality, min quality, obsolescence, split horizon), L4 circuits. |
| `fwd` | `ferrite-fwd` | BBS forwarding over any `Terminal`: SID, MBL/RLI ASCII and FBB B1 compressed (`fbb.rs`, on binary-clean connections only: NET/ROM circuits and plain TCP, `connect = "tcp host:port"`, and telnet to a partner with `b1_over_telnet`, as LinFBB's telnet port wants) both directions, R: lines, BID/loop/age checks. |
| `import` | `ferrite-import` | JNOS importer (areas, history, users.dat, WP) with a byte-for-byte check of every area file. |
| `daemon` | `ferrite-daemon` | Binary `ferrite-bbs`: `run`, `check-config` (and `--database`), `status`, `ready`, `import-jnos`, `translate-jnos`, `convert-jnos-config`, `route simulate`, `user` (and `user key`, `user totp`), `forward kick`, `forward requeue` (by delivery: `--to`, `--all`), `forward unresolved`, `storage` (visible vs retained; purge), `nodes broadcast`, `reload` (also SIGHUP; `reload.rs` says what's live); the forwarding scheduler (each partner's call its own task, at most `[forward] max_sessions` at once, within `max_session_minutes`; none while a partner is in session either way); the telnet listener; logging; admin socket or pipe; listener registry. |

Layers, each depending only on the ones above it:
1. `core`, `store`, `tls`, `ax25`, `net`
2. `config` (needs only `core` and `ax25`, to check calls as the node reads them), `routing`, `convers`, `import`, `axip`, `netrom`
3. `mailbox`, and services that need only config (`aprs`)
4. front ends: `telnet`, `ssh`, `smtp`, `pop3`, `imap`, `nntp`, `web`, `irc`, `fwd`
5. `daemon`, the only crate that knows them all

Front ends never depend on each other (test-only dependencies are fine).
Shared account logic, such as passwords and SSH keys, lives in
`mailbox::auth`.

`packaging/` holds the example config, the systemd unit, `install.sh` (install, upgrade, rollback; no RPM, by decision), `test-install.sh`, which rehearses its failure paths against a scratch root (Linux, no root; CI runs it), and `smoke-release.sh`, which runs a built binary once for real (CI runs it on its locked release build). `--version` and `status` name the git revision (`crates/daemon/build.rs`). `docs/cutover.md` is the install and cutover runbook, including a test server with `[station] isolated = true` (nothing goes out; queues still fill). The production target is
Fedora x86-64 under systemd, running as an unprivileged user with
`CAP_NET_BIND_SERVICE` and `CAP_NET_RAW`.

## Commands

```sh
cargo test --all-targets
cargo clippy --all-targets          # must be warning-free; CI uses -D warnings
cargo fmt --all
cargo deny check                    # dependency licenses, advisories, sources
cargo about generate --locked --fail packaging/third-party.hbs -o THIRD-PARTY-LICENSES.txt
                                    # release notices (about.toml; CI does it)
cargo run -p ferrite-daemon -- --config packaging/ferrite.toml.example check-config
# Unix-only code (admin socket, signals, permissions) needs a Linux run: WSL or CI.
```

## Rules

- **Clean-room.** Never read, fetch, copy, translate, or paraphrase JNOS source code.
  The same goes for GPL packet software (LinFBB, LinBPQ, conversd). Allowed sources:
  - RFCs and published protocol specifications
  - JNOS user documentation, and JNOS's observed behavior on the wire
  - the station's own data files (for the importer)

  Each protocol crate cites its sources in `SOURCES.md`. Mark anything not yet
  checked against the actual document as unverified.
- **Licenses.** The project is Apache-2.0 (`LICENSE`, chosen 2026-12-22; set
  once in the workspace `Cargo.toml`), to the extent copyright applies: see
  "AI-assisted development" in `README.md`. Every dependency must still be
  permissively licensed; `deny.toml` enforces this. Don't widen its allow list
  to make a build pass. A new crate gets `license.workspace = true`.
  `about.toml` (the release's third-party notices) accepts the same list:
  change both together.
- **No real callsigns** in code, tests, fixtures, examples, or docs. Use the fake
  format `Q#XXX`: Q, one digit, three letters. Q is never issued as a prefix, so
  these can't impersonate anyone. The standard cast:
  - `Q1ABC` is the local station
  - `Q2XYZ` (and `Q2XYZ-7`) is the forwarding partner
  - `Q3DEF`, `Q4GHI`, `Q5JKL` are other stations
  - `QNODE` is a letters-only NET/ROM alias

  Use `example.org` for hostnames.
- **Private data stays out.** Real messages, captures (`*.pcap`), user files, and
  station configs never go in the repo, and `.gitignore` blocks the obvious ones.
  Public test fixtures are synthetic, with calls mapped to `Q#XXX`.
- US English in prose, comments, and docs.

## Status

- **M1 (workspace skeleton): done.** Covers `core` types and the address classifier,
  strict `config`, the daemon with `run`, `check-config`, and `status`, the admin
  socket or pipe, CI, and `deny.toml`.
- **M2 (store and dry-run import): done.** `ferrite-bbs import-jnos <dir>` is a
  dry run by default; `--db <new file>` keeps the result. Accounts from `ftpusers`
  come with login support in M4. `rewrite`, `alias`, and `forward.bbs` are
  translated in M3.
- **M3 (routing): done.** `translate-jnos` converts the JNOS rules, and
  `route simulate --corpus <db>` replays stored mail. The author's whole spool
  replays exactly as JNOS filed it. `tests/routing_corpus.rs` has the public
  synthetic version, plus a private one gated on `FERRITE_PRIVATE_JNOS` and
  `FERRITE_PRIVATE_CALL`. The private tests (this one, the capture tests
  on `FERRITE_PRIVATE_PCAP`, and the saved LZHUF messages on
  `FERRITE_PRIVATE_FBB_BLOCKS`) are `#[ignore]`d: run them on purpose with
  `-- --ignored`, and they fail if their input is missing. The 9.5-hour
  capture behind the B1 and LZHUF verification is gone (replaced
  2026-12-21); its nine compressed messages survive in the blocks directory,
  with 8 more from the 2026-12-22 capture (12 hours, six link sessions),
  which the capture tests now run on.
- **M4 (telnet BBS and accounts): done.** `ftpusers` accounts import with
  Argon2id passwords and roles. `ferrite-bbs user add|passwd|roles|list`
  bootstraps accounts. The mailbox runs over telnet, with access control by
  source network. Forwarding SIDs are detected and handed off (not yet
  served: M6).
- **M5 (SMTP and POP3): done.** The SMTP server, outbound delivery through
  the forward queue (`!smtp` routing target), and POP3, all on the shared
  listener (`listen.rs`).
- **M6 (forwarding over TCP): done for MBL/RLI ASCII.** Partners call in over
  telnet (accounts with the `bbs` role). A scheduler calls partners with
  `connect = "telnet host:port"`, using logins from the secrets file. There's
  also a daily bulletin expiry. Tested between two daemons, and checked
  against stock JNOS 2.0r-rc over telnet, each calling the other.
- **FBB B1: done, on NET/ROM.** The SID offers `B1F` only where the terminal
  is binary-clean (`Terminal::binary`: NET/ROM circuits and plain TCP, not
  telnet, except to a partner with `b1_over_telnet`, LinFBB's way). Written
  from the F6FBB documentation and a capture of the live JNOS link:
  `fwd/tests/private_b1.rs` replays the partner's sessions and ferrite answers
  line for line as JNOS did; the LZHUF decoder handles every captured message.
  Checked against stock JNOS 2.0r-rc in an isolated test pair (see below):
  ferrite as caller and answerer, and JNOS reading ferrite's compressed
  output, once the encoder kept its matches within JNOS's 2,048-byte ring
  (`lzhuf.rs`). B2 isn't offered. Also checked with LinBPQ 6.0.26.1 (NET/ROM)
  and LinFBB 7.0.15 (telnet, 0xFF doubled in binary data).
- **M7: done.** APRS-IS, and convers: `CONV` at the BBS prompt, IRC, and the
  host link, all on one hub. The host protocol is written from a capture of
  JNOS's link to Hub_NA (see `crates/convers/SOURCES.md` for what's
  unverified). With a link configured, only callsign accounts send.
  `Terminal::read_line` must be cancel-safe, so chat can wait on input and
  traffic at once.
- **M8 (web UI and finger): done.** `[web]` and `[finger]` listeners; finger
  lives in the daemon (`finger.rs`).
- **M9 (native stack): done.** AX.25 links, AXIP/AXUDP ports, and the
  NET/ROM node run in one driver task (`daemon/src/node.rs`). Incoming circuits
  get the mailbox, then forwarding on a SID. The scheduler forwards over
  `connect = "netrom CALL-n"`. Tested between two daemons over AXUDP. Raw AXIP
  is tested on Linux in `unshare -rn`. Checked against stock JNOS 2.0r-rc
  (the station's own binary) in an isolated pair on one WSL host, each in a
  network namespace with no route out: raw AXIP, NODES, NET/ROM circuits, and
  B1 forwarding both ways. LinBPQ 6.0.26.1 joined as a third station: B1
  both ways with it too. The harness is private, outside the repo.
  **Unverified on the air.**
- **Since M9:**
  - `convert-jnos-config` (autoexec.nos to ferrite.toml)
  - operator commands, with links and partners in `status`
  - White Pages exchange (`mailbox/src/wp.rs`)
  - the LZHUF codec (`fwd/src/lzhuf.rs`), verified against JNOS
  - the `NODES` command
  - a private capture test, `netrom/tests/private_capture.rs`. NODES,
    NODES polls (0xFE, answered), route quality, and L4 packets are verified
    against the live JNOS link.
- **What's left needs the user:** an SMTP capture, the JNOS reference
  peer, then the cutover (one step, straight to the native stack, decided
  2026-12-22; `docs/cutover.md`). The convers
  link needs a first run against Hub_NA. See the hand-off in the
  author's plan.

## To-do

- Slack notifications for new NTS traffic and personal mail. Each user chooses which
  mailboxes and areas notify them. Webhook URL in the secrets file.
- NTS traffic desk: outstanding traffic by ZIP and age, and marking it handled.
