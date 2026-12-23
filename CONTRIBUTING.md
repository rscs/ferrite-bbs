# Contributing to ferrite-bbs

Thanks for your interest. This page covers how the code is laid out, how to
check a change, and the rules every change has to follow. The rules matter
more than usual here: two of them (clean-room and fake callsigns) protect the
project and the people on the air, and they aren't negotiable.

## Layout

A Cargo workspace; each crate is in `crates/`:

| Crate | What it is |
|---|---|
| `core` | Callsigns, BIDs, message types, the destination address classifier. No I/O. |
| `net` | Outgoing TCP from a chosen source address. |
| `store` | SQLite schema and migrations: messages byte for byte, areas, holds and kills, read marks, BID history, White Pages. |
| `tls` | rustls with certificate files reloaded on change. |
| `ax25` | AX.25 frames and the connected-mode link, sans-IO. |
| `config` | The `ferrite.toml` schema, strict parsing with file:line:column errors, the secrets file. |
| `routing` | The routing engine, the `routes.toml` schema, and the JNOS `rewrite`/`alias`/`forward.bbs` translator. |
| `convers` | Convers chat: the hub every front end shares, the host protocol, and the link to a convers network. |
| `import` | The JNOS importer, with a byte-for-byte check of every area file. |
| `axip` | AXIP (IP protocol 93) and AXUDP transports. |
| `netrom` | NET/ROM, sans-IO: NODES, the node table, L4 circuits. |
| `mailbox` | The BBS session over a transport-neutral `Terminal`; `deliver::post`, the one path for posting; shared account logic (`mailbox::auth`). |
| `aprs` | The APRS-IS client. |
| `telnet` | Telnet (RFC 854) and plain TCP as `Terminal`s. |
| `ssh` | The SSH server. |
| `smtp` | The SMTP server, and the client that sends internet mail. |
| `pop3`, `imap`, `nntp` | Mail and news clients' access to the same store. |
| `web` | The web interface (axum). |
| `irc` | IRC for the convers hub. |
| `fwd` | BBS forwarding: SID, MBL/RLI ASCII, FBB B1 with LZHUF. |
| `daemon` | The `ferrite-bbs` binary: every command, the scheduler, the listeners, the node driver, the admin socket. |

Crates are layered, and each depends only on the layers above it:

1. `core`, `store`, `tls`, `ax25`, `net`
2. `config`, `routing`, `convers`, `import`, `axip`, `netrom`
3. `mailbox`, and services that need only config (`aprs`)
4. front ends: `telnet`, `ssh`, `smtp`, `pop3`, `imap`, `nntp`, `web`, `irc`, `fwd`
5. `daemon`, the only crate that knows them all

Front ends never depend on each other (test-only dependencies are fine).
Protocol logic is sans-IO where it can be (AX.25, NET/ROM), so it's tested
without sockets or timers.

`packaging/` has the example configs, the systemd unit, and the installer
with its tests. `docs/operations.md` is the operator's guide.

## Checking a change

```sh
cargo fmt --all
cargo clippy --all-targets -- -D warnings   # must be warning-free
cargo test --all-targets
cargo deny check                            # dependency licenses, advisories, sources
```

CI runs all of these, on Linux, Windows, and macOS. Unix-only code (the admin
socket, signals, file permissions) only runs on Linux or macOS: use WSL on
Windows. A change in behavior comes with a test that fails without it.

Some tests replay private data (real station files and captures, never in
the repo). They're `#[ignore]`d, need environment variables naming their
input, and fail if it's missing. Leave them alone unless you have that data.

## Rules

- **Clean-room.** ferrite is written from RFCs and published protocol
  documents, JNOS user documentation, and behavior observed on the wire.
  Never read, fetch, copy, translate, or paraphrase the source code of JNOS,
  or of other GPL packet software (LinFBB, LinBPQ, conversd). Running them
  as black boxes, to watch what they do, is fine. Each protocol crate lists
  its sources in `SOURCES.md`: add yours, and mark anything not yet checked
  against the document or a real peer as **unverified**.
- **No real callsigns** in code, tests, fixtures, examples, or docs. Use the
  fake format `Q#XXX` (Q, one digit, three letters): Q is never issued as a
  prefix, so these can't impersonate anyone. The usual cast:
  - `Q1ABC` is the local station
  - `Q2XYZ` (and `Q2XYZ-7`) is the forwarding partner
  - `Q3DEF`, `Q4GHI`, `Q5JKL` are other stations
  - `QNODE` is a letters-only NET/ROM alias

  Use `example.org` for hostnames and the documentation ranges
  (`192.0.2.0/24`, `198.51.100.0/24`) for addresses. The only real call in
  the repo is the author's credit, in `NOTICE` and the README.
- **Private data stays out.** Real messages, captures (`*.pcap`), user
  files, and station configs never go in the repo; `.gitignore` blocks the
  obvious ones. Test fixtures are synthetic.
- **Permissive dependencies only.** `deny.toml` lists the licenses allowed.
  Don't add one to make a build pass: that's a project decision. The release
  notices (`about.toml`) accept the same list.
- **US English** in prose, comments, and docs.

## Licensing of contributions

ferrite-bbs is under the [Apache License 2.0](LICENSE). Anything you submit
for inclusion is under the same license (section 5 of the license), unless
you say otherwise when you submit it.
