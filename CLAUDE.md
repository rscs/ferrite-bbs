# ferrite-bbs

A packet radio BBS and NET/ROM node in Rust. It replaces JNOS and interoperates with
unmodified JNOS peers. The design document and the phased plan (milestones M0–M9)
are kept outside this repo by the author.

## Layout

Cargo workspace; crates live in `crates/`:

| Crate | Package | Contents |
|---|---|---|
| `core` | `ferrite-core` | Callsign, BID, message type, destination address classifier. No I/O. |
| `config` | `ferrite-config` | TOML schema, strict parsing with file:line:column errors, secrets file. |
| `daemon` | `ferrite-daemon` | Binary `ferrite-bbs`: `run`, `check-config`, `status`; logging; admin socket or pipe; listener registry. |

Later milestones add `store`, `routing`, `bbs`, `fwd`, `ax25`, `axip`, `netrom`, `smtp`,
`pop3`, `convers`, `aprs`, `web`, and `import`.

`packaging/` holds the example config and the systemd unit. The production target is
Fedora x86-64 under systemd, running as an unprivileged user with
`CAP_NET_BIND_SERVICE` and `CAP_NET_RAW`.

## Commands

```sh
cargo test --all-targets
cargo clippy --all-targets          # must be warning-free; CI uses -D warnings
cargo fmt --all
cargo deny check                    # dependency licenses, advisories, sources
cargo run -p ferrite-daemon -- --config packaging/ferrite.toml.example check-config
```

## Rules

- **Clean-room.** Never read, fetch, copy, translate, or paraphrase JNOS source code.
  The same goes for GPL packet software (LinFBB, LinBPQ, conversd). Allowed sources:
  - RFCs and published protocol specifications
  - JNOS user documentation, and JNOS's observed behavior on the wire
  - the station's own data files (for the importer)

  Each protocol crate cites its sources in `SOURCES.md`. Mark anything not yet
  checked against the actual document as unverified.
- **Licenses.** The project license isn't chosen yet. Every dependency must be
  permissively licensed; `deny.toml` enforces this. Don't widen its allow list to
  make a build pass.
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
- **Next: M2.** The SQLite store, and a dry-run importer for the JNOS spool.
