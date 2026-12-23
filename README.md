# ferrite-bbs

A modernized packet radio BBS and NET/ROM node, written in Rust by
Ryan T. Smith, N2RTS.

One daemon, `ferrite-bbs`, runs the mailbox and the node, and offers the same
mail and chat over the protocols people already use: telnet, SSH, SMTP,
POP3, IMAP, NNTP, a web interface, and IRC. It forwards with the BBSes
already on the network, JNOS, LinBPQ, and FBB among them, unmodified.

> **Status:** pre-release. Everything below works and is tested, including
> against stock JNOS 2.0r-rc, LinBPQ 6.0.26.1, and LinFBB 7.0.15 in an
> isolated test network. It has **not yet run on the air**.

## What it does

- **The BBS.** MBL/JNOS-style commands, personal mail, bulletin areas, NTS
  traffic, White Pages, holds and kills, read marks, and a sysop command set.
  Logins over telnet and SSH by password (or SSH key); over radio by
  callsign, with sysop commands behind a one-time code (RFC 6238).
- **Forwarding.** MBL/RLI ASCII and FBB B1 compressed, both directions, over
  NET/ROM, telnet, or plain TCP. BID, loop, and age checks; R: lines; a
  scheduler that calls each partner on its own, a few at a time.
- **The node.** AX.25 connected mode, AXIP (IP protocol 93) and AXUDP ports,
  NET/ROM routing (NODES broadcasts, quality, obsolescence) and circuits.
- **Mail and news clients.** SMTP in and out (MX lookup or a smarthost),
  POP3, IMAP (areas as folders, read state shared with the BBS), NNTP
  (public areas as newsgroups), and Atom feeds. STARTTLS and implicit TLS,
  with certificate files reloaded when they change.
- **Web.** Reading, searching, sending, account settings, and the sysop's
  hold queue, users, and forward queue.
- **Chat.** Convers: `CONV` at the BBS prompt, IRC clients, and a host link
  to a convers network, all on one hub. Also an APRS-IS client with
  position and status beacons, and finger.
- **Moving from JNOS.** An importer for a JNOS installation (areas, BID
  history, users, White Pages) that checks every area file byte for byte;
  translators for `rewrite`, `alias`, `forward.bbs`, and `autoexec.nos`; and
  a replay of stored mail through the new routing rules.

## Building

A current stable Rust toolchain (the code is edition 2024):

```sh
cargo build --release --locked
```

The binary is `target/release/ferrite-bbs`. The production target is
Linux (x86-64, systemd); it also builds and runs on Windows for
development, without the Unix-only parts (admin socket, signals).

## Trying it

```sh
cp packaging/ferrite.toml.example ferrite.toml   # then edit [station]
cargo run -p ferrite-daemon -- --config ferrite.toml check-config
cargo run -p ferrite-daemon -- --config ferrite.toml user add Q1ABC --roles sysop
cargo run -p ferrite-daemon -- --config ferrite.toml run
```

Then `telnet localhost 2300`. With `[station] isolated = true`, nothing goes
out (no forwarding calls, mail, APRS, or convers link) while queues still
fill, which makes a safe test server.

`ferrite-bbs --help` lists the commands: `status`, `reload`, `user`,
`forward kick`, `route simulate`, `import-jnos`, and more.

## Configuration

| File | What's in it |
|---|---|
| `ferrite.toml` | The station, listeners, services, AXIP ports, NET/ROM node. Strict: a misspelled key is an error, reported with file, line, and column. Example: `packaging/ferrite.toml.example`. |
| `routes.toml` | Routing rules (where each message is filed and who it's forwarded to), aliases, and forwarding partners. Example: `packaging/routes.toml.example`. |
| `secrets.toml` | Forwarding logins and other secrets, kept apart from the rest. |

`ferrite-bbs reload` (or `systemctl reload`) applies routing, forwarding, and
access changes at once, and says what else needs a restart.

## Installing on a server

`packaging/install.sh` installs, upgrades, and rolls back on a systemd host,
running as an unprivileged user with only `CAP_NET_BIND_SERVICE` and
`CAP_NET_RAW`. It backs up the database before every upgrade and puts
everything back if the new version won't start.
[docs/operations.md](docs/operations.md) is the operator's guide: building,
installing, configuring, network addresses, a test server, importing from
JNOS, upgrades, configuration changes, and backups.

## Development

```sh
cargo test --all-targets
cargo clippy --all-targets -- -D warnings
cargo fmt --all
cargo deny check          # dependency licenses, advisories, sources
```

The workspace is split into crates by layer, from protocol cores with no
I/O up to the daemon; [CONTRIBUTING.md](CONTRIBUTING.md) describes each
crate, how to check a change, and the rules for working on the code. Two
rules matter to every contributor:

- **Clean-room.** ferrite is written from RFCs, published protocol
  documents, JNOS user documentation, and behavior observed on the wire.
  Never read, copy, or adapt the source of JNOS or other GPL packet
  software (LinFBB, LinBPQ, conversd). Each protocol crate lists its
  sources in `SOURCES.md`, marking what's unverified.
- **No real callsigns** in code, tests, or docs. Use the fake format
  `Q#XXX` (Q, a digit, three letters): `Q1ABC` is the local station,
  `Q2XYZ` the forwarding partner. Q is never issued as a prefix.

## AI-assisted development

ferrite-bbs was developed using generative artificial intelligence tools
under human direction, review, and testing.

The project is distributed under the Apache License, Version 2.0, to the
extent that copyright and other applicable intellectual property rights
exist.

No exclusive copyright is asserted over material that is ineligible for
copyright protection under applicable law.

Third-party components remain subject to their respective licenses.

## License

[Apache License 2.0](LICENSE), as described above; see also
[NOTICE](NOTICE). Dependencies are
permissively licensed, which `deny.toml` enforces. A release binary comes
with `THIRD-PARTY-LICENSES.txt`, listing every crate compiled into it with
its license text (`about.toml`; CI generates it). Contributions submitted
for inclusion are accepted under the same license (section 5 of the
license), unless you say otherwise when you submit them. The license grants
no rights to the project's name (section 6).
