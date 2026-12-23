# Running ferrite-bbs

How to build, install, configure, and look after ferrite-bbs on a Linux host
with systemd (written on Fedora). The examples use the fake calls this project
uses everywhere: Q1ABC is your station, Q2XYZ a forwarding partner, and
`192.0.2.x` stands for your own addresses.

## 1. Build

On the host, or anywhere with the same architecture (WSL works):

```sh
sudo dnf install gcc git
curl --proto '=https' -sSf https://sh.rustup.rs | sh   # or dnf install rust cargo
git clone <your copy of the repo> ferrite-bbs && cd ferrite-bbs
cargo build --release --locked
target/release/ferrite-bbs --version
bash packaging/smoke-release.sh target/release/ferrite-bbs
```

`--version` names the git revision the binary was built from, with
`-modified` if tracked files differed from it, along with the compiler and
target. `status` shows the same on its `build` line, so you can tell two
builds of one version apart. The smoke test runs the binary for real once,
on a temporary isolated station, and checks that it starts and becomes
ready. CI does the same with its own release build, and keeps that binary
with its checksum.

## 2. Install

```sh
sudo packaging/install.sh            # uses target/release/ferrite-bbs
```

The first run:
- makes the `ferrite` system user;
- creates `/etc/ferrite-bbs/` with the example `ferrite.toml` and
  `routes.toml`, and `/var/lib/ferrite-bbs/` for the database;
- installs `/etc/systemd/system/ferrite-bbs.service`.

It doesn't start anything. The service runs as `ferrite` with only two
capabilities: low ports (SMTP on 25) and the raw socket AXIP needs.

## 3. Configure

Start from `packaging/ferrite.toml.example` and `packaging/routes.toml.example`
(the installer puts copies in `/etc/ferrite-bbs/`), which explain every
setting. A station moving from JNOS can have both made from its JNOS files
instead. Copy the JNOS directory somewhere you can read it, say `~/jnos`,
while JNOS is stopped or quiet:

```sh
# The main config and secrets, from autoexec.nos:
ferrite-bbs convert-jnos-config ~/jnos --output /tmp/ferrite.toml
# The routing rules, from rewrite, alias, and forward.bbs:
ferrite-bbs translate-jnos ~/jnos --config /tmp/ferrite.toml --output /tmp/routes.toml
```

Both commands report anything they couldn't translate exactly. Read those
reports, then compare the results with `packaging/ferrite.toml.example`.

`convert-jnos-config` writes `[netrom]` and the `[[axip]]` sections from
JNOS's `attach axip` and `netrom` lines, ready to use. **Don't run ferrite's
node while JNOS still runs the same AXIP link:** two stacks on one link fight
over it. An isolated test server doesn't use them (section 5).

Then install them:

```sh
sudo install -m 0640 -o root -g ferrite /tmp/ferrite.toml /tmp/routes.toml /etc/ferrite-bbs/
# Only if convert-jnos-config said "secrets written to /tmp/secrets.toml",
# or you wrote one yourself (forwarding logins):
sudo install -m 0600 -o ferrite -g ferrite /tmp/secrets.toml /etc/ferrite-bbs/
sudo runuser -u ferrite -- ferrite-bbs --config /etc/ferrite-bbs/ferrite.toml check-config
```

`check-config` reports problems with file, line, and column.

**The secrets file must be named in the config.** `convert-jnos-config`
names it only when it wrote one (an APRS passcode). Otherwise the line is
commented out, and a secrets file you write yourself is silently not read.
Uncomment it under `[paths]`:

```toml
[paths]
secrets_file = "secrets.toml"
```

Forwarding logins go there, one section per partner, keyed by the partner's
call as it appears in `routes.toml`:

```toml
[forward.Q2XYZ]
login = "Q1ABC"        # the name ferrite logs in with at the far end
password = "..."
```

`check-config` lists every partner and how ferrite would reach it:
`telnet to host:port`, `NET/ROM to CALL-n`, or `waits to be called`. A
telnet partner without a login gets a warning, and so does a `secrets.toml`
beside the config that isn't named.

**TLS.** If you use `[tls]`, the daemon can't read `/etc/letsencrypt/live`.
Have certbot copy the files to it on each renewal, with a deploy hook in
`/etc/letsencrypt/renewal-hooks/deploy/ferrite-bbs`:

```sh
#!/bin/sh
install -D -m 0640 -o root -g ferrite "$RENEWED_LINEAGE/fullchain.pem" /etc/ferrite-bbs/tls/fullchain.pem
install -D -m 0640 -o root -g ferrite "$RENEWED_LINEAGE/privkey.pem" /etc/ferrite-bbs/tls/privkey.pem
```

Point `[tls] cert` and `key` at those files. The daemon picks up renewed
files within five minutes.

**Firewall.** Open the listener ports only in the zone they're meant for,
for example the WireGuard interface's zone:

```sh
sudo firewall-cmd --permanent --zone=<zone> --add-port=2300/tcp   # and so on
sudo firewall-cmd --reload
```

## 4. Network addresses

A station often has more than one network: a 44Net address over a tunnel
(WireGuard here) and a LAN. Each listener names the exact addresses it takes
(`listen = ["192.0.2.130:23"]`), so some services can answer on one network
and some on the other. The station's own address goes on the host, e.g.
`ip addr add 192.0.2.130/32 dev lo`, made persistent, with a policy routing
rule that sends that address out the tunnel.

- **Outgoing connections.** ferrite uses the host's stack, so set
  `source = "192.0.2.130"` in each section whose connections should come
  from it: `[forward]` (or per
  partner in `routes.toml`), `[smtp]`, `[convers]`, `[aprs]`. A service
  reaching the internet over the LAN (a smarthost, APRS-IS) leaves it
  unset, or names the LAN address. `check-config` lists each source and
  warns about one the host doesn't have.
- **Never out the internet when the tunnel is down.** A connection given
  a source either comes from it or fails: ferrite never tries another
  address. But when the WireGuard interface goes down its routes go with
  it, and the kernel then looks further: the policy rule's table has
  nothing, the main table's default route matches, and 44Net traffic
  (AXIP included) would leave by the internet connection. Routes that
  don't depend on the interface stop that, kept at the lowest priority so
  the tunnel's own routes win while it's up:
  ```sh
  # The policy rule's table (here 44): a lookup ends here, never in main.
  ip route add unreachable default table 44 metric 4294967295
  # The main table: 44Net never by the default route. Use the same
  # prefixes as the tunnel's routes: a narrower unreachable route would
  # win over a wider tunnel route even while the tunnel is up.
  ip route add unreachable 44.0.0.0/9 metric 4294967295
  ip route add unreachable 44.128.0.0/10 metric 4294967295
  ```
  Make them persistent independently of the tunnel (they have no
  interface, so they stay when it goes down), e.g. a oneshot unit ordered
  before `wg-quick@wg0`. Check with the tunnel up: `ip route
  get 192.0.2.1 from 192.0.2.130` names `wg0`. In a maintenance window,
  with it down, the same command says `unreachable`.

## 5. A test server

A test server is worth having before going live, and alongside it after:
steps 1 to 3 are the same there. Then add one line to `ferrite.toml`:

```toml
[station]
callsign = "Q1ABC"
isolated = true
```

An isolated station sends nothing out. It makes no forwarding calls, sends no
internet mail, and doesn't connect to APRS-IS, the convers hub, or the AXIP
link, so it can't be mistaken for your real station. Mailbox gateways
(`[[mailbox.gateway]]`, finger and telnet) are still listed, but say they're
off, even after a reload. You can leave
`[netrom]`, `[[axip]]`, `[aprs]` and `[convers] link` exactly as
`convert-jnos-config` wrote them. `check-config` and `status` both say
`isolated`, and `forward kick` refuses.

Everything that answers users still works: telnet, SSH, the web, SMTP in,
POP3, IMAP, NNTP, IRC and local `CONV` chat. Mail that would have gone out
waits in its queue, so you can see what *would* have been sent. Look at
`status` (queued per partner) or the web forward queue: that's a good check of
the routing rules on real traffic.

To try it with real mail, import a copy of a JNOS station (section 6):

```sh
sudo ferrite-bbs import-jnos ~/jnos --config /etc/ferrite-bbs/ferrite.toml \
    --db /var/lib/ferrite-bbs/ferrite.db
sudo chown ferrite:ferrite /var/lib/ferrite-bbs/ferrite.db*
sudo systemctl enable --now ferrite-bbs
```

**Treat it as production data.** The copy has your users' mail and their
passwords (JNOS keeps `ftpusers` in plain text; ferrite stores only the
hashes, but the copied JNOS directory still has the originals). Open the
firewall only to your own address, and delete the copied JNOS directory when
you're done with it.

Isolation doesn't stop people *calling in*. A partner with a `bbs` account
could still connect and forward, which is why the firewall matters.

Things worth trying:
- log in over telnet, SSH and the web as yourself and as an ordinary user;
- read, send, reply and kill; check areas, holds and the sysop pages;
- send by SMTP from a mail client, then read by POP3 and IMAP, including
  Sent, Drafts and Trash;
- post a bulletin and check where it filed and which partner queue it joined;
- IRC and `CONV` on the same channel;
- `install.sh` upgrades and `rollback`, with SELinux and firewalld as they
  are in production.

**Starting over.** To re-import a fresh copy at any point, or to clear the test
server before making it live:

```sh
sudo systemctl stop ferrite-bbs
sudo rm -f /var/lib/ferrite-bbs/ferrite.db /var/lib/ferrite-bbs/ferrite.db-wal \
    /var/lib/ferrite-bbs/ferrite.db-shm
sudo rm -rf /var/lib/ferrite-bbs/backups/*   # beside the database, if data_dir is elsewhere
```

Then copy the JNOS files again and import, as above. Keep
`/var/lib/ferrite-bbs/ssh_host_ed25519_key` if you want SSH clients to keep
trusting the server; delete it for a new one. To make a test server live,
take `isolated = true` out of `ferrite.toml`.

## 6. Importing from JNOS

The importer brings a JNOS station's areas, BID history, users (with their
passwords, hashed), and White Pages into a new database. Everything short of
`--db` is a dry run, which can be repeated as often as you like.

```sh
# Import into a scratch database and print the report (a dry run):
ferrite-bbs import-jnos ~/jnos --config /etc/ferrite-bbs/ferrite.toml
# Keep a copy, and replay every message through the new rules:
ferrite-bbs import-jnos ~/jnos --config /etc/ferrite-bbs/ferrite.toml --db /tmp/rehearsal.db
ferrite-bbs route simulate --config /etc/ferrite-bbs/ferrite.toml --corpus /tmp/rehearsal.db
```

The import checks every area file byte for byte. Any bytes it couldn't place in
a message fail the check. With `--db`, the database appears only if the check
passed, and never over an existing file. After a failure nothing is left
behind, so fix the cause and run it again. A byte check can't tell where one
message ends and the next begins, so also read the warnings. A line that looks
like a message separator but has no header after it is reported with its file
offset. Compare the per-area counts with what JNOS shows. The replay opens the
database read-only and fails if it's missing or has nothing to compare. It
says how many messages it replayed, how many were left out and why, and for
how many it compared forwarding queues too (only mail ferrite itself queued
has any). It shows any message the new rules would file somewhere other than
where JNOS put it. Fix
the rules and replay again until there are no differences you can't explain.
Keep the original JNOS spool until well after the station has moved.

## 7. Upgrades

```sh
git pull && cargo build --release --locked
sudo packaging/install.sh
```

The script checks the new binary against your config before changing
anything, and asks it where the database is (`check-config --database`). It
then stops the service; if the service won't stop, the script stops there,
having changed nothing. Until the check passes, an upgrade changes no file
at all: not the binary, the config, or the systemd unit. (The example config
is installed only the first time.) Next it backs up the database to
`backups/` beside it, keeping the last five. Each backup has a manifest
naming the database and the two binaries, and checksums. The script keeps
the old binary as `/usr/bin/ferrite-bbs.previous` and, if the unit changed,
the old unit as `ferrite-bbs.service.previous`. It installs the new ones and
starts the service again. It then waits up to 30 seconds for `ferrite-bbs
ready`: every configured listener up, and none failed. If the new binary
doesn't start, or starts but never becomes ready, the old binary, the old
unit, and this upgrade's own backup are put back automatically. `ferrite-bbs ready` and `status` (`ready yes`) say
the same at any time, as does the web's `/health` (`"ready": true`).

`status` and `ready` talk to whatever daemon is running, which may be
another version (a build in `target/release`, or a binary replaced but not
yet restarted). Fields one side doesn't know are skipped, and a listener
state it doesn't know shows as `unknown` and never counts as listening. An
answer it can't read at all is said as such ("is it a different version?"),
not as no answer. When rehearsing an upgrade, also run the old CLI against
the new service: `/usr/bin/ferrite-bbs.previous status`.

To go back later:

```sh
sudo packaging/install.sh rollback              # the previous binary
sudo packaging/install.sh rollback --database   # ...and the backup from that upgrade
```

The database only migrates forward. A binary older than the database refuses
to start, and the log says it's too new. That's when `--database` is
needed. It restores only the backup taken when the current binary replaced
the previous one, and refuses if there is none. You can run it straight
after a plain `rollback` that didn't start. The plain one records the pair
it undid (`/usr/bin/ferrite-bbs.rollback`), so the second command still
finds that upgrade's backup, and only that one. A rollback also puts back
the unit the upgrade replaced. The backup is copied and
checked before the service is stopped or anything else is changed. The
database it replaces goes to `backups/replaced-*`, so mail that arrived
after the backup isn't lost, but it isn't in the restored database either.
Roll back soon or not at all.

The database itself also guards an upgrade, whatever command opens it (the
daemon, `user`, `forward requeue`). Before it changes anything, it checks
that the file is a ferrite-bbs database whose tables match its version.
Anything else, such as another program's database or a file named by
mistake, is refused untouched, with the path and the reason. An older
station is first copied beside itself as `ferrite.db.before-vN` (N being the
new version), and all of its schema steps commit together or not at all: a
failed upgrade leaves the file at its old version. The copies aren't
removed for you; delete them once the upgrade has proved itself.

`packaging/test-install.sh` rehearses all of this (a failed stop, a failed
backup, a failed start, a damaged or missing backup, a restore that can't be
copied) against a scratch directory, without root. CI runs it.

## 8. Changing the configuration

Most edits don't need a restart:

```sh
sudo systemctl reload ferrite-bbs      # or: ferrite-bbs reload
```

The files are checked first; if anything is wrong, the running configuration
stays and the error says where (file, line, column). Taking effect at once:
`routes.toml`, the forwarding logins in the secrets file, `[forward]`,
`[expire]`, `[mailbox]`, `[access]`, and every listener's `permit` list.
Anything else (listeners and ports, `[[axip]]`, `[netrom]`, `[convers]`,
`[aprs]`, `[tls]`, paths, logging) is reported as needing a restart, and
`status` keeps saying so until there is one.

## 9. Backups

Apart from the upgrade backups, copy the database regularly. The daemon can
keep running while you do:

```sh
sudo dnf install sqlite        # once
sudo -u ferrite sqlite3 /var/lib/ferrite-bbs/ferrite.db \
    ".backup /var/lib/ferrite-bbs/backups/daily.db"
```

Keep copies off the host, along with `/etc/ferrite-bbs/`. The secrets file is
in there, so store it accordingly.

**Disk use.** Expiry and kills hide messages, but they stay in the database
(and in every backup) until purged, so the file grows with everything that
ever arrived, not with what's visible. `ferrite-bbs storage` shows both,
visible against retained, with bytes. To reclaim the space:

```sh
sudo -u ferrite ferrite-bbs storage --purge-older-than 90           # says what would go
sudo -u ferrite ferrite-bbs storage --purge-older-than 90 --apply   # keeps a copy, then purges
```

A purge takes only messages killed everywhere more than that long ago that
nothing needs. A message still filed anywhere or held is kept. So is one in
its sender's Sent view, and one with a delivery waiting, in flight, or
unconfirmed. BIDs are remembered, so a purged bulletin offered again is
still refused, and message numbers never go back. `[expire]
purge_after_days` does the same every day; it's off (0) unless you set it.
The file then stops growing, except for BID history (about 70 bytes a
bulletin), and reuses the freed space. To shrink the file itself, stop the
daemon and run `sqlite3 ferrite.db VACUUM`.

## 10. Unattended operation

Before leaving a station to run on its own, check on the host itself that
`ferrite-bbs ready` reports every listener up, and that the service comes
back by itself after a restart and a reboot.
