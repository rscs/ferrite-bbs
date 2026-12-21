# Installing ferrite-bbs and cutting over from JNOS

This runbook is for a Fedora host running JNOS today. The move happens in two
stages, so the riskier half, the native radio stack, comes last:

- **Stage A.** ferrite-bbs takes over the BBS: users, mail, chat, the web,
  and APRS-IS. JNOS keeps its AXIP/NET/ROM link and relays forwarding to
  ferrite over a local telnet session. Your forwarding partner sees no change.
- **Stage B.** ferrite's own AXIP, AX.25, and NET/ROM replace JNOS, and JNOS
  is turned off.

Each stage has a rollback. The examples use the fake calls this project
uses everywhere: Q1ABC is your station, Q2XYZ your forwarding partner, and
`192.0.2.x` stands for your own addresses. Put your real ones in a private copy
of this file, not in the repo.

## 1. Build

On the host, or anywhere with the same architecture (WSL works):

```sh
sudo dnf install gcc git
curl --proto '=https' -sSf https://sh.rustup.rs | sh   # or dnf install rust cargo
git clone <your copy of the repo> ferrite-bbs && cd ferrite-bbs
cargo build --release --locked
target/release/ferrite-bbs --version
```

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

## 3. Configure from the JNOS files

Copy the JNOS directory somewhere you can read it, say `~/jnos`, while JNOS is
stopped or quiet. Then make the config from it rather than by hand:

```sh
# The main config and secrets, from autoexec.nos:
ferrite-bbs convert-jnos-config ~/jnos --output /tmp/ferrite.toml
# The routing rules, from rewrite, alias, and forward.bbs:
ferrite-bbs translate-jnos ~/jnos --config /tmp/ferrite.toml --output /tmp/routes.toml
```

Both commands report anything they couldn't translate exactly. Read those
reports, then compare the results with `packaging/ferrite.toml.example`.

**Comment out `[netrom]` and every `[[axip]]` section for now** (not
needed on an isolated test server: see section 5).
`convert-jnos-config` writes them from JNOS's `attach axip` and `netrom`
lines, ready to use. Until Stage B, JNOS still owns the link, and two stacks on
one AXIP link would fight over it.

Then install them:

```sh
sudo install -m 0640 -o root -g ferrite /tmp/ferrite.toml /tmp/routes.toml /etc/ferrite-bbs/
# Only if convert-jnos-config said "secrets written to /tmp/secrets.toml",
# or you wrote one yourself (forwarding logins):
sudo install -m 0600 -o ferrite -g ferrite /tmp/secrets.toml /etc/ferrite-bbs/
sudo runuser -u ferrite -- ferrite-bbs --config /etc/ferrite-bbs/ferrite.toml check-config
```

`check-config` reports problems with file, line, and column.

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

## 4. Rehearse

This changes nothing in production, and it can be repeated as often as you
like.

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
Keep the original JNOS spool and a separate backup of the database until well
after the cutover.

## 5. A test server first (optional)

You can run all of this on a separate server first, with a copy of the JNOS
files, and use it for as long as you like before the cutover. Steps 1 to 4
are the same there. Then add one line to `ferrite.toml`:

```toml
[station]
callsign = "Q1ABC"
isolated = true
```

An isolated station sends nothing out. It makes no forwarding calls, sends no
internet mail, and doesn't connect to APRS-IS, the convers hub, or the AXIP
link, so it can't be mistaken for your real station. You can leave
`[netrom]`, `[[axip]]`, `[aprs]` and `[convers] link` exactly as
`convert-jnos-config` wrote them. `check-config` and `status` both say
`isolated`, and `forward kick` refuses.

Everything that answers users still works: telnet, SSH, the web, SMTP in,
POP3, IMAP, NNTP, IRC and local `CONV` chat. Mail that would have gone out
waits in its queue, so you can see what *would* have been sent. Look at
`status` (queued per partner) or the web forward queue: that's a good check of
the routing rules on real traffic.

Import into the test server's database:

```sh
sudo ferrite-bbs import-jnos ~/jnos --config /etc/ferrite-bbs/ferrite.toml     --db /var/lib/ferrite-bbs/ferrite.db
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
server before using it for the real cutover:

```sh
sudo systemctl stop ferrite-bbs
sudo rm -f /var/lib/ferrite-bbs/ferrite.db /var/lib/ferrite-bbs/ferrite.db-wal     /var/lib/ferrite-bbs/ferrite.db-shm
sudo rm -rf /var/lib/ferrite-bbs/backups/*   # beside the database, if data_dir is elsewhere
```

Then copy the JNOS files again and import, as above. Keep
`/var/lib/ferrite-bbs/ssh_host_ed25519_key` if you want SSH clients to keep
trusting the server; delete it for a new one. Before the real cutover, take
`isolated = true` out of `ferrite.toml`, and comment out `[netrom]` and
`[[axip]]` for Stage A. If the test server becomes the production
server, JNOS reaches it over the network instead of a local tun address: use
that address in `forward.bbs` and the ferrite telnet listener in Stage A, and
open the port only to JNOS.

## 6. Stage A: ferrite is the BBS

ferrite listens on an address JNOS can reach. That's the host's end of
JNOS's tun interface, `192.0.2.5` in these examples. JNOS keeps its own
address and the AXIP link.

1. **Announce a short outage** to users and to Q2XYZ's sysop.
2. **Stop JNOS**, so no mail arrives during the import.
3. **Import for real** into the production database. It must not exist yet:
   ```sh
   sudo ferrite-bbs import-jnos ~/jnos --config /etc/ferrite-bbs/ferrite.toml \
       --db /var/lib/ferrite-bbs/ferrite.db
   sudo chown ferrite:ferrite /var/lib/ferrite-bbs/ferrite.db*
   ```
   Users keep their passwords: they're imported from `ftpusers` and hashed.
   If you started the service earlier to try it, stop it and move its
   database aside first: the import refuses to overwrite one.
4. **Set up the relay.**
   - In ferrite, add a telnet listener on the tun address, e.g.
     `listen = ["0.0.0.0:2300", "192.0.2.5:2323"]`.
   - Give JNOS an account with the `bbs` role:
     `ferrite-bbs user add Q1ABC-1 --roles bbs`, then `user passwd`.
   - In JNOS's `forward.bbs`, forward everything to ferrite with
     `telnet 192.0.2.5 2323`.
   - Turn off JNOS's own services (mailbox, SMTP, convers, APRS) so only
     ferrite answers users.
   - In ferrite's `routes.toml`, Q2XYZ's partner entry connects through JNOS
     the same way.
5. **Start both:**
   ```sh
   sudo systemctl enable --now ferrite-bbs
   ferrite-bbs status               # listeners, sessions, links, partners
   ```
   Then start JNOS.
6. **Check:**
   - log in over telnet and the web;
   - send yourself mail by SMTP and fetch it by POP3 or IMAP;
   - post a test bulletin and watch it forward
     (`ferrite-bbs forward kick Q2XYZ`, then `journalctl -u ferrite-bbs -f`);
   - check that the APRS beacon shows on an APRS-IS map;
   - check that the convers link is up (`/links` in `CONV`).
7. **Watch for 14 days.** Each day, compare the BIDs sent to and received from
   Q2XYZ against Q2XYZ's own list. Ask its sysop for a list, or use an `L`
   listing over the link. There must be no duplicates and no gaps. There's no
   built-in report for this yet.

**Rollback (Stage A).**
1. `sudo systemctl disable --now ferrite-bbs`.
2. Put JNOS's `forward.bbs` and services back, and restart JNOS.

Mail filed in ferrite since the cutover stays in ferrite: it's still readable
there, but it isn't moved back into JNOS.

## 7. Stage B: the native stack

Do this only after Stage A has run cleanly, and ideally after a parallel run
against a test peer. AX.25 timers and NET/ROM details haven't yet been checked
against JNOS on the air.

1. **Capture first.** Run `sudo tcpdump -i wg0 -w stage-b.pcap 'ip proto 93'`
   for the first hour. Keep the file private.
2. **Stop JNOS.**
3. **Move JNOS's address to the host,** e.g. `ip addr add 192.0.2.130/32 dev lo`,
   made persistent. Keep any policy routing rule that sends that address out
   the WireGuard interface.
4. **Configure the port in `ferrite.toml`:**
   ```toml
   [netrom]
   call = "Q1ABC-7"
   alias = "QNODE"

   [[axip]]
   name = "TO-Q2XYZ"
   kind = "ip"
   peer = "192.0.2.1"          # the partner's AXIP address
   source = "192.0.2.130"      # the address the partner's AXIP points at
   neighbor = "Q2XYZ-7"
   ```
   `convert-jnos-config` wrote these from `autoexec.nos`, and you commented
   them out for Stage A: uncomment them now.
5. **Restart:** `sudo systemctl restart ferrite-bbs`. Then:
   - `ferrite-bbs status` should show the AXIP link;
   - `NODES` at the BBS prompt should fill in within a broadcast cycle;
   - `forward kick Q2XYZ` should move mail over NET/ROM.

**Rollback (Stage B).**
1. `sudo systemctl stop ferrite-bbs`.
2. Remove the address (`ip addr del 192.0.2.130/32 dev lo`), and start JNOS.
3. Remove the `[[axip]]` section, and start ferrite again in its Stage A setup.

## 8. Upgrades

```sh
git pull && cargo build --release --locked
sudo packaging/install.sh
```

The script checks the new binary against your config before changing
anything, and asks it where the database is (`check-config --database`). It
then stops the service; if the service won't stop, the script stops there,
having changed nothing. Next it backs up the database to `backups/` beside
it, keeping the last five. Each backup has a manifest naming the database and
the two binaries, and checksums. The script keeps the old binary as
`/usr/bin/ferrite-bbs.previous`, installs the new one, and starts the service
again. It then waits up to 30 seconds for `ferrite-bbs ready`: every
configured listener up, and none failed. If the new binary doesn't start, or
starts but never becomes ready, the old binary and this upgrade's own backup
are put back automatically. `ferrite-bbs ready` and `status` (`ready yes`) say
the same at any time, as does the web's `/health` (`"ready": true`).

To go back later:

```sh
sudo packaging/install.sh rollback              # the previous binary
sudo packaging/install.sh rollback --database   # ...and the backup from that upgrade
```

The database only migrates forward. A binary older than the database refuses
to start, and the log says it's too new. That's when `--database` is
needed. It restores only the backup taken when the current binary replaced
the previous one, and refuses if there is none. The backup is copied and
checked before the service is stopped or anything else is changed. The
database it replaces goes to `backups/replaced-*`, so mail that arrived
after the backup isn't lost, but it isn't in the restored database either.
Roll back soon or not at all.

`packaging/test-install.sh` rehearses all of this (a failed stop, a failed
backup, a failed start, a damaged or missing backup, a restore that can't be
copied) against a scratch directory, without root. CI runs it.

## 9. Changing the configuration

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

## 10. Backups

Apart from the upgrade backups, copy the database regularly. The daemon can
keep running while you do:

```sh
sudo dnf install sqlite        # once
sudo -u ferrite sqlite3 /var/lib/ferrite-bbs/ferrite.db \
    ".backup /var/lib/ferrite-bbs/backups/daily.db"
```

Keep copies off the host, along with `/etc/ferrite-bbs/`. The secrets file is
in there, so store it accordingly.
