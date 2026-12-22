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

Import into the test server's database:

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
server before using it for the real cutover:

```sh
sudo systemctl stop ferrite-bbs
sudo rm -f /var/lib/ferrite-bbs/ferrite.db /var/lib/ferrite-bbs/ferrite.db-wal \
    /var/lib/ferrite-bbs/ferrite.db-shm
sudo rm -rf /var/lib/ferrite-bbs/backups/*   # beside the database, if data_dir is elsewhere
```

Then copy the JNOS files again and import, as above. No rehearsal copy is
used for the cutover itself: Stage A takes a new snapshot once JNOS has
stopped (step 3). Keep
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
2. **Stop JNOS**, and anything else that writes to its directory, so no mail
   arrives during the import. Write down the time: it's the cutoff.
3. **Take the final snapshot** from the JNOS directory JNOS actually uses,
   not from the copy you rehearsed with. That copy is missing whatever has
   arrived since, and the import can only check the files it's given. Copy
   into a new, dated directory: the whole directory, including `spool/`,
   `ftpusers`, `history`, and `users.dat`. Then compare the two with dry runs,
   which write nothing:
   ```sh
   SNAP=~/jnos-final-$(date -u +%Y%m%dT%H%MZ)
   sudo cp -a /path/to/jnos "$SNAP"
   ferrite-bbs import-jnos /path/to/jnos --config /etc/ferrite-bbs/ferrite.toml > live.txt
   ferrite-bbs import-jnos "$SNAP" --config /etc/ferrite-bbs/ferrite.toml > snapshot.txt
   diff live.txt snapshot.txt
   ```
   The only difference should be the `Import from` line. Each report starts
   with `newest file`, the most recently changed file it read and when. That
   should be at or just before the cutoff. Then comes a row per area with its
   count and `last` message (its BID, or its subject in quotes). Keep
   `snapshot.txt` with the cutoff time, and keep the snapshot itself until
   well after the cutover: rollback needs it.
4. **Import for real** from the snapshot into the production database. It
   must not exist yet:
   ```sh
   sudo ferrite-bbs import-jnos "$SNAP" --config /etc/ferrite-bbs/ferrite.toml \
       --db /var/lib/ferrite-bbs/ferrite.db
   sudo chown ferrite:ferrite /var/lib/ferrite-bbs/ferrite.db*
   ```
   Its report should match `snapshot.txt`. Users keep their passwords: they're
   imported from `ftpusers` and hashed. If you started the service earlier to
   try it, stop it and move its database aside first: the import refuses to
   overwrite one. Once ferrite is up (step 6), list a few areas and check that
   their newest messages are the ones in the report. Check too that accounts
   changed since the rehearsal (new users, new passwords) log in.
5. **Set up the relay.** JNOS carries mail between ferrite and Q2XYZ in both
   directions, under the station's one call.
   - **The account JNOS logs in with is the partner's call, `Q2XYZ`.** To
     ferrite, a forwarding login *is* the partner: mail queued for Q2XYZ is
     what it offers back on that login, and mail that came in on it isn't
     sent back to Q2XYZ. So don't use your own call: that's your account.
     And don't use `Q1ABC-1` either: logins drop the SSID, so it would be
     yours too, and `ferrite-bbs user` refuses a call with an SSID. First
     look at what was imported:
     ```sh
     sudo -u ferrite ferrite-bbs user list --db /var/lib/ferrite-bbs/ferrite.db
     ```
     If `Q2XYZ` is there (from `ftpusers`), give it the `bbs` role with
     `user roles Q2XYZ user,bbs`. If it isn't, run `user add Q2XYZ --roles bbs`.
     Stop if either fails. Then set a password with `user passwd Q2XYZ`, run
     `user list` again to see the roles actually stored, and check that you
     can still log in as yourself.
   - In ferrite, add a telnet listener on the tun address, e.g.
     `listen = ["0.0.0.0:2300", "192.0.2.5:2323"]`. Check that `[telnet]
     permit` lets JNOS's address in.
   - **JNOS to ferrite.** In JNOS's `forward.bbs`, forward everything to
     ferrite with `telnet 192.0.2.5 2323`, logging in as `Q2XYZ` with that
     password.
   - **Ferrite to JNOS.** Keep a telnet login on JNOS that ferrite can reach
     on JNOS's address, `192.0.2.130` here, and that may forward. Keep it
     reachable from this host only. In `routes.toml`, change the existing
     Q2XYZ entry's `connect` and add `relay`. Keep its areas, queues, and
     hours as they are:
     ```toml
     [[partner]]
     call = "Q2XYZ"
     connect = "telnet 192.0.2.130:23"   # JNOS, not Q2XYZ
     relay = true
     # areas, queues, hours: unchanged
     ```
     Put the JNOS login in the secrets file as `[forward.Q2XYZ]` (section 3),
     and make sure `secrets_file` is set. `check-config` should then show
     `partner Q2XYZ: telnet to 192.0.2.130:23, relay (own JNOS)`. JNOS's own
     `telnet host port` form also works in `connect`.
   - `relay = true` is there because JNOS and ferrite share the call
     `Q1ABC`. JNOS stamps its R: line on what it relays. Without the flag,
     ferrite would see its own call in the trail and hold every relayed
     bulletin as a loop. With it, the stamp on top of the trail is taken as
     ferrite's own, and ferrite adds no R: line when sending to the relay,
     because JNOS adds one as it forwards on. Either way, Q1ABC appears in
     the trail once, as it did before. A real loop, with Q1ABC further down,
     is still held. Take the flag out in Stage B.
   - Turn off JNOS's own services (mailbox, SMTP, convers, APRS) so only
     ferrite answers users. Nobody should post on JNOS: its BIDs and
     ferrite's come from the same call.
6. **Start both:**
   ```sh
   sudo systemctl enable --now ferrite-bbs
   ferrite-bbs status               # listeners, sessions, links, partners
   ```
   Then start JNOS.
7. **Check:**
   - log in over telnet and the web;
   - send yourself mail by SMTP and fetch it by POP3 or IMAP;
   - check that the APRS beacon shows on an APRS-IS map;
   - check that the convers link is up (`/links` in `CONV`).
   - **Both forwarding directions, before you open up.** Post a test bulletin
     with a unique subject in ferrite, and `ferrite-bbs forward kick Q2XYZ`.
     Watch `journalctl -u ferrite-bbs -f` until the session ends. Then check
     with Q2XYZ's sysop that exactly one copy arrived, and that its trail
     shows Q1ABC once. Have Q2XYZ's sysop send one the other way. It must
     appear once in ferrite and must not be held (`LH` lists held messages).
     Wait for the next forwarding round and check that neither bulletin
     moved again. Loading the config proves none of this: only a real
     exchange does.
8. **Watch for 14 days.** Each day, compare the BIDs sent to and received from
   Q2XYZ against Q2XYZ's own list. Ask its sysop for a list, or use an `L`
   listing over the link. There must be no duplicates and no gaps. There's no
   built-in report for this yet.

**Rollback (Stage A).** Going back to JNOS leaves behind whatever ferrite
took in since the cutover. Plan for it rather than discover it:
1. **Freeze intake:** `sudo systemctl disable --now ferrite-bbs`. Write down
   the time.
2. **Preserve ferrite's state as it stopped.** Copy `/var/lib/ferrite-bbs`
   (the database with its `-wal` and `-shm` files) and `/etc/ferrite-bbs`
   into a dated directory, readable by root only. Keep it with the Stage A
   snapshot.
3. **Put JNOS back:** its `forward.bbs` and services. Restart it.
4. **Reconcile, before anything is sent again.** One person owns this.
   Work from a recovery copy of the preserved state: a ferrite on another
   host or directory, with `isolated = true` (so it can't forward), a
   telnet or web listener on `127.0.0.1` only, and its `data_dir` pointing
   at a *copy* of the preserved database. In its forward queue (the web's
   sysop pages, or `status`), every delivery since the cutover is in one of
   three states. Start with `ferrite-bbs forward unresolved --db <copy>`
   (and `--queue Q2XYZ` for a partner), which lists the third kind and
   needs no running daemon:
   - **sent:** the partner acknowledged it. Don't send it again from JNOS.
   - **pending or deferred, not listed as unresolved:** never delivered.
     Post it on JNOS if it's still wanted.
   - **unresolved:** ferrite can't know whether it arrived. It was either
     left in flight by the stop, or sent to the end with no final reply.
     Ask the far end whether the message (its BID, or its Message-ID for
     internet mail) arrived before posting it again.

   Personal mail filed in ferrite since the cutover isn't in JNOS. Tell those
   users where it is, and give it to them from the recovery copy: forward it
   on JNOS, or let them read it there.
5. **Acceptance.** On the test server, rehearse this after posting one local
   message, forwarding one bulletin the partner acknowledged, and leaving
   one delivery queued. Then show the local message can be read from the
   recovery copy, that the acknowledged BID isn't sent twice, and what was
   done with the queued one.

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
   - **Outgoing connections.** JNOS sent everything from its own address.
     ferrite uses the host's stack, so set `source = "192.0.2.130"` in each
     section whose connections should come from it: `[forward]` (or per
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
     before `wg-quick@wg0`. Check with the tunnel up: `ip route get
     192.0.2.1 from 192.0.2.130` names `wg0`. In a maintenance window, with
     it down, the same command says `unreachable`.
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
   them out for Stage A: uncomment them now. First save the Stage A
   `ferrite.toml` and `routes.toml` (e.g. as `*.stage-a`): rollback puts both
   back.
5. **Point forwarding at the node.** Enabling the link doesn't change where
   the scheduler calls: each partner's `connect` decides, and Q2XYZ's still
   names JNOS's telnet port. In `routes.toml`, in the existing Q2XYZ entry,
   change `connect` to the partner's node and take out `relay`. Without
   JNOS in the path, ferrite has to add its own R: line. Keep areas, queues,
   and hours:
   ```toml
   [[partner]]
   call = "Q2XYZ"
   connect = "netrom Q2XYZ-7"   # the partner's actual node call
   # relay = true: removed
   ```
   `check-config` should show `partner Q2XYZ: NET/ROM to Q2XYZ-7`. It warns
   if `[netrom]` is missing, or if `relay` is still set.
6. **Restart:** `sudo systemctl restart ferrite-bbs`. Then:
   - `ferrite-bbs status` should show the AXIP link;
   - `NODES` at the BBS prompt should fill in within a broadcast cycle;
   - with JNOS stopped, post a test bulletin with a new BID and
     `forward kick Q2XYZ`. The journal should show the call going out over
     NET/ROM, and Q2XYZ's sysop should confirm exactly one copy arrived,
     with Q1ABC in its trail once.
7. **Sysop access over radio.** Once the node takes AX.25 and NET/ROM
   connects, anyone can send any callsign, so a login over radio is the
   callsign alone. That's fine for reading mail, but not for sysop commands
   (`PASSWD call`, `SETROLE`), which reach every other service. A sysop who
   connects over radio gets an ordinary session; `SYSOP` and a one-time
   code from an authenticator app unlock sysop commands for that session.
   Set the code up beforehand, on the web's settings page over HTTPS or
   with `TOTP NEW` at the BBS prompt over SSH. Each code works once. Three
   wrong ones end the session, and five in a row lock codes out for 15
   minutes. The server's clock must be right (chrony). A lost phone:
   `ferrite-bbs user totp remove Q1ABC`. `user list` shows who has codes.

**Rollback (Stage B).**
1. `sudo systemctl stop ferrite-bbs`.
2. Remove the address (`ip addr del 192.0.2.130/32 dev lo`), and start JNOS.
3. Put back both Stage A files, `ferrite.toml` (no `[[axip]]` or `[netrom]`)
   and `routes.toml` (the relay `connect` and `relay = true`), then start
   ferrite again. `check-config` should show the relay line from Stage A.
   Check relay delivery in both directions again, as in Stage A step 7.

## Release gates

| Before | Evidence |
| --- | --- |
| Opening Stage A | A fresh snapshot, compared with the live directory; a relay account under the partner's call (not yours); both forwarding directions exchanged once each, with no repeats; a recovery copy you have opened and read |
| Retiring JNOS | The 14-day BID comparison; a NET/ROM route confirmed with the partner; a switch back to Stage A rehearsed |
| Unattended operation | Listener readiness (`ferrite-bbs ready`) and recovery checked on the Fedora host itself |

## 8. Upgrades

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
