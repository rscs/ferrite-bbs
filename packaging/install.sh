#!/usr/bin/env bash
# Installs, upgrades, or rolls back ferrite-bbs on a systemd Linux host.
# Written for Fedora; see docs/cutover.md.
#
#   cargo build --release --locked
#   sudo packaging/install.sh [BINARY]          install or upgrade
#   sudo packaging/install.sh rollback          go back to the previous binary
#   sudo packaging/install.sh rollback --database
#                                               ...and the database backup
#                                               taken at the last upgrade
#
# What it does:
# - First time: makes the `ferrite` system user, /etc/ferrite-bbs (with the
#   example config, to edit), /var/lib/ferrite-bbs, and the systemd unit.
#   It doesn't start the service.
# - Every time: checks the new binary against the config before touching
#   anything, stops the service, backs up the database, keeps the old binary
#   as ferrite-bbs.previous, installs the new one, and starts the service
#   again if it was running. If it then fails to start, the old binary and the
#   database backup are put back.
#
# Config files that exist are never overwritten. The database only migrates
# forward: an older binary refuses a newer database, which is why rollback
# can restore the backup too.

set -euo pipefail

BIN=/usr/bin/ferrite-bbs
ETC=/etc/ferrite-bbs
DATA=/var/lib/ferrite-bbs
BACKUPS=$DATA/backups
UNIT=/etc/systemd/system/ferrite-bbs.service
SERVICE=ferrite-bbs
KEEP=5
HERE=$(cd "$(dirname "$0")" && pwd)

say() { echo "==> $*"; }
die() { echo "install.sh: $*" >&2; exit 1; }

[[ $(id -u) -eq 0 ]] || die "run as root (sudo)"
command -v systemctl >/dev/null || die "needs systemd"

relabel() {
    # SELinux: give the file the label its location calls for.
    if command -v restorecon >/dev/null; then restorecon "$@" 2>/dev/null || true; fi
}

check_config() {
    runuser -u ferrite -- "$1" --config "$ETC/ferrite.toml" check-config
}

started() {
    systemctl start "$SERVICE" || true
    sleep 5
    systemctl is-active --quiet "$SERVICE"
}

backup_database() {
    [[ -f $DATA/ferrite.db ]] || return 0
    local to
    to=$BACKUPS/$(date -u +%Y%m%dT%H%M%SZ)
    mkdir -p "$to"
    for f in ferrite.db ferrite.db-wal ferrite.db-shm; do
        if [[ -f $DATA/$f ]]; then cp -a "$DATA/$f" "$to/"; fi
    done
    chown -R ferrite:ferrite "$BACKUPS"
    chmod 0750 "$BACKUPS" "$to"
    say "database backed up to $to"
    # Keep the newest $KEEP.
    find "$BACKUPS" -mindepth 1 -maxdepth 1 -type d | sort | head -n -"$KEEP" | xargs -r rm -rf
}

latest_backup() {
    find "$BACKUPS" -mindepth 1 -maxdepth 1 -type d 2>/dev/null | sort | tail -n 1
}

restore_database() {
    local from
    from=$(latest_backup)
    [[ -n $from && -f $from/ferrite.db ]] || die "no database backup in $BACKUPS"
    rm -f "$DATA/ferrite.db" "$DATA/ferrite.db-wal" "$DATA/ferrite.db-shm"
    cp -a "$from"/ferrite.db* "$DATA/"
    chown ferrite:ferrite "$DATA"/ferrite.db*
    say "database restored from $from"
}

install_files() {
    getent group ferrite >/dev/null || groupadd --system ferrite
    if ! id ferrite >/dev/null 2>&1; then
        useradd --system --gid ferrite --home-dir "$DATA" --no-create-home \
            --shell /sbin/nologin --comment "ferrite-bbs" ferrite
        say "made the ferrite system user"
    fi
    install -d -m 0750 -o root -g ferrite "$ETC"
    install -d -m 0750 -o ferrite -g ferrite "$DATA" "$BACKUPS"
    for f in ferrite.toml routes.toml; do
        if [[ ! -e $ETC/$f ]]; then
            install -m 0640 -o root -g ferrite "$HERE/$f.example" "$ETC/$f"
            say "installed $ETC/$f from the example: edit it"
        fi
    done
    if ! cmp -s "$HERE/systemd/ferrite-bbs.service" "$UNIT"; then
        install -D -m 0644 "$HERE/systemd/ferrite-bbs.service" "$UNIT"
        relabel "$UNIT"
        systemctl daemon-reload
        say "installed $UNIT"
    fi
}

cmd_install() {
    local new=${1:-$HERE/../target/release/ferrite-bbs}
    [[ -f $new && -x $new ]] || die "no binary at $new (build it: cargo build --release --locked)"
    local first=no
    if [[ ! -e $BIN ]]; then first=yes; fi

    install_files

    # Stage the new binary where the ferrite user can run it, and check it
    # against the config before changing anything.
    install -m 0755 "$new" "$BIN.new"
    relabel "$BIN.new"
    say "new: $("$BIN.new" --version)"
    if [[ $first == no ]] && ! check_config "$BIN.new"; then
        rm -f "$BIN.new"
        die "the new binary rejects $ETC/ferrite.toml; nothing was changed"
    fi

    local running=no
    if systemctl is-active --quiet "$SERVICE"; then
        running=yes
        say "stopping $SERVICE"
        systemctl stop "$SERVICE"
    fi
    backup_database
    if [[ -e $BIN ]]; then
        cp -a "$BIN" "$BIN.previous"
        say "kept the old binary as $BIN.previous ($("$BIN" --version))"
    fi
    mv -f "$BIN.new" "$BIN"
    relabel "$BIN"

    if [[ $first == yes ]]; then
        cat <<EOF
==> installed. Next:
    1. Edit $ETC/ferrite.toml and $ETC/routes.toml.
    2. Secrets, if any: $ETC/secrets.toml, owned by ferrite, mode 0600.
    3. Check: sudo runuser -u ferrite -- $BIN --config $ETC/ferrite.toml check-config
    4. Start: sudo systemctl enable --now $SERVICE
EOF
        return
    fi
    if [[ $running == no ]]; then
        say "installed; $SERVICE wasn't running (start it: systemctl start $SERVICE)"
        return
    fi
    say "starting $SERVICE"
    if started; then
        say "upgraded and running"
        return
    fi
    echo "install.sh: $SERVICE didn't start with the new binary:" >&2
    journalctl -u "$SERVICE" -n 30 --no-pager >&2 || true
    say "putting the old binary and the database back"
    systemctl stop "$SERVICE" || true
    cp -a "$BIN" "$BIN.failed"
    cp -a "$BIN.previous" "$BIN"
    relabel "$BIN"
    if [[ -n $(latest_backup) ]]; then restore_database; fi
    if started; then
        die "rolled back; running the old version again. The failed binary is $BIN.failed"
    fi
    die "rolled back, but $SERVICE still doesn't start: see journalctl -u $SERVICE"
}

cmd_rollback() {
    local database=no
    if [[ ${1:-} == --database ]]; then database=yes; fi
    [[ -x $BIN.previous ]] || die "no previous binary ($BIN.previous)"
    say "stopping $SERVICE"
    systemctl stop "$SERVICE" || true
    cp -a "$BIN" "$BIN.rolled-back"
    cp -a "$BIN.previous" "$BIN"
    relabel "$BIN"
    say "binary: $("$BIN" --version) (the newer one is $BIN.rolled-back)"
    if [[ $database == yes ]]; then
        restore_database
        echo "    Mail that arrived since that backup is in the newer database only." >&2
    fi
    if started; then
        say "running"
        return
    fi
    journalctl -u "$SERVICE" -n 20 --no-pager >&2 || true
    if [[ $database == no ]]; then
        die "$SERVICE doesn't start. If the log says the database is too new, run: $0 rollback --database"
    fi
    die "$SERVICE doesn't start: see journalctl -u $SERVICE"
}

case ${1:-} in
    rollback) shift; cmd_rollback "$@" ;;
    -h | --help) sed -n '2,25p' "$0" ;;
    *) cmd_install "$@" ;;
esac
