#!/usr/bin/env bash
# Installs, upgrades, or rolls back ferrite-bbs on a systemd Linux host.
# Written for Fedora; see docs/cutover.md.
#
#   cargo build --release --locked
#   sudo packaging/install.sh [BINARY]          install or upgrade
#   sudo packaging/install.sh rollback          go back to the previous binary
#   sudo packaging/install.sh rollback --database
#                                               ...and the database backup
#                                               taken when it was replaced
#
# What it does:
# - First time: makes the `ferrite` system user, /etc/ferrite-bbs (with the
#   example config, to edit), /var/lib/ferrite-bbs, and the systemd unit.
#   It doesn't start the service.
# - Every time: checks the new binary against the config before touching
#   anything, stops the service (and stops there if it won't stop), backs up
#   the database the config names, keeps the old binary as
#   ferrite-bbs.previous, installs the new one, and starts the service again
#   if it was running. If it then fails to start, the old binary and this
#   upgrade's own database backup are put back.
#
# Backups go in backups/ beside the database. Each has a manifest naming the
# database and the binaries it was taken between, and checksums. A restore
# uses only a backup that matches: the one this upgrade made, or for a manual
# rollback, one taken when the current binary replaced the previous one. It
# is copied and checked before anything is replaced, and the database it
# replaces is kept in backups/ (it has any mail newer than the backup).
#
# Config files that exist are never overwritten. The database only migrates
# forward: an older binary refuses a newer database, which is why rollback
# can restore the backup too.

set -euo pipefail

# Everything is under $ROOT, normally /. The installer's tests point it at a
# scratch directory, with stand-ins for systemctl and the rest on PATH.
ROOT=${FERRITE_INSTALL_ROOT:-}
BIN=$ROOT/usr/bin/ferrite-bbs
ETC=$ROOT/etc/ferrite-bbs
DATA=$ROOT/var/lib/ferrite-bbs
UNIT=$ROOT/etc/systemd/system/ferrite-bbs.service
SERVICE=ferrite-bbs
KEEP=5
HERE=$(cd "$(dirname "$0")" && pwd)

say() { echo "==> $*"; }

# On the way out after a failure: remove what was staged, and if the service
# was stopped for a change that didn't happen, start it again (the old binary
# is still in place).
STAGED=()
RESTART=no
die() {
    echo "install.sh: $*" >&2
    if (( ${#STAGED[@]} )); then rm -f "${STAGED[@]}"; fi
    if [[ $RESTART == yes ]]; then
        if systemctl start "$SERVICE"; then
            echo "install.sh: started $SERVICE again, unchanged" >&2
        fi
    fi
    exit 1
}

[[ -n $ROOT || $(id -u) -eq 0 ]] || die "run as root (sudo)"
command -v systemctl >/dev/null || die "needs systemd"
command -v sha256sum >/dev/null || die "needs sha256sum (coreutils)"

relabel() {
    # SELinux: give the file the label its location calls for.
    if command -v restorecon >/dev/null; then restorecon "$@" 2>/dev/null || true; fi
}

check_config() {
    runuser -u ferrite -- "$1" --config "$ETC/ferrite.toml" check-config
}

# The database the daemon uses, from the same config, as binary $1 reads it.
database_of() {
    local db
    db=$(runuser -u ferrite -- "$1" --config "$ETC/ferrite.toml" check-config --database) ||
        die "$1 couldn't say where the database is (check-config --database)"
    [[ $db == /* ]] || die "the database path isn't absolute: $db"
    echo "$db"
}

sum_of() { sha256sum < "$1" | cut -d' ' -f1; }

started() {
    systemctl start "$SERVICE" || true
    sleep "${FERRITE_START_WAIT:-5}"
    systemctl is-active --quiet "$SERVICE" || return 1
    # Running isn't serving: wait until every listener is up and none failed.
    # A binary too old to say is taken at its word.
    if "$BIN" help ready >/dev/null 2>&1; then
        runuser -u ferrite -- "$BIN" --config "$ETC/ferrite.toml" ready \
            --wait "${FERRITE_READY_WAIT:-30}"
    fi
}

# Stops the service and makes sure it stopped: a database can't be copied or
# replaced safely under a running daemon.
stop_service() {
    systemctl stop "$SERVICE" || die "couldn't stop $SERVICE; $1"
    if systemctl is-active --quiet "$SERVICE"; then
        die "$SERVICE is still running; $1"
    fi
}

# The database's files that matter: the file itself and an unmerged log.
# (-shm is rebuilt on open.)
database_files() {
    local f
    for f in "$1" "$1-wal"; do
        if [[ -f $f ]]; then echo "$f"; fi
    done
}

# Backs up database $1, between binaries with sums $2 (being replaced; "none"
# the first time) and $3 (the new one). Sets BACKUP to the backup made, or
# leaves it empty if there was no database yet.
BACKUP=
backup_database() {
    local db=$1 previous=$2 upgrade=$3 dir f
    if [[ ! -f $db ]]; then
        say "no database at $db yet: nothing to back up"
        return 0
    fi
    dir=$(dirname "$db")/backups/$(date -u +%Y%m%dT%H%M%SZ)
    local n=0 base=$dir
    while [[ -e $dir ]]; do dir=$base-$((++n)); done
    mkdir -p "$dir"
    : > "$dir/SHA256SUMS"
    while read -r f; do
        cp -a "$f" "$dir/" || die "couldn't copy $f to $dir; nothing was changed"
        echo "$(sum_of "$f")  $(basename "$f")" >> "$dir/SHA256SUMS"
    done < <(database_files "$db")
    (cd "$dir" && sha256sum --quiet -c SHA256SUMS) ||
        die "the backup in $dir doesn't match the database; nothing was changed"
    cat > "$dir/manifest" <<EOF
database=$db
previous=$previous
upgrade=$upgrade
taken=$(date -u +%Y-%m-%dT%H:%M:%SZ)
EOF
    chown -R ferrite:ferrite "$(dirname "$dir")"
    chmod 0750 "$(dirname "$dir")" "$dir"
    BACKUP=$dir
    say "database backed up to $dir"
    # Keep the newest $KEEP upgrade backups (not the replaced-* copies).
    find "$(dirname "$dir")" -mindepth 1 -maxdepth 1 -type d -name '2*' | sort |
        head -n -"$KEEP" | xargs -r rm -rf
}

manifest() { sed -n "s/^$2=//p" "$1/manifest"; }

# The newest backup of database $1 taken when binary $3 replaced binary $2
# (by their sums), if any.
matching_backup() {
    local db=$1 previous=$2 upgrade=$3 dir found=
    for dir in "$(dirname "$db")"/backups/2*/; do
        dir=${dir%/}
        [[ -f $dir/manifest ]] || continue
        if [[ $(manifest "$dir" database) == "$db" && $(manifest "$dir" previous) == "$previous" &&
              $(manifest "$dir" upgrade) == "$upgrade" ]]; then
            found=$dir
        fi
    done
    echo "$found"
}

# Restoring backup $1 is two steps. First it's copied beside its database
# (as .restoring) and the copy checked against the backup's sums; this changes
# nothing, so it's done before stopping anything.
stage_restore() {
    local dir=$1 db name stage
    db=$(manifest "$dir" database)
    name=$(basename "$db")
    [[ -f $dir/$name ]] || die "the backup in $dir has no $name; $2"
    (cd "$dir" && sha256sum --quiet -c SHA256SUMS) || die "the backup in $dir is damaged; $2"
    stage=$db.restoring
    STAGED+=("$stage" "$stage-wal")
    rm -f "$stage" "$stage-wal"
    cp -a "$dir/$name" "$stage" || die "couldn't copy the backup; $2"
    if [[ -f $dir/$name-wal ]]; then
        cp -a "$dir/$name-wal" "$stage-wal" || die "couldn't copy the backup; $2"
    fi
    while read -r sum file; do
        [[ $(sum_of "$stage${file#"$name"}") == "$sum" ]] ||
            die "the copy of the backup doesn't match it; $2"
    done < "$dir/SHA256SUMS"
}

# Then, with the service stopped, the current database is moved aside (kept
# in backups/replaced-*: it has any mail newer than the backup) and the
# checked copy moved into place. If that fails, the current one goes back.
commit_restore() {
    local dir=$1 db stage kept f
    db=$(manifest "$dir" database)
    stage=$db.restoring
    kept=$(dirname "$db")/backups/replaced-$(date -u +%Y%m%dT%H%M%SZ)
    mkdir -p "$kept"
    for f in "$db" "$db-wal" "$db-shm"; do
        if [[ -f $f ]]; then mv "$f" "$kept/"; fi
    done
    if ! { mv "$stage" "$db" && { [[ ! -f $stage-wal ]] || mv "$stage-wal" "$db-wal"; }; }; then
        rm -f "$db" "$db-wal"
        for f in "$kept"/*; do
            if [[ -f $f ]]; then mv "$f" "$(dirname "$db")/"; fi
        done
        die "couldn't put the backup in place; the database is as it was"
    fi
    STAGED=()
    while read -r f; do chown ferrite:ferrite "$f"; done < <(database_files "$db")
    say "database restored from $dir"
    say "the database it replaced is kept in $kept"
}

install_files() {
    getent group ferrite >/dev/null || groupadd --system ferrite
    if ! id ferrite >/dev/null 2>&1; then
        useradd --system --gid ferrite --home-dir "$DATA" --no-create-home \
            --shell /sbin/nologin --comment "ferrite-bbs" ferrite
        say "made the ferrite system user"
    fi
    install -d -m 0750 -o root -g ferrite "$ETC"
    install -d -m 0750 -o ferrite -g ferrite "$DATA"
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
    STAGED+=("$BIN.new")
    install -m 0755 "$new" "$BIN.new"
    relabel "$BIN.new"
    say "new: $("$BIN.new" --version)"
    if [[ $first == no ]] && ! check_config "$BIN.new"; then
        rm -f "$BIN.new"
        die "the new binary rejects $ETC/ferrite.toml; nothing was changed"
    fi
    local db
    db=$(database_of "$BIN.new")

    local running=no
    if systemctl is-active --quiet "$SERVICE"; then
        running=yes
        say "stopping $SERVICE"
        stop_service "nothing was changed"
        # From here until the new binary is in place, a failure starts the
        # old one again.
        RESTART=yes
    fi
    local previous=none
    if [[ -e $BIN ]]; then previous=$(sum_of "$BIN"); fi
    backup_database "$db" "$previous" "$(sum_of "$BIN.new")"
    if [[ -e $BIN ]]; then
        cp -a "$BIN" "$BIN.previous"
        say "kept the old binary as $BIN.previous ($("$BIN" --version))"
    fi
    mv -f "$BIN.new" "$BIN"
    STAGED=()
    RESTART=no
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
    say "putting the old binary back"
    if [[ -n $BACKUP ]]; then
        stage_restore "$BACKUP" "the new binary is still installed; see $0 rollback"
    fi
    stop_service "the new binary is still installed; see $0 rollback"
    cp -a "$BIN" "$BIN.failed"
    cp -a "$BIN.previous" "$BIN"
    relabel "$BIN"
    if [[ -n $BACKUP ]]; then
        commit_restore "$BACKUP"
    else
        say "this upgrade made no database backup (there was no database), so none is restored"
    fi
    if started; then
        die "rolled back; running the old version again. The failed binary is $BIN.failed"
    fi
    die "rolled back, but $SERVICE still doesn't start: see journalctl -u $SERVICE"
}

cmd_rollback() {
    local database=no
    if [[ ${1:-} == --database ]]; then database=yes; fi
    [[ -x $BIN.previous ]] || die "no previous binary ($BIN.previous)"
    local backup=
    if [[ $database == yes ]]; then
        # Find the backup before changing anything: the one taken when this
        # binary replaced the previous one, of the database the config names.
        local db
        db=$(database_of "$BIN")
        backup=$(matching_backup "$db" "$(sum_of "$BIN.previous")" "$(sum_of "$BIN")")
        [[ -n $backup ]] || die "no backup of $db was taken when $BIN replaced $BIN.previous; nothing was changed"
        stage_restore "$backup" "nothing was changed"
    fi
    say "stopping $SERVICE"
    stop_service "nothing was changed"
    cp -a "$BIN" "$BIN.rolled-back"
    cp -a "$BIN.previous" "$BIN"
    relabel "$BIN"
    say "binary: $("$BIN" --version) (the newer one is $BIN.rolled-back)"
    if [[ -n $backup ]]; then
        commit_restore "$backup"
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
    -h | --help) sed -n '2,32p' "$0" ;;
    *) cmd_install "$@" ;;
esac
