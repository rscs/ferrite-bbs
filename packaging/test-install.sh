#!/usr/bin/env bash
# Tests for install.sh's upgrade, recovery, and rollback, run against a
# scratch root (FERRITE_INSTALL_ROOT) with stand-ins for systemctl, runuser,
# and the rest, and fake binaries. Linux only; needs no root, and changes
# nothing outside a temporary directory.
#
#   packaging/test-install.sh
#
# Every scenario puts the database at a custom path (not /var/lib), as the
# config may.

set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
INSTALL=$HERE/install.sh
FAILS=0
ROOT_USER=no
if [[ $(id -u) -eq 0 ]]; then ROOT_USER=yes; fi

ok() { echo "ok   $*"; }
bad() { echo "FAIL $*"; FAILS=$((FAILS + 1)); }
expect() {
    local what=$1
    shift
    if "$@"; then ok "$what"; else bad "$what"; fi
}

# A fake ferrite-bbs: its version, a config check, the database path, and
# readiness. A "broken" one fails to start (see the systemctl stand-in); an
# "unready" one runs but never becomes ready.
fake_binary() {
    cat <<EOF
#!/usr/bin/env bash
# fake ferrite-bbs $1 ${2:-}
case "\$*" in
    --version) echo "ferrite-bbs $1" ;;
    "help ready") exit 0 ;;
    *" ready --wait "*) if grep -q '^# fake .* unready$' "\$0"; then exit 1; fi ;;
    *"check-config --database") echo "\$FAKE_DB" ;;
    *check-config) exit 0 ;;
esac
EOF
}

shim() {
    printf '#!/usr/bin/env bash\n%s\n' "$2" > "$T/shims/$1"
    chmod +x "$T/shims/$1"
}

# A scratch root with version 1 installed and running, its database (holding
# "v1-data") at srv/bbs/ferrite.db.
setup() {
    T=$(mktemp -d)
    R=$T/root
    DB=$R/srv/bbs/ferrite.db
    BIN=$R/usr/bin/ferrite-bbs
    mkdir -p "$R/usr/bin" "$R/etc/ferrite-bbs" "$R/srv/bbs" "$R/etc/systemd/system" \
        "$T/shims" "$T/state"
    touch "$R/etc/ferrite-bbs/ferrite.toml" "$R/etc/ferrite-bbs/routes.toml"
    cp "$HERE/systemd/ferrite-bbs.service" "$R/etc/systemd/system/"
    fake_binary 1.0 > "$BIN"
    fake_binary 2.0 > "$T/v2"
    fake_binary 2.0 broken > "$T/v2-broken"
    fake_binary 2.0 unready > "$T/v2-unready"
    chmod +x "$BIN" "$T/v2" "$T/v2-broken" "$T/v2-unready"
    echo v1-data > "$DB"
    echo active > "$T/state/service"
    shim systemctl '
s=$STATE/service
case $1 in
    is-active) [[ $(cat "$s") == active ]] ;;
    stop)
        if [[ -f $STATE/stop-fails ]]; then exit 1; fi
        if [[ ! -f $STATE/stop-ignored ]]; then echo inactive > "$s"; fi ;;
    start)
        if grep -q broken "$FERRITE_INSTALL_ROOT/usr/bin/ferrite-bbs"; then
            echo migrated > "$FAKE_DB"   # it upgraded the database, then died
            echo failed > "$s"
        else
            echo active > "$s"
        fi ;;
esac'
    shim runuser 'shift 3; exec "$@"'
    shim install 'a=(); while (($#)); do case $1 in -o|-g) shift 2 ;; *) a+=("$1"); shift ;; esac; done
exec /usr/bin/install "${a[@]}"'
    for s in journalctl getent id chown restorecon; do shim "$s" 'exit 0'; done
    export FERRITE_INSTALL_ROOT=$R FERRITE_START_WAIT=0 FAKE_DB=$DB STATE=$T/state
    export PATH=$T/shims:$PATH
}

teardown() {
    chmod -R u+rwX "$T" 2>/dev/null || true
    rm -rf "$T"
}

run_install() { "$INSTALL" "$@" > "$T/out" 2>&1; }
contents() { [[ $(cat "$1") == "$2" ]]; }
version() { grep -q "fake ferrite-bbs $1" "$BIN"; }
active() { contents "$T/state/service" active; }
backups() { find "$R/srv/bbs/backups" -mindepth 1 -maxdepth 1 -type d -name '2*' 2>/dev/null | sort; }
sum() { sha256sum < "$1" | cut -d' ' -f1; }

# An old backup of the same database that has nothing to do with this upgrade.
unrelated_backup() {
    local dir=$R/srv/bbs/backups/$1
    mkdir -p "$dir"
    echo unrelated > "$dir/ferrite.db"
    (cd "$dir" && sha256sum ferrite.db > SHA256SUMS)
    printf 'database=%s\nprevious=%s\nupgrade=%s\n' "$DB" aaaa bbbb > "$dir/manifest"
}

echo "# an upgrade backs up the database the config names"
setup
expect "upgrade succeeds" run_install "$T/v2"
expect "the new binary is installed" version 2.0
expect "the old one is kept" grep -q "fake ferrite-bbs 1.0" "$BIN.previous"
b=$(backups)
expect "one backup, beside the database" test "$(echo "$b" | wc -l)" -eq 1 -a -n "$b"
expect "nothing under /var/lib" test ! -e "$R/var/lib/ferrite-bbs/backups"
expect "the backup holds the database" contents "$b/ferrite.db" v1-data
expect "the manifest names the database" grep -qx "database=$DB" "$b/manifest"
expect "and the binaries" grep -qx "previous=$(sum "$BIN.previous")" "$b/manifest"
expect "both of them" grep -qx "upgrade=$(sum "$BIN")" "$b/manifest"
expect "running again" active
teardown

echo "# a failed start restores this upgrade's own backup, not another"
setup
unrelated_backup 20200101T000000Z
expect "the upgrade reports failure" bash -c '! "$0" "$1" > /dev/null 2>&1' "$INSTALL" "$T/v2-broken"
expect "the old binary is back" version 1.0
expect "the database is this upgrade's backup" contents "$DB" v1-data
replaced=$(find "$R/srv/bbs/backups" -maxdepth 1 -name 'replaced-*' | head -n 1)
expect "the migrated database is kept" contents "$replaced/ferrite.db" migrated
expect "the failed binary is kept" grep -q broken "$BIN.failed"
expect "running the old version" active
teardown

echo "# an upgrade that runs but never becomes ready is rolled back"
setup
expect "the upgrade reports failure" bash -c '! "$0" "$1" > /dev/null 2>&1' "$INSTALL" "$T/v2-unready"
expect "the old binary is back" version 1.0
expect "the database is this upgrade's backup" contents "$DB" v1-data
expect "running the old version" active
teardown

echo "# a stop that fails changes nothing"
for how in stop-fails stop-ignored; do
    setup
    touch "$T/state/$how"
    expect "$how: the upgrade refuses" bash -c '! "$0" "$1" > /dev/null 2>&1' "$INSTALL" "$T/v2"
    expect "$how: the old binary stays" version 1.0
    expect "$how: nothing staged is left" test ! -e "$BIN.new"
    expect "$how: no backup was made" test -z "$(backups)"
    expect "$how: the database is untouched" contents "$DB" v1-data
    teardown
done

if [[ $ROOT_USER == no ]]; then
    echo "# a backup that fails starts the old service again"
    setup
    chmod 000 "$DB"
    expect "the upgrade refuses" bash -c '! "$0" "$1" > /dev/null 2>&1' "$INSTALL" "$T/v2"
    chmod 644 "$DB"
    expect "the old binary stays" version 1.0
    expect "nothing staged is left" test ! -e "$BIN.new"
    expect "running again" active
    expect "the database is untouched" contents "$DB" v1-data
    teardown
fi

echo "# rollback --database restores the backup its upgrade made"
setup
run_install "$T/v2"
echo v2-data > "$DB"   # mail that arrived after the upgrade
unrelated_backup 20991231T000000Z
expect "rollback succeeds" run_install rollback --database
expect "the old binary is back" version 1.0
expect "the matching backup is restored, not the newest" contents "$DB" v1-data
replaced=$(find "$R/srv/bbs/backups" -maxdepth 1 -name 'replaced-*' | head -n 1)
expect "the newer database is kept" contents "$replaced/ferrite.db" v2-data
expect "running" active
teardown

echo "# rollback --database without a matching backup changes nothing"
setup
run_install "$T/v2"
rm -rf "$(backups)"
unrelated_backup 20200101T000000Z
echo v2-data > "$DB"
expect "rollback refuses" bash -c '! "$0" rollback --database > /dev/null 2>&1' "$INSTALL"
expect "the new binary stays" version 2.0
expect "the database is untouched" contents "$DB" v2-data
expect "still running" active
teardown

echo "# a damaged backup changes nothing"
setup
run_install "$T/v2"
echo v2-data > "$DB"
echo junk > "$(backups)/ferrite.db"
expect "rollback refuses" bash -c '! "$0" rollback --database > /dev/null 2>&1' "$INSTALL"
expect "the new binary stays" version 2.0
expect "the database is untouched" contents "$DB" v2-data
expect "still running" active
teardown

if [[ $ROOT_USER == no ]]; then
    echo "# a restore that can't be copied changes nothing"
    setup
    run_install "$T/v2"
    echo v2-data > "$DB"
    chmod a-w "$R/srv/bbs"
    expect "rollback refuses" bash -c '! "$0" rollback --database > /dev/null 2>&1' "$INSTALL"
    chmod u+w "$R/srv/bbs"
    expect "the new binary stays" version 2.0
    expect "the database is untouched" contents "$DB" v2-data
    expect "nothing staged is left" test ! -e "$DB.restoring"
    expect "still running" active
    teardown
fi

if (( FAILS )); then
    echo "$FAILS failed"
    exit 1
fi
echo "all passed"
