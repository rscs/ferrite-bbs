#!/usr/bin/env bash
# Runs a built ferrite-bbs for real, once: the artifact an operator would
# install (F137). Checks its build identity against the checkout, checks the
# example config, then starts it on a temporary config and database
# (isolated, loopback only), waits until it's ready, asks its status, and
# stops it. Linux; no root; nothing outside a temporary directory.
#
#   packaging/smoke-release.sh target/release/ferrite-bbs

set -euo pipefail

BIN=$(realpath "${1:?usage: smoke-release.sh BINARY}")
HERE=$(cd "$(dirname "$0")" && pwd)
T=$(mktemp -d)
PID=
cleanup() {
    if [[ -n $PID ]]; then kill "$PID" 2>/dev/null || true; wait "$PID" 2>/dev/null || true; fi
    rm -rf "$T"
}
trap cleanup EXIT

fail() { echo "FAIL $*"; exit 1; }
ok() { echo "ok   $*"; }

# The build says what it was built from.
version=$("$BIN" --version)
echo "$version"
# The checkout's revision, or FERRITE_BUILD_REV where there's no git (the
# build takes the same).
rev=${FERRITE_BUILD_REV:-$(git -C "$HERE" rev-parse --short=12 HEAD 2>/dev/null || true)}
[[ -n $rev ]] || fail "can't tell this checkout's revision (no git, and no FERRITE_BUILD_REV)"
[[ $version == *"($rev"* ]] || fail "--version names revision $rev"
ok "--version names revision $rev"

# The example config loads.
"$BIN" --config "$HERE/ferrite.toml.example" check-config > "$T/check" ||
    fail "the example config: $(cat "$T/check")"
ok "the example config checks"

# A real start on a temporary station.
port=$(( 20000 + RANDOM % 20000 ))
cat > "$T/ferrite.toml" <<EOF
[station]
callsign = "Q1ABC"
isolated = true
[paths]
data_dir = "$T/data"
[admin]
socket = "$T/admin.sock"
[telnet]
listen = ["127.0.0.1:$port"]
EOF
db=$("$BIN" --config "$T/ferrite.toml" check-config --database)
[[ $db == "$T/data/ferrite.db" ]] || fail "check-config --database says $db"
ok "the database is where the config says"
"$BIN" --config "$T/ferrite.toml" run > "$T/log" 2>&1 &
PID=$!
"$BIN" --config "$T/ferrite.toml" ready --wait 30 || fail "never ready: $(cat "$T/log")"
ok "it starts and becomes ready"
"$BIN" --config "$T/ferrite.toml" status > "$T/status" || fail "status"
grep -q "build      .*$rev" "$T/status" || fail "status names the build: $(cat "$T/status")"
grep -q "127.0.0.1:$port" "$T/status" || fail "status lists the telnet listener"
ok "status names the build and the listener"
[[ -f $db ]] || fail "no database at $db"
ok "the database was made"
kill "$PID"
wait "$PID" 2>/dev/null || true
PID=
ok "it stops"
echo "smoke test passed"
