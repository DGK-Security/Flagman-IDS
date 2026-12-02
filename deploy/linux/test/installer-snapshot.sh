#!/usr/bin/env bash
# Isolated tests for installer snapshot behavior; no system paths or systemd.
set -euo pipefail
HERE="$(cd "$(dirname "$0")/.." && pwd)"
. "$HERE/installer-snapshot.sh"
ROOT="$(mktemp -d)"
trap 'rm -rf "$ROOT"' EXIT

fail() { echo "FAIL $*" >&2; exit 1; }
check() { "$@" || fail "$*"; }

BIN="$ROOT/flagmand"
UI="$ROOT/ui"
UNIT="$ROOT/flagman.service"
mkdir -p "$UI" "$ROOT/flagman.service.d"
printf 'old binary\n' > "$BIN"
printf 'old dashboard\n' > "$UI/index.html"
printf 'old unit\n' > "$UNIT"
printf 'operator override\n' > "$ROOT/flagman.service.d/local.conf"
flagman_snapshot_previous "$BIN" "$UI" "$UNIT" || fail 'snapshot failed'
printf 'new binary\n' > "$BIN"
printf 'new dashboard\n' > "$UI/index.html"
printf 'new unit\n' > "$UNIT"
flagman_restore_previous "$BIN" "$UI" "$UNIT" || fail 'restore failed'
check grep -qx 'old binary' "$BIN"
check grep -qx 'old dashboard' "$UI/index.html"
check grep -qx 'old unit' "$UNIT"
check grep -qx 'operator override' "$ROOT/flagman.service.d/local.conf"

# A legacy/no-dashboard installation restores the absence of the UI.
rm -rf "$UI"
flagman_snapshot_previous "$BIN" "$UI" "$UNIT" || fail 'no-UI snapshot failed'
mkdir -p "$UI"; printf 'new dashboard\n' > "$UI/index.html"
flagman_restore_previous "$BIN" "$UI" "$UNIT" || fail 'no-UI restore failed'
[[ ! -e "$UI" ]] || fail 'rollback kept a dashboard that was absent before upgrade'

# Missing unit snapshot or interrupted snapshot marker must refuse before the
# active binary is touched.
printf 'current binary\n' > "$BIN"
printf 'current unit\n' > "$UNIT"
rm -f "$BIN.previous.ready" "$UNIT.previous"
if flagman_restore_previous "$BIN" "$UI" "$UNIT"; then fail 'accepted an incomplete snapshot'; fi
check grep -qx 'current binary' "$BIN"

# Backup failure must not publish a complete marker or change active files.
rm -f "$UNIT"
# (cp reports the missing file; that message is expected here.)
if flagman_snapshot_previous "$BIN" "$UI" "$UNIT" 2>/dev/null; then fail 'accepted missing installed unit'; fi
[[ ! -e "$BIN.previous.ready" ]] || fail 'published marker after backup failure'
check grep -qx 'current binary' "$BIN"
echo 'PASS installer snapshot regression tests'
