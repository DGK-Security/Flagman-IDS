#!/usr/bin/env bash
# Installs Flagman Linux Pro as a systemd service, or upgrades it.
#
#   sudo ./install.sh              install or upgrade, then start
#   sudo ./install.sh --rollback   go back to the version before the last upgrade
#   sudo ./install.sh --uninstall  stop and remove the program (keeps your data)
#
# Two ways to run it:
#
# - From a release package (flagman-linux-pro-<version>-x86_64.tar.gz): the
#   program and dashboard are already built (next to this script, in bin/
#   and ui/). Nothing to compile; only libpcap is needed at run time.
# - From a clone of the repository (deploy/linux/install.sh): it
#   builds first. Needs Rust (rustup), libpcap-dev, and Node.js 20.19+.
#
# Safety:
# - Everything new is prepared and checked before anything is replaced; the
#   new program must start (`flagmand --version`) on this machine first.
# - Replacing is a rename, so an interrupted install never leaves a
#   half-written program.
# - The version it replaces is kept (flagmand.previous, ui.previous). If the
#   upgraded service does not stay up, the previous version is put back.
# - /etc/flagman/flagman.toml is never overwritten, and /var/lib/flagman
#   (database, token) is never deleted, not even by --uninstall.

set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/installer-snapshot.sh"
BIN=/usr/local/bin/flagmand
UI=/usr/share/flagman/ui
CONFIG=/etc/flagman/flagman.toml
UNIT=/etc/systemd/system/flagman.service
UNIT_PREVIOUS="$UNIT.previous"
PREVIOUS_READY="$BIN.previous.ready"
UI_PREVIOUS_ABSENT="$UI.previous.absent"

say() { echo "== $*"; }
die() {
    echo "install.sh: $*" >&2
    exit 1
}

[[ $EUID -eq 0 ]] || die "please run with sudo: sudo $0 $*"
command -v systemctl >/dev/null || die "systemd is required (systemctl not found)"

# True when the service is up and stays up: the same process, active, with
# no automatic restart, for 10 seconds. (With Type=simple, systemd reports
# "active" at each restart attempt, so one look at is-active is not enough.)
service_stays_up() {
    local pid restarts
    sleep 2
    pid="$(systemctl show -p MainPID --value flagman.service)"
    restarts="$(systemctl show -p NRestarts --value flagman.service)"
    [[ "$pid" != 0 ]] || return 1
    for _ in 1 2 3 4 5 6 7 8; do
        sleep 1
        systemctl is-active --quiet flagman.service || return 1
        [[ "$(systemctl show -p MainPID --value flagman.service)" == "$pid" ]] || return 1
        [[ "$(systemctl show -p NRestarts --value flagman.service)" == "$restarts" ]] || return 1
    done
}

restart_service() {
    systemctl daemon-reload
    systemctl reset-failed flagman.service 2>/dev/null || true
    # restart also starts a stopped service.
    systemctl restart flagman.service
}

swap_back_previous() {
    flagman_restore_previous "$BIN" "$UI" "$UNIT" ||
        die "no complete previous binary, dashboard and systemd unit snapshot (or restore failed)"
}

case "${1:-}" in
--uninstall)
    systemctl disable --now flagman.service 2>/dev/null || true
    rm -f "$UNIT" "$UNIT_PREVIOUS" "$UNIT_PREVIOUS.new" "$PREVIOUS_READY" "$PREVIOUS_READY.new" "$UI_PREVIOUS_ABSENT" "$UI_PREVIOUS_ABSENT.new" "$BIN" "$BIN.previous" "$BIN.previous.new" "$BIN.new" "$UNIT.new"
    rm -rf "$UI" "$UI.previous" "$UI.previous.new" "$UI.new" "$UI.rollback-old" "$UI.rollback-new"
    rmdir /usr/share/flagman 2>/dev/null || true
    systemctl daemon-reload
    echo "Removed. Your data is still in /var/lib/flagman and your settings in /etc/flagman."
    echo "To delete them too, see the uninstall section of docs/linux-pro/installation.md."
    exit 0
    ;;
--rollback)
    say "Going back to the previous version"
    swap_back_previous
    restart_service
    if service_stays_up; then
        echo "Now running: $("$BIN" --version)"
        exit 0
    fi
    die "the previous version does not stay up either; see: journalctl -u flagman -n 50"
    ;;
"") ;;
*) die "unknown option $1 (use --rollback or --uninstall)" ;;
esac

# ---- Where the new files come from ------------------------------------------

if [[ -x "$HERE/bin/flagmand" ]]; then
    say "Installing from the release package in $HERE"
    NEW_BIN="$HERE/bin/flagmand"
    NEW_UI="$HERE/ui"
    if [[ -f "$HERE/SHA256SUMS" ]]; then
        (cd "$HERE" && sha256sum --quiet -c SHA256SUMS) ||
            die "the package files do not match SHA256SUMS: download it again"
    fi
else
    PRODUCT="$(cd "$HERE/../.." && pwd)"
    [[ -d "$PRODUCT/core" ]] || die "no bin/flagmand here and no repository around $HERE"
    NEW_BIN="$PRODUCT/core/target/release/flagmand"
    NEW_UI="$PRODUCT/ui/dist"
    # Build as the user who called sudo, so build files are not owned by root.
    BUILDER="${SUDO_USER:-root}"
    # sudo resets PATH, and not every login shell loads rustup's settings
    # (zsh users, `rustup-init --no-modify-path`): load ~/.cargo/env if any.
    as_builder() {
        sudo -u "$BUILDER" -H bash -lc "if [ -f \"\$HOME/.cargo/env\" ]; then . \"\$HOME/.cargo/env\"; fi; $*"
    }
    as_builder "command -v cargo" >/dev/null ||
        die "cargo not found for user $BUILDER: install Rust with rustup (https://rustup.rs), then run this again"
    say "Building the sensor (Rust)"
    as_builder "cd '$PRODUCT/core' && cargo build --release --locked -p flagmand"
    say "Building the dashboard"
    if as_builder "command -v npm" >/dev/null; then
        as_builder "cd '$PRODUCT/ui' && npm ci && npm run build"
    else
        echo "   npm not found: the dashboard is not rebuilt (the API still works)."
    fi
fi

# ---- Check before touching anything ----------------------------------------

say "Checking the new version on this machine"
NEW_VERSION="$("$NEW_BIN" --version 2>&1)" || die "the new program does not run here:
$NEW_VERSION
If a library is missing (libpcap.so.0.8), install it: sudo apt install libpcap0.8t64
(Ubuntu 24.04) or libpcap0.8 (older releases)."
echo "   $NEW_VERSION"
[[ -f "$HERE/flagman.service" && -f "$HERE/flagman.toml" ]] || die "flagman.service or flagman.toml missing next to install.sh"
HAVE_UI=no
[[ -f "$NEW_UI/index.html" ]] && HAVE_UI=yes

# ---- Install ---------------------------------------------------------------

say "Installing"
id flagman >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin flagman
UPGRADE=no
if [[ -f "$BIN" ]]; then
    UPGRADE=yes
    # Keep the replaced version, unless it is the very same program (a
    # reinstall must not erase the real previous version).
    if ! cmp -s "$BIN" "$NEW_BIN"; then
        [[ -f "$UNIT" ]] || die "cannot snapshot the installed systemd unit ($UNIT is missing)"
        flagman_snapshot_previous "$BIN" "$UI" "$UNIT" || die "could not create a complete previous-version snapshot"
        echo "   kept $("$BIN" --version 2>/dev/null || echo 'the old version') as $BIN.previous"
    fi
fi
install -m 0755 "$NEW_BIN" "$BIN.new"
if [[ $HAVE_UI == yes ]]; then
    rm -rf "$UI.new"
    mkdir -p "$(dirname "$UI")"
    cp -r "$NEW_UI" "$UI.new"
    chmod -R a+rX "$UI.new"
fi
mkdir -p /etc/flagman
if [[ -f "$CONFIG" ]]; then
    echo "   keeping your existing $CONFIG"
else
    install -m 0644 "$HERE/flagman.toml" "$CONFIG"
fi
install -m 0644 "$HERE/flagman.service" "$UNIT.new"
# Every new file is in place: switch with renames.
mv -f "$BIN.new" "$BIN"
if [[ $HAVE_UI == yes ]]; then
    rm -rf "$UI.old"
    [[ -d "$UI" ]] && mv "$UI" "$UI.old"
    mv "$UI.new" "$UI"
    rm -rf "$UI.old"
fi
mv -f "$UNIT.new" "$UNIT"

say "Starting"
systemctl enable --quiet flagman.service
restart_service
if ! service_stays_up; then
    echo "The new version did not stay up. Last log lines:" >&2
    journalctl -u flagman.service -n 15 --no-pager >&2 || true
    if [[ $UPGRADE == yes && -f "$PREVIOUS_READY" ]]; then
        say "Putting the previous version back"
        swap_back_previous
        restart_service
        if service_stays_up; then
            die "upgrade failed; the previous version is running again"
        fi
        die "upgrade failed, and the previous version does not stay up either"
    fi
    die "Flagman does not stay up; see the log above, and docs/linux-pro/troubleshooting.md"
fi

systemctl --no-pager --lines=5 status flagman.service | sed 's/#token=[0-9a-f]*/#token=HIDDEN/' || true
echo
echo "Installed: $("$BIN" --version)"
echo "Open the dashboard with this link (keep it private, it contains the access token):"
sudo -u flagman "$BIN" token --config "$CONFIG" 2>/dev/null || echo "   (run: sudo flagmand token)"
