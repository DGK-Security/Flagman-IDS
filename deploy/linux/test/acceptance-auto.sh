#!/usr/bin/env bash
# shellcheck disable=SC2016 # the checks are single-quoted on purpose, see check()
# The automatable lines of docs/linux-pro/acceptance-checklist.md.
# Run it after installing from the package, on a TEST machine: it restarts
# and kills the service, edits /etc/flagman/flagman.toml for a moment (and
# puts it back), replaces the database with a backup taken seconds before
# (the replaced files are moved to /root/accept-aside), and uninstalls and
# reinstalls. Prints PASS or FAIL per line.
#
#   sudo ./acceptance-auto.sh /path/to/flagman-linux-pro-<version>-x86_64
P="$(cd "${1:-.}" && pwd)"
[[ -x "$P/install.sh" && -x "$P/bin/flagmand" ]] || { echo "usage: sudo $0 PACKAGE_DIR (the unpacked release package)" >&2; exit 2; }
[[ $EUID -eq 0 ]] || { echo "run with sudo" >&2; exit 2; }
# Each check is a shell expression, in single quotes on purpose: it is
# evaluated later by check(), as root.
pass=0; fail=0
check() { if eval "$2" >/dev/null 2>&1; then echo "PASS $1"; pass=$((pass+1)); else echo "FAIL $1"; fail=$((fail+1)); fi; }
pid() { systemctl show -p MainPID --value flagman; }
check "A3 active and enabled" '[ "$(systemctl is-active flagman)" = active ] && [ "$(systemctl is-enabled flagman)" = enabled ]'
check "A4 runs as flagman" '[ "$(ps -o user= -p $(pid))" = flagman ]'
check "A5 capabilities 0x3000" 'grep -q "^CapEff:.*0000000000003000" /proc/$(pid)/status && grep -q "^CapBnd:.*0000000000003000" /proc/$(pid)/status'
check "A6 file owners and modes" '[ "$(stat -c %U:%a /var/lib/flagman)" = flagman:750 ] && [ "$(stat -c %U:%a /var/lib/flagman/api-token)" = flagman:600 ] && [ "$(stat -c %U:%a /var/lib/flagman/flagman.db)" = flagman:600 ]'
check "A7 listens on 127.0.0.1:8750 only" 'grep -qi ":222E 00000000:0000 0A" /proc/net/tcp && grep -i ":222E 00000000:0000 0A" /proc/net/tcp | grep -q "0100007F:222E" && ! grep -i " 00000000:222E " /proc/net/tcp'
echo "     A8 exposure: $(systemd-analyze security flagman --no-pager 2>/dev/null | tail -1)"
check "A9 no ERROR and no token in the log" '! journalctl -u flagman -o cat --no-pager | grep -qE "ERROR|#token="'
check "B3 API refuses without token (401)" '[ "$(curl -s -o /dev/null -w %{http_code} http://127.0.0.1:8750/api/health)" = 401 ]'
# shellcheck disable=SC2034 # used inside the eval strings below
TOK=$(cat /var/lib/flagman/api-token)
check "B3b API answers with token (200)" '[ "$(curl -s -o /dev/null -w %{http_code} -H "Authorization: Bearer $TOK" http://127.0.0.1:8750/api/health)" = 200 ]'
check "D1 restart" 'systemctl restart flagman && sleep 3 && [ "$(systemctl is-active flagman)" = active ]'
check "D2 clean stop exit 0" 'systemctl stop flagman && [ "$(systemctl show -p ExecMainStatus --value flagman)" = 0 ] && journalctl -u flagman -o cat -n 5 --no-pager | grep -q "0 not saved, 0 uncertain"'
check "D3 kill -9 is restarted" 'systemctl start flagman && sleep 2 && kill -9 $(pid) && sleep 7 && [ "$(systemctl is-active flagman)" = active ]'
cp /etc/flagman/flagman.toml /root/good.toml
sed -i "s/^min_tcp_ports = 20/min_tcp_port = 5/" /etc/flagman/flagman.toml
check "E1 typo refused, named" 'systemctl restart flagman; sleep 2; journalctl -u flagman -o cat -n 20 --no-pager | grep -q "unknown field .min_tcp_port."'
cp /root/good.toml /etc/flagman/flagman.toml; systemctl reset-failed flagman
sed -i "s/^interface = .*/interface = \"nosuch0\"/" /etc/flagman/flagman.toml
check "E2 missing interface named" 'systemctl restart flagman; sleep 2; journalctl -u flagman -o cat -n 20 --no-pager | grep -q "nosuch0 does not exist"'
cp /root/good.toml /etc/flagman/flagman.toml; systemctl reset-failed flagman; systemctl start flagman; sleep 2
check "F1 check-db ok" 'flagmand check-db | grep -q "Integrity: ok"'
# shellcheck disable=SC2034 # used inside the eval strings below
B=/root/accept-$(date +%s).db
check "F2 hot backup" 'flagmand backup --to $B'
check "F3 restore" 'systemctl stop flagman && mkdir -p /root/accept-aside && mv /var/lib/flagman/flagman.db* /root/accept-aside/ && install -o flagman -g flagman -m 0600 $B /var/lib/flagman/flagman.db && systemctl start flagman && sleep 2 && flagmand check-db | grep -q "Integrity: ok" && [ "$(systemctl is-active flagman)" = active ]'
# shellcheck disable=SC2034 # used inside the eval strings below
SNAPSHOT_BEFORE=$(sha256sum /usr/local/bin/flagmand.previous /usr/share/flagman/ui.previous /etc/systemd/system/flagman.service.previous /usr/local/bin/flagmand.previous.ready 2>/dev/null || true)
check "G1 same-version reinstall preserves previous snapshot and data" 'cd $P && ./install.sh > /root/reinstall.log 2>&1 && ! grep -q "kept flagmand" /root/reinstall.log && grep -q "keeping your existing" /root/reinstall.log && [ "$(sha256sum /usr/local/bin/flagmand.previous /usr/share/flagman/ui.previous /etc/systemd/system/flagman.service.previous /usr/local/bin/flagmand.previous.ready 2>/dev/null || true)" = "$SNAPSHOT_BEFORE" ]'
# shellcheck disable=SC2034 # used inside the eval strings below
TOKEN_BEFORE=$(sha256sum /var/lib/flagman/api-token)
check "H1 uninstall keeps data and removes rollback snapshots" 'cd $P && ./install.sh --uninstall && [ ! -e /usr/local/bin/flagmand ] && [ ! -e /usr/local/bin/flagmand.previous.ready ] && [ ! -e /etc/systemd/system/flagman.service.previous ] && [ -f /var/lib/flagman/flagman.db ] && [ -f /etc/flagman/flagman.toml ]'
check "H2 reinstall after uninstall keeps token and data" 'cd $P && ./install.sh >/dev/null 2>&1 && [ "$(sha256sum /var/lib/flagman/api-token)" = "$TOKEN_BEFORE" ] && flagmand check-db | grep -q "Integrity: ok"'
echo "passed $pass, failed $fail"
