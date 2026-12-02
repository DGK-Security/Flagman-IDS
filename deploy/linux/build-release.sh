#!/usr/bin/env bash
# Builds the Linux Pro release package:
#
#   dist/flagman-linux-pro-<version>-<arch>.tar.gz
#   dist/flagman-linux-pro-<version>-<arch>.tar.gz.sha256
#
# Run it as a normal user from a clone of the repository:
#
#   deploy/linux/build-release.sh            build the package
#   deploy/linux/build-release.sh --check    also run every check first
#                                                    (fmt, Clippy, tests, dashboard)
#
# Needs: Rust (the version in core/rust-toolchain.toml), libpcap-dev,
# Node.js 20.19+. The program is linked against this machine's C library: a
# package built on Ubuntu 24.04 runs on Ubuntu 24.04 and newer.

set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
PRODUCT="$(cd "$HERE/../.." && pwd)"
CORE="$PRODUCT/core"
UI="$PRODUCT/ui"
OUT="$PRODUCT/dist"

if [[ "${1:-}" == "--check" ]]; then
    echo "== Checks"
    (cd "$CORE" && cargo fmt --all -- --check)
    (cd "$CORE" && cargo clippy --workspace --all-targets --locked -- -D warnings)
    (cd "$CORE" && cargo test --workspace --locked)
    (cd "$UI" && npm ci && npm run check && npm test)
    bash "$HERE/test/installer-snapshot.sh"
fi

echo "== Building"
(cd "$CORE" && cargo build --release --locked -p flagmand)
(cd "$UI" && npm ci && npm run build)

VERSION="$("$CORE/target/release/flagmand" --version | awk '{print $2}')"
ARCH="$(uname -m)"
NAME="flagman-linux-pro-$VERSION-$ARCH"
STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT
PKG="$STAGE/$NAME"
mkdir -p "$PKG/bin" "$PKG/docs"

echo "== Assembling $NAME"
install -m 0755 "$CORE/target/release/flagmand" "$PKG/bin/flagmand"
cp -r "$UI/dist" "$PKG/ui"
install -m 0755 "$HERE/install.sh" "$PKG/install.sh"
install -m 0644 "$HERE/installer-snapshot.sh" "$PKG/installer-snapshot.sh"
install -m 0644 "$HERE/flagman.service" "$HERE/flagman.toml" "$PKG/"
mkdir -p "$PKG/tests"
install -m 0755 "$HERE/test/acceptance-auto.sh" "$PKG/tests/acceptance-auto.sh"
install -m 0755 "$HERE/test/installer-snapshot.sh" "$PKG/tests/installer-snapshot.sh"
cp "$PRODUCT/docs/linux-pro/"*.md "$PKG/docs/"
install -m 0644 "$PRODUCT/CHANGELOG.md" "$PKG/docs/CHANGELOG.md"
# The licence and the third-party notices must travel with the binary.
install -m 0644 "$PRODUCT/LICENSE" "$PRODUCT/THIRD_PARTY_NOTICES.md" "$PKG/"
cat >"$PKG/README.txt" <<EOF
Flagman Linux Pro $VERSION (release candidate, for testing)

Install or upgrade:   sudo ./install.sh
Go back one version:  sudo ./install.sh --rollback
Remove (keeps data):  sudo ./install.sh --uninstall

Read docs/installation.md first, then docs/acceptance-checklist.md.
On a test machine, after installing: sudo tests/acceptance-auto.sh .
EOF

COMMIT="$(git -C "$PRODUCT" rev-parse HEAD 2>/dev/null || echo unknown)"
DIRTY="$(git -C "$PRODUCT" status --porcelain 2>/dev/null | wc -l | tr -d ' ')"
cat >"$PKG/BUILD-INFO.txt" <<EOF
name: $NAME
version: $VERSION
git commit: $COMMIT
uncommitted changes at build time: $DIRTY files
built on: $(sed -n 's/^PRETTY_NAME="\(.*\)"$/\1/p' /etc/os-release), $(uname -srm)
C library: $(ldd --version | head -1)
rustc: $(cd "$CORE" && rustc --version)
cargo: $(cd "$CORE" && cargo --version)
node: $(node --version)
npm: $(npm --version)
libpcap (build): $(dpkg-query -W -f='${Version}' libpcap-dev 2>/dev/null || echo unknown)
libraries linked directly: $(readelf -d "$PKG/bin/flagmand" | sed -n 's/.*Shared library: \[\(.*\)\]/\1/p' | tr '\n' ' ')
EOF

SUMS="$(cd "$PKG" && find . -type f -print0 | sort -z | xargs -0 sha256sum)"
printf '%s\n' "$SUMS" >"$PKG/SHA256SUMS"

# Nothing that must not ship: databases, tokens, source maps, environment
# files, editor or OS leftovers.
if find "$PKG" \( -name '*.db' -o -name '*.db-*' -o -name '*.sqlite*' -o -name 'api-token' \
    -o -name '*.map' -o -name '.env*' -o -name '.DS_Store' -o -name '*~' \) | grep -q .; then
    echo "refusing to package: unexpected files found" >&2
    exit 1
fi

mkdir -p "$OUT"
# Reproducible archive: fixed order, owner and modification time.
STAMP="$(git -C "$PRODUCT" log -1 --format=%ct 2>/dev/null || date +%s)"
tar --sort=name --owner=0 --group=0 --numeric-owner --mtime="@$STAMP" \
    -C "$STAGE" -czf "$OUT/$NAME.tar.gz" "$NAME"
(cd "$OUT" && sha256sum "$NAME.tar.gz" >"$NAME.tar.gz.sha256")

echo "== Done"
ls -l "$OUT/$NAME.tar.gz"
cat "$OUT/$NAME.tar.gz.sha256"
