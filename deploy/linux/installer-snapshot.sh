#!/usr/bin/env bash
# Shared file snapshot/restore helpers used by install.sh and the isolated
# regression tests. All inputs are explicit so tests operate only in a temp dir.

flagman_snapshot_previous() {
    local bin=$1 ui=$2 unit=$3 ready="$1.previous.ready"
    rm -f "$ready" "$ready.new" "$bin.previous.new" "$unit.previous.new" "$ui.previous.absent.new" || return 1
    rm -rf "$ui.previous.new" || return 1
    cp -p "$bin" "$bin.previous.new" || return 1
    cp -p "$unit" "$unit.previous.new" || { rm -f "$bin.previous.new"; return 1; }
    if [[ -d "$ui" ]]; then
        cp -a "$ui" "$ui.previous.new" || {
            rm -f "$bin.previous.new" "$unit.previous.new"; rm -rf "$ui.previous.new"; return 1;
        }
    else
        : > "$ui.previous.absent.new" || return 1
    fi
    mv -f "$bin.previous.new" "$bin.previous" || return 1
    mv -f "$unit.previous.new" "$unit.previous" || return 1
    rm -rf "$ui.previous" || return 1
    if [[ -d "$ui.previous.new" ]]; then
        mv "$ui.previous.new" "$ui.previous" || return 1
        rm -f "$ui.previous.absent"
    else
        mv -f "$ui.previous.absent.new" "$ui.previous.absent" || return 1
    fi
    : > "$ready.new" || return 1
    mv -f "$ready.new" "$ready"
}

flagman_restore_previous() {
    local bin=$1 ui=$2 unit=$3 ready="$1.previous.ready"
    [[ -f "$ready" && -f "$bin.previous" && -f "$unit.previous" ]] || return 1
    if [[ ! -d "$ui.previous" && ! -f "$ui.previous.absent" ]]; then return 1; fi
    rm -rf "$ui.rollback-new" || return 1
    install -m 0755 "$bin.previous" "$bin.new" || return 1
    cp -p "$unit.previous" "$unit.new" || { rm -f "$bin.new"; return 1; }
    if [[ -d "$ui.previous" ]]; then
        cp -a "$ui.previous" "$ui.rollback-new" || { rm -f "$bin.new" "$unit.new"; return 1; }
    fi
    mv -f "$bin.new" "$bin" || return 1
    if [[ -d "$ui.rollback-new" ]]; then
        rm -rf "$ui.rollback-old" || return 1
        [[ ! -d "$ui" ]] || mv "$ui" "$ui.rollback-old" || return 1
        if ! mv "$ui.rollback-new" "$ui"; then
            [[ ! -d "$ui.rollback-old" ]] || mv "$ui.rollback-old" "$ui"
            return 1
        fi
        rm -rf "$ui.rollback-old" || return 1
    elif [[ -f "$ui.previous.absent" ]]; then
        rm -rf "$ui" || return 1
    fi
    mv -f "$unit.new" "$unit"
}
