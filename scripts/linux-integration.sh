#!/usr/bin/env bash
# Isolate native diagnostics and application data for the entire process tree.
set -euo pipefail
if (( $# == 0 )); then
    echo "usage: $0 command [args...]" >&2
    exit 2
fi

root=$(mktemp -d /tmp/cryptofile-test.XXXXXXXXXX)
trap 'rm -rf -- "$root"' EXIT
export CARGO_HOME="${CARGO_HOME:-$HOME/.cargo}" RUSTUP_HOME="${RUSTUP_HOME:-$HOME/.rustup}"
export PUB_CACHE="${PUB_CACHE:-$HOME/.pub-cache}"
export HOME="$root/home" XDG_CONFIG_HOME="$root/config" XDG_CACHE_HOME="$root/cache"
export XDG_STATE_HOME="$root/state" XDG_DATA_HOME="$root/data"
export CRYPTOFILE_TEST_ROOT="$root"
logs="$HOME/.local/state/cryptofile/diagnostics"
mkdir -p "$logs" "$XDG_STATE_HOME" "$XDG_DATA_HOME" "$XDG_CONFIG_HOME" "$XDG_CACHE_HOME"
echo sentinel > "$logs/events.jsonl"

status=0
"$@" || status=$?
if ! echo sentinel | cmp -s - "$logs/events.jsonl"; then
    echo 'Test changed the simulated user diagnostics log' >&2
    exit 1
fi
exit "$status"
