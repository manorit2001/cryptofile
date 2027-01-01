#!/usr/bin/env bash
# Flutter's Android integration runner needs DDS even without a debugger.
set -euo pipefail
log=$(mktemp)
trap 'rm -f "$log"' EXIT
if "$@" 2>&1 | tee "$log"; then
    exit 0
else
    status=$?
fi
if ! grep -Fq 'Failed to start Dart Development Service' "$log" ||
   ! grep -Eq '(^|[^0-9])0 tests passed, 1 failed\.' "$log"; then
    exit "$status"
fi

echo 'DDS failed before tests started. Checking the emulator and retrying once.'
adb -s emulator-5554 reconnect offline
timeout 90 adb -s emulator-5554 wait-for-device
"$@"
