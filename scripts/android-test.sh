#!/usr/bin/env bash
# Flutter's Android integration runner needs DDS even without a debugger.
set -euo pipefail
coverage_app=
if [[ $1 == --rust-coverage ]]; then
    coverage_app=$2
    shift 2
fi
log=$(mktemp)
trap 'rm -f "$log"' EXIT
if "$@" 2>&1 | tee "$log"; then
    exit 0
else
    status=$?
fi
if ! grep -Eq '(^|[^0-9])0 tests passed, 1 failed\.' "$log"; then
    exit "$status"
fi
if ! grep -Fq 'Failed to start Dart Development Service' "$log"; then
    # Match only the coverage entrypoint failing to load, never a running test.
    disconnect='Failed to load "[^"]*/integration_test/android_rust_coverage\.dart": getVersion: \(112\) Service has disappeared$'
    if [[ -z $coverage_app ]] || ! grep -Eq "$disconnect" "$log"; then
        exit "$status"
    fi
fi

echo 'Flutter lost its service before tests started. Checking the emulator and retrying once.'
if [[ -n $coverage_app ]]; then
    timeout 90 adb -s emulator-5554 wait-for-device
    # --no-uninstall retains the APK and its private LLVM profile even on failure.
    installed=$(adb -s emulator-5554 shell pm list packages "$coverage_app")
    if [[ $installed == "package:$coverage_app" ]]; then
        adb -s emulator-5554 uninstall "$coverage_app"
    elif [[ -n $installed ]]; then
        exit "$status"
    fi
    # The transport can already look online again after the VM disconnects.
    adb -s emulator-5554 reconnect
else
    adb -s emulator-5554 reconnect offline
fi
timeout 90 adb -s emulator-5554 wait-for-device
"$@"
