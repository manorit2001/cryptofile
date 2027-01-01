#!/usr/bin/env bash
# Build separately so the simulated key can never replace the normal debug bridge.
set -euo pipefail
scripts/linux-integration.sh bash -ec '
  export XDG_RUNTIME_DIR="$CRYPTOFILE_TEST_ROOT/runtime"
  mkdir -m 700 "$XDG_RUNTIME_DIR"
  cargo rustc --locked --target-dir "$CRYPTOFILE_TEST_ROOT/target" \
    -p vault-bridge --lib --features vault-core/integration-fixtures -- --cfg drive_journey
  export DRIVE_FIXTURE="$PWD/scripts/fixture_drive.py"
  cd client
  dbus-run-session -- bash -es -- "$@"
' exchange "$@" <<'SESSION'
set -euo pipefail
printf test-fixture | gnome-keyring-daemon --unlock --components=secrets
gnome-keyring-daemon --start --components=secrets
xvfb-run -a flutter test --no-pub -d linux integration_test/drive_ffi_test.dart "$@" \
  --dart-define="DRIVE_FIXTURE=$DRIVE_FIXTURE" \
  --dart-define="VAULT_LIBRARY=$CRYPTOFILE_TEST_ROOT/target/debug/libvault_bridge.so"
SESSION
