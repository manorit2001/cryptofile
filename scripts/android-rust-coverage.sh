#!/usr/bin/env bash
# Run after the ordinary emulator test on a disposable x86_64 device, reusing
# its CTAP2 libraries and Flutter flags. Requires rustup component llvm-tools-preview.
# Only linked vault-core src/ lines from this Android debug journey are measured;
# this excludes bridge, dependency and Dart code, other targets and physical keys.
set -euo pipefail
cd "$(dirname "$0")/.."
target=x86_64-linux-android
out="$PWD/target/android-coverage"
rm -f "$out/native.profraw" "$out/native.profdata" "$out/vault-core.info"
lib=libvault_bridge.so
object="$out/$target/debug/$lib"
bin="${ANDROID_NDK_HOME:?}/toolchains/llvm/prebuilt/linux-x86_64/bin"
export TARGET_CC="$bin/${target}24-clang" TARGET_CXX="$bin/${target}24-clang++" TARGET_AR="$bin/llvm-ar"
export CRYPTOFILE_FIDO_LIB="$PWD/target/mobile-fido/$target/lib"
# Use rustc's target profiler runtime and matching host readers. NDK LLVM may differ.
CARGO_TARGET_DIR="$out" CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0 \
  RUSTFLAGS='-C instrument-coverage' cargo rustc --locked -p vault-bridge --lib \
    --features ctap2 --target "$target" --config "target.$target.linker='$TARGET_CC'" \
    -- --cfg android_coverage

main="$PWD/client/android/app/src/main/jniLibs/x86_64/$lib"
debug="$PWD/client/android/app/src/debug/jniLibs/x86_64/$lib"
[[ -f $main && ! -e $debug && ! -e $out/normal.so ]]
mkdir -p "$(dirname "$debug")"
device=emulator-5554
app=org.cryptofile.cryptofile
# The ordinary test uninstalls its APK. Require a fresh sandbox for this run.
installed=$(adb -s "$device" shell pm list packages "$app")
if [[ -n $installed ]]; then
  echo 'Expected a clean test emulator after native_test.dart' >&2
  exit 1
fi
mv "$main" "$out/normal.so"
cleanup() {
  rm -f "$debug"
  mv "$out/normal.so" "$main"
  timeout 90 adb -s "$device" wait-for-device uninstall "$app" >/dev/null || true
}
trap cleanup EXIT
cp "$object" "$debug"
(
  cd client
  bash ../scripts/android-test.sh --rust-coverage "$app" flutter test --no-pub --no-uninstall -d "$device" \
    integration_test/android_rust_coverage.dart "$@"
)
adb -s "$device" exec-out run-as "$app" cat cache/native.profraw >"$out/native.profraw"
llvm="$(rustc --print sysroot)/lib/rustlib/$(rustc --print host-tuple)/bin"
"$llvm/llvm-profdata" merge -sparse "$out/native.profraw" -o "$out/native.profdata"
"$llvm/llvm-cov" export -format=lcov -instr-profile="$out/native.profdata" \
  "$object" "$PWD/src" >"$out/vault-core.info"
awk -F: -v root="$PWD/src/" '
  /^SF:/ && index($0, "SF:" root) != 1 {exit 1}
  /^LH:/ {hit += $2}
  /^LF:/ {total += $2}
  END {
    if (!hit || !total) exit 1
    printf "Android emulator vault-core lines: %d/%d (%.2f%%)\n", hit, total, 100*hit/total
  }' "$out/vault-core.info" | tee -a "${GITHUB_STEP_SUMMARY:-/dev/null}"
