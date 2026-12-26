#!/bin/sh
# Build the Flutter FFI library with a Linux Android NDK.
set -eu
cd "$(dirname "$0")/.."
bin="${ANDROID_NDK_HOME:?set ANDROID_NDK_HOME to the Android NDK}/toolchains/llvm/prebuilt/linux-x86_64/bin"
if ! command -v cmake >/dev/null; then
  export PATH="$ANDROID_NDK_HOME/../../cmake/3.22.1/bin:$PATH"
fi
case ${1:-arm64-v8a} in
  arm64-v8a) target=aarch64-linux-android ;;
  x86_64) target=x86_64-linux-android ;;
  *) echo 'Expected arm64-v8a or x86_64' >&2; exit 2 ;;
esac
export TARGET_CC="$bin/$target"24-clang TARGET_CXX="$bin/$target"24-clang++ TARGET_AR="$bin/llvm-ar"
prefix="${CRYPTOFILE_FIDO_ROOT:-$PWD/target/mobile-fido}/$target"
bash scripts/mobile-fido.sh "$target" "$prefix"
export CRYPTOFILE_FIDO_LIB="$prefix/lib"
cargo build --features ctap2 --locked -p vault-bridge --release --target "$target" --config "target.$target.linker='$TARGET_CC'"
out=client/android/app/src/main/jniLibs/${1:-arm64-v8a}
mkdir -p "$out"
cp "${CARGO_TARGET_DIR:-target}/$target/release/libvault_bridge.so" "$out/"
