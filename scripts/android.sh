#!/bin/sh
# Build the Flutter FFI library with a Linux Android NDK.
set -eu
cd "$(dirname "$0")/.."
# Gradle excludes src/debug from profile and release, even when invoked directly.
journey=client/android/app/src/debug/jniLibs/x86_64
if [ "${CF_DRIVE_JOURNEY:-0}" = 1 ]; then
  if [ "${CI:-}:${1:-}" != true:x86_64 ] || [ -e client/android/app/src/main/jniLibs/x86_64/libvault_bridge.so ]; then
    echo 'Drive journeys require a fresh CI checkout and the x86_64 emulator' >&2
    exit 2
  fi
  rm -f "$journey/libvault_bridge.so"
elif [ -e "$journey/libvault_bridge.so" ]; then
  echo 'Discard the Drive journey checkout before building normally' >&2
  exit 2
fi
if [ "${1:-}" = release ]; then
  : "${CRYPTOFILE_ANDROID_KEYSTORE:?set the release keystore path}"
  : "${CRYPTOFILE_ANDROID_KEY_ALIAS:?set the release key alias}"
  : "${CRYPTOFILE_ANDROID_STORE_PASSWORD:?set the keystore password}"
  : "${CRYPTOFILE_ANDROID_KEY_PASSWORD:?set the key password}"
  : "${CRYPTOFILE_ANDROID_PUBLISHER_SHA256:?set the installed app signing certificate SHA-256}"
  CRYPTOFILE_ANDROID_KEYSTORE=$(realpath "$CRYPTOFILE_ANDROID_KEYSTORE")
  export CRYPTOFILE_ANDROID_KEYSTORE CRYPTOFILE_ANDROID_KEY_ALIAS CRYPTOFILE_ANDROID_STORE_PASSWORD CRYPTOFILE_ANDROID_KEY_PASSWORD
  case "$CRYPTOFILE_ANDROID_KEY_ALIAS" in androiddebugkey) echo 'Debug signing is not allowed' >&2; exit 1 ;; esac
  case "$CRYPTOFILE_ANDROID_KEYSTORE" in *debug.keystore) echo 'Debug signing is not allowed' >&2; exit 1 ;; esac
  cert=$(keytool -exportcert -keystore "$CRYPTOFILE_ANDROID_KEYSTORE" -alias "$CRYPTOFILE_ANDROID_KEY_ALIAS" -storepass:env CRYPTOFILE_ANDROID_STORE_PASSWORD | openssl x509 -inform DER -outform PEM) || exit 1
  subject=$(printf '%s\n' "$cert" | openssl x509 -noout -subject)
  case "$subject" in *'Android Debug'*) echo 'Debug certificate is not allowed' >&2; exit 1 ;; esac
  fingerprint=$(printf '%s\n' "$cert" | openssl x509 -outform DER | openssl dgst -sha256 -binary | openssl base64 -A | tr '+/' '-_' | tr -d '=')
  expected=$(printf '%s' "$CRYPTOFILE_ANDROID_PUBLISHER_SHA256" | tr -d ':' | tr '[:lower:]' '[:upper:]')
  actual=$(printf '%s\n' "$cert" | openssl x509 -outform DER | openssl dgst -sha256 | cut -d ' ' -f 2 | tr '[:lower:]' '[:upper:]')
  [ ${#expected} -eq 64 ] && [ "$expected" = "$actual" ] || { echo 'Publisher SHA-256 does not match the release signing certificate' >&2; exit 1; }
  platforms=
  [ ! -f client/android/app/src/main/jniLibs/arm64-v8a/libvault_bridge.so ] || platforms=android-arm64
  if [ -f client/android/app/src/main/jniLibs/x86_64/libvault_bridge.so ]; then
    platforms=${platforms:+$platforms,}android-x64
  fi
  [ -n "$platforms" ] || { echo 'Build an arm64-v8a or x86_64 native library first' >&2; exit 1; }
  cd client
  exec flutter build apk --release "--target-platform=$platforms" --dart-define=CRYPTOFILE_PASSKEY_RP=cryptofile-app.github.io "--dart-define=CRYPTOFILE_ANDROID_ORIGIN=android:apk-key-hash:$fingerprint"
fi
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
if [ "${CF_DRIVE_JOURNEY:-0}" = 1 ]; then
  export CARGO_TARGET_DIR="$PWD/target/android-drive-journey"
  cargo rustc --locked -p vault-bridge --lib --target "$target" --config "target.$target.linker='$TARGET_CC'" \
    --features vault-core/integration-fixtures -- --cfg drive_journey
  mkdir -p "$journey"
  cp "$CARGO_TARGET_DIR/$target/debug/libvault_bridge.so" "$journey/"
  exit 0
fi
prefix="${CRYPTOFILE_FIDO_ROOT:-$PWD/target/mobile-fido}/$target"
bash scripts/mobile-fido.sh "$target" "$prefix"
export CRYPTOFILE_FIDO_LIB="$prefix/lib"
cargo build --features ctap2 --locked -p vault-bridge --release --target "$target" --config "target.$target.linker='$TARGET_CC'"
out=client/android/app/src/main/jniLibs/${1:-arm64-v8a}
mkdir -p "$out"
cp "${CARGO_TARGET_DIR:-target}/$target/release/libvault_bridge.so" "$out/"
