#!/bin/sh
# Invoked by the Flutter Runner target before linking.
set -eu
cd "$(dirname "$0")/.."
export PATH="${CARGO_HOME:-$HOME/.cargo}/bin:$PATH"
export CARGO_TARGET_DIR="${TARGET_TEMP_DIR:?}/cargo"
set --
for arch in ${ARCHS:?}; do
    case "${PLATFORM_NAME:?}:$arch" in
        macosx:arm64) target=aarch64-apple-darwin ;;
        macosx:x86_64) target=x86_64-apple-darwin ;;
        iphoneos:arm64) target=aarch64-apple-ios ;;
        iphonesimulator:arm64) target=aarch64-apple-ios-sim ;;
        iphonesimulator:x86_64) target=x86_64-apple-ios ;;
        *) echo "Unsupported Rust target: $PLATFORM_NAME $arch" >&2; exit 2 ;;
    esac
    features=""
    if [ "$PLATFORM_NAME" = iphoneos ]; then
        prefix="${CRYPTOFILE_FIDO_ROOT:-$PWD/target/mobile-fido}/$target"
        bash scripts/mobile-fido.sh "$target" "$prefix"
        export CRYPTOFILE_FIDO_LIB="$prefix/lib"
        features="--features=ctap2"
    fi
    cargo rustc --lib --crate-type staticlib $features --frozen -p vault-bridge --release --target "$target"
    set -- "$@" "$CARGO_TARGET_DIR/$target/release/libvault_bridge.a"
done
xcrun lipo -create "$@" -output "${SCRIPT_OUTPUT_FILE_0:?}"
