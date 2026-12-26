#!/usr/bin/env bash
set -euo pipefail
if [[ $# != 2 || $2 != /* ]]; then
  echo "usage: $0 <rust-target> <absolute-prefix>" >&2; exit 2
fi
target=$1 prefix=$2
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d "${TMPDIR:-/tmp}/mobile-fido.XXXXXXXX")
trap 'rm -rf "$work"' EXIT
cache="$here/../target/mobile-fido/downloads"
mkdir -p "$prefix" "$cache"
stamp="$target"$'\n'"$(shasum -a 256 "$0" "$here/fido/CMakeLists.txt" "$here/fido/hid-stub.c")"
if [[ -f $prefix/.built && $(<"$prefix/.built") == "$stamp" && -s $prefix/lib/libfido2.a && -s $prefix/lib/libcbor.a && -s $prefix/lib/libcrypto.a ]]; then exit 0; fi
rm -f "$prefix/.built"
download() {
  local url=$1 sum=$2 file=$3
  if [[ -f $cache/$sum ]]; then
    cp "$cache/$sum" "$file"
  else
    curl -fsSL --retry 3 --max-time 180 "$url" -o "$file"
  fi
  echo "$sum  $file" | shasum -a 256 -c -
  if [[ ! -f $cache/$sum ]]; then cp "$file" "$cache/$sum"; fi
  tar -xzf "$file" -C "$work"
}
download https://github.com/Yubico/libfido2/archive/refs/tags/1.17.0.tar.gz ace062d14a482ff9325410ff63d06c8b5fe87e79ebc18dda07add2bc0188c77f "$work/fido.tar.gz"
download https://github.com/PJK/libcbor/archive/refs/tags/v0.12.0.tar.gz 5368add109db559f546d7ed10f440f39a273b073daa8da4abffc83815069fa7f "$work/cbor.tar.gz"
download https://www.openssl.org/source/openssl-3.0.16.tar.gz 57e03c50feab5d31b152af2b764f10379aecd8ee92f16c985983ce4a99f7ef86 "$work/openssl.tar.gz"
cmake_args=(-DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX="$prefix" -DCMAKE_POSITION_INDEPENDENT_CODE=ON)
case "$target" in
  aarch64-linux-android|x86_64-linux-android)
    ndk=${ANDROID_NDK_HOME:-${ANDROID_NDK_ROOT:-${ANDROID_HOME:-$HOME/Android/Sdk}/ndk/28.2.13676358}}
    [[ -f "$ndk/source.properties" ]] || { echo "Android NDK not found: $ndk" >&2; exit 1; }
    case "$target" in aarch64*) abi=arm64-v8a; ossl=android-arm64 ;; *) abi=x86_64; ossl=android-x86_64 ;; esac
    host=$(uname -s | tr '[:upper:]' '[:lower:]')-x86_64
    export ANDROID_NDK_ROOT="$ndk" PATH="$ndk/toolchains/llvm/prebuilt/$host/bin:$PATH"
    cmake_args+=(-DCMAKE_TOOLCHAIN_FILE="$ndk/build/cmake/android.toolchain.cmake" -DANDROID_ABI="$abi" -DANDROID_PLATFORM=android-24)
    export CC=clang
    openssl_flags=(-D__ANDROID_API__=24)
    ;;
  aarch64-apple-ios|aarch64-apple-ios-sim|x86_64-apple-ios)
    case "$target" in aarch64-apple-ios) sdk=iphoneos; arch=arm64; ossl=ios64-xcrun ;; aarch64-apple-ios-sim) sdk=iphonesimulator; arch=arm64; ossl=iossimulator-xcrun ;; *) sdk=iphonesimulator; arch=x86_64; ossl=iossimulator-xcrun ;; esac
    sdkpath=$(xcrun --sdk "$sdk" --show-sdk-path)
    export CC="$(xcrun --sdk "$sdk" --find clang)" AR="$(xcrun --sdk "$sdk" --find ar)" RANLIB="$(xcrun --sdk "$sdk" --find ranlib)"
    cmake_args+=(-DCMAKE_SYSTEM_NAME=iOS -DCMAKE_OSX_SYSROOT="$sdkpath" -DCMAKE_OSX_ARCHITECTURES="$arch" -DCMAKE_OSX_DEPLOYMENT_TARGET=13.0)
    openssl_flags=(-isysroot "$sdkpath" -arch "$arch" -mios-version-min=13.0)
    if [[ $sdk == iphonesimulator ]]; then openssl_flags=(-isysroot "$sdkpath" -arch "$arch" -mios-simulator-version-min=13.0); fi
    ;;
  *) echo "unsupported target: $target" >&2; exit 2 ;;
esac
(cd "$work/openssl-3.0.16" && ./Configure "$ossl" no-shared no-tests no-module --prefix="$prefix" --libdir=lib "${openssl_flags[@]}" && make -j"${JOBS:-4}" build_libs && make install_dev)
cmake -S "$work/libcbor-0.12.0" -B "$work/cbor-build" "${cmake_args[@]}" -DBUILD_SHARED_LIBS=OFF -DWITH_EXAMPLES=OFF -DWITH_TESTS=OFF
cmake --build "$work/cbor-build" --parallel "${JOBS:-4}"
cmake --install "$work/cbor-build"
cmake -S "$here/fido" -B "$work/fido-build" "${cmake_args[@]}" -DFIDO_SOURCE="$work/libfido2-1.17.0"
cmake --build "$work/fido-build" --parallel "${JOBS:-4}"
cmake --install "$work/fido-build"
printf "%s\n" "$stamp" > "$prefix/.built"
