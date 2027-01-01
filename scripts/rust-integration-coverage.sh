#!/usr/bin/env bash
set -euo pipefail
rustup component add llvm-tools-preview --toolchain stable
runner=(cargo)
minimum=0
binary=cargo-llvm-cov
case "$RUNNER_OS" in
  Linux)
    target=x86_64-unknown-linux-gnu
    sha=d01fe75620737e7319bedcee93cd3a44d312ed0c0702cff6d4ea3e1a1f98b482
    runner=(scripts/linux-integration.sh cargo)
    minimum=80 ;;
  macOS)
    target=universal-apple-darwin
    sha=a78416c258f4dead6e715f85116a606f82a0ab824b7f4b6959fe17b74c54ae55 ;;
  Windows)
    target=x86_64-pc-windows-msvc
    sha=143edde62449357235268790a7a30577636d977100e37e5177b91ded2c84389f
    binary=cargo-llvm-cov.exe ;;
  *) exit 1 ;;
esac
tools=$(mktemp -d)
trap 'rm -rf "$tools"' EXIT
curl -fsSL --retry 3 "https://github.com/taiki-e/cargo-llvm-cov/releases/download/v0.9.4/cargo-llvm-cov-$target.tar.gz" -o "$tools/cov.tgz"
if [[ $RUNNER_OS == macOS ]]; then
  echo "$sha  $tools/cov.tgz" | shasum -a 256 -c -
else
  echo "$sha  $tools/cov.tgz" | sha256sum -c -
fi
tar -C "$tools" -xzf "$tools/cov.tgz" "$binary"
log="$tools/provider-tests.log"
PATH="$tools:$PATH" "${runner[@]}" +stable llvm-cov --locked -p vault-core --features integration-fixtures --test '*' --lcov --output-path rust-integration.info 2>&1 | tee "$log"
if [[ $RUNNER_OS == Linux ]]; then
  for suite in drive oauth pairing replica; do
    awk -v suite="${suite}_journeys" '
      /Running tests\// { active = ($2 == "tests/" suite ".rs") }
      active && /^test result: ok\. [1-9][0-9]* passed;/ { found = 1 }
      END { if (!found) { print "No passing tests in " suite; exit 1 } }
    ' "$log"
  done
  grep -Fx 'test inventory::restore_validates_inventory_before_requesting_authorization ... ok' "$log"
fi
awk -v minimum="$minimum" -F: '/^LH:/{hit+=$2} /^LF:/{total+=$2} END{if (!total) exit 1; printf "Rust integration lines: %d/%d (%.2f%%)\n",hit,total,100*hit/total; exit (100*hit < minimum*total)}' rust-integration.info | tee -a "$GITHUB_STEP_SUMMARY"
