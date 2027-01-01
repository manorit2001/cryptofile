#!/usr/bin/env bash
set -euo pipefail
rustup component add llvm-tools-preview --toolchain stable
curl -fsSL --retry 3 https://github.com/taiki-e/cargo-llvm-cov/releases/download/v0.9.4/cargo-llvm-cov-x86_64-unknown-linux-gnu.tar.gz -o "$RUNNER_TEMP/cov.tgz"
echo "d01fe75620737e7319bedcee93cd3a44d312ed0c0702cff6d4ea3e1a1f98b482  $RUNNER_TEMP/cov.tgz" | sha256sum -c
tar -C "$RUNNER_TEMP" -xzf "$RUNNER_TEMP/cov.tgz" cargo-llvm-cov
log="$RUNNER_TEMP/provider-tests.log"
PATH="$RUNNER_TEMP:$PATH" scripts/linux-integration.sh cargo +stable llvm-cov --locked -p vault-core --features integration-fixtures --test '*' --lcov --output-path rust-integration.info 2>&1 | tee "$log"
for suite in drive oauth pairing replica; do
  awk -v suite="${suite}_journeys" '
    /Running tests\// { active = ($2 == "tests/" suite ".rs") }
    active && /^test result: ok\. [1-9][0-9]* passed;/ { found = 1 }
    END { if (!found) { print "No passing tests in " suite; exit 1 } }
  ' "$log"
done
grep -Fx 'test inventory::restore_validates_inventory_before_requesting_authorization ... ok' "$log"
awk -F: '/^LH:/{hit+=$2} /^LF:/{total+=$2} END{if (!total) exit 1; printf "Rust integration lines: %d/%d (%.2f%%)\n",hit,total,100*hit/total; exit (100*hit < 80*total)}' rust-integration.info | tee -a "$GITHUB_STEP_SUMMARY"
