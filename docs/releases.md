# Desktop releases from master

Select **Run workflow** in [desktop-release.yml](https://github.com/manorit2001/cryptofile/actions/workflows/desktop-release.yml)
on protected `master`. Review the workflow and record the full commit SHA for
that run. A push to `master` updates [nightly](#platform-previews) only.

- Leave `stable_version` blank for a prerelease tagged `master-<full commit SHA>`.
- For a stable release, complete the [release gates](../PLAN.md#release-and-ongoing-maintenance)
  and enter `vX.Y.Z` matching `client/pubspec.yaml` without its `+build` suffix.
  The workflow marks it as latest. Use a new version for a different commit.

Both paths publish three desktop archives, `SHA256SUMS` and a source SBOM,
`cryptofile-source.spdx.json`. The SBOM lists detected source dependencies;
it cannot establish the exact contents of each binary. GitHub Actions attests
all five files before publication. A rerun can finish a draft for the same
commit without replacing a published release.

Keep `master` protected and review changes
to the workflow, build scripts and dependencies: a compromised build can also
produce attested files. Configure [Drive authorization](oauth.md) separately
for each platform. Without a configured client ID, Drive is disabled.

## Verify a desktop release

Use a [current GitHub CLI](https://cli.github.com/manual/gh_attestation_verify).
Obtain the expected full commit SHA from the independently reviewed `master`
revision and confirm the release tag and workflow run match it. Do not derive
trust from the download, tag or checksums alone. Save the five original assets
in an empty directory. In Bash, set `SHA` to the reviewed commit and run:

```bash
set -e
: "${SHA:?Set SHA to the reviewed full commit SHA}"
for file in cryptofile-windows-x64.zip cryptofile-macos-universal.zip \
            cryptofile-linux-x64.tar.gz cryptofile-source.spdx.json SHA256SUMS; do
  gh attestation verify "$file" --repo manorit2001/cryptofile \
    --signer-workflow manorit2001/cryptofile/.github/workflows/desktop-release.yml \
    --signer-digest "$SHA" --source-ref refs/heads/master --source-digest "$SHA"
done
sha256sum -c SHA256SUMS
```

On macOS use `shasum -a 256 -c SHA256SUMS` for the final command. For a
single download, run the same `gh attestation verify` command with `file` set
to that archive. Stop on any verification failure. Verify before extraction;
repacking changes the digest.

## Desktop signing and OS restrictions

GitHub Actions provenance is the production desktop verification mechanism.
No external desktop signing credentials or services are used.

- **Windows:** No Authenticode publisher signature. SmartScreen may warn and
  managed devices may block execution.
- **macOS:** No Developer ID signature or notarization. Gatekeeper may block
  launch. An ad hoc signature cannot establish publisher identity or authorize
  Associated Domains. Do not rely on domain-bound Apple passkeys in these
  downloads. Test Keychain access and Drive sign-in across updates on a Mac;
  a changed app identity can prompt for access again.
- **Linux:** No detached GPG `.asc` file. Verify the exact tarball above.

Attestations do not grant OS permissions. Respect local security policy and
keep a tested way to unlock existing vaults before changing devices or builds.

## Mobile releases

[Android](android-release.md) and [iOS](ios-release.md) release independently
from protected `release/android` and `release/ios`, respectively. Both require
platform signing and verification in their own protected environments. Their
signed artifacts stay in Actions and are separate from desktop releases.

## Platform previews

Download the [rolling nightly prerelease](https://github.com/manorit2001/cryptofile/releases/tag/nightly)
from **Releases → Assets**. No GitHub sign-in is required. The
[preview workflow](https://github.com/manorit2001/cryptofile/actions/workflows/platform-previews.yml)
builds all six downloads on pull requests to `master` and on every push to
`master`. Before merging, check **Nightly package checks**. It verifies that
all five build jobs passed and computes checksums from the downloaded artifacts.
PR artifacts expire after one day. Only a push at the current `master` head can
attest and publish the set. Save the commit SHA and `SHA256SUMS` with your
download: the tag moves, and the master Actions copies expire after 30 days.

Chromium reopens a cached local file offline with a virtual passkey and checks
its bytes. The native integration suite tests a rename collision, locks and
reopens the vault, then checks both files after retrying. Mobile jobs use an
emulator or simulator; archive checks alone do not test the ARM64 APK or
unsigned iOS build on physical devices.

Use disposable data. Android is a debug APK, iOS needs signing, and the desktop
builds lack publisher signing or notarization. For the local browser preview,
extract the ZIP and run `python3 scripts/serve_pwa.py`, then open
`http://localhost:8787/preview/`.

### Verify a preview download

With a current GitHub CLI, verify the original download before opening it:

```sh
gh attestation verify cryptofile-windows-x64.zip \
  --repo manorit2001/cryptofile \
  --signer-workflow manorit2001/cryptofile/.github/workflows/platform-previews.yml \
  --source-ref refs/heads/master
```

Substitute the filename for your platform. Add `--source-digest <full-commit-sha>`
to pin a particular build. The attestation links the archive digest to this
repository and workflow. It does not supply OS publisher trust or notarization.
Archives built before this change have no preview attestation.
