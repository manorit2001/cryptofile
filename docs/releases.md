# Signed releases from master

The `android-release.yml` workflow handles both the standalone Android branch
and the full release. Pull requests run checks. Merging code builds previews. To
request a signed build, select **Run workflow** on the
[signed release workflow](https://github.com/manorit2001/cryptofile/actions/workflows/android-release.yml)
and choose the protected `master` branch.

- Leave `stable_version` blank for a signed prerelease tagged `master-<full commit SHA>`.
- For an official release, first complete the [release gates](../PLAN.md#release-and-ongoing-maintenance).
  Enter `vX.Y.Z` matching the version in `client/pubspec.yaml` without its `+build`
  suffix. The workflow checks this before signing and marks the result as the
  latest stable release. Use a new version for a different commit.

Either choice reruns the core checks,
builds and verifies the Windows x64,
macOS, Linux x64, Android ARM64, and iOS packages, then publishes one GitHub
release. The release includes the packages,
`cryptofile-source.spdx.json` and `SHA256SUMS`. The source inventory lists
detected dependencies, not the exact contents of each binary. The workflow attests the packages and manifest before
publication. From the directory containing all release downloads, verify:

```sh
gh attestation verify SHA256SUMS --repo manorit2001/cryptofile \
  --signer-workflow manorit2001/cryptofile/.github/workflows/android-release.yml \
  --source-ref refs/heads/master --source-digest <full-commit-sha>
sha256sum -c SHA256SUMS
```

Replace `<full-commit-sha>` with the commit pointed to by the release tag. The release
stays unpublished if a required build, signature check,
notarization, or approval is missing. A rerun can finish a draft for the same
commit without replacing an already published release.

The desktop signing environments allow only `master`. The existing
`android-release` and `ios-release` environments also allow their respective
release branches. A push starts CI immediately; environments that require
reviewers wait for approval before using signing credentials. On `master`,
Android signing waits for Windows, macOS, Linux and iOS to succeed so a
failed platform cannot prompt an unnecessary Android approval. The master
branch requires an up-to-date pull request, resolved review threads and
passing Linux, Windows, macOS, Flutter, Android, iOS, quality and dependency
jobs. A failed quality scanner fails the PR check. The job summary lists each
scanner result. Dependency policy findings remain advisory. The rules enforce
linear history and block direct pushes, force-pushes and deletion. GitHub
automatically deletes merged source branches.

- **Windows:** Set `AZURE_CLIENT_ID`, `AZURE_TENANT_ID`,
  `AZURE_SUBSCRIPTION_ID`, `AZURE_ARTIFACT_SIGNING_ENDPOINT`,
  `AZURE_ARTIFACT_SIGNING_ACCOUNT_NAME`, and
  `AZURE_ARTIFACT_SIGNING_CERTIFICATE_PROFILE_NAME` in `windows-release`.
  Configure Azure workload identity federation for
  `repo:manorit2001/cryptofile:environment:windows-release`, and give that
  identity the Artifact Signing Certificate Profile Signer role on the intended
  profile. No Azure password is used.
- **macOS:** Set `APPLE_TEAM_ID` and provide
  `APPLE_DEVELOPER_ID_P12_BASE64`, `APPLE_DEVELOPER_ID_P12_PASSWORD`,
  `APPLE_NOTARY_APPLE_ID`, and `APPLE_NOTARY_APP_PASSWORD` in `macos-release`.
  If `CRYPTOFILE_PASSKEY_RP` is set, also supply
  `APPLE_DEVELOPER_ID_PROFILE_BASE64` for that app, certificate, and domain.
  Use a Developer ID Application certificate.
- **Linux:** Set `LINUX_GPG_FINGERPRINT` and provide the ASCII-armored
  `LINUX_GPG_PRIVATE_KEY` and its `LINUX_GPG_PASSPHRASE` (if needed) in
  `linux-release`. Publish the corresponding public key separately so users
  can verify `cryptofile-linux-x64.tar.gz.asc`.
- **Android:** Keep the existing `android-release` signing key. The release
  verifies both configured certificate fingerprints, so upgrades retain the
  same Android signing identity.
- **iOS:** Configure the `ios-release` environment with
  `APPLE_DISTRIBUTION_P12_BASE64`, `APPLE_DISTRIBUTION_P12_PASSWORD`, and
  `APPLE_PROVISIONING_PROFILE_BASE64`. Set `APPLE_TEAM_ID` and
  `APPLE_DISTRIBUTION_CERT_SHA256` where the signing job can read them and set
  `CRYPTOFILE_GOOGLE_IOS_CLIENT_ID` at repository level for the build. This IPA
  uses an App Store distribution profile and is not a direct-install download;
  App Store Connect or TestFlight distribution is separate.

Use the GitHub Actions environment settings for signing credentials. Configure
[Drive authorization](oauth.md) separately. Each desktop build accepts its own
Google Desktop client ID and matching secret. Without an ID, Drive is disabled.
The iOS release requires its Google iOS client ID before the unsigned build.

## Platform previews

Download the [rolling nightly prerelease](https://github.com/manorit2001/cryptofile/releases/tag/nightly)
from **Releases → Assets**. No GitHub sign-in is required. The
[preview workflow](https://github.com/manorit2001/cryptofile/actions/workflows/platform-previews.yml)
builds every push to `master`. Only a complete set of six downloads from the
current head can replace `nightly`. Save the commit SHA and `SHA256SUMS` with
your download: the tag moves, and the Actions copies expire after 30 days.

Use disposable data. Android is a debug APK, iOS needs signing, and the desktop
builds lack publisher signing or notarization. For the local browser preview,
extract the ZIP and run `python3 scripts/serve_pwa.py`, then open
`http://localhost:8787/preview/`.

The **Deployments** page records past environment jobs. A red `*-release`
entry means a signing or distribution job failed. Open the linked job log and
check the platform settings above before requesting another signed build.
Nightlies run without those signing environments.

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
