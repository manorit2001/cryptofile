# CryptoFile engineering requirements

## Production goal

Start with [PLAN.md](PLAN.md) and the relevant audit and platform guides in
[docs](docs/). Prioritize the complete journey: connect Drive, find a vault,
unlock it with the same enrolled credential, sync across devices and reopen
locally without a network. Preserve existing vaults and the shared Rust format.
Get approval before changing trust assumptions, architecture or platform behavior.

## Integration and end-to-end tests only for coverage

- Cover new behavior, fixes and corner cases through a public API, CLI, native
  bridge or running client. Use real storage and the actual vault engine where
  applicable. Replace only unavailable external services or hardware and identify
  those substitutions in the results. Do not add unit tests to increase coverage.
- Reproduce a regression at the boundary that failed. Assert observable results:
  compare restored bytes, reopen after a restart, check both sides of a conflict,
  or prove a failed operation left the original vault intact. Exercise relevant
  cancellation, interruption, retry, offline, credential and size boundaries.
- Count only integration and end-to-end executions in coverage reports. Keep
  existing unit checks separate; never merge their profiles or count them as
  acceptance evidence. Report skipped scenarios and unmeasured platforms.
  A line percentage alone does not demonstrate a working user journey.
- Use synthetic fixtures and isolated temporary storage. Never commit or log
  credentials, tokens, real vaults or personal data. Keep hardware prompts
  user-initiated. A mocked Drive session or virtual key cannot establish live
  compatibility.

## Before merging

Use a short-lived branch and open a pull request against `master`. Direct
pushes are blocked. Keep the branch current with `master`, resolve review
threads and wait for all required GitHub Actions checks on the latest revision.
Use rebase merge for atomic series or squash for a single change. GitHub
deletes merged head branches automatically. Never bypass the rules to publish.

Run the affected integration suites and inspect CI for the exact commit.
For Rust integration tests use `cargo test --locked -p vault-core --test '*'`.
For the native app use `client/integration_test/` with its platform bridge;
for browser flows use the Chromium jobs in `.github/workflows/check.yml` and
`pwa.yml`. Add cross-version fixtures and document recovery implications for
format changes. Check performance, security, dependency and release impacts.
Keep commits atomic and master history linear. State unverified release gates
explicitly; a passing build alone does not establish production readiness.
