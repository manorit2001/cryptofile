# Offline dependency and licence review

**Release gate remains open.** This is a local cache check of the following
lockfiles (SHA-256), including build and test packages:

```
cc8fa03eed4fc45d9706360678afb297e8bc7cbd24d7e12c590bd8875046be49  Cargo.lock
b5bf12ba47c2b224f335ce81afaf45a1564f02d59191db8fd992bb84c3850948  client/pubspec.lock
```

## Findings

- Cargo: all 149 external entries use crates.io. All checksums matched the
  cached sparse index; none was marked yanked there. The 132 available
  `.crate` archives matched their locked SHA-256 values. Linux x86-64 metadata
  resolved 132 external packages. Full offline metadata stopped at missing
  `fiat-crypto 0.3.0`. The 17 missing archives comprise that crate, `r-efi`,
  `wasi` and 14 Windows packages. Their sources and licences remain unchecked.
- Most cached Rust manifests offer MIT or Apache-2.0. Preserve **both** MIT
  and BSD-3-Clause notices for `reed-solomon-simd 3.1.0`. Review all bundled
  notices in `aws-lc-sys 0.48.0/LICENSE` and `ring 0.17.14/LICENSE*`, including
  inherited code. Account for ISC, BSD-3-Clause, Zlib, Unicode-3.0 (including
  `unicode-ident`) and the CDLA-Permissive-2.0 root data in `webpki-roots`.
- Pub: 56 hosted packages matched cached hash records. This compares metadata;
  it does not rehash extracted files. Their `LICENSE` files contain BSD-style
  terms with a non-endorsement clause (51), Apache terms (`clock`, `fake_async`,
  `material_color_utilities`, `webdriver`) or MIT terms (`yaml`). Seven SDK
  entries and platform build dependencies are outside this scan.
- Before distribution, inventory each shipped artifact, resolve missing
  packages, collect licence texts and applicable notices, and review source
  distribution obligations under the repository's GPLv3 licence. No current
  advisory check was possible (`cargo audit` and a local advisory database
  were unavailable). Cached metadata can be stale. This provides no external
  security or legal review.

## Reproduce from the repository root

```sh
sha256sum Cargo.lock client/pubspec.lock
cargo metadata --locked --offline --format-version 1 --filter-platform x86_64-unknown-linux-gnu >/dev/null
cargo metadata --locked --offline --format-version 1 >/dev/null
```

The last command requires the complete cache. To check the current lockfile
layouts against the default local caches and print licence declarations:

```python
from pathlib import Path
import hashlib, json, re

home = Path.home()
registry = home / '.cargo/registry'
for block in Path('Cargo.lock').read_text().split('[[package]]')[1:]:
    fields = dict(re.findall(r'^([a-z]+) = "(.*)"', block, re.M))
    if 'source' not in fields:
        continue
    name, version = fields['name'], fields['version']
    index = next(registry.glob('index/*/.cache/**/' + name))
    records = (json.loads(x) for x in index.read_bytes().split(b'\0') if x.startswith(b'{'))
    record = next(x for x in records if x['vers'] == version)
    assert record['cksum'] == fields['checksum'] and not record['yanked']
    package = name + '-' + version
    archive = next(registry.glob('cache/*/' + package + '.crate'), None)
    if not archive:
        print(package, 'missing')
        continue
    assert hashlib.sha256(archive.read_bytes()).hexdigest() == fields['checksum']
    manifest = next(registry.glob('src/*/' + package + '/Cargo.toml'))
    print(package, re.search(r'^license = "(.*)"', manifest.read_text(), re.M)[1])

pub = home / '.pub-cache'
for block in re.split(r'^  (?=\w+:)', Path('client/pubspec.lock').read_text(), flags=re.M):
    if 'source: hosted' not in block:
        continue
    package = block.split(':')[0] + '-' + re.search(r'version: "(.*?)"', block)[1]
    digest = pub / 'hosted-hashes/pub.dev' / (package + '.sha256')
    assert digest.read_text().strip() == re.search(r'sha256: "?(\w+)', block)[1]
    text = (pub / 'hosted/pub.dev' / package / 'LICENSE').read_text().lower()
    print(package, next((s for s in ('neither', 'apache license', 'permission is hereby granted')
                         if s in text), 'inspect manually'))
```

## Parser and storage regression checks

`cargo test --locked --offline -p vault-core --test parser_faults` passed on
Linux (3 tests). The tests re-seal truncated and mutated single-chunk manifests
and a trailing byte, race two no-clobber publishers, and truncate then remove
an object while checking that a prior object stays readable. Coverage-guided
fuzzing, disk-full and permission failures, power cuts and other filesystems
remain untested by this suite.
