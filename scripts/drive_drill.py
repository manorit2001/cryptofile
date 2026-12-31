"""Make disposable inputs and check plaintext exports from a live Drive drill."""

import argparse
import filecmp
import secrets
from pathlib import Path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('create', 'original', 'edited'))
    parser.add_argument('fixtures', type=Path)
    parser.add_argument('exports', type=Path, nargs='?')
    args = parser.parse_args()
    root = args.fixtures
    if args.action == 'create':
        if args.exports is not None:
            parser.error('create takes only a new fixture directory')
        root.mkdir(mode=0o700)
        # Cross a chunk boundary and make stale exports from other runs detectable.
        (root / 'unchanged.bin').write_bytes(secrets.token_bytes(5 * 1024 * 1024 + 1))
        for name in ('original', 'edited'):
            (root / f'{name}.txt').write_text(f'{name}: {secrets.token_hex(16)}\n')
        return
    if args.exports is None:
        parser.error('provide a fresh directory containing both exported files')
    for name, expected in [('unchanged.bin', 'unchanged.bin'),
                           ('original.txt', f'{args.action}.txt')]:
        source, actual = root / expected, args.exports / name
        if (not actual.is_file() or actual.samefile(source)
                or not filecmp.cmp(source, actual, shallow=False)):
            raise SystemExit(f'FAIL: missing, reused or incorrect export: {name}')
    print(f'PASS: both {args.action} exports match byte for byte')


if __name__ == '__main__':
    main()
