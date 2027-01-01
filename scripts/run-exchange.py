"""Run one Flutter installation against the previous runner's synthetic Drive."""
import base64
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path


def run(*args, **kwargs):
    result = subprocess.run(args, check=False, **kwargs)
    if result.returncode:
        sys.exit(f'{args[0]} failed ({result.returncode})')


def exchange(platform, device, port):
    args = [f'--dart-define=CF_{key}={os.environ["CF_" + key]}' for key in ('ROUTE', 'STEP')]
    args.append(f'--dart-define=CF_DRIVE_PORT={port}')
    legacy = base64.b64encode(Path('tests/fixtures/legacy.json').read_bytes()).decode('ascii')
    args.append(f'--dart-define=CF_LEGACY={legacy}')
    if platform == 'linux':
        run('scripts/linux-drive-journey.sh', *args)
        return
    with tempfile.TemporaryDirectory() as target:
        if platform in ('macos', 'ios'):
            settings = Path(target) / 'drive-journey.xcconfig'
            settings.write_text('CI = true\nCF_DRIVE_JOURNEY = 1\n')
            os.environ['XCODE_XCCONFIG_FILE'] = str(settings)
        if platform == 'windows':
            run('cargo', 'rustc', '--locked', '--target-dir', target, '-p', 'vault-bridge',
                '--lib', '--features', 'vault-core/integration-fixtures', '--', '--cfg', 'drive_journey')
            library = Path(target) / 'debug' / 'vault_bridge.dll'
            args.append(f'--dart-define=VAULT_LIBRARY={library}')
        if platform == 'android':
            run('adb', '-s', device, 'reverse', f'tcp:{port}', f'tcp:{port}')
        try:
            run(shutil.which('flutter'), 'test', '--no-pub', '-d', device,
                'integration_test/drive_ffi_test.dart', *args, cwd='client')
        finally:
            if platform == 'android':
                run('adb', '-s', device, 'reverse', '--remove', f'tcp:{port}')


if __name__ == '__main__':
    platform, device = sys.argv[1:]
    if (Path('exchange/state.json').exists() != (int(os.environ['CF_STEP']) > 0)):
        sys.exit('Unexpected or missing synthetic Drive state')
    with subprocess.Popen([sys.executable, 'scripts/fixture_drive.py', '--exchange', 'exchange'],
                          stdout=subprocess.PIPE, text=True) as server:
        try:
            exchange(platform, device, int(server.stdout.readline()))
            if server.wait(timeout=10) != 0:
                sys.exit('Drive simulator failed')
        finally:
            if server.poll() is None:
                server.kill()
