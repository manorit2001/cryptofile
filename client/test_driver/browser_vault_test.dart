import 'dart:io';

import 'package:cryptofile/native.dart';
import 'package:cryptofile/vault.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:path/path.dart' as p;

// Run via scripts/browser-e2e.mjs with two isolated virtual authenticators.
void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  test('enroll two passkeys and reopen the vault after locking', () async {
    expect(Platform.environment['CF_TEST_SOCKET'], isNotEmpty);
    final temp = await Directory.systemTemp.createTemp('cryptofile-passkeys-');
    addTearDown(() async {
      lockNative();
      await temp.delete(recursive: true);
    });
    final root = p.join(temp.path, 'vault');
    final config = await nativeRequest(temp.path, {'op': 'get-config'});
    expect(config['passkey_available'], isTrue);
    final vault = Vault(root, nativeRequest);
    expect(await vault.createHardware(recovery: false, passkey: true), isNull);
    for (final role in ['primary', 'backup', 'primary']) {
      lockNative();
      final reopened = Vault(root, nativeRequest);
      expect(await reopened.list(role), isEmpty);
      expect(reopened.needsDrill, isTrue);
    }
  }, timeout: const Timeout(Duration(seconds: 90)));
}
