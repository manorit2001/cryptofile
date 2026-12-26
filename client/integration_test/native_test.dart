import 'dart:io';

import 'package:cryptofile/native.dart';
import 'package:cryptofile/vault.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';
import 'package:path/path.dart' as p;
import 'package:path_provider/path_provider.dart';

void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();
  testWidgets('native offline recovery in app-private storage', (tester) async {
    expect(nativeAvailable, isTrue);
    final parent = await getApplicationSupportDirectory();
    final dir = await parent.createTemp('fixture-');
    addTearDown(() => dir.delete(recursive: true));
    final root = p.join(dir.path, 'vault');
    final vault = Vault(root, nativeRequest);
    final secret = await vault.init();
    await vault.capture(secret, 'sample', 'synthetic');
    final reopened = Vault(root, nativeRequest);
    final version = (await reopened.list(secret)).single;
    await reopened.verify(secret, version);
    final out = File(p.join(dir.path, 'export'));
    await reopened.transfer(secret, out.path, version: version, name: 'sample');
    expect(await out.readAsString(), 'synthetic');
    await expectLater(reopened.list('00' * 32), throwsA(isA<VaultError>()));
    await expectLater(
      reopened.transfer(secret, out.path, version: version, name: 'sample'),
      throwsA(isA<VaultError>()),
    );
  });
}
