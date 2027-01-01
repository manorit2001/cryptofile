import 'dart:io';

import 'package:cryptofile/main.dart' show Home, VaultApp;
import 'package:cryptofile/native.dart';
import 'package:flutter/services.dart';
import 'package:flutter/widgets.dart';
import 'package:cryptofile/vault.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';
import 'package:path/path.dart' as p;
import 'package:path_provider/path_provider.dart';

import '../test/support/windows_webauthn.dart';

import 'desktop_journeys.dart';
import 'drive_journeys.dart';
import 'file_journeys.dart';
import 'onboarding_journeys.dart';

void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();
  testWidgets('platform provider and Rust agree on credential capabilities', (
    tester,
  ) async {
    expect(nativeAvailable, isTrue);
    final root = await getApplicationSupportDirectory();
    final config = await nativeRequest(root.path, {'op': 'get-config'});
    expect(config['ok'], isTrue);
    if (Platform.isAndroid || Platform.isIOS || Platform.isMacOS) {
      const channel = MethodChannel('cryptofile/passkeys');
      expect(await channel.invokeMethod<bool>('available'), isTrue);
      expect(config['passkey_available'], isTrue);
      await channel.invokeMethod<void>('cancel');
      // Exercise error delivery without presenting a real enrollment sheet.
      for (final method in ['create', 'get']) {
        await expectLater(
          channel.invokeMethod<String>(method, 'invalid-json'),
          throwsA(isA<PlatformException>()),
        );
      }
      expect(await channel.invokeMethod<bool>('available'), isTrue);
    } else if (Platform.isWindows) {
      expectWindowsWebAuthn(config);
      expect(
        config['passkey_available'] == true,
        const String.fromEnvironment('CRYPTOFILE_PASSKEY_RP').isNotEmpty &&
            config['enrollment_available'] == true,
      );
    }
  });

  testWidgets('native offline recovery in app-private storage', (tester) async {
    expect(nativeAvailable, isTrue);
    final parent = await getApplicationSupportDirectory();
    final dir = await parent.createTemp('fixture-');
    addTearDown(() => dir.delete(recursive: true));
    final root = p.join(dir.path, 'vault');
    final vault = Vault(root, nativeRequest);
    final secret = await vault.init();
    await vault.capture(secret, 'sample', 'synthetic');
    lockNative();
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

  testWidgets('binary edits preserve the original version across a lock', (
    tester,
  ) async {
    final parent = await getApplicationSupportDirectory();
    final dir = await parent.createTemp('binary-history-');
    addTearDown(() async {
      lockNative();
      await dir.delete(recursive: true);
    });
    final root = p.join(dir.path, 'vault');
    final vault = Vault(root, nativeRequest);
    final secret = await vault.init();
    final original = Uint8List.fromList([0, 255, 128, 1]);
    final replacement = Uint8List.fromList([255, 0, 13, 10, 0]);
    await vault.importDocument(secret, 'sample.bin', original);
    final first = (await vault.list(secret)).single;
    await vault.replaceEntry(
      secret,
      first,
      first.files.single,
      document: replacement,
    );
    lockNative();

    final reopened = Vault(root, nativeRequest);
    final versions = await reopened.list(secret);
    final current = versions.singleWhere((v) => v.head);
    final previous = versions.singleWhere((v) => v.snapshot == first.snapshot);
    expect(previous.head, isFalse);
    expect(
      await reopened.exportDocument(secret, current, current.files.single),
      orderedEquals(replacement),
    );
    expect(
      await reopened.exportDocument(secret, previous, previous.files.single),
      orderedEquals(original),
    );
  });

  testWidgets(
    'open a real vault, show the file, lock and invalidate the session',
    (tester) async {
      final parent = await getApplicationSupportDirectory();
      final temp = await parent.createTemp('ui-test-');
      addTearDown(() => temp.delete(recursive: true));
      final root = p.join(temp.path, 'vault');
      final vault = Vault(root, nativeRequest);
      final key = await vault.init();
      await vault.capture(key, 'saved.txt', 'offline fixture');
      await tester.pumpWidget(VaultApp(transport: nativeRequest, root: root));
      await tester.pumpAndSettle();
      final field = find.byWidgetPredicate(
        (widget) => widget is EditableText && widget.obscureText,
      );
      await tester.enterText(field, key);
      FocusManager.instance.primaryFocus?.unfocus();
      await tester.pumpAndSettle();
      final open = find.text('Unlock');
      await tester.ensureVisible(open);
      await tester.pumpAndSettle();
      await tester.tap(open);
      await tester.pumpAndSettle();
      expect(find.text('My files'), findsOneWidget);
      expect(find.textContaining('saved.txt'), findsWidgets);
      // Wrapping nativeRequest would disable the UI's native lock path.
      final dynamic home = tester.state(find.byType(Home));
      final active = home.secret as String;
      expect(active, startsWith('session:'));
      expect(await vault.list(active), isNotEmpty);
      await tester.tap(find.text('Lock'));
      await tester.pumpAndSettle();
      expect(find.textContaining('saved.txt'), findsNothing);
      expect(tester.widget<EditableText>(field).controller.text, isEmpty);
      await expectLater(vault.list(active), throwsA(isA<VaultError>()));
      await tester.pumpWidget(const SizedBox.shrink());
    },
  );
  driveJourneys();
  documentJourneys();
  fileJourneys();
  onboardingJourneys();
  if (Platform.isLinux) desktopJourneys();
}
