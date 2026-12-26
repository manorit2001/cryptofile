import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:cryptofile/main.dart';
import 'package:cryptofile/native.dart';
import 'package:cryptofile/vault.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:path/path.dart' as p;

void main() {
  final key = 'ab' * 32;
  final snapshot = 'cd' * 32;
  final repo = p.absolute('example vault');
  final versions = {
    'versions': [
      {
        'snapshot': snapshot,
        'generation': 2,
        'head': true,
        'files': [
          {'name': 'one.txt', 'size': 3},
        ],
      },
    ],
  };

  test(
    'requests are explicit and invalid inputs never reach the CLI',
    () async {
      final calls = <Map<String, Object>>[];
      final vault = Vault(repo, (path, request) async {
        expect(path, repo);
        calls.add(request);
        return switch (request['op']) {
          'init' => {'secret': key},
          'list' => versions,
          _ => {'ok': true},
        };
      });
      expect(await vault.init(), key);
      final version = (await vault.list(key)).single;
      expect(version.files.single, (name: 'one.txt', size: 3));
      await vault.verify(key, version);
      final path = p.absolute('one.txt');
      await vault.transfer(key, path);
      await vault.transfer(key, path, version: version, name: 'one.txt');
      await vault.capture(key, 'note.txt', 'hé');
      await expectLater(vault.list('bad'), throwsA(isA<VaultError>()));
      await expectLater(
        vault.transfer(key, 'relative'),
        throwsA(isA<VaultError>()),
      );
      await expectLater(
        vault.capture(key, '../outside', 'text'),
        throwsA(isA<VaultError>()),
      );
      expect(calls, [
        {'op': 'init'},
        {'op': 'list', 'secret': key},
        {'op': 'verify', 'secret': key, 'snapshot': snapshot},
        {'op': 'import', 'secret': key, 'path': path},
        {
          'op': 'export',
          'secret': key,
          'path': path,
          'snapshot': snapshot,
          'name': 'one.txt',
        },
        {
          'op': 'capture',
          'secret': key,
          'name': 'note.txt',
          'data': base64Encode(utf8.encode('hé')),
        },
      ]);
    },
  );

  testWidgets('unsupported build accepts no sensitive input', (tester) async {
    await tester.pumpWidget(const VaultApp(transport: null));
    expect(find.byType(TextField), findsNothing);
  });

  testWidgets(
    'confirm recovery, verify, preview, lock and discard stale response',
    (tester) async {
      final lateResult = Completer<Map<String, dynamic>>();
      var lists = 0;
      await tester.pumpWidget(
        VaultApp(
          transport: (_, request) async {
            if (request['op'] == 'init') return {'secret': key};
            if (request['op'] == 'list') {
              return ++lists == 1 ? versions : lateResult.future;
            }
            return {'ok': true};
          },
        ),
      );
      Future<void> tap(String label) async {
        await tester.ensureVisible(find.text(label));
        await tester.tap(find.text(label));
        await tester.pumpAndSettle();
      }

      await tester.enterText(find.byType(TextField).first, repo);
      await tap('Create vault');
      expect(find.text(key), findsOneWidget);
      await tap('Confirm key and open');
      expect(find.textContaining('does not match'), findsOneWidget);
      await tester.enterText(find.byType(TextField), key);
      await tap('Confirm key and open');
      await tap('Verify snapshot');
      expect(find.textContaining('Verified this session'), findsOneWidget);
      await tap('one.txt');
      expect(find.textContaining('Restore preview'), findsOneWidget);
      await tester.ensureVisible(find.text('Refresh history'));
      await tester.tap(find.text('Refresh history'));
      expect(lists, 2);
      await tester.pump();
      await tester.tap(find.text('Lock'));
      lateResult.complete(versions);
      await tester.pumpAndSettle();
      expect(find.text('Unlock'), findsOneWidget);
      expect(find.text('one.txt'), findsNothing);
      expect(find.text(key), findsNothing);
    },
  );

  if (const bool.fromEnvironment('REQUIRE_TRANSPORTS')) {
    test('both release transports are available', () {
      expect(supported, isTrue);
      expect(nativeAvailable, isTrue);
    });
  }

  for (final (label, transport, enabled) in [
    ('CLI', send, supported),
    ('FFI', nativeRequest, nativeAvailable),
  ]) {
    test('real $label round trip and wrong-key rejection', () async {
      final temp = await Directory.systemTemp.createTemp('client test ');
      addTearDown(() => temp.delete(recursive: true));
      final vault = Vault(p.join(temp.path, 'vault'), transport);
      final secret = await vault.init();
      await vault.capture(secret, 'one.txt', 'hello');
      final source = await File(
        p.join(temp.path, 'two.txt'),
      ).writeAsString('two');
      await vault.transfer(secret, source.path);
      final history = await vault.list(secret);
      expect(history.length, greaterThanOrEqualTo(2));
      final version = history.firstWhere(
        (v) => v.files.any((f) => f.name == 'one.txt'),
      );
      await vault.verify(secret, version);
      final dest = File(p.join(temp.path, 'output'));
      await vault.transfer(
        secret,
        dest.path,
        version: version,
        name: 'one.txt',
      );
      expect(await dest.readAsString(), 'hello');
      await expectLater(vault.list('00' * 32), throwsA(isA<VaultError>()));
      await expectLater(
        vault.transfer(
          secret,
          p.join(vault.repo, 'plaintext'),
          version: version,
          name: 'one.txt',
        ),
        throwsA(isA<VaultError>()),
      );
    }, skip: !enabled);
  }
}
