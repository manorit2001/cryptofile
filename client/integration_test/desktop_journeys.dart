import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:ui' show PlatformDispatcher;

import 'package:cryptofile/browser_passkeys.dart';
import 'package:cryptofile/diagnostics.dart';
import 'package:cryptofile/documents.dart';
import 'package:cryptofile/main.dart' as app show main;
import 'package:cryptofile/main.dart' show VaultApp;
import 'package:cryptofile/native.dart';
import 'package:cryptofile/vault.dart';
import 'package:flutter/services.dart';
import 'package:flutter/widgets.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:path/path.dart' as p;

void documentJourneys() {
  testWidgets(
    'document provider cancellation leaves the encrypted original available for retry',
    (tester) async {
      final dir = await Directory.systemTemp.createTemp('vault-documents-');
      addTearDown(() => dir.delete(recursive: true));
      final vault = Vault(p.join(dir.path, 'vault'), nativeRequest);
      final key = await vault.init();
      final bytes = Uint8List.fromList([0, 255, 13, 10]);
      final destination = File(p.join(dir.path, 'output.bin'));
      const channel = MethodChannel('cryptofile/documents');
      final messenger = tester.binding.defaultBinaryMessenger;
      var name = '../unsafe';
      var selected = false;
      messenger.setMockMethodCallHandler(channel, (call) async {
        switch (call.method) {
          case 'openDocument':
            return {'name': name, 'bytes': bytes};
          case 'chooseDestination':
            expect(call.arguments['name'], name);
            selected = true;
            return true;
          case 'cancelDestination':
            selected = false;
            return null;
          case 'writeDestination':
            expect(selected, isTrue);
            expect(call.arguments['name'], name);
            await destination.writeAsBytes(
              call.arguments['bytes'] as Uint8List,
            );
            selected = false;
            return null;
          default:
            fail('Unexpected document operation: ${call.method}');
        }
      });
      addTearDown(() => messenger.setMockMethodCallHandler(channel, null));
      await expectLater(openDocument(), throwsFormatException);
      expect(await vault.list(key), isEmpty);
      name = 'attachment.bin';
      final document = (await openDocument())!;
      await vault.importDocument(key, document.name, document.bytes);
      lockNative();
      final version = (await vault.list(key)).single;
      expect(await chooseDestination(name), isTrue);
      await cancelDestination();
      expect(selected, isFalse);
      expect(await destination.exists(), isFalse);
      expect(await chooseDestination(name), isTrue);
      final restored = await vault.exportDocument(
        key,
        version,
        version.files.single,
      );
      await writeDestination(restored, name);
      expect(await destination.readAsBytes(), bytes);
    },
  );
}

void desktopJourneys() {
  final env = Platform.environment;
  final root = env['CRYPTOFILE_TEST_ROOT'];
  if (root == null ||
      !root.startsWith('/tmp/cryptofile-test.') ||
      env['HOME'] != '$root/home' ||
      env['XDG_STATE_HOME'] != '$root/state' ||
      env['XDG_DATA_HOME'] != '$root/data') {
    throw StateError(
      'Run Linux integration tests via scripts/linux-integration.sh',
    );
  }

  testWidgets('browser ceremony serves bundled assets and expires on lock', (
    tester,
  ) async {
    final client = HttpClient()..findProxy = (_) => 'DIRECT';
    addTearDown(() => client.close(force: true));
    var launch = Completer<Uri>();
    final browser = BrowserPasskeys(
      launcher: (uri) async => launch.complete(uri),
    );
    addTearDown(browser.cancel);
    final exchange = browser.exchange('create', '{"challenge":"fixture"}');
    final page = await launch.future;
    Future<String> post(String path, int status, {String body = ''}) async {
      final request = await client.postUrl(page.resolve(path));
      request.headers.set('origin', page.origin);
      request.headers.set('authorization', 'Bearer ${page.fragment}');
      request.write(body);
      final response = await request.close();
      final text = await utf8.decoder.bind(response).join();
      expect(response.statusCode, status);
      return text;
    }

    for (final asset in ['/', '/ceremony.mjs', '/passkeys.mjs']) {
      final response = await (await client.getUrl(page.resolve(asset))).close();
      expect(response.headers.value('cache-control'), 'no-store');
      expect(response.statusCode, 200);
      final text = await utf8.decoder.bind(response).join();
      expect(text, isNotEmpty);
      expect(text, isNot(contains(page.fragment)));
    }
    await expectLater(browser.exchange('get', '{}'), throwsStateError);
    await post('/options', 413, body: 'x' * 65537);
    expect(jsonDecode(await post('/options', 200)), {
      'method': 'create',
      'json': '{"challenge":"fixture"}',
    });
    await post('/options', 409);
    await post('/result', 200, body: 'synthetic-response');
    expect(await exchange, 'synthetic-response');
    await post('/result', 403, body: 'expired');
    launch = Completer<Uri>();
    final cancelled = expectLater(
      browser.exchange('get', '{}'),
      throwsStateError,
    );
    expect((await launch.future).fragment, isNot(page.fragment));
    await browser.cancel();
    await cancelled;
  });

  testWidgets(
    'CLI and native bridge reopen the same encrypted binary and backup',
    (tester) async {
      final dir = await Directory.systemTemp.createTemp('vault-interop-');
      addTearDown(() => dir.delete(recursive: true));
      final root = p.join(dir.path, 'vault');
      final cli = Vault(root, send);
      final key = await cli.init();
      final data = Uint8List.fromList([0, 128, 255, 13]);
      await cli.importDocument(key, 'fixture.bin', data);
      final app = Vault(root, nativeRequest);
      final version = (await app.list(key)).single;
      final file = version.files.single;
      expect(await app.readNote(key, version, file), isNull);
      expect(await app.exportDocument(key, version, file), data);
      await expectLater(
        cli.transfer(
          key,
          p.join(root, 'unsafe'),
          version: version,
          name: file.name,
        ),
        throwsA(isA<VaultError>()),
      );
      expect(await File(p.join(root, 'unsafe')).exists(), isFalse);
      await app.replaceEntry(
        key,
        version,
        file,
        document: Uint8List.fromList([255]),
      );
      final current = (await cli.list(key)).singleWhere((v) => v.head);
      expect(await cli.readNote(key, current, current.files.single), isNull);
      expect(await cli.exportDocument(key, version, file), data);
      final copy = p.join(dir.path, 'copy');
      await cli.backup(key, copy);
      lockNative();
      final restored = Vault(copy, nativeRequest);
      expect(
        await restored.exportDocument(key, current, current.files.single),
        [255],
      );
      expect(await restored.exportDocument(key, version, file), data);
    },
    skip: !supported,
  );

  testWidgets(
    'locked diagnostics show operations without the key or file name and can be cleared',
    (tester) async {
      final dir = await Directory.systemTemp.createTemp('vault-log-');
      addTearDown(() => dir.delete(recursive: true));
      configureDiagnostics(dir.path);
      final root = p.join(dir.path, 'vault');
      final vault = Vault(root, nativeRequest);
      final key = await vault.init();
      await vault.capture(key, 'confidential.txt', 'disposable-note');
      lockNative();
      await tester.pumpWidget(VaultApp(transport: nativeRequest, root: root));
      await tester.pumpAndSettle();
      await tester.tap(find.byTooltip('Diagnostics'));
      await tester.pumpAndSettle();
      expect(find.text('Local diagnostics'), findsOneWidget);
      final log = diagnostics.read();
      expect(log, contains('op.capture'));
      for (final value in [key, root, 'confidential.txt', 'disposable-note']) {
        expect(log, isNot(contains(value)));
      }
      await tester.tap(find.text('Clear'));
      await tester.pumpAndSettle();
      expect(find.text('No events.'), findsOneWidget);
      expect(diagnostics.read(), isEmpty);
      await tester.tap(find.text('Close'));
      await tester.pumpAndSettle();
      await tester.pumpWidget(const SizedBox.shrink());
    },
  );

  testWidgets(
    'a missing bridge leaves diagnostics accessible, then native startup opens locked',
    (tester) async {
      await tester.pumpWidget(const VaultApp(transport: null));
      await tester.pumpAndSettle();
      expect(find.textContaining('Vault access unavailable.'), findsOneWidget);
      expect(find.text('New vault'), findsNothing);
      await tester.tap(find.byTooltip('Diagnostics'));
      await tester.pumpAndSettle();
      expect(find.text('Local diagnostics'), findsOneWidget);
      await tester.tap(find.text('Close'));
      await tester.pumpAndSettle();
      await tester.pumpWidget(const SizedBox.shrink());
      // Let the test binding report errors even though startup installs diagnostics.
      final framework = FlutterError.onError;
      final platform = PlatformDispatcher.instance.onError;
      try {
        app.main();
      } finally {
        FlutterError.onError = framework;
        PlatformDispatcher.instance.onError = platform;
      }
      await tester.pumpAndSettle();
      expect(find.text('New vault'), findsOneWidget);
      expect(find.text('My files'), findsNothing);
      expect(diagnostics.read(), contains('startup'));
      await tester.pumpWidget(const SizedBox.shrink());
    },
  );
}
