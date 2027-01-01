import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:cryptofile/main.dart';
import 'package:cryptofile/native.dart';
import 'package:cryptofile/vault.dart';
import 'package:flutter/widgets.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';
import 'package:path/path.dart' as p;
import 'package:path_provider/path_provider.dart';

void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();
  testWidgets('sync two installations, restore from Drive and reopen offline', (
    tester,
  ) async {
    const route = String.fromEnvironment('CF_ROUTE');
    const step = int.fromEnvironment('CF_STEP', defaultValue: -1);
    final platforms = route.split(',');
    final root = Platform.environment['CRYPTOFILE_TEST_ROOT'];
    const fixture = String.fromEnvironment('DRIVE_FIXTURE');
    if (Platform.isLinux &&
        (root == null ||
            Platform.environment['XDG_RUNTIME_DIR'] != '$root/runtime')) {
      fail('Run with a disposable keyring.');
    }
    // Flutter can use code_cache for systemTemp; the Android fixture trusts cache.
    final parent = Platform.isLinux
        ? Directory(root!)
        : Platform.isAndroid
        ? await getApplicationCacheDirectory()
        : Directory.systemTemp;
    final temp = parent.createTempSync('cf-drive-');
    addTearDown(() {
      lockNative();
      temp.deleteSync(recursive: true);
    });
    late final String port;
    late final Process server;
    if (route.isEmpty) {
      expect(Platform.isLinux && p.isAbsolute(fixture), isTrue);
      server = await Process.start('python3', [fixture]);
      server.stderr.listen(stderr.add);
      addTearDown(() async {
        server.kill();
        await server.exitCode.timeout(const Duration(seconds: 5));
      });
      port = await server.stdout
          .transform(utf8.decoder)
          .transform(const LineSplitter())
          .first
          .timeout(const Duration(seconds: 10));
    } else {
      expect(step, inInclusiveRange(0, platforms.length - 1));
      expect(Platform.operatingSystem, platforms[step]);
      port = const String.fromEnvironment('CF_DRIVE_PORT');
      expect(int.parse(port), inInclusiveRange(1, 65535));
    }
    Vault install(String name) {
      final profile = Directory(p.join(temp.path, name))..createSync();
      File(p.join(profile.path, 'drive.port')).writeAsStringSync(port);
      return Vault(p.join(profile.path, 'vault'), nativeRequest);
    }

    final files = {
      'note.txt': utf8.encode('first draft'),
      'photo.bin': Uint8List.fromList([0, 1, 255, 0, 128]),
    };
    Future<Version> check(Vault vault) async {
      final versions = await vault.list('primary', unlock: true);
      final head = versions.singleWhere((v) => v.head);
      expect(head.files.map((f) => f.name), unorderedEquals(files.keys));
      for (final file in head.files) {
        expect(
          await vault.exportDocument(vault.handle!, head, file),
          orderedEquals(files[file.name]!),
        );
      }
      return head;
    }

    Future<void> sync(
      Vault vault, {
      String? reviewed,
      bool pulling = false,
    }) async {
      final handle = await vault.startReplica(
        'primary',
        vault.header!,
        reviewed: reviewed,
      );
      for (var i = 0; i < 10; i++) {
        final tick = await vault.replicaTick(handle, manual: true);
        if (tick['status'] == (pulling ? 'changed' : 'current')) return;
        expect(tick['status'], 'pending');
      }
      fail('Sync did not converge in ten manual ticks');
    }

    Future<void> discover(Vault vault) async {
      VaultError? failure;
      await tester.pumpWidget(
        VaultApp(
          root: vault.repo,
          hardware: true,
          runtimeConfig: true,
          transport: (root, request) async {
            try {
              return await nativeRequest(root, request);
            } on VaultError catch (error) {
              // The UI handles pairing errors and may issue pair-cancel next.
              failure ??= error;
              rethrow;
            }
          },
        ),
      );
      Future<void> waitFor(Finder target) async {
        final deadline = DateTime.now().add(const Duration(seconds: 30));
        while (target.evaluate().isEmpty && DateTime.now().isBefore(deadline)) {
          if (failure != null) fail('Drive discovery failed: $failure');
          await tester.pump(const Duration(milliseconds: 100));
        }
        expect(target, findsOneWidget);
      }

      Future<void> tap(Finder target) async {
        await waitFor(target);
        await tester.ensureVisible(target);
        await tester.pump(const Duration(milliseconds: 400));
        await tester.tap(target);
        await tester.pump();
      }

      await tap(find.text('Open from Google Drive'));
      await tap(find.text('Find vaults on Google Drive'));
      await tap(find.textContaining(RegExp(r'^[0-9a-f]{32}$')));
      await waitFor(
        find.text('Vault opened. Reconnect Google Drive for ongoing sync.'),
      );
      await tap(find.text('Lock'));
      await tester.pumpWidget(const SizedBox.shrink());
    }

    Uint8List note(int index) =>
        utf8.encode('$route: revision $index on ${platforms[index]}');
    if (route.isNotEmpty) {
      final legacy = install('restore');
      const encoded = String.fromEnvironment('CF_LEGACY');
      final frozen = jsonDecode(utf8.decode(base64Decode(encoded))) as Map;
      Directory(p.join(legacy.repo, 'refs')).createSync(recursive: true);
      for (final entry in (frozen['files'] as Map).entries) {
        final name = entry.key as String;
        expect(
          name,
          matches(r'^(header-v1|[a-f0-9]{64}|refs/[a-f0-9]{64}\.ref)$'),
        );
        File(
          p.join(legacy.repo, name),
        ).writeAsBytesSync(base64Decode(entry.value));
      }
      final key = frozen['test_only'] as String;
      final old = (await legacy.list(key)).single;
      expect(old.snapshot, frozen['snapshot']);
      await legacy.importDocument(
        key,
        'added.txt',
        utf8.encode('current writer'),
      );
      lockNative();
      final upgraded = await legacy.list(key);
      expect(upgraded, hasLength(2));
      for (final version in upgraded) {
        final sample = version.files.singleWhere((f) => f.name == 'sample.txt');
        expect(
          await legacy.exportDocument(key, version, sample),
          utf8.encode('Portable test data\n'),
        );
      }
      lockNative();
      Directory(legacy.repo).parent.deleteSync(recursive: true);

      files['photo.bin'] = Uint8List.fromList(
        List.generate(4 * 1024 * 1024, (i) => i & 255),
      );
      files['note.txt'] = note(step == 0 ? 0 : step - 1);
    }

    Future<void> create(Vault owner) async {
      await owner.createHardware(recovery: false, deferBackup: true);
      await owner.list('primary', unlock: true);
      for (final file in files.entries) {
        await owner.importDocument(owner.handle!, file.key, file.value);
      }
      await owner.connectDrive('primary');
      await sync(owner);
      lockNative();
    }

    Future<Version> edit(Vault second, Uint8List note) async {
      await discover(second);
      final initial = await check(second);
      expect(second.driveConnected, isFalse);
      await second.connectDrive('primary');
      files['note.txt'] = note;
      await second.replaceEntry(
        second.handle!,
        initial,
        initial.files.singleWhere((f) => f.name == 'note.txt'),
        document: files['note.txt'],
      );
      final review = await second.startReplica('primary', second.header!);
      expect(
        (await second.replicaTick(review, manual: true))['status'],
        'review',
      );
      lockNative();
      final selected = await check(second);
      expect(await second.verify(second.handle!, selected), greaterThan(0));
      await sync(second, reviewed: selected.snapshot);
      lockNative();
      expect(selected.snapshot, isNot(initial.snapshot));
      return selected;
    }

    final devices = <Vault>[];
    late final Version published;
    if (route.isEmpty) {
      final owner = install('owner');
      final second = install('second');
      devices.addAll([owner, second]);
      await create(owner);
      final selected = await edit(second, utf8.encode('edited on device two'));
      await owner.list('primary', unlock: true);
      await sync(owner, pulling: true);
      lockNative();
      published = await check(owner);
      expect(published.snapshot, selected.snapshot);
    } else {
      final device = install(step == 0 ? 'owner' : 'second');
      devices.add(device);
      if (step == 0) {
        await create(device);
      } else {
        await edit(device, note(step));
      }
      published = await check(device);
    }
    lockNative();
    for (final vault in devices) {
      Directory(vault.repo).parent.deleteSync(recursive: true);
    }
    final restore = install('restore');
    await discover(restore);
    expect((await check(restore)).snapshot, published.snapshot);
    lockNative();
    if (route.isEmpty) {
      server.kill();
      await server.exitCode.timeout(const Duration(seconds: 5));
    } else {
      final client = HttpClient()..findProxy = (_) => 'DIRECT';
      addTearDown(() => client.close(force: true));
      final request = await client.post(
        '127.0.0.1',
        int.parse(port),
        '/shutdown',
      );
      final response = await request.close();
      expect(response.statusCode, inInclusiveRange(200, 299));
      await response.drain<void>();
    }
    expect((await check(restore)).snapshot, published.snapshot);
  });
}
