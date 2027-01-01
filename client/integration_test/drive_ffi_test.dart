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

void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();
  testWidgets('sync two installations, restore from Drive and reopen offline', (
    tester,
  ) async {
    final root = Platform.environment['CRYPTOFILE_TEST_ROOT'];
    const fixture = String.fromEnvironment('DRIVE_FIXTURE');
    if (root == null ||
        !p.isAbsolute(fixture) ||
        Platform.environment['XDG_RUNTIME_DIR'] != '$root/runtime') {
      fail('Run scripts/linux-drive-journey.sh with a disposable keyring.');
    }
    final temp = Directory(root).createTempSync('drive-ffi-');
    addTearDown(() {
      lockNative();
      temp.deleteSync(recursive: true);
    });
    final server = await Process.start('python3', [fixture]);
    server.stderr.listen(stderr.add);
    addTearDown(() async {
      server.kill();
      await server.exitCode.timeout(const Duration(seconds: 5));
    });
    final port = await server.stdout
        .transform(utf8.decoder)
        .transform(const LineSplitter())
        .first
        .timeout(const Duration(seconds: 10));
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
      await tester.pumpWidget(
        VaultApp(
          root: vault.repo,
          hardware: true,
          runtimeConfig: true,
          transport: nativeRequest,
        ),
      );
      Future<void> waitFor(Finder target) async {
        final deadline = DateTime.now().add(const Duration(seconds: 30));
        while (target.evaluate().isEmpty && DateTime.now().isBefore(deadline)) {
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

    final owner = install('owner');
    await owner.createHardware(recovery: false, deferBackup: true);
    await owner.list('primary', unlock: true);
    for (final file in files.entries) {
      await owner.importDocument(owner.handle!, file.key, file.value);
    }
    await owner.connectDrive('primary');
    await sync(owner);
    lockNative();
    final second = install('second');
    await discover(second);
    final initial = await check(second);
    expect(second.driveConnected, isFalse);
    await second.connectDrive('primary');
    files['note.txt'] = utf8.encode('edited on device two');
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
    await owner.list('primary', unlock: true);
    await sync(owner, pulling: true);
    lockNative();
    final edited = await check(owner);
    expect(edited.snapshot, selected.snapshot);
    lockNative();
    for (final vault in [owner, second]) {
      Directory(vault.repo).parent.deleteSync(recursive: true);
    }
    final restore = install('restore');
    await discover(restore);
    expect((await check(restore)).snapshot, edited.snapshot);
    lockNative();
    server.kill();
    await server.exitCode.timeout(const Duration(seconds: 5));
    expect((await check(restore)).snapshot, edited.snapshot);
  });
}
