import 'dart:io';

import 'package:cryptofile/main.dart';
import 'package:cryptofile/vault.dart';
import 'package:flutter/foundation.dart'
    show debugDefaultTargetPlatformOverride, TargetPlatform;
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:path/path.dart' as p;

void main() {
  const config = {
    'ok': true,
    'hardware_available': true,
    'enrollment_available': true,
    'drive_available': true,
    'google_configured': true,
  };
  Future<void> tap(WidgetTester tester, String text) async {
    final label = find.text(text);
    await tester.ensureVisible(label);
    await tester.tap(label);
    await tester.pumpAndSettle();
  }

  testWidgets(
    'primary can add recovery before the drill without enabling sync or edits',
    (tester) async {
      var confirmed = false;
      final key = 'ac' * 32;
      await tester.pumpWidget(
        VaultApp(
          root: p.absolute('vault'),
          hardware: true,
          transport: (_, req) async {
            if (req['op'] == 'add-recovery-key') {
              return {'secret': key, 'header': 'ab' * 32, 'proof': 'proof'};
            }
            if (req['op'] == 'confirm-recovery-key') {
              confirmed = true;
              return {'ok': true};
            }
            return {
              'session': 'de' * 32,
              'versions': [],
              'driveConfigured': true,
              'needsDrill': true,
              'can_add_recovery': !confirmed,
              'hasRecoveryKey': confirmed,
            };
          },
        ),
      );
      await tap(tester, 'Use backup key');
      expect(find.text('Add offline recovery key'), findsNothing);
      await tap(tester, 'Lock');
      await tap(tester, 'Unlock with primary key');
      expect(find.text('Add file'), findsNothing);
      expect(find.text('Google Drive'), findsNothing);
      await tap(tester, 'Add offline recovery key');
      await tester.enterText(find.byType(TextField).last, key);
      await tap(tester, 'Confirm recovery key');
      expect(find.textContaining('make a fresh backup'), findsOneWidget);
      await tap(tester, 'Unlock with primary key');
      expect(find.text('Offline recovery: Added'), findsOneWidget);
      expect(find.text('Add offline recovery key'), findsNothing);
      expect(find.text('Create offline backup'), findsOneWidget);
      expect(find.text('Add file'), findsNothing);
      expect(find.text('Google Drive'), findsNothing);
    },
  );

  testWidgets(
    'Drive recovery requires a new destination and pins the returned snapshot for review',
    (tester) async {
      final requests = <Map<String, Object>>[];
      final roots = <String>[];
      final fingerprint = 'ab' * 32;
      final snapshot = 'cd' * 32;
      final inventory = p.absolute('inventory');
      final root = p.absolute('new-drive-restore');
      await tester.pumpWidget(
        VaultApp(
          runtimeConfig: true,
          hardware: true,
          transport: (path, request) async {
            if (request['op'] == 'get-config') return config;
            requests.add(request);
            roots.add(path);
            return {'ok': true, 'snapshot': snapshot};
          },
        ),
      );
      await tester.pumpAndSettle();
      await tap(tester, 'Restore from Google Drive recovery kit');
      final destination = find.widgetWithText(TextField, 'New restore folder');
      await tester.enterText(
        find.widgetWithText(TextField, 'Recovery inventory file'),
        inventory,
      );
      await tester.enterText(
        find.widgetWithText(TextField, 'Trusted inventory fingerprint'),
        fingerprint,
      );
      const restore = 'Authorize browser and restore from Drive';
      for (final folder in [Directory.current.path, root]) {
        await tester.enterText(destination, folder);
        await tester.ensureVisible(find.text(restore));
        await tester.runAsync(() async {
          final dynamic button = tester.widget<FilledButton>(
            find.widgetWithText(FilledButton, restore),
          );
          await button.onPressed();
        });
        await tester.pumpAndSettle();
        if (folder != root) expect(requests, isEmpty);
      }
      expect(roots, [root]);
      expect(requests, [
        {'op': 'restore-drive', 'path': inventory, 'header': fingerprint},
      ]);
      expect(
        find.textContaining('Restored snapshot $snapshot'),
        findsOneWidget,
      );
      expect(find.textContaining('Read-only recovery is on.'), findsOneWidget);
    },
  );

  testWidgets(
    'Drive rejection keeps the vault open and saved sign-in survives locking',
    (tester) async {
      var connected = false;
      var attempts = 0;
      await tester.pumpWidget(
        VaultApp(
          hardware: true,
          root: p.absolute('vault'),
          transport: (_, request) async {
            if (request['op'] == 'connect-drive') {
              if (++attempts == 1) {
                throw const VaultError('connect-drive: ConnectionRefused (0)');
              }
              connected = true;
              return {'ok': true};
            }
            expect(request['op'], 'unlock');
            return {
              'session': 'de' * 32,
              'versions': [],
              'driveConfigured': true,
              'driveConnected': connected,
            };
          },
        ),
      );
      await tap(tester, 'Unlock with primary key');
      await tap(tester, 'Google Drive');
      await tap(tester, 'Connect Google Drive');
      expect(
        find.textContaining('Could not connect to Google Drive'),
        findsOneWidget,
      );
      expect(find.text('Unlock with primary key'), findsNothing);
      await tap(tester, 'Connect Google Drive');
      expect(
        find.text('Google Drive connection saved for this vault.'),
        findsOneWidget,
      );
      final dynamic state = tester.state(find.byType(Home));
      state.lock();
      await tester.pumpAndSettle();
      await tap(tester, 'Unlock with primary key');
      await tap(tester, 'Google Drive');
      expect(
        find.text('Google Drive connection saved for this vault.'),
        findsOneWidget,
      );
    },
  );

  testWidgets(
    'owner connects, syncs on save and pulls incoming versions without another key prompt',
    (tester) async {
      debugDefaultTargetPlatformOverride = TargetPlatform.windows;
      addTearDown(() => debugDefaultTargetPlatformOverride = null);
      final calls = <Map<String, Object>>[];
      await tester.binding.setSurfaceSize(const Size(1280, 800));
      addTearDown(() => tester.binding.setSurfaceSize(null));
      var ticks = 0;
      await tester.pumpWidget(
        VaultApp(
          hardware: true,
          root: p.absolute('vault'),
          transport: (_, request) async {
            calls.add(request);
            return switch (request['op']) {
              'unlock' || 'list' => {
                if (request['op'] == 'unlock') 'session': 'de' * 32,
                'versions': [],
                'header': 'ab' * 32,
                'driveConfigured': true,
                'needsBackupKey': true,
                'can_add_recovery': true,
              },
              'connect-drive' || 'disconnect-drive' => {'ok': true},
              'start-replica' => {'ok': true, 'replica': 'cd' * 32},
              'replica-tick' => {
                'ok': true,
                'status': ++ticks >= 3 ? 'changed' : 'current',
              },
              _ => throw StateError('unexpected request: $request'),
            };
          },
        ),
      );
      await tap(tester, 'Unlock with primary key');
      expect(find.textContaining('permanent loss'), findsOneWidget);
      await tap(tester, 'Vault settings');
      expect(find.text('Add backup key'), findsOneWidget);
      expect(find.text('Add offline recovery key'), findsOneWidget);
      expect(find.textContaining('re-enroll'), findsOneWidget);
      await tap(tester, 'Google Drive');
      await tap(tester, 'Connect Google Drive');
      expect(calls.last['op'], 'connect-drive');
      await tap(tester, 'Disconnect locally');
      expect(calls.last['op'], 'disconnect-drive');
      await tap(tester, 'Connect Google Drive');
      await tester.ensureVisible(
        find.text('Start two-way sync while unlocked'),
      );
      await tester.tap(find.text('Start two-way sync while unlocked'));
      await tester.pump();
      await tester.pump(const Duration(seconds: 1));
      await tap(tester, 'Sync all versions');
      expect(ticks, 1);
      expect(calls.last['manual'], true);
      final dynamic state = tester.state(find.byType(Home));
      await tap(tester, 'Vault settings');
      expect(find.textContaining('choose Stop sync and lock'), findsOneWidget);
      expect(find.text('Add backup key'), findsNothing);
      await tap(tester, 'Files');
      await tap(tester, 'New note');
      await tester.enterText(find.widgetWithText(TextField, 'Note'), 'draft');
      await tap(tester, 'Google Drive');
      expect(find.textContaining('before switching pages'), findsOneWidget);
      expect(find.text('Stop sync and lock'), findsNothing);
      await tester.pump(const Duration(minutes: 2));
      expect(ticks, 1);
      expect(find.text('draft'), findsOneWidget);
      await tester.enterText(find.widgetWithText(TextField, 'Note'), '');
      await tap(tester, 'New note');
      await state.refresh(state.epoch, null, true);
      expect(ticks, 2);
      expect(calls.last.containsKey('manual'), isFalse);
      await tap(tester, 'Google Drive');
      await tap(tester, 'Sync now');
      expect(calls[calls.length - 2], {
        'op': 'replica-tick',
        'session': 'cd' * 32,
        'manual': true,
      });
      expect(calls.last, {'op': 'list', 'session': 'de' * 32});
      expect(
        find.text('Incoming versions verified. Files updated.'),
        findsOneWidget,
      );
      final idleTimer = state.timer;
      await tester.pump(const Duration(minutes: 2));
      await tester.pumpAndSettle();
      expect(ticks, 4);
      expect(state.timer, same(idleTimer));
      await tester.pump(const Duration(minutes: 3));
      await tester.pumpAndSettle();
      expect(find.text('Unlock with primary key'), findsOneWidget);
    },
  );
  testWidgets('mobile owner sync only runs on explicit request', (
    tester,
  ) async {
    await tester.binding.setSurfaceSize(const Size(360, 740));
    addTearDown(() => tester.binding.setSurfaceSize(null));
    final calls = <Map<String, Object>>[];
    await tester.pumpWidget(
      VaultApp(
        hardware: true,
        runtimeConfig: true,
        root: p.absolute('vault'),
        transport: (_, request) async {
          calls.add(request);
          return switch (request['op']) {
            'get-config' => {...config, 'mobile_oauth': true},
            'unlock' || 'list' => {
              if (request['op'] == 'unlock') 'session': 'de' * 32,
              'versions': [],
              'header': 'ab' * 32,
              'needsBackupKey': true,
              'hasRecoveryKey': true,
            },
            'start-replica' => {'ok': true, 'replica': 'cd' * 32},
            'replica-tick' => {'ok': true, 'status': 'current'},
            _ => throw StateError('unexpected request: $request'),
          };
        },
      ),
    );
    await tester.pumpAndSettle();
    await tap(tester, 'Unlock with primary key');
    expect(find.textContaining('permanent loss'), findsNothing);
    await tap(tester, 'Vault settings');
    expect(find.textContaining('Offline recovery: Added'), findsOneWidget);
    await tap(tester, 'Google Drive');
    expect(find.textContaining('Manual sync only.'), findsOneWidget);
    await tester.ensureVisible(find.text('Start two-way sync while unlocked'));
    await tester.tap(find.text('Start two-way sync while unlocked'));
    await tester.pump();
    await tester.pump(const Duration(seconds: 1));
    await tap(tester, 'Sync all versions');
    expect(calls[calls.length - 2], {
      'op': 'start-replica',
      'header': 'ab' * 32,
      'hardware': 'primary',
    });
    expect(calls.last['manual'], true);
    final dynamic state = tester.state(find.byType(Home));
    await state.refresh(state.epoch, null, true);
    await tester.pump(const Duration(minutes: 2));
    expect(calls.last['op'], 'list');
    await tap(tester, 'Sync now');
    expect(calls.last['manual'], true);
    expect(calls.where((c) => c['op'] == 'replica-tick'), hasLength(2));
    await tap(tester, 'Stop sync and lock');
  });
}
