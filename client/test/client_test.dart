import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:cryptofile/main.dart';
import 'package:cryptofile/native.dart';
import 'package:cryptofile/vault.dart';
import 'package:flutter/services.dart';
import 'package:flutter/foundation.dart'
    show
        debugDefaultTargetPlatformOverride,
        defaultTargetPlatform,
        TargetPlatform;
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:path/path.dart' as p;

Future<void> removeDevice(WidgetTester tester) async {
  await tester.binding.defaultBinaryMessenger.handlePlatformMessage(
    'cryptofile/lifecycle',
    const StandardMethodCodec().encodeMethodCall(
      const MethodCall('deviceRemoved'),
    ),
    (_) {},
  );
  await tester.pump();
}

void main() {
  final key = 'ab' * 32;
  final snapshot = 'cd' * 32;
  final repo = p.absolute('example vault');
  final versions = {
    'session': 'de' * 32,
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

  testWidgets(
    'recent folders fill the path without unlocking or reusing secrets',
    (tester) async {
      await tester.binding.setSurfaceSize(const Size(1180, 900));
      addTearDown(() => tester.binding.setSurfaceSize(null));
      const provider = MethodChannel('plugins.flutter.io/path_provider');
      final messenger = tester.binding.defaultBinaryMessenger;
      messenger.setMockMethodCallHandler(provider, (_) async => null);
      addTearDown(() => messenger.setMockMethodCallHandler(provider, null));
      final calls = <String>[];
      await tester.pumpWidget(
        VaultApp(
          hardware: true,
          transport: (root, request) async {
            calls.add(root);
            if (root == p.absolute('denied')) throw const VaultError();
            return versions;
          },
        ),
      );
      await tester.pumpAndSettle();
      Future<void> tap(String label) async {
        await tester.ensureVisible(find.text(label));
        await tester.tap(find.text(label));
        await tester.pumpAndSettle();
      }

      expect(find.text('History is off'), findsOneWidget);
      await tap('Remember vault folders');
      expect(find.text('No recent vaults'), findsOneWidget);
      expect(
        find.textContaining('Couldn’t save recent vaults'),
        findsOneWidget,
      );
      expect(
        tester.getTopLeft(find.text('Recent vaults')).dx,
        greaterThan(tester.getTopRight(find.byType(TextField).first).dx),
      );
      await tap('New vault');
      expect(find.text('Recent vaults'), findsNothing);
      await tap('Open vault');
      await tester.enterText(
        find.byType(TextField).first,
        p.absolute('denied'),
      );
      await tap('Unlock with primary key');
      expect(calls.last, p.absolute('denied'));
      expect(find.text('No recent vaults'), findsOneWidget);
      await tester.enterText(
        find.byType(TextField).first,
        p.absolute('restore'),
      );
      await tap('Recovery options');
      await tap('Read-only recovery from a separate backup');
      await tap('Unlock with primary key');
      expect(
        find.text('Read-only recovery • freshness unknown'),
        findsOneWidget,
      );
      await tap('Lock');
      expect(find.text('No recent vaults'), findsOneWidget);
      for (final path in [repo, p.absolute('other')]) {
        await tester.enterText(find.byType(TextField).first, path);
        await tap('Unlock with primary key');
        await tap('Lock');
      }
      final before = calls.length;
      expect(find.text('Lock'), findsNothing);
      await tap('Recovery options');
      expect(find.text('Lock'), findsOneWidget);
      await tester.enterText(
        find.widgetWithText(TextField, 'Recovery key'),
        key,
      );
      await tap('example vault');
      expect(find.text('Lock'), findsNothing);
      expect(
        tester.widget<TextField>(find.byType(TextField).first).controller!.text,
        repo,
      );
      expect(find.text('Recovery key'), findsNothing);
      await tap('Recovery options');
      expect(
        tester
            .widget<TextField>(find.widgetWithText(TextField, 'Recovery key'))
            .controller!
            .text,
        isEmpty,
      );
      expect(calls.length, before);
      await tester.tap(find.byTooltip('Forget $repo'));
      await tester.pumpAndSettle();
      expect(find.text('example vault'), findsNothing);
      expect(find.text('other'), findsOneWidget);
      await tap('Clear history');
      expect(find.text('No recent vaults'), findsOneWidget);
      await tap('Remember vault folders');
      expect(find.text('History is off'), findsOneWidget);
    },
  );

  testWidgets(
    'folder picker distinguishes existing vault and new child folder',
    (tester) async {
      debugDefaultTargetPlatformOverride = TargetPlatform.windows;
      final messenger = tester.binding.defaultBinaryMessenger;
      const folders = MethodChannel('cryptofile/folders');
      String? choice = repo;
      messenger.setMockMethodCallHandler(folders, (call) async {
        expect(call.method, 'choose');
        return choice;
      });
      try {
        await tester.pumpWidget(
          VaultApp(hardware: true, transport: (_, _) async => versions),
        );
        String location() => tester
            .widget<TextField>(find.byType(TextField).first)
            .controller!
            .text;
        await tester.tap(find.byTooltip('Browse folders'));
        await tester.pumpAndSettle();
        expect(location(), repo);
        await tester.tap(find.text('New vault'));
        await tester.pumpAndSettle();
        await tester.tap(find.byTooltip('Choose parent folder'));
        await tester.pumpAndSettle();
        expect(location(), p.join(repo, 'Cryptofile Vault'));
        choice = null;
        await tester.tap(find.byTooltip('Choose parent folder'));
        await tester.pumpAndSettle();
        expect(location(), p.join(repo, 'Cryptofile Vault'));
      } finally {
        messenger.setMockMethodCallHandler(folders, null);
        debugDefaultTargetPlatformOverride = null;
      }
    },
  );

  testWidgets('narrow screen separates setup, unlock and file actions', (
    tester,
  ) async {
    await tester.binding.setSurfaceSize(const Size(320, 640));
    addTearDown(() => tester.binding.setSurfaceSize(null));
    final calls = <Map<String, Object>>[];
    await tester.pumpWidget(
      VaultApp(
        hardware: true,
        transport: (_, request) async {
          calls.add(request);
          return request['op'] == 'capture' ? {'ok': true} : versions;
        },
      ),
    );
    Future<void> tap(String label) async {
      await tester.ensureVisible(find.text(label));
      await tester.tap(find.text(label));
      await tester.pumpAndSettle();
    }

    await tap('Unlock with primary key');
    expect(find.textContaining('full path'), findsOneWidget);
    expect(calls, isEmpty);
    await tap('New vault');
    expect(find.textContaining('full path'), findsNothing);
    expect(find.text('Unlock with primary key'), findsNothing);
    await tap('Set up two keys now');
    expect(find.text('1. Register your backup key'), findsOneWidget);
    await tap('Open vault');
    await tester.enterText(find.byType(TextField).first, repo);
    await tap('Unlock with primary key');
    expect(find.text('My files'), findsOneWidget);
    expect(find.text('Encrypt note'), findsNothing);
    await tap('Add file');
    expect(find.text('Import file'), findsOneWidget);
    await tap('New note');
    expect(find.text('Import file'), findsNothing);
    await tester.enterText(
      find.widgetWithText(TextField, 'Note filename'),
      'hello.txt',
    );
    await tester.enterText(find.widgetWithText(TextField, 'Note'), 'hello');
    await tap('Encrypt note');
    expect(calls.first, {'op': 'unlock', 'hardware': 'primary'});
    expect(calls.skip(1).map((r) => r['op']), ['capture', 'list']);
    for (final request in calls.skip(1)) {
      expect(request['session'], 'de' * 32);
      expect(request.containsKey('hardware'), isFalse);
      expect(request.containsKey('secret'), isFalse);
    }
    expect(find.text('Encrypt note'), findsNothing);
    await tap('Lock');
    final dynamic state = tester.state(find.byType(Home));
    expect(state.secret, isNull);
    expect(state.hardwareRole, isNull);
    expect(find.text('one.txt'), findsNothing);
  });

  testWidgets('passkeys work without NFC and request a separate vault mode', (
    tester,
  ) async {
    final calls = <Map<String, Object>>[];
    await tester.pumpWidget(
      VaultApp(
        root: p.absolute('private', 'vault'),
        runtimeConfig: true,
        transport: (_, request) async {
          calls.add(request);
          return {
            'ok': true,
            'hardware_available': false,
            'enrollment_available': false,
            'passkey_available': true,
            'drive_available': false,
            'google_configured': false,
          };
        },
      ),
    );
    await tester.pumpAndSettle();
    expect(find.text('Unlock with primary credential'), findsOneWidget);
    await tester.tap(find.text('New vault'));
    await tester.pumpAndSettle();
    expect(find.textContaining('NFC keys'), findsNothing);
    final create = find.text('Create with one passkey');
    await tester.ensureVisible(create);
    await tester.pumpAndSettle();
    await tester.tap(create);
    await tester.pumpAndSettle();
    expect(calls.last, {
      'op': 'init',
      'hardware': 'passkey-only',
      'defer_backup': true,
    });
    await tester.pumpWidget(const SizedBox.shrink());
  });

  testWidgets('Windows creation errors follow the selected credential mode', (
    tester,
  ) async {
    debugDefaultTargetPlatformOverride = TargetPlatform.windows;
    addTearDown(() => debugDefaultTargetPlatformOverride = null);
    final attempts = <Object?>[];
    var approvals = 0;
    await tester.pumpWidget(
      VaultApp(
        root: p.absolute('private', 'vault'),
        runtimeConfig: true,
        transport: (_, request, {SetupConfirmation? confirmSetup}) async {
          if (request['op'] == 'init') {
            attempts.add(request['hardware']);
            if (attempts.length == 3) {
              for (var i = 0; i < 2; i++) {
                if (!await confirmSetup!('verify-primary')) {
                  throw const VaultError('init: Interrupted (0)');
                }
                approvals++;
              }
              return {'ok': true};
            }
            throw const VaultError('Unsupported');
          }
          return {
            'ok': true,
            'hardware_available': true,
            'enrollment_available': true,
            'passkey_available': true,
            'drive_available': false,
            'google_configured': false,
          };
        },
      ),
    );
    await tester.pumpAndSettle();
    await tester.tap(find.text('New vault'));
    await tester.pumpAndSettle();
    Future<void> create(String label) async {
      final button = find.text(label);
      await tester.ensureVisible(button);
      await tester.pumpAndSettle();
      await tester.tap(button);
      await tester.pumpAndSettle();
      expect(
        find.textContaining('may already have been registered'),
        findsOneWidget,
      );
    }

    final steps = find.textContaining(
      'select Verify before each Windows prompt',
    );
    expect(steps, findsOneWidget);
    await create('Create with one passkey');
    expect(
      find.textContaining('turn off “Use the passkey picker”'),
      findsOneWidget,
    );
    expect(attempts, ['passkey-only']);
    final toggle = find.text('Use the passkey picker');
    await tester.ensureVisible(toggle);
    await tester.tap(toggle);
    await tester.pumpAndSettle();
    await create('Create with one security key');
    expect(attempts, ['passkey-only', 'hardware-only']);
    expect(find.textContaining('system passkey picker is off'), findsOneWidget);
    expect(find.textContaining('hmac-secret'), findsOneWidget);
    expect(find.textContaining('passkey PRF'), findsNothing);
    final button = find.text('Create with one security key');
    await tester.ensureVisible(button);
    await tester.pumpAndSettle();
    await tester.tap(button);
    await tester.pumpAndSettle();
    expect(find.textContaining('Verify 1 of 2'), findsOneWidget);
    expect(find.text(p.absolute('private', 'vault')), findsOneWidget);
    expect(approvals, 0);
    await tester.tap(find.text('Verify'));
    await tester.pumpAndSettle();
    expect(find.textContaining('Verify 2 of 2'), findsOneWidget);
    expect(approvals, 1);
    await tester.tap(find.text('Cancel setup'));
    await tester.pumpAndSettle();
    expect(
      find.textContaining('Windows verification was cancelled'),
      findsOneWidget,
    );
    expect(find.textContaining('new folder name'), findsNothing);
    expect(attempts, ['passkey-only', 'hardware-only', 'hardware-only']);
  });

  testWidgets('Direct key setup can be cancelled without a passkey provider', (
    tester,
  ) async {
    debugDefaultTargetPlatformOverride = TargetPlatform.linux;
    addTearDown(() => debugDefaultTargetPlatformOverride = null);
    bool? approved;
    await tester.pumpWidget(
      VaultApp(
        root: p.absolute('private', 'vault'),
        runtimeConfig: true,
        transport: (_, request, {SetupConfirmation? confirmSetup}) async {
          if (request['op'] == 'init') {
            expect(request['hardware'], 'hardware-only');
            approved = await confirmSetup!('verify-primary');
            throw const VaultError('init: Interrupted (0)');
          }
          return {
            'ok': true,
            'hardware_available': true,
            'enrollment_available': true,
            'passkey_available': false,
            'drive_available': false,
            'google_configured': false,
          };
        },
      ),
    );
    await tester.pumpAndSettle();
    await tester.tap(find.text('New vault'));
    await tester.pumpAndSettle();
    expect(
      find.textContaining('select Verify before each prompt'),
      findsOneWidget,
    );
    final create = find.text('Create with one security key');
    await tester.ensureVisible(create);
    await tester.tap(create);
    await tester.pumpAndSettle();
    expect(find.textContaining('Verify 1 of 2'), findsOneWidget);
    expect(approved, isNull);
    await tester.tap(find.text('Cancel setup'));
    await tester.pumpAndSettle();
    expect(approved, isFalse);
    expect(find.textContaining('Verification was cancelled'), findsOneWidget);
  });

  testWidgets(
    'Native setup waits for each verification and optional recovery',
    (tester) async {
      var approvals = 0;
      await tester.pumpWidget(
        VaultApp(
          root: p.absolute('private', 'vault'),
          runtimeConfig: true,
          transport: (_, request, {SetupConfirmation? confirmSetup}) async {
            if (request['op'] == 'init') {
              expect(request['hardware'], 'passkey-with-recovery');
              for (final step in [
                'verify-backup',
                'verify-backup',
                'register-primary',
                'verify-primary',
                'verify-primary',
                'verify-primary',
              ]) {
                expect(await confirmSetup!(step), isTrue);
                approvals++;
              }
              return {'ok': true, 'secret': 'a' * 64};
            }
            return {
              'ok': true,
              'hardware_available': true,
              'enrollment_available': true,
              'passkey_available': true,
              'drive_available': false,
              'google_configured': false,
            };
          },
        ),
      );
      Future<void> tap(String text) async {
        final button = find.text(text);
        await tester.ensureVisible(button);
        await tester.pumpAndSettle();
        await tester.tap(button);
        await tester.pumpAndSettle();
      }

      await tester.pumpAndSettle();
      await tap('New vault');
      expect(
        find.textContaining('select Verify before each'),
        defaultTargetPlatform == TargetPlatform.linux
            ? findsNothing
            : findsOneWidget,
      );
      await tap('Set up two keys now');
      await tap('Add an offline recovery key');
      await tap('Create with two passkeys');
      expect(approvals, 0);
      expect(find.textContaining('backup key is registered'), findsOneWidget);
      await tap('Verify');
      await tap('Verify');
      expect(approvals, 2);
      await tap('Register primary key');
      expect(find.textContaining('Verify 1 of 3'), findsOneWidget);
      await tap('Verify');
      await tap('Verify');
      expect(find.textContaining('Verify 3 of 3'), findsOneWidget);
      expect(approvals, 5);
      await tap('Verify');
      expect(approvals, 6);
      expect(find.text('Cancel setup'), findsNothing);
      await tester.pumpWidget(const SizedBox.shrink());
    },
    variant: TargetPlatformVariant.all(),
  );

  testWidgets('shared capabilities control hardware without settings', (
    tester,
  ) async {
    final calls = <Map<String, Object>>[];
    await tester.pumpWidget(
      VaultApp(
        hardware: true,
        runtimeConfig: true,
        transport: (_, request) async {
          calls.add(Map.of(request));
          return {
            'ok': true,
            'hardware_available': true,
            'enrollment_available': true,
            'drive_available': true,
            'google_configured': true,
          };
        },
      ),
    );
    await tester.pumpAndSettle();
    expect(calls, [
      {'op': 'get-config'},
    ]);
    if (Platform.isLinux) {
      expect(find.textContaining('no system passkey picker'), findsOneWidget);
    }
    expect(find.text('Runtime settings'), findsNothing);
    expect(find.text('Unlock with primary key'), findsOneWidget);
    expect(find.text('Restore from Google Drive recovery kit'), findsOneWidget);
  });

  testWidgets('unavailable capabilities hide hardware and Drive restore', (
    tester,
  ) async {
    await tester.pumpWidget(
      VaultApp(
        hardware: true,
        runtimeConfig: true,
        transport: (_, _) async => {
          'ok': true,
          'hardware_available': false,
          'enrollment_available': false,
          'drive_available': false,
          'google_configured': false,
        },
      ),
    );
    await tester.pumpAndSettle();
    expect(find.text('Create with two security keys'), findsNothing);
    expect(find.text('Create vault'), findsNothing);
    expect(find.text('Restore from Google Drive recovery kit'), findsNothing);
  });

  testWidgets('Drive requires publisher setup when unavailable', (
    tester,
  ) async {
    await tester.pumpWidget(
      VaultApp(
        hardware: true,
        runtimeConfig: true,
        transport: (_, request) async => request['op'] == 'get-config'
            ? {
                'ok': true,
                'hardware_available': true,
                'enrollment_available': false,
                'drive_available': false,
                'google_configured': false,
              }
            : versions,
      ),
    );
    await tester.pumpAndSettle();
    await tester.enterText(find.byType(TextField).first, repo);
    await tester.tap(find.text('Unlock with primary key'));
    await tester.pumpAndSettle();
    expect(find.text('My files'), findsOneWidget);
    expect(find.text('Google Drive'), findsNothing);
    expect(find.text('Connect Google Drive'), findsNothing);
  });

  testWidgets('legacy hardware can unlock but cannot register keys', (
    tester,
  ) async {
    await tester.pumpWidget(
      VaultApp(
        hardware: true,
        runtimeConfig: true,
        transport: (_, _) async => {
          'ok': true,
          'hardware_available': true,
          'enrollment_available': false,
          'drive_available': false,
          'google_configured': false,
        },
      ),
    );
    await tester.pumpAndSettle();
    expect(find.text('Unlock with primary key'), findsOneWidget);
    expect(find.text('Create with two security keys'), findsNothing);
    await tester.tap(find.text('Recovery options'));
    await tester.pumpAndSettle();
    expect(find.text('Recover with offline key'), findsOneWidget);
  });

  testWidgets('unconfigured Windows cannot create a recovery-only vault', (
    tester,
  ) async {
    await tester.pumpWidget(
      VaultApp(
        hardware: true,
        configured: false,
        transport: (_, _) async => throw StateError('unexpected request'),
      ),
    );
    expect(
      find.textContaining('hardware support is unavailable'),
      findsOneWidget,
    );
    expect(find.text('Create vault'), findsNothing);
    expect(find.text('Create with two security keys'), findsNothing);
    expect(find.text('Recover with offline key'), findsOneWidget);
  });
  testWidgets('resume backup key setup on unlock before the drill', (
    tester,
  ) async {
    final calls = <Map<String, Object>>[];
    var registered = false;
    await tester.pumpWidget(
      VaultApp(
        hardware: true,
        transport: (_, req) async {
          calls.add(req);
          if (req['op'] == 'unlock' || req['op'] == 'list') {
            return {
              'session': 'de' * 32,
              'versions': [],
              'needsDrill': registered,
              'needsBackupKey': !registered,
            };
          }
          if (req['op'] == 'add-backup-key') registered = true;
          return {'ok': true};
        },
      ),
    );
    Future<void> tap(String text) async {
      await tester.ensureVisible(find.text(text));
      await tester.tap(find.text(text));
      await tester.pumpAndSettle();
    }

    await tap('New vault');
    await tester.enterText(find.byType(TextField).first, repo);
    expect(find.text('Set up two keys now'), findsOneWidget);
    await tap('Create with one security key');
    expect(calls.last, {
      'op': 'init',
      'hardware': 'hardware-only',
      'defer_backup': true,
    });
    await tap('Lock');
    await tester.enterText(find.byType(TextField).first, repo);
    await tap('Unlock with primary key');
    expect(find.text('Add file'), findsOneWidget);
    expect(find.textContaining('permanent loss of access'), findsOneWidget);
    expect(find.text('Create offline backup'), findsNothing);
    await tap('New note');
    await tester.enterText(
      find.widgetWithText(TextField, 'Note filename'),
      'test.txt',
    );
    await tester.enterText(find.widgetWithText(TextField, 'Note'), 'test');
    await tap('Encrypt note');
    expect(calls.any((c) => c['op'] == 'capture'), isTrue);
    await tap('Vault settings');
    await tap('Add backup key');
    expect(calls.last, {'op': 'add-backup-key', 'hardware': 'primary'});
    await tap('Unlock with primary key');
    expect(find.text('Create offline backup'), findsOneWidget);
    expect(find.text('Add backup key'), findsNothing);
  });
  testWidgets('only primary owners can explicitly add and confirm recovery', (
    tester,
  ) async {
    final calls = <Map<String, Object>>[];
    var eligible = true;
    await tester.pumpWidget(
      VaultApp(
        root: repo,
        hardware: true,
        transport: (_, req) async {
          calls.add(req);
          if (req['op'] == 'add-recovery-key') {
            return {'secret': key, 'header': snapshot, 'proof': 'proof'};
          }
          if (req['op'] == 'confirm-recovery-key') {
            eligible = false;
            return {'ok': true};
          }
          return {
            'session': 'de' * 32,
            'versions': [],
            'can_add_recovery': eligible,
          };
        },
      ),
    );
    Future<void> tap(String text) async {
      await tester.ensureVisible(find.text(text));
      await tester.tap(find.text(text));
      await tester.pumpAndSettle();
    }

    await tap('Use backup key');
    await tap('Vault settings');
    expect(find.text('Add offline recovery key'), findsNothing);
    await tap('Lock');
    await tap('Unlock with primary key');
    await tap('Vault settings');
    await tap('Lock after 1 minute instead of 5');
    expect(calls.length, 2);
    await tap('Add offline recovery key');
    expect(calls.last, {'op': 'add-recovery-key', 'hardware': 'primary'});
    expect(find.text(key), findsOneWidget);
    await tester.enterText(find.byType(TextField).last, snapshot);
    await tap('Confirm recovery key');
    expect(find.text('Recovery key does not match.'), findsOneWidget);
    await tap('Cancel and lock');
    expect(find.text(key), findsNothing);
    expect(calls.length, 3);
    await tap('Unlock with primary key');
    await tap('Vault settings');
    await tap('Add offline recovery key');
    await tester.enterText(find.byType(TextField).last, key);
    await tap('Confirm recovery key');
    expect(calls.last, {
      'op': 'confirm-recovery-key',
      'hardware': 'primary',
      'secret': key,
      'header': snapshot,
      'proof': 'proof',
    });
    expect(find.text(key), findsNothing);
    await tap('Unlock with primary key');
    await tap('Vault settings');
    expect(find.text('Add offline recovery key'), findsNothing);
  });
  testWidgets('drill blocks ingestion and uses only the backup credential', (
    tester,
  ) async {
    final calls = <Map<String, Object>>[];
    await tester.pumpWidget(
      VaultApp(
        hardware: true,
        transport: (_, req) async {
          calls.add(req);
          if (req['op'] == 'unlock') return {...versions, 'needsDrill': true};
          return {'ok': true};
        },
      ),
    );
    Future<void> tap(String text) async {
      await tester.ensureVisible(find.text(text));
      await tester.tap(find.text(text));
      await tester.pumpAndSettle();
    }

    await tester.enterText(find.byType(TextField).first, repo);
    await tap('Unlock with primary key');
    expect(find.text('Import file'), findsNothing);
    expect(find.text('Encrypt note'), findsNothing);
    final copy = p.absolute('backup');
    await tester.enterText(find.byType(TextField).first, copy);
    await tap('Create offline backup');
    await removeDevice(tester);
    expect(find.text('one.txt'), findsNothing);
    expect(find.text('Recover with offline key'), findsNothing);
    await tap('Verify with backup key');
    expect(calls.last, {'op': 'drill', 'hardware': 'backup', 'path': copy});
    expect(find.text('Unlock with primary key'), findsOneWidget);
  });
  testWidgets(
    'Windows selects hardware explicitly and never retries recovery',
    (tester) async {
      final calls = <Map<String, Object>>[];
      await tester.pumpWidget(
        VaultApp(
          hardware: true,
          transport: (_, request) async {
            calls.add(request);
            if (request['op'] == 'init') return {'ok': true, 'secret': null};
            if (request['hardware'] == 'primary') {
              throw const VaultError('Unsupported');
            }
            return versions;
          },
        ),
      );
      Future<void> press(String label) async {
        await tester.ensureVisible(find.text(label));
        await tester.tap(find.text(label));
        await tester.pumpAndSettle();
      }

      await tester.enterText(find.byType(TextField).first, repo);
      await press('New vault');
      await press('Set up two keys now');
      await press('Create with two security keys');
      expect(calls.single, {'op': 'init', 'hardware': 'hardware-only'});
      await press('Unlock with primary key');
      expect(find.textContaining('Security key unavailable'), findsOneWidget);
      expect(calls.length, 2);
      await press('Use backup key');
      expect(calls.last, {'op': 'unlock', 'hardware': 'backup'});
      expect(find.text('one.txt'), findsOneWidget);
      await removeDevice(tester);
      expect(find.text('one.txt'), findsNothing);
      expect(find.text('Unlock with primary key'), findsOneWidget);
    },
  );

  testWidgets('expired hardware session locks without a second prompt', (
    tester,
  ) async {
    final calls = <Map<String, Object>>[];
    await tester.pumpWidget(
      VaultApp(
        hardware: true,
        root: repo,
        transport: (_, request) async {
          calls.add(request);
          if (request['op'] == 'unlock') return versions;
          throw const VaultError('list: PermissionDenied (null)');
        },
      ),
    );
    await tester.tap(find.text('Unlock with primary key'));
    await tester.pumpAndSettle();
    final dynamic state = tester.state(find.byType(Home));
    await state.run(state.refresh);
    await tester.pumpAndSettle();
    expect(calls, [
      {'op': 'unlock', 'hardware': 'primary'},
      {'op': 'list', 'session': 'de' * 32},
    ]);
    expect(find.text('Unlock with primary key'), findsOneWidget);
    expect(state.secret, isNull);
    expect(state.hardwareRole, isNull);
  });

  testWidgets('device removal invalidates a pending hardware unlock', (
    tester,
  ) async {
    final reply = Completer<Map<String, dynamic>>();
    await tester.pumpWidget(
      VaultApp(hardware: true, transport: (_, _) => reply.future),
    );
    await tester.enterText(find.byType(TextField).first, repo);
    await tester.ensureVisible(find.text('Unlock with primary key'));
    await tester.tap(find.text('Unlock with primary key'));
    await removeDevice(tester);
    reply.complete(versions);
    await tester.pumpAndSettle();
    expect(find.text('one.txt'), findsNothing);
    expect(find.text('Unlock with primary key'), findsOneWidget);
  });

  testWidgets('recovery for a hardware vault exposes restore only', (
    tester,
  ) async {
    await tester.pumpWidget(
      VaultApp(
        hardware: true,
        transport: (_, _) async => {...versions, 'recoveryOnly': true},
      ),
    );
    await tester.enterText(find.byType(TextField).first, repo);
    await tester.tap(find.text('Recovery options'));
    await tester.pumpAndSettle();
    await tester.enterText(find.byType(TextField).last, key);
    final recover = find.text('Recover with offline key');
    await tester.ensureVisible(recover);
    await tester.tap(recover);
    await tester.pumpAndSettle();
    expect(find.text('one.txt'), findsOneWidget);
    expect(find.text('Import file'), findsNothing);
    expect(find.text('Create offline backup'), findsNothing);
    expect(find.text('Local parity for this snapshot'), findsNothing);
  });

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

  testWidgets('recovery key supports copy and clears on lock or minimize', (
    tester,
  ) async {
    final messenger = tester.binding.defaultBinaryMessenger;
    var copied = false;
    messenger.setMockMethodCallHandler(SystemChannels.platform, (call) async {
      if (call.method == 'Clipboard.setData') {
        copied = call.arguments['text'] == key;
      }
      return null;
    });
    addTearDown(
      () => messenger.setMockMethodCallHandler(SystemChannels.platform, null),
    );
    await tester.pumpWidget(
      VaultApp(transport: (_, _) async => {'secret': key}),
    );
    for (final minimize in [false, true]) {
      await tester.enterText(find.byType(TextField).first, repo);
      await tester.tap(find.text('New vault'));
      await tester.pumpAndSettle();
      await tester.ensureVisible(find.text('Create vault'));
      await tester.tap(find.text('Create vault'));
      await tester.pumpAndSettle();
      final field = find.descendant(
        of: find.byType(SelectableText),
        matching: find.byType(EditableText),
      );
      final state = tester.state<EditableTextState>(field);
      state.selectAll(SelectionChangedCause.keyboard);
      copied = false;
      state.copySelection(SelectionChangedCause.keyboard);
      await tester.pump();
      expect(copied, isTrue);
      if (minimize) {
        for (final lifecycle in [
          AppLifecycleState.inactive,
          AppLifecycleState.hidden,
          AppLifecycleState.inactive,
          AppLifecycleState.resumed,
        ]) {
          tester.binding.handleAppLifecycleStateChanged(lifecycle);
        }
      } else {
        await tester.tap(find.text('Lock'));
      }
      await tester.pumpAndSettle();
      expect(find.byType(SelectableText), findsNothing);
      expect(find.text('Unlock'), findsOneWidget);
    }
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
      await tap('New vault');
      await tap('Create vault');
      expect(find.text(key), findsOneWidget);
      await tap('Confirm key and open');
      expect(find.textContaining('does not match'), findsOneWidget);
      await tester.enterText(find.byType(TextField), key);
      await tap('Confirm key and open');
      await tap('Version details and integrity');
      await tap('Verify snapshot');
      expect(find.textContaining('Verified this session'), findsOneWidget);
      await tap('one.txt');
      expect(find.textContaining('Restore preview'), findsOneWidget);
      await tap('Cancel');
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
    test(
      'real $label note edits reject stale writes and preserve history',
      () async {
        final temp = await Directory.systemTemp.createTemp('note test ');
        addTearDown(() => temp.delete(recursive: true));
        final vault = Vault(p.join(temp.path, 'vault'), transport);
        final secret = await vault.init();
        if (transport == nativeRequest) {
          addTearDown(lockNative);
          await vault.list(secret, unlock: true);
        }
        final auth = transport == nativeRequest ? vault.handle! : secret;
        await vault.capture(auth, 'note.txt', 'original');
        final original = (await vault.list(auth)).single;
        final file = original.files.single;
        await vault.replaceEntry(auth, original, file, text: 'updated café');
        await expectLater(
          vault.replaceEntry(auth, original, file, text: 'stale'),
          throwsA(isA<VaultError>()),
        );
        final updated = (await vault.list(auth)).singleWhere((v) => v.head);
        expect(
          await vault.readNote(auth, updated, updated.files.single),
          'updated café',
        );
        await vault.deleteEntry(auth, updated, updated.files.single);
        final history = await vault.list(auth);
        expect(history.singleWhere((v) => v.head).files, isEmpty);
        final previous = history.singleWhere(
          (v) => v.snapshot == updated.snapshot,
        );
        expect(
          await vault.readNote(auth, previous, previous.files.single),
          'updated café',
        );
        expect(await vault.readNote(auth, original, file), 'original');
      },
      skip: !enabled,
    );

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
      expect(await vault.verify(secret, version), greaterThan(0));
      expect(await vault.protect(secret, version, 20), greaterThan(0));
      expect(await vault.scrub(secret), contains('2 snapshots'));
      final backup = Vault(p.join(temp.path, 'backup'), transport);
      await vault.backup(secret, backup.repo);
      expect(await backup.scrub(secret), contains('1 parity layouts'));
      expect((await backup.list(secret)).first.snapshot, version.snapshot);
      final dest = File(p.join(temp.path, 'output'));
      await vault.transfer(
        secret,
        dest.path,
        version: version,
        name: 'one.txt',
      );
      expect(await dest.readAsString(), 'hello');
      if (label == 'FFI') {
        await vault.list(secret, unlock: true);
        final handle = vault.handle!;
        expect((await vault.list(handle)).length, 2);
        await expectLater(backup.list(handle), throwsA(isA<VaultError>()));
        lockNative();
        await expectLater(vault.list(handle), throwsA(isA<VaultError>()));
      }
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
