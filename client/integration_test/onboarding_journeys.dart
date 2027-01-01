import 'dart:convert';
import 'dart:io';

import 'package:cryptofile/main.dart' show VaultApp;
import 'package:cryptofile/native.dart';
import 'package:cryptofile/vault.dart';
import 'package:material_ui/material_ui.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:path/path.dart' as p;
import 'package:path_provider/path_provider.dart';
// Isolate the app's real history file even when running on a developer's desktop.
// ignore: depend_on_referenced_packages
import 'package:path_provider_platform_interface/path_provider_platform_interface.dart';

class _Support extends PathProviderPlatform {
  _Support(this.path);
  final String path;
  @override
  Future<String> getApplicationSupportPath() async => path;
}

class _Journey {
  _Journey(this.tester);
  final WidgetTester tester;
  late final Directory temp;
  String path(String name) => p.join(temp.path, name);
  bool privateRoot = false;
  String get root => path('Field notes');
  String get copy => path('Offline copy');

  Future<void> start({SetupTransport? credentials, Directory? parent}) async {
    if (!tester.testTextInput.isRegistered) {
      tester.testTextInput.register();
      addTearDown(tester.testTextInput.unregister);
    }
    privateRoot = parent != null;
    temp = await (parent ?? Directory.systemTemp).createTemp('onboarding-');
    final original = PathProviderPlatform.instance;
    PathProviderPlatform.instance = _Support(temp.path);
    addTearDown(() async {
      PathProviderPlatform.instance = original;
      lockNative();
      await temp.delete(recursive: true);
    });
    await launch(credentials);
  }

  Future<void> launch([SetupTransport? credentials]) async {
    await tester.pumpWidget(const SizedBox.shrink());
    await tester.pumpWidget(
      VaultApp(
        root: privateRoot ? root : null,
        transport: credentials ?? nativeRequest,
        runtimeConfig: credentials != null,
      ),
    );
    await tester.pumpAndSettle();
  }

  Future<void> restartWithHistory(String label) async {
    await launch();
    // Loading recent vaults reads disk after the first frame has settled.
    final timeout = Stopwatch()..start();
    while (find.text(label).evaluate().isEmpty &&
        timeout.elapsed < const Duration(seconds: 10)) {
      await tester.pump(const Duration(milliseconds: 50));
    }
    shows(label);
  }

  Finder field(String label) => find.byWidgetPredicate(
    (widget) => widget is TextField && widget.decoration?.labelText == label,
    description: label,
  );
  String value(String label) =>
      tester.widget<TextField>(field(label)).controller!.text;
  void shows(String label) => expect(find.text(label), findsOneWidget);
  void containsText(String text) =>
      expect(find.textContaining(text), findsWidgets);
  void absent(String label) => expect(find.text(label), findsNothing);

  Future<void> enter(String label, String text) async {
    final target = field(label);
    await tester.ensureVisible(target);
    await tester.tap(target);
    await tester.pumpAndSettle();
    await tester.enterText(target, text);
    await tester.pumpAndSettle();
    FocusManager.instance.primaryFocus?.unfocus();
    await tester.pumpAndSettle();
    expect(value(label), text, reason: label);
  }

  Future<void> tap(String label) => press(find.text(label));
  Future<void> press(Finder target) async {
    await tester.ensureVisible(target);
    await tester.pumpAndSettle();
    await tester.tap(target);
    await tester.pumpAndSettle();
    // Linux can settle between frames while Rust is still processing a request.
    final busy = find.byWidgetPredicate(
      (widget) => widget is LinearProgressIndicator && widget.value == null,
    );
    final timeout = Stopwatch()..start();
    while (busy.evaluate().isNotEmpty) {
      if (timeout.elapsed > const Duration(seconds: 30)) {
        fail('Vault operation timed out after tapping $target');
      }
      await tester.pump(const Duration(milliseconds: 50));
    }
  }

  Future<void> history(List<String> paths, {bool enabled = true}) async {
    final file = File(path(p.join('recent_vaults', 'history.json')));
    final expected = {'enabled': enabled, 'paths': paths};
    // The list updates before the atomic rename completes.
    for (var i = 0; i < 100; i++) {
      if (await file.exists() &&
          equals(expected).matches(jsonDecode(await file.readAsString()), {})) {
        return;
      }
      await tester.pump(const Duration(milliseconds: 30));
    }
    expect(jsonDecode(await file.readAsString()), expected);
  }

  String recovery() {
    shows('Save your recovery key');
    final key = tester
        .widget<SelectableText>(find.byType(SelectableText))
        .data!;
    expect(validKey(key), isTrue);
    return key;
  }

  Future<void> finish() async {
    await tester.pumpWidget(const SizedBox.shrink());
    await tester.pumpAndSettle();
  }
}

// Substitute credential ceremonies only. Rust creates the vault, opens it,
// copies its contents and verifies snapshots with a real offline key.
class _Credentials {
  String? mode;
  late String secret;
  bool deferred = false, recovery = false, drill = false;
  final requests = <Map<String, Object>>[];
  final header = 'ab' * 32;
  String? enrolled;

  Future<Map<String, dynamic>> request(
    String root,
    Map<String, Object> data, {
    SetupConfirmation? confirmSetup,
  }) async {
    requests.add(data);
    final role = data['hardware'];
    switch (data['op']) {
      case 'get-config':
        return {
          'ok': true,
          'hardware_available': true,
          'passkey_available': true,
          'enrollment_available': true,
          'drive_available': true,
          'google_configured': true,
        };
      case 'init':
        mode = role as String;
        deferred = data['defer_backup'] == true;
        drill = !deferred;
        recovery = mode!.endsWith('with-recovery');
        for (final step in [
          if (!deferred) ...[
            'verify-backup',
            'verify-backup',
            'register-primary',
          ],
          'verify-primary',
          'verify-primary',
          if (recovery) 'verify-primary',
        ]) {
          if (!await confirmSetup!(step)) {
            throw const VaultError('init: Interrupted');
          }
        }
        secret = await Vault(root, nativeRequest).init();
        return {'ok': true, if (recovery) 'secret': secret};
      case 'add-recovery-key':
        return {'secret': secret, 'header': header, 'proof': 'pending'};
      case 'confirm-recovery-key':
        recovery =
            data['secret'] == secret &&
            data['proof'] == 'pending' &&
            data['header'] == header;
        return {'ok': recovery};
      case 'add-backup-key':
        deferred = false;
        drill = true;
        return {'ok': true};
      case 'drill':
        final backup = Vault(
          data['path'] as String,
          nativeRequest,
          offlineRestore: true,
        );
        final versions = await backup.list(secret);
        for (final version in versions) {
          await backup.verify(secret, version);
        }
        drill = false;
        return {'ok': true};
      case 'enroll-copy':
        enrolled = root;
        return {'ok': true};
    }
    final result = await nativeRequest(
      root,
      {...data, if (role != null) 'secret': secret}..remove('hardware'),
    );
    if (data['op'] != 'unlock' && data['op'] != 'list') return result;
    return {
      ...result,
      'needsBackupKey': deferred,
      'needsDrill': drill,
      'can_add_recovery': !recovery,
      'hasRecoveryKey': recovery,
      'recoveryOnly': role == null && data['secret'] != null,
    };
  }
}

void onboardingJourneys() {
  testWidgets('confirm a new vault key and reopen it in app-private storage', (
    tester,
  ) async {
    final ui = _Journey(tester);
    await ui.start(parent: await getApplicationSupportDirectory());
    await ui.tap('New vault');
    await ui.tap('Create vault');
    final key = ui.recovery();
    await ui.enter('Recovery key', 'wrong');
    await ui.tap('Confirm key and open');
    ui.shows('Recovery key does not match.');
    await ui.enter('Recovery key', key);
    await ui.tap('Confirm key and open');
    ui.shows('My files');
    await ui.tap('Lock');
    expect(ui.value('Recovery key'), isEmpty);
    await ui.launch();
    await ui.enter('Recovery key', key);
    await ui.tap('Unlock');
    ui.shows('My files');
    await ui.tap('Lock');
    await ui.finish();
  });
  if (!Platform.isLinux) return;
  testWidgets('create, lock and reopen a native vault from persisted history', (
    tester,
  ) async {
    final ui = _Journey(tester);
    await ui.start();
    ui.shows('No recent vaults');
    await ui.tap('New vault');
    ui.shows('Create a vault');
    ui.absent('Recent vaults');
    await ui.enter('New vault folder', 'relative');
    await ui.tap('Create vault');
    ui.containsText('Choose a vault folder');
    await ui.enter('New vault folder', ui.root);
    await ui.tap('Create vault');
    final key = ui.recovery();
    await ui.enter('Recovery key', 'wrong');
    await ui.tap('Confirm key and open');
    ui.shows('Recovery key does not match.');
    await ui.enter('Recovery key', key);
    await ui.tap('Confirm key and open');
    ui.shows('My files');
    await ui.history([ui.root]);
    await ui.tap('Lock');
    expect(ui.value('Recovery key'), isEmpty);
    expect(ui.value('Vault folder'), isEmpty);
    await ui.restartWithHistory('Field notes');
    await ui.tap('Field notes');
    expect(ui.value('Vault folder'), ui.root);
    await ui.enter('Recovery key', 'not a key');
    await ui.tap('Unlock');
    ui.shows('Enter a valid recovery key.');
    await ui.enter('Recovery key', key);
    await ui.tap('Unlock');
    ui.shows('My files');
    await ui.tap('Lock');
    await ui.press(find.byTooltip('Forget ${ui.root}'));
    await ui.history([]);
    ui.shows('No recent vaults');
    await ui.enter('Vault folder', ui.root);
    await ui.enter('Recovery key', key);
    await ui.tap('Unlock');
    await ui.history([ui.root]);
    await ui.tap('Lock');
    await ui.tap('Clear history');
    await ui.history([]);
    await ui.tap('Remember vault folders');
    await ui.history([], enabled: false);
    await ui.restartWithHistory('History is off');
    await ui.enter('Vault folder', ui.root);
    await ui.enter('Recovery key', key);
    await ui.tap('Unlock');
    ui.shows('My files');
    await ui.tap('Lock');
    ui.absent('Field notes');
    await ui.tap('Remember vault folders');
    await ui.history([]);
    expect(await Directory(ui.root).exists(), isTrue);
    await ui.finish();
  });
  testWidgets(
    'cancel direct key registration, then verify both keys and a separate backup',
    (tester) async {
      final ui = _Journey(tester);
      final keys = _Credentials();
      await ui.start(credentials: keys.request);
      await ui.tap('New vault');
      await ui.enter('New vault folder', ui.root);
      await ui.tap('Use the passkey picker');
      await ui.tap('Set up two keys now');
      ui.shows('1. Register your backup key');
      await ui.tap('Create with two security keys');
      ui.containsText('Verify 1 of 2');
      await ui.tap('Cancel setup');
      ui.containsText('cancelled or timed out');
      expect(await Directory(ui.root).exists(), isFalse);
      expect(keys.mode, 'hardware-only');
      await ui.tap('Add an offline recovery key');
      await ui.tap('Create with two security keys');
      ui.containsText('backup key is registered');
      await ui.tap('Verify');
      ui.containsText('Verify 2 of 2');
      await ui.tap('Verify');
      await ui.tap('Register primary key');
      for (var i = 1; i <= 3; i++) {
        ui.containsText('Verify $i of 3');
        await ui.tap('Verify');
      }
      expect(keys.mode, 'with-recovery');
      final key = ui.recovery();
      await ui.enter('Recovery key', key);
      await ui.tap('Confirm recovery key');
      ui.containsText('Recovery confirmed');
      await ui.tap('Unlock with primary credential');
      ui.shows('Make a backup');
      ui.absent('My files');
      await ui.tap('Verify an existing backup');
      ui.shows('Verify your backup');
      await ui.tap('Cancel and lock');
      await ui.history([ui.root]);
      await ui.tap('Field notes');
      await ui.tap('Unlock with primary credential');
      await ui.enter('New backup folder', ui.copy);
      await ui.tap('Create offline backup');
      ui.shows('Verify your backup');
      expect(ui.value('Backup folder'), ui.copy);
      await ui.enter('Backup folder', ui.path('missing'));
      await ui.tap('Verify with backup key');
      ui.containsText('Could not verify the backup');
      await ui.enter('Backup folder', ui.copy);
      await ui.tap('Verify with backup key');
      ui.containsText('Backup verified.');
      expect(keys.requests.last, {
        'op': 'drill',
        'hardware': 'backup',
        'path': ui.copy,
      });
      await ui.tap('Unlock with primary credential');
      ui.shows('My files');
      await ui.tap('Lock');
      await ui.tap('Field notes');
      await ui.tap('Use backup credential');
      expect(keys.requests.last['hardware'], 'backup');
      await ui.tap('Vault settings');
      ui.containsText('Backup key: Registered');
      ui.absent('Add backup key');
      await ui.tap('Lock');
      await ui.tap('Recovery options');
      await ui.tap('Read-only recovery from a separate backup');
      ui.absent('Recent vaults');
      await ui.enter('Vault folder', ui.copy);
      await ui.enter('Recovery key', key);
      await ui.tap('Recover with offline key');
      ui.shows('Read-only recovery • freshness unknown');
      expect(keys.requests.last['offline_restore'], isTrue);
      await ui.tap('Lock');
      await ui.history([ui.root]);
      ui.absent('Offline copy');
      await ui.finish();
    },
  );

  testWidgets(
    'single passkey owner reviews integrity and adds optional credentials',
    (tester) async {
      final ui = _Journey(tester);
      final keys = _Credentials();
      await ui.start(credentials: keys.request);
      await ui.tap('New vault');
      await ui.enter('New vault folder', ui.root);
      await ui.tap('Set up two keys now');
      ui.containsText('Create the backup passkey first');
      await ui.tap('Set up two keys now');
      await ui.tap('Create with one passkey');
      await ui.tap('Verify');
      await ui.tap('Verify');
      expect(keys.mode, 'passkey-only');
      expect(keys.deferred, isTrue);
      ui.containsText('Primary key registered');
      await Vault(
        ui.root,
        nativeRequest,
      ).capture(keys.secret, 'notes.txt', 'field observation');
      await ui.tap('Unlock with primary credential');
      ui.containsText('No backup key or offline recovery key');
      await ui.tap('Vault settings');
      ui.shows('Vault protection');
      const timeout = 'Lock after 1 minute instead of 5';
      await ui.tap(timeout);
      expect(
        tester
            .widget<SwitchListTile>(
              find.widgetWithText(SwitchListTile, timeout),
            )
            .value,
        isTrue,
      );
      await ui.tap('Check all local snapshots and parity');
      ui.containsText('parity layouts locally.');
      await ui.tap('Maintenance and retention');
      await ui.tap('Review local protection');
      ui.containsText('Suggested versions to keep');
      ui.containsText('View version');
      await ui.tap('Add offline recovery key');
      ui.recovery();
      ui.containsText('inactive until you confirm');
      await ui.tap('Cancel and lock');
      expect(keys.recovery, isFalse);
      await ui.history([ui.root]);
      await ui.tap('Field notes');
      await ui.tap('Unlock with primary credential');
      await ui.tap('Vault settings');
      await ui.tap('Add offline recovery key');
      final key = ui.recovery();
      await ui.enter('Recovery key', key);
      await ui.tap('Confirm recovery key');
      ui.containsText('Recovery key added.');
      expect(keys.requests.last['hardware'], 'primary');
      await ui.tap('Unlock with primary credential');
      await ui.tap('Vault settings');
      ui.absent('Add offline recovery key');
      await ui.tap('Add backup key');
      ui.containsText('Backup key registered.');
      expect(keys.requests.last, {
        'op': 'add-backup-key',
        'hardware': 'primary',
      });
      await ui.tap('Unlock with primary credential');
      ui.shows('Make a backup');
      ui.shows('Offline recovery: Added');
      await ui.tap('Lock');
      await ui.finish();
    },
  );

  testWidgets(
    'owner copy enrollment checks both fingerprints and recovery destination',
    (tester) async {
      final ui = _Journey(tester);
      final keys = _Credentials();
      await ui.start(credentials: keys.request);
      await ui.tap('Set up two-way sync on another device');
      const register = 'Register full backup as an owner copy';
      await ui.tap(register);
      ui.containsText('enter both trusted');
      expect(keys.enrolled, isNull);
      final vault = Vault(ui.root, nativeRequest);
      final key = await vault.init();
      await vault.capture(key, 'notes.txt', 'original');
      await vault.backup(key, ui.copy);
      final head = (await vault.list(key)).single.snapshot;
      await ui.enter('Vault folder', ui.copy);
      await ui.enter('Owner header fingerprint', ' ${keys.header} ');
      await ui.enter('Owner snapshot ID', head);
      await ui.tap(register);
      ui.containsText('Owner copy verified');
      expect(keys.enrolled, ui.copy);
      expect(keys.requests.last, {
        'op': 'enroll-copy',
        'header': keys.header,
        'snapshot': head,
        'hardware': 'primary',
      });
      await ui.tap('Restore from Google Drive recovery kit');
      await ui.enter('New restore folder', ui.copy);
      await ui.enter('Recovery inventory file', ui.path('inventory'));
      await ui.enter('Trusted inventory fingerprint', keys.header);
      await ui.tap('Authorize browser and restore from Drive');
      ui.containsText('Enter full paths to a folder that does not exist');
      expect(keys.requests.last['op'], 'enroll-copy');
      await ui.finish();
    },
  );
}
