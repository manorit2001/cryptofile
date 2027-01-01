import 'dart:io';

import 'package:cryptofile/documents.dart' show mobileDocuments;
import 'package:cryptofile/main.dart';
import 'package:cryptofile/vault.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:path/path.dart' as p;

const _code = 'ABCD 0123 4567 89AB CDEF 9876';
final _id = 'ab' * 16;
final _head = '11' * 32;
final _other = '22' * 32;
final _header = '33' * 32;
const _config = {
  'ok': true,
  'hardware_available': true,
  'enrollment_available': true,
  'drive_available': true,
  'google_configured': true,
};

Map<String, dynamic> _session({bool conflict = false}) => {
  'ok': true,
  'session': 'de' * 32,
  'header': _header,
  'driveConfigured': true,
  'driveConnected': true,
  'versions': [
    for (final snapshot in [_head, if (conflict) _other])
      {
        'generation': 2,
        'head': true,
        'snapshot': snapshot,
        'files': [
          {'name': snapshot == _head ? 'local.txt' : 'remote.txt', 'size': 7},
        ],
      },
  ],
};

Future<void> _tap(WidgetTester tester, String text) async {
  final label = find.text(text);
  await tester.ensureVisible(label);
  await tester.pump();
  await tester.tap(label);
  // The busy indicator keeps animating behind pairing and sync dialogs.
  await tester.pump();
  await tester.pump(const Duration(milliseconds: 350));
  await tester.pump(const Duration(milliseconds: 350));
}

Future<void> _enter(WidgetTester tester, String label, String value) async {
  final field = find.widgetWithText(TextField, label);
  await tester.ensureVisible(field);
  await tester.pumpAndSettle();
  await tester.tap(field);
  await tester.pumpAndSettle();
  await tester.enterText(field, value);
  FocusManager.instance.primaryFocus?.unfocus();
  await tester.pumpAndSettle();
}

void driveJourneys() {
  group('Drive', _driveTests);
}

void _driveTests() {
  late Directory temp;
  late String root;
  late List<Map<String, Object>> requests;
  late List<String> paths;
  Map<String, Object> first(String op) =>
      requests.firstWhere((r) => r['op'] == op);
  setUp(() {
    requests = [];
    paths = [];
    temp = Directory.systemTemp.createTempSync('drive-journey-');
    root = p.join(temp.path, 'vault');
  });
  tearDown(() {
    temp.deleteSync(recursive: true);
    expect(paths, everyElement(root));
  });

  Future<void> open(
    WidgetTester tester,
    Transport transport, {
    bool target = false,
  }) async {
    await tester.pumpWidget(
      VaultApp(
        root: root,
        hardware: true,
        runtimeConfig: target,
        transport: (path, request) async {
          if (request['op'] == 'get-config') return _config;
          paths.add(path);
          requests.add(request);
          return transport(path, request);
        },
      ),
    );
    await tester.pumpAndSettle();
    await _tap(
      tester,
      target ? 'Open from Google Drive' : 'Unlock with primary key',
    );
    if (target) await _tap(tester, 'Find vaults on Google Drive');
  }

  testWidgets('a saved note survives failed refresh and locks the vault', (
    tester,
  ) async {
    var saved = false;
    await open(tester, (_, request) async {
      switch (request['op']) {
        case 'unlock':
          final result = _session();
          if (saved) {
            result['versions'][0]['files'].add({
              'name': 'saved.txt',
              'size': 4,
            });
          }
          return result;
        case 'capture':
          saved = true;
          return {'ok': true};
        case 'list':
          throw const VaultError();
        default:
          throw StateError('${request['op']}');
      }
    });
    if (Platform.isWindows) {
      await _tap(tester, 'Vault settings');
      await _tap(tester, 'Maintenance and retention');
      await _tap(tester, 'Automatic weekly integrity check');
      await _tap(tester, 'Files');
    }
    await _tap(tester, 'New note');
    await _enter(tester, 'Note filename', 'saved.txt');
    await _enter(tester, 'Note', 'data');
    await _tap(tester, 'Encrypt note');
    expect(
      find.textContaining('Local edit saved. Refresh failed.'),
      findsOneWidget,
    );
    expect(first('capture')['name'], 'saved.txt');
    expect(first('capture')['data'], 'ZGF0YQ==');
    if (Platform.isWindows) {
      expect(first('list')['auto_scrub'], isTrue);
      expect(first('list')['header'], _header);
    }
    await _tap(tester, 'Unlock with primary key');
    expect(find.text('saved.txt'), findsOneWidget);
    expect(requests.map((r) => r['op']), [
      'unlock',
      'capture',
      'list',
      'unlock',
    ]);
    await _tap(tester, 'Lock');
  });

  if (Platform.isWindows) {
    testWidgets(
      'owner pins a grant and must confirm revocation before rotation',
      (tester) async {
        await open(
          tester,
          (_, request) async => switch (request['op']) {
            'unlock' => _session(),
            'approve' => {'ok': true, 'grant': 'approved-device'},
            'rotate' => {'ok': true},
            _ => throw StateError('${request['op']}'),
          },
        );
        await _tap(tester, 'Vault settings');
        await _tap(tester, 'Approve another Windows device');
        await _enter(tester, 'Device request', ' device-request ');
        await _enter(tester, 'Code from the other device', ' $_code ');
        await _tap(tester, 'Verify key and grant access');
        expect(first('approve'), {
          'op': 'approve',
          'hardware': 'primary',
          'header': _header,
          'name': _code,
          'data': 'device-request',
        });
        expect(find.text('Grant to send to the device'), findsOneWidget);
        await _tap(tester, 'Revoke all peer grants');
        const rotate = 'Revoke grants by creating a new copy';
        const label = 'New absolute vault directory (must not exist)';
        await _enter(tester, label, 'relative');
        await _tap(tester, rotate);
        expect(find.textContaining('Enter an absolute path'), findsOneWidget);
        final destination = p.join(temp.path, 'rotated');
        await _enter(tester, label, destination);
        await _tap(tester, rotate);
        await _tap(tester, 'Cancel');
        expect(requests.where((r) => r['op'] == 'rotate'), isEmpty);
        // The confirmation dialog can remount the settings tile collapsed.
        await tester.pumpAndSettle();
        if (find.text(rotate).evaluate().isEmpty) {
          await _tap(tester, 'Revoke all peer grants');
        }
        await _tap(tester, rotate);
        await _tap(tester, 'I understand, create copy');
        expect(first('rotate'), {
          'op': 'rotate',
          'hardware': 'primary',
          'header': _header,
          'snapshot': _head,
          'path': destination,
        });
        expect(find.textContaining('New vault copy created'), findsOneWidget);
        expect(find.text('Grant to send to the device'), findsNothing);
      },
    );
  }

  testWidgets('backgrounding hides an unsaved draft without uploading it', (
    tester,
  ) async {
    await open(tester, (_, request) async => _session());
    await _tap(tester, 'New note');
    await _enter(tester, 'Note', 'keep this local');
    if (!Platform.isAndroid && !Platform.isIOS) {
      await _tap(tester, 'Add file');
      expect(find.text('Save or discard this draft first.'), findsOneWidget);
    }
    expect(find.text('keep this local'), findsOneWidget);
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.hidden);
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
    await tester.pumpAndSettle();
    expect(find.text('keep this local'), findsNothing);
    expect(find.text('Unlock with primary key'), findsOneWidget);
    expect(requests.map((r) => r['op']), ['unlock']);
  });

  testWidgets('a backup drill blocks editing and Drive access', (tester) async {
    var needsDrill = true;
    await open(
      tester,
      (_, request) async => {
        ..._session(),
        'needsDrill': needsDrill,
        'can_add_recovery': true,
      },
    );
    expect(find.text('Make a backup'), findsOneWidget);
    expect(find.text('Add offline recovery key'), findsOneWidget);
    expect(find.text('New note'), findsNothing);
    expect(find.text('Google Drive'), findsNothing);
    expect(
      find.textContaining('Verify your offline backup first'),
      findsOneWidget,
    );
    await _tap(tester, 'Lock');
    needsDrill = false;
    await _tap(tester, 'Unlock with primary key');
    await _tap(tester, 'Google Drive');
    expect(find.text('Upload or resume'), findsOneWidget);
  });

  testWidgets(
    'Drive rejection allows reconnect but an expired vault session locks',
    (tester) async {
      await open(
        tester,
        (_, request) async => switch (request['op']) {
          'unlock' => _session(),
          'sync-drive' => throw const VaultError(
            'sync-drive: ConnectionRefused',
          ),
          'disconnect-drive' => {'ok': true},
          'connect-drive' => throw const VaultError(
            'connect-drive: PermissionDenied',
          ),
          _ => throw StateError('${request['op']}'),
        },
      );
      await _tap(tester, 'Google Drive');
      await _tap(tester, 'Upload or resume');
      expect(
        find.textContaining('Google Drive rejected access.'),
        findsOneWidget,
      );
      await _tap(tester, 'Disconnect locally');
      await _tap(tester, 'Connect Google Drive');
      expect(find.textContaining('Vault access denied.'), findsOneWidget);
      expect(find.text('Unlock with primary key'), findsOneWidget);
      expect(find.text('Upload or resume'), findsNothing);
    },
  );

  testWidgets('only the verified snapshot is approved and a failed tick locks', (
    tester,
  ) async {
    var ticks = 0;
    await open(
      tester,
      (_, request) async => switch (request['op']) {
        'unlock' => _session(),
        'verify' => {'ok': true, 'verifiedBytes': 7},
        'start-replica' => {'ok': true, 'replica': 'aa' * 32},
        'replica-tick' when ++ticks == 1 => {'ok': true, 'status': 'current'},
        'replica-tick' => throw const VaultError(),
        _ => throw StateError('${request['op']}'),
      },
    );
    await _tap(tester, 'Version details and integrity');
    await _tap(tester, 'Verify snapshot');
    await _tap(tester, 'Google Drive');
    await _tap(tester, 'Start two-way sync while unlocked');
    await _tap(tester, 'Cancel');
    expect(requests.map((r) => r['op']), ['unlock', 'verify']);
    await _tap(tester, 'Start two-way sync while unlocked');
    await _tap(
      tester,
      'I reviewed replacements and deletions in version 2. Approve this version and sync all history.',
    );
    expect(first('start-replica')['snapshot'], _head);
    expect(first('verify')['snapshot'], _head);
    await _tap(tester, 'Sync now');
    expect(
      find.textContaining('Sync stopped. Check Drive access'),
      findsOneWidget,
    );
    expect(find.text('Unlock with primary key'), findsOneWidget);
  });

  testWidgets('removing the key locks the session and hides an unsaved note', (
    tester,
  ) async {
    await open(tester, (_, request) async => _session());
    await _tap(tester, 'New note');
    await _enter(tester, 'Note filename', 'private.txt');
    await _enter(tester, 'Note', 'private draft');
    await tester.binding.defaultBinaryMessenger.handlePlatformMessage(
      'cryptofile/lifecycle',
      const StandardMethodCodec().encodeMethodCall(
        const MethodCall('deviceRemoved'),
      ),
      null,
    );
    await tester.pumpAndSettle();
    expect(find.text('Unlock with primary key'), findsOneWidget);
    expect(find.text('private draft'), findsNothing);
    await _tap(tester, 'Unlock with primary key');
    await _tap(tester, 'New note');
    expect(find.text('private.txt'), findsNothing);
    expect(find.text('private draft'), findsNothing);
    expect(requests.map((r) => r['op']), ['unlock', 'unlock']);
    await _tap(tester, 'Discard draft');
    await _tap(tester, 'Lock');
  });

  testWidgets('sync resumes pending downloads then locks for bulk changes', (
    tester,
  ) async {
    final results = ['current', 'pending', 'changed', 'review'].iterator;
    await open(
      tester,
      (_, request) async => switch (request['op']) {
        'unlock' || 'list' => _session(),
        'start-replica' => {'ok': true, 'replica': 'aa' * 32},
        'capture' => {'ok': true},
        'replica-tick' when request['manual'] != true => {
          'ok': true,
          'status': 'battery',
        },
        'replica-tick' when results.moveNext() => {
          'ok': true,
          'status': results.current,
          'pending': 3,
        },
        _ => throw StateError('${request['op']}'),
      },
    );
    await _tap(tester, 'Google Drive');
    const start = 'Start two-way sync while unlocked';
    await _tap(tester, start);
    await _tap(tester, 'Cancel');
    expect(requests.map((r) => r['op']), ['unlock']);
    await _tap(tester, start);
    await _tap(tester, 'Sync all versions');
    expect(find.textContaining('Sync checked.'), findsOneWidget);
    await _tap(tester, 'Files');
    await _tap(tester, 'New note');
    await _enter(tester, 'Note filename', 'saved.txt');
    await _enter(tester, 'Note', 'data');
    await _tap(tester, 'Encrypt note');
    expect(
      requests.where((r) => r['op'] == 'replica-tick').map((r) => r['manual']),
      [true, null],
    );
    await _tap(tester, 'Google Drive');
    expect(find.textContaining('AC power unconfirmed'), findsOneWidget);
    await _tap(tester, 'Sync now');
    expect(find.textContaining('3 objects pending'), findsOneWidget);
    await _tap(tester, 'Sync now');
    expect(requests.where((r) => r['op'] == 'list').map((r) => r['session']), [
      'de' * 32,
      'de' * 32,
    ]);
    expect(find.textContaining('Incoming versions verified'), findsOneWidget);
    await _tap(tester, 'Sync now');
    expect(find.textContaining('Sync paused for bulk changes'), findsOneWidget);
    expect(find.text('Unlock with primary key'), findsOneWidget);
  });

  testWidgets('invalid Drive inventory cancels discovery before selection', (
    tester,
  ) async {
    final calls = <String>[];
    await open(tester, (_, request) async {
      final op = request['op'] as String;
      calls.add(op);
      return {
        'ok': true,
        if (op == 'pair-list') 'vaults': [_id, 'invalid'],
      };
    }, target: true);
    expect(calls, ['pair-list', 'pair-cancel']);
    expect(find.text('Choose a Drive vault'), findsNothing);
    expect(find.textContaining('Could not open the vault.'), findsOneWidget);
  });

  testWidgets(
    'Drive picker cancels discovery and opens only the selected vault',
    (tester) async {
      final calls = <String>[];
      await open(tester, (_, request) async {
        final op = request['op'] as String;
        calls.add(op);
        switch (op) {
          case 'pair-list':
            return {
              'ok': true,
              'vaults': ['cd' * 16, _id],
            };
          case 'pair-cancel':
            return {'ok': true};
          case 'pair-select':
            return {'ok': true, 'ready': true};
          case 'pair-finish':
            return _session();
          default:
            throw StateError(op);
        }
      }, target: true);
      await _tap(tester, 'Cancel');
      expect(calls, ['pair-list', 'pair-cancel']);
      await _tap(tester, 'Open from Google Drive');
      await _tap(tester, 'Find vaults on Google Drive');
      await _tap(tester, _id);
      expect(first('pair-select')['data'], _id);
      expect(first('pair-finish')['hardware'], 'primary');
      expect(calls.skip(2), ['pair-list', 'pair-select', 'pair-finish']);
      expect(find.textContaining('Vault opened.'), findsOneWidget);
      expect(find.text('local.txt'), findsOneWidget);
      await _tap(tester, 'Lock');
    },
  );

  testWidgets(
    'new device waits for approval before requesting its primary credential',
    (tester) async {
      var receives = 0;
      var finished = false;
      await open(tester, (_, request) async {
        switch (request['op']) {
          case 'pair-list':
            return {'ok': true, 'vaults': []};
          case 'pair-invite':
            return {'ok': true, 'code': _code};
          case 'pair-receive':
            return {
              'ok': true,
              'waiting': ++receives == 1,
              'ready': receives == 2,
            };
          case 'pair-finish':
            finished = true;
            return _session();
          default:
            throw StateError('${request['op']}');
        }
      }, target: true);
      expect(find.textContaining('No vaults found'), findsOneWidget);
      await _tap(tester, 'Pair with another device');
      expect(find.text(_code), findsOneWidget);
      await _tap(tester, 'Codes match');
      expect(find.textContaining('Waiting for approval.'), findsOneWidget);
      expect(finished, isFalse);
      await _tap(tester, 'Codes match');
      expect(receives, 2);
      expect(finished, isTrue);
      expect(find.text('local.txt'), findsOneWidget);
      await _tap(tester, 'Lock');
    },
  );

  testWidgets('owner can reject a comparison and approve a fresh offer', (
    tester,
  ) async {
    var checks = 0;
    final calls = <String>[];
    await open(tester, (_, request) async {
      final op = request['op'] as String;
      calls.add(op);
      switch (op) {
        case 'unlock':
          return _session();
        case 'pair-offer':
          return {'ok': true};
        case 'pair-check':
          return {'ok': true, 'waiting': ++checks == 1, 'code': _code};
        case 'pair-cancel':
        case 'pair-send':
          return {'ok': true};
        default:
          throw StateError(op);
      }
    });
    await _tap(tester, 'Google Drive');
    await _tap(tester, 'Add device');
    await _tap(tester, 'Check for device');
    expect(find.text('Codes match'), findsNothing);
    await _tap(tester, 'Check for device');
    expect(find.text(_code), findsOneWidget);
    await _tap(tester, 'Cancel');
    expect(calls.last, 'pair-cancel');
    expect(calls, isNot(contains('pair-send')));
    await _tap(tester, 'Add device');
    await _tap(tester, 'Check for device');
    await _tap(tester, 'Codes match');
    expect(first('pair-offer')['header'], _header);
    expect(first('pair-offer')['hardware'], 'primary');
    expect(calls.last, 'pair-send');
    expect(find.textContaining('Device approved.'), findsOneWidget);
    await _tap(tester, 'Lock');
  });

  testWidgets(
    'manual backup resumes and verifies the selected version after reconnecting',
    (tester) async {
      var uploads = 0;
      await open(tester, (_, request) async {
        return switch (request['op']) {
          'unlock' => _session(),
          'disconnect-drive' || 'connect-drive' => {'ok': true},
          'sync-drive' => {'ok': true, 'pending': ++uploads == 1 ? 2 : 0},
          'check-drive' => {'ok': true, 'verified': 5, 'total': 5},
          _ => throw StateError('Unexpected operation: ${request['op']}'),
        };
      });
      await _tap(tester, 'Google Drive');
      await _tap(tester, 'Upload or resume');
      expect(
        find.text('2 objects pending. Continue upload to resume.'),
        findsOneWidget,
      );
      await _tap(tester, 'Disconnect locally');
      expect(
        find.text('Google Drive is not connected for this vault.'),
        findsOneWidget,
      );
      expect(find.text('Add device'), findsNothing);
      await _tap(tester, 'Connect Google Drive');
      expect(
        find.text('Google Drive connection saved for this vault.'),
        findsOneWidget,
      );
      await _tap(tester, 'Upload or resume');
      expect(
        find.text('Upload queue empty. Remote restore has not been verified.'),
        findsOneWidget,
      );
      await _tap(tester, 'Download and verify remote objects');
      expect(
        find.text('Drive: 5 of 5 encrypted objects matched version 2.'),
        findsOneWidget,
      );
      expect(requests.map((r) => r['op']), [
        'unlock',
        'sync-drive',
        'disconnect-drive',
        'connect-drive',
        'sync-drive',
        'check-drive',
      ]);
      expect(
        requests
            .where((r) => r.containsKey('snapshot'))
            .map((r) => r['snapshot']),
        [_head, _head, _head],
      );
      await _tap(tester, 'Lock');
    },
  );

  testWidgets('manual sync locks on conflict and resolution pins both heads', (
    tester,
  ) async {
    var ticks = 0;
    var conflict = false;
    Map<String, Object>? resolution;
    await open(tester, (_, request) async {
      switch (request['op']) {
        case 'unlock':
        case 'list':
          return _session(conflict: conflict);
        case 'start-replica':
          return {'ok': true, 'replica': 'aa' * 32};
        case 'replica-tick':
          conflict = ++ticks == 2;
          return {'ok': true, 'status': conflict ? 'conflict' : 'current'};
        case 'resolve':
          resolution = request;
          conflict = false;
          return {'ok': true};
        default:
          throw StateError('${request['op']}');
      }
    });
    await _tap(tester, 'Google Drive');
    await _tap(tester, 'Start two-way sync while unlocked');
    await _tap(tester, 'Sync all versions');
    expect(first('start-replica')['header'], _header);
    expect(ticks, 1);
    await _tap(tester, 'Sync now');
    expect(
      requests.where((r) => r['op'] == 'replica-tick').map((r) => r['manual']),
      [true, true],
    );
    expect(
      find.textContaining('Conflicting versions preserved'),
      findsOneWidget,
    );
    await _tap(tester, 'Unlock with primary key');
    expect(find.textContaining('Conflicting versions.'), findsOneWidget);
    final addFile = find.text(
      mobileDocuments ? 'Lock and choose file' : 'Add file',
    );
    expect(addFile, findsNothing);
    await _tap(tester, 'Use selected branch');
    expect(resolution, isNull);
    await _tap(tester, 'Confirm this branch as current');
    expect(resolution?['heads'], [_head, _other]);
    expect(resolution?['snapshot'], _head);
    expect(addFile, findsOneWidget);
    await _tap(tester, 'Lock');
  });

  if (Platform.isAndroid || Platform.isIOS) return;

  testWidgets('integrity review stages encrypted repairs outside the vault', (
    tester,
  ) async {
    final stage = p.join(temp.path, 'repairs');
    String? destination;
    await open(tester, (_, request) async {
      switch (request['op']) {
        case 'unlock':
          return _session();
        case 'scrub':
          return {'ok': true, 'snapshots': 1, 'layouts': 2};
        case 'review':
          return {
            'ok': true,
            'review': {
              'layouts': ['a', 'b'],
              'targets': [],
              'due': false,
            },
          };
        case 'stage-repair':
          destination = request['path'] as String;
          return {'ok': true, 'layouts': 1};
        default:
          throw StateError('${request['op']}');
      }
    });
    await _tap(tester, 'Vault settings');
    await _tap(tester, 'Check all local snapshots and parity');
    expect(
      find.textContaining('Verified 1 snapshots and 2 parity layouts'),
      findsOneWidget,
    );
    await _tap(tester, 'Maintenance and retention');
    await _tap(tester, 'Review local protection');
    expect(find.textContaining('2 parity layouts. Suggested'), findsOneWidget);
    await _enter(tester, 'New repair directory outside vault', stage);
    await _tap(tester, 'Stage encrypted repairs');
    expect(destination, stage);
    expect(
      find.textContaining('Reconstructed 1 encrypted layouts'),
      findsOneWidget,
    );
    await _tap(tester, 'View version 2 • 11111111');
    expect(find.text('My files'), findsOneWidget);
    expect(find.text('local.txt'), findsOneWidget);
    await _tap(tester, 'Lock');
  });

  testWidgets(
    'Drive recovery refuses an existing folder and opens a pinned read-only restore',
    (tester) async {
      final inventory = File(p.join(temp.path, 'inventory'))
        ..writeAsStringSync('fixture');

      await tester.pumpWidget(
        VaultApp(
          hardware: true,
          runtimeConfig: true,
          transport: (path, request) async {
            if (request['op'] == 'get-config') return _config;
            paths.add(path);
            requests.add(request);

            return {'ok': true, 'snapshot': _head};
          },
        ),
      );
      await tester.pumpAndSettle();
      await _tap(tester, 'Restore from Google Drive recovery kit');
      await _enter(tester, 'Recovery inventory file', inventory.path);
      await _enter(tester, 'Trusted inventory fingerprint', _header);
      const restore = 'Authorize browser and restore from Drive';
      await _enter(tester, 'New restore folder', temp.path);
      await _tap(tester, restore);
      expect(requests, isEmpty);
      expect(
        find.textContaining('Enter full paths to a folder'),
        findsOneWidget,
      );
      await _enter(tester, 'New restore folder', root);
      await _tap(tester, restore);
      expect(requests, [
        {'op': 'restore-drive', 'path': inventory.path, 'header': _header},
      ]);
      expect(find.textContaining('Restored snapshot $_head'), findsOneWidget);
      expect(find.textContaining('Read-only recovery is on.'), findsOneWidget);
    },
  );
}
