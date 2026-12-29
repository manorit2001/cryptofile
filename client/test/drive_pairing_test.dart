import 'dart:async';
import 'package:cryptofile/main.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart' show AppLifecycleState, TextField;
import 'package:path/path.dart' as p;

void main() {
  const code = 'ABCD 1234 5678 ABCD EFFF 0001';
  final root = p.absolute('new-paired-vault');
  final id = 'ab' * 16;
  final header = 'ab' * 32;
  Future<void> tap(WidgetTester tester, String text) async {
    final button = find.text(text);
    await tester.ensureVisible(button);
    await tester.tap(button);
    await tester.runAsync(() => Future<void>.delayed(Duration.zero));
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 400));
    await tester.pump();
  }

  for (final mode in ['owner', 'desktop', 'mobile', 'invite', 'empty']) {
    final owner = mode == 'owner', desktop = mode == 'desktop';
    for (final cancel in [true, false]) {
      testWidgets('Drive pairing mode=$mode cancel=$cancel', (tester) async {
        await tester.binding.setSurfaceSize(const Size(1280, 1000));
        addTearDown(() => tester.binding.setSurfaceSize(null));
        const channel = MethodChannel('cryptofile/oauth');
        tester.binding.defaultBinaryMessenger.setMockMethodCallHandler(
          channel,
          (call) async {
            expect(call.method, 'authorize');
            expect(call.arguments, 'google-drive-file');
            return 'callback';
          },
        );
        addTearDown(
          () => tester.binding.defaultBinaryMessenger.setMockMethodCallHandler(
            channel,
            null,
          ),
        );
        final requests = <Map<String, Object>>[];
        late Completer<void> joined;
        var waiting = true;
        await tester.pumpWidget(
          VaultApp(
            root: desktop ? null : root,
            runtimeConfig: true,
            transport: (path, request) async {
              if (request['op'] == 'get-config') {
                return {
                  'ok': true,
                  'hardware_available': !desktop,
                  'passkey_available': desktop,
                  'enrollment_available': true,
                  'drive_available': true,
                  'google_configured': true,
                  'mobile_oauth': !owner && !desktop,
                };
              }
              expect(path, root);
              if (request['op'] == 'pair-finish') requests.add(request);
              if (request['op'] == 'unlock' || request['op'] == 'pair-finish') {
                expect(request['op'], owner ? 'unlock' : 'pair-finish');
                return {
                  'session': 'dd' * 32,
                  'header': header,
                  'driveConnected': owner,
                  'needsDrill': desktop,
                  'versions': [
                    {
                      'snapshot': 'cd' * 32,
                      'generation': 1,
                      'head': true,
                      'files': [],
                    },
                  ],
                };
              }
              requests.add(request);
              switch (request['op']) {
                case 'pair-begin':
                  return {'ok': true, 'url': 'google-drive-file'};
                case 'pair-list':
                  joined.complete();
                  return {
                    'ok': true,
                    'vaults': [
                      if (mode != 'empty') ...['00' * 16, id],
                    ],
                  };
                case 'pair-select':
                  return {'ok': true, 'ready': true};
                case 'pair-invite':
                  return {'ok': true, 'code': code};
                case 'pair-check':
                case 'pair-receive':
                  if (waiting) {
                    waiting = false;
                    return {'ok': true, 'waiting': true};
                  }
                  return {
                    'ok': true,
                    if (owner) 'code': code else 'ready': true,
                  };
                default:
                  return {'ok': true};
              }
            },
          ),
        );
        await tester.pump();
        await tester.pump(const Duration(milliseconds: 400));
        await tester.pump();
        if (owner) {
          await tap(tester, 'Unlock with primary key');
          await tap(tester, 'Google Drive');
          await tap(tester, 'Add device');
          expect(requests.single, {
            'op': 'pair-offer',
            'hardware': 'primary',
            'header': header,
          });
          if (cancel) {
            await tester.pump(const Duration(minutes: 5));
            await tester.pumpAndSettle();
            expect(find.text('Check for device'), findsNothing);
            expect(find.text('Unlock with primary key'), findsOneWidget);
            expect(requests.last, {'op': 'pair-cancel'});
            return;
          }
          await tap(tester, 'Check for device');
          await tap(tester, 'Check for device');
          expect(requests.last, {'op': 'pair-check'});
        } else {
          await tap(tester, 'Open from Google Drive');
          if (desktop) {
            await tester.enterText(
              find.widgetWithText(TextField, 'New vault folder'),
              root,
            );
          }
          await tester.ensureVisible(find.text('Find vaults on Google Drive'));
          await tester.runAsync(() async {
            joined = Completer<void>();
            await tester.tap(find.text('Find vaults on Google Drive'));
            await joined.future.timeout(const Duration(seconds: 3));
          });
          await tester.pump();
          await tester.pump(const Duration(milliseconds: 400));
          await tester.pump();
          expect(requests, [
            if (!desktop) {'op': 'pair-begin'},
            {'op': 'pair-list', if (!desktop) 'data': 'callback'},
          ]);
          if (mode == 'empty') {
            expect(find.textContaining('No vaults found'), findsOneWidget);
          } else {
            expect(find.text(id), findsOneWidget);
          }
          if (mode == 'mobile' || desktop) {
            if (cancel) {
              if (desktop) {
                tester.binding.handleAppLifecycleStateChanged(
                  AppLifecycleState.paused,
                );
                await tester.pump();
                tester.binding.handleAppLifecycleStateChanged(
                  AppLifecycleState.resumed,
                );
                await tester.runAsync(
                  () => Future<void>.delayed(Duration.zero),
                );
                await tester.pump();
              } else {
                await tap(tester, 'Cancel');
              }
              expect(find.text(id), findsNothing);
              expect(requests.last, {'op': 'pair-cancel'});
              return;
            }
            await tap(tester, id);
            expect(requests.sublist(requests.length - 2), [
              {'op': 'pair-select', 'data': id},
              {'op': 'pair-finish', 'hardware': 'primary'},
            ]);
            expect(find.text('Lock'), findsOneWidget);
            if (desktop) {
              expect(find.text('Create offline backup'), findsOneWidget);
              expect(find.text('Add file'), findsNothing);
            } else {
              expect(find.text('Add file'), findsOneWidget);
            }
            return;
          }
          await tap(tester, 'Pair with another device');
          expect(requests.last, {'op': 'pair-invite'});
        }
        expect(find.text(code), findsOneWidget);
        if (cancel) {
          await tap(tester, 'Cancel');
          expect(requests.last, {'op': 'pair-cancel'});
          return;
        }
        await tap(tester, 'Codes match');
        if (owner) {
          expect(requests.last, {'op': 'pair-send'});
        } else {
          expect(requests.last, {'op': 'pair-receive'});
          expect(find.text(code), findsOneWidget);
          await tap(tester, 'Codes match');
          expect(requests.last, {'op': 'pair-finish', 'hardware': 'primary'});
          expect(find.textContaining('Reconnect Google Drive'), findsOneWidget);
          expect(find.text('Lock'), findsOneWidget);
        }
      });
    }
  }
}
