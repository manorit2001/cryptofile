import 'dart:async';

import 'package:cryptofile/main.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:path/path.dart' as p;

void main() {
  for (final lockDuringAuthorization in [false, true]) {
    testWidgets(
      'mobile OAuth ${lockDuringAuthorization ? 'cancels on lock' : 'finishes with callback'}',
      (tester) async {
        const channel = MethodChannel('cryptofile/oauth');
        final calls = <Map<String, Object>>[];
        final methods = <MethodCall>[];
        final callback = Completer<String?>();
        tester.binding.defaultBinaryMessenger.setMockMethodCallHandler(
          channel,
          (call) async {
            methods.add(call);
            if (call.method == 'authorize') return callback.future;
            return null;
          },
        );
        addTearDown(
          () => tester.binding.defaultBinaryMessenger.setMockMethodCallHandler(
            channel,
            null,
          ),
        );
        final key = 'ab' * 32;
        await tester.pumpWidget(
          VaultApp(
            root: p.absolute('vault'),
            runtimeConfig: true,
            transport: (_, request) async {
              calls.add(Map.of(request));
              switch (request['op']) {
                case 'get-config':
                  return {
                    'ok': true,
                    'mobile_oauth': true,
                    'hardware_available': false,
                    'enrollment_available': false,
                    'drive_available': true,
                    'google_configured': true,
                  };
                case 'list':
                  return {'ok': true, 'versions': <Object>[]};
                case 'begin-drive':
                  return {'ok': true, 'url': 'https://example.test/authorize'};
                default:
                  return {'ok': true};
              }
            },
          ),
        );
        await tester.pumpAndSettle();
        expect(
          find.text('Restore from Google Drive recovery kit'),
          findsNothing,
        );
        await tester.enterText(
          find.widgetWithText(TextField, 'Recovery key'),
          key,
        );
        await tester.tap(find.text('Unlock'));
        await tester.pumpAndSettle();
        await tester.tap(find.text('Google Drive'));
        await tester.pumpAndSettle();
        await tester.ensureVisible(find.text('Connect Google Drive'));
        await tester.tap(find.text('Connect Google Drive'));
        await tester.pump();
        expect(methods.single.method, 'authorize');
        expect(methods.single.arguments, 'https://example.test/authorize');
        if (lockDuringAuthorization) {
          tester.binding.handleAppLifecycleStateChanged(
            AppLifecycleState.hidden,
          );
          await tester.pump();
          expect(methods.last.method, 'cancel');
        }
        callback.complete('http://localhost/callback?code=test');
        await tester.pumpAndSettle();
        expect(
          calls.where((c) => c['op'] == 'begin-drive').single['secret'],
          key,
        );
        final finish = calls.where((c) => c['op'] == 'finish-drive');
        if (lockDuringAuthorization) {
          expect(finish, isEmpty);
        } else {
          expect(finish.single, {
            'op': 'finish-drive',
            'secret': key,
            'path': 'http://localhost/callback?code=test',
          });
          expect(methods.length, 1);
        }
      },
    );
  }
}
