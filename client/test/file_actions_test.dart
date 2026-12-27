import 'package:cryptofile/main.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:path/path.dart' as p;

void main() {
  final head = 'ab' * 32, old = 'cd' * 32;
  final data = {
    'versions': [
      {
        'snapshot': head,
        'generation': 2,
        'head': true,
        'files': [
          {'name': 'one.txt', 'size': 3},
        ],
      },
      {
        'snapshot': old,
        'generation': 1,
        'head': false,
        'files': [
          {'name': 'old.txt', 'size': 2},
        ],
      },
    ],
  };

  testWidgets(
    'writers without a peer header can manage files and restore history',
    (tester) async {
      final calls = <Map<String, Object>>[];
      await tester.pumpWidget(
        VaultApp(
          hardware: true,
          transport: (_, request) async {
            calls.add(request);
            if (request['op'] == 'document') {
              return {'ok': true, 'data': 'YWJj'};
            }
            if (request['op'] == 'unlock') {
              return {...data, 'session': 'de' * 32};
            }
            return request['op'] == 'list' ? data : {'ok': true};
          },
        ),
      );
      Future<void> tap(String text) async {
        await tester.ensureVisible(find.text(text));
        await tester.tap(find.text(text));
        await tester.pumpAndSettle();
      }

      await tester.enterText(find.byType(TextField).first, p.absolute('vault'));
      await tap('Unlock with primary key');
      await tap('one.txt');
      await tap('Replace contents');
      final source = p.absolute('other.txt');
      await tester.enterText(
        find.widgetWithText(TextField, 'Replacement file path'),
        source,
      );
      await tap('Replace with file');
      await tester.tap(
        find.descendant(
          of: find.byType(AlertDialog),
          matching: find.text('Cancel'),
        ),
      );
      await tester.pumpAndSettle();
      expect(calls.where((c) => c['op'] == 'replace'), isEmpty);
      await tap('Replace with file');
      await tap('Replace');
      final request = calls.singleWhere((c) => c['op'] == 'replace');
      expect(request['snapshot'], head);
      expect(request['name'], 'one.txt');
      expect(request['path'], source);
      expect(calls.last['op'], 'list');
      await tap('one.txt');
      await tap('Edit as text');
      final editor = find.widgetWithText(TextField, 'Edit note');
      expect(tester.widget<TextField>(editor).controller!.text, 'abc');
      await tester.enterText(editor, 'new');
      await tap('Vault settings');
      expect(find.textContaining('before switching pages'), findsOneWidget);
      expect(tester.widget<TextField>(editor).controller!.text, 'new');
      await tester.pump(const Duration(seconds: 5));
      await tester.pumpAndSettle();
      await tap('Save note');
      await tap('Replace');
      final update = calls.lastWhere((c) => c['op'] == 'replace');
      expect(update['data'], 'bmV3');
      expect(update['name'], 'one.txt');
      expect(update['snapshot'], head);
      expect(calls.where((c) => c['op'] == 'delete'), isEmpty);
      await tap('one.txt');
      await tap('Delete from current version');
      await tap('Delete file');
      expect(calls.singleWhere((c) => c['op'] == 'delete')['snapshot'], head);
      await tap('Version 2 (latest)');
      await tap('Version 1');
      await tap('Restore version as current');
      await tap('Restore version');
      final restore = calls.singleWhere((c) => c['op'] == 'restore-version');
      expect(restore['snapshot'], old);
      expect(restore['heads'], [head]);
    },
  );

  for (final offline in [true, false]) {
    testWidgets('${offline ? "Offline" : "Recovery-only"} vault hides writes', (
      tester,
    ) async {
      await tester.pumpWidget(
        VaultApp(
          hardware: true,
          transport: (_, request) async => {
            ...data,
            'session': 'de' * 32,
            'recoveryOnly': !offline,
          },
        ),
      );
      Future<void> tap(String text) async {
        await tester.ensureVisible(find.text(text));
        await tester.tap(find.text(text));
        await tester.pumpAndSettle();
      }

      await tester.enterText(find.byType(TextField).first, p.absolute('vault'));
      if (offline) {
        await tap('Recovery options');
        await tap('Read-only recovery from a separate backup');
      }
      await tap('Unlock with primary key');
      await tap('one.txt');
      expect(find.text('Export plaintext'), findsOneWidget);
      for (final action in [
        'Replace contents',
        'Edit as text',
        'Delete from current version',
        'Move or rename in vault',
      ]) {
        expect(find.text(action), findsNothing);
      }
      await tap('Cancel');
      await tap('Version 2 (latest)');
      await tap('Version 1');
      expect(find.text('Restore version as current'), findsNothing);
    });
  }
}
