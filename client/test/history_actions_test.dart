import 'package:cryptofile/main.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:path/path.dart' as p;

void main() {
  final head = 'ab' * 32, old = 'cd' * 32, header = 'ef' * 32;
  final data = {
    'header': header,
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

  testWidgets('delete requires confirmation and refreshes', (tester) async {
    final calls = <Map<String, Object>>[];
    await tester.pumpWidget(
      VaultApp(
        hardware: true,
        transport: (_, request) async {
          calls.add(request);
          if (request['op'] == 'unlock') return {...data, 'session': 'de' * 32};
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
    await tap('Delete from current version');
    await tester.tap(
      find.descendant(
        of: find.byType(AlertDialog),
        matching: find.text('Cancel'),
      ),
    );
    await tester.pumpAndSettle();
    expect(calls.where((c) => c['op'] == 'delete'), isEmpty);
    await tap('Delete from current version');
    await tap('Delete file');
    final request = calls.singleWhere((c) => c['op'] == 'delete');
    expect(request['snapshot'], head);
    expect(request['name'], 'one.txt');
    expect(calls.last['op'], 'list');
  });

  testWidgets('restore creates a new head from the selected history', (
    tester,
  ) async {
    final calls = <Map<String, Object>>[];
    await tester.pumpWidget(
      VaultApp(
        hardware: true,
        transport: (_, request) async {
          calls.add(request);
          if (request['op'] == 'unlock') return {...data, 'session': 'de' * 32};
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
    await tap('Version 2 (latest)');
    await tap('Version 1');
    await tap('Restore version as current');
    await tap('Restore version');
    final request = calls.singleWhere((c) => c['op'] == 'restore-version');
    expect(request['snapshot'], old);
    expect(request['heads'], [head]);
    expect(calls.last['op'], 'list');
  });
}
