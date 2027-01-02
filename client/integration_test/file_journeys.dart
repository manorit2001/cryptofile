import 'dart:io';

import 'package:cryptofile/main.dart' show VaultApp;
import 'package:cryptofile/native.dart';
import 'package:cryptofile/vault.dart';
import 'package:material_ui/material_ui.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:path/path.dart' as p;
import 'package:path_provider/path_provider.dart';

void fileJourneys() {
  testWidgets('edit, move, delete and recover an earlier note after locking', (
    tester,
  ) async {
    final ui = await _Files.open(tester);
    await ui.tap('New note');
    await ui.enter('Note filename', 'draft.txt');
    await ui.enter('Note', 'throw away');
    await ui.tap('Discard draft');
    await ui.tap('New note');
    expect(ui.value('Note'), isEmpty);
    expect(ui.value('Note filename'), isEmpty);
    await ui.enter('Note filename', 'plans.txt');
    await ui.enter('Note', 'first draft');
    await ui.tap('Encrypt note');
    await ui.tap('New note');
    await ui.enter('Note filename', 'plans.txt');
    await ui.enter('Note', 'duplicate');
    await ui.tap('Encrypt note');
    expect(find.textContaining('This name already exists'), findsOneWidget);
    await ui.tap('Discard draft');
    await ui.tap('plans.txt');
    await ui.tap('Edit as text');
    expect(ui.value('Edit note'), 'first draft');
    await ui.enter('Edit note', 'revised ✓');
    await ui.tap('Save note');
    await ui.cancelDialog();
    expect(ui.value('Edit note'), 'revised ✓');
    await ui.tap('Save note');
    await ui.tap('Replace');
    await ui.tap('plans.txt');
    await ui.tap('Move or rename in vault');
    const destination = 'Vault path, e.g. Work/notes.txt';
    await ui.enter(destination, '../outside.txt');
    await ui.tap('Save new path');
    ui.expectFailure();
    if (ui.field(destination).evaluate().isEmpty) {
      await ui.tap('Move or rename in vault');
    }
    await ui.enter(destination, 'Work/agenda.txt');
    await ui.tap('Save new path');
    expect(find.text('plans.txt'), findsNothing);
    await ui.tap('Work/agenda.txt');
    await ui.tap('Delete from current version');
    await ui.cancelDialog();
    await ui.tap('Delete from current version');
    await ui.tap('Delete file');
    await ui.reopen();
    expect(find.text('Work/agenda.txt'), findsNothing);
    await ui.tap('Version 4 (latest)');
    await ui.tap('Version 3');
    await ui.tap('Work/agenda.txt');
    expect(find.text('Delete from current version'), findsNothing);
    await ui.tap('Cancel');
    await ui.tap('Restore version as current');
    await ui.cancelDialog();
    await ui.tap('Restore version as current');
    await ui.tap('Restore version');
    await ui.reopen();
    expect(find.text('Version 5 (latest)'), findsOneWidget);
    await ui.tap('Work/agenda.txt');
    await ui.tap('Edit as text');
    expect(ui.value('Edit note'), 'revised ✓');
    await ui.tap('Cancel');
    if (Platform.isAndroid || Platform.isIOS) {
      await ui.close();
      return;
    }
    await ui.tap('Version 5 (latest)');
    await ui.tap('Version 1');
    await ui.tap('plans.txt');
    final original = ui.file('original');
    await ui.export(original);
    expect(await original.readAsString(), 'first draft');
    await ui.close();
  });

  testWidgets('a failed rename preserves both notes and can be retried', (
    tester,
  ) async {
    final ui = await _Files.open(tester);
    const notes = {'draft.txt': 'new draft', 'final.txt': 'approved copy'};
    for (final note in notes.entries) {
      await ui.tap('New note');
      await ui.enter('Note filename', note.key);
      await ui.enter('Note', note.value);
      await ui.tap('Encrypt note');
    }

    Future<void> renameDraft(String name) async {
      await ui.tap('draft.txt');
      await ui.tap('Move or rename in vault');
      await ui.enter('Vault path, e.g. Work/notes.txt', name);
      await ui.tap('Save new path');
    }

    Future<void> checkNote(String name, String contents) async {
      await ui.tap(name);
      await ui.tap('Edit as text');
      expect(ui.value('Edit note'), contents);
      await ui.tap('Cancel');
    }

    await renameDraft('final.txt');
    ui.expectFailure();
    await ui.reopen();
    expect(find.text('Version 2 (latest)'), findsOneWidget);
    for (final note in notes.entries) {
      await checkNote(note.key, note.value);
    }
    await renameDraft('revised.txt');
    await ui.reopen();
    expect(find.text('Version 3 (latest)'), findsOneWidget);
    expect(find.text('draft.txt'), findsNothing);
    await checkNote('revised.txt', 'new draft');
    await checkNote('final.txt', 'approved copy');
    await ui.close();
  });

  if (Platform.isAndroid || Platform.isIOS) return;

  testWidgets('import and replace binary data without overwriting plaintext', (
    tester,
  ) async {
    final ui = await _Files.open(tester);
    final source = ui.file('payload.bin');
    final bytes = List.generate(256, (i) => i);
    await ui.tap('New note');
    await ui.enter('Note filename', 'second.txt');
    await ui.enter('Note', 'other');
    await ui.tap('Encrypt note');
    await ui.tap('Add file');
    await ui.enter('File to import', source.path);
    await ui.tap('Import file');
    ui.expectFailure();
    await source.writeAsBytes(bytes);
    await ui.tap('Import file');
    await ui.enter('Search names and folders', 'missing');
    expect(find.textContaining('No matching files'), findsOneWidget);
    await ui.enter('Search names and folders', 'payload');
    await ui.tap('payload.bin');
    await ui.tap('Edit as text');
    expect(find.textContaining('not a UTF-8 text note'), findsOneWidget);
    await ui.export(source);
    ui.expectFailure();
    expect(await source.readAsBytes(), bytes);
    final copy = ui.file('copy');
    await ui.export(copy);
    expect(await copy.readAsBytes(), bytes);
    await ui.tap('payload.bin');
    await ui.tap('Replace contents');
    final replacement = ui.file('other.bin');
    await replacement.writeAsBytes(bytes.reversed.toList());
    await ui.enter('Replacement file path', replacement.path);
    await ui.tap('Replace with file');
    await ui.cancelDialog();
    await ui.tap('Replace with file');
    await ui.tap('Replace');
    await ui.reopen();
    await ui.tap('Version details and integrity');
    await ui.tap('Verify snapshot');
    expect(find.textContaining('Verified this session'), findsOneWidget);
    await ui.tap('Local parity for this snapshot');
    await ui.tap('Off');
    await ui.press(find.text('20%').last);
    await ui.tap('Add parity');
    final created = tester.widget<Text>(
      find.textContaining('parity layouts. Make a new offline backup.'),
    );
    final layouts = int.parse(created.data!.split(' ')[1]);
    expect(layouts, isPositive);
    await ui.reopen();
    await ui.tap('Vault settings');
    await ui.tap('Check all local snapshots and parity');
    expect(
      find.textContaining('and $layouts parity layouts locally.'),
      findsOneWidget,
    );
    await ui.tap('Files');
    await ui.tap('payload.bin');
    final result = ui.file('result');
    await ui.export(result);
    expect(await result.readAsBytes(), bytes.reversed.toList());
    expect(await source.readAsBytes(), bytes);
    await ui.close();
  });
}

class _Files {
  _Files(this.tester, this.dir, this.key);
  final WidgetTester tester;
  final Directory dir;
  final String key;
  File file(String name) => File(p.join(dir.path, name));

  static Future<_Files> open(WidgetTester tester) async {
    final parent = await getApplicationSupportDirectory();
    final dir = await parent.createTemp('file-journey-');
    addTearDown(() => dir.delete(recursive: true));
    final root = p.join(dir.path, 'vault');
    final ui = _Files(tester, dir, await Vault(root, nativeRequest).init());
    await tester.pumpWidget(VaultApp(transport: nativeRequest, root: root));
    await tester.pumpAndSettle();
    await ui.unlock();
    return ui;
  }

  Finder get credential =>
      find.byWidgetPredicate((w) => w is EditableText && w.obscureText);
  Future<void> unlock() async {
    await tester.enterText(credential, key);
    await tap('Unlock');
    expect(find.text('My files'), findsOneWidget);
  }

  Future<void> reopen() async {
    await tap('Lock');
    expect(tester.widget<EditableText>(credential).controller.text, isEmpty);
    await unlock();
  }

  Future<void> close() async {
    await tap('Lock');
    await tester.pumpWidget(const SizedBox.shrink());
  }

  Future<void> export(File output) async {
    await enter('Save unencrypted copy to', output.path);
    await tap('Export plaintext');
  }

  void expectFailure() =>
      expect(find.textContaining('Operation failed.'), findsOneWidget);
  Finder field(String label) => find.widgetWithText(TextField, label);
  String value(String label) =>
      tester.widget<TextField>(field(label)).controller!.text;
  Future<void> enter(String label, String text) async {
    // Linux needs focus restored before replacing a previous input value.
    await press(field(label));
    await tester.enterText(field(label), text);
    FocusManager.instance.primaryFocus?.unfocus();
    await tester.pumpAndSettle();
  }

  Future<void> cancelDialog() => press(
    find.descendant(
      of: find.byType(AlertDialog),
      matching: find.text('Cancel'),
    ),
  );
  Future<void> tap(String label) => press(find.text(label));
  Future<void> press(Finder target) async {
    FocusManager.instance.primaryFocus?.unfocus();
    await tester.pumpAndSettle();
    await tester.ensureVisible(target);
    await tester.pumpAndSettle();
    await tester.tap(target);
    await tester.pumpAndSettle();
  }
}
