import 'dart:convert';
import 'dart:io';

import 'package:cryptofile/recent_vaults.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:path/path.dart' as p;

void main() {
  late Directory root;
  late File file;
  RecentVaults open() =>
      RecentVaults(supportDirectory: root, pathContext: p.posix);
  setUp(() async {
    root = await Directory.systemTemp.createTemp('recent-test');
    file = File(p.join(root.path, 'recent_vaults', 'history.json'));
  });
  tearDown(() => root.delete(recursive: true));

  test(
    'keeps six unique newest folders across restarts without probing',
    () async {
      final recent = open();
      await Future.wait([
        recent.load(),
        for (var i = 0; i < 8; i++) recent.remember('/$i'),
        recent.remember('/3/./'),
      ]);
      final restored = open();
      await restored.load();
      expect(restored.paths, ['/3/./', '/7', '/6', '/5', '/4', '/2']);
      await restored.forget('/6/');
      final next = open();
      await next.load();
      expect(next.paths, ['/3/./', '/7', '/5', '/4', '/2']);
      if (!Platform.isWindows) {
        expect((await file.stat()).mode & 511, 384);
        expect((await file.parent.stat()).mode & 511, 448);
      }
    },
  );

  test('clear and opt-out survive queued writes and startup', () async {
    final recent = open();
    await Future.wait([
      recent.remember('/first'),
      recent.clear(),
      recent.load(),
    ]);
    expect(await file.readAsString(), isNot(contains('/first')));
    await Future.wait([
      recent.remember('/second'),
      recent.setEnabled(false),
      recent.remember('/third'),
    ]);
    final next = open();
    await next.remember('/fourth');
    expect(next.enabled, isFalse);
    expect(next.paths, isEmpty);
    expect(jsonDecode(await file.readAsString()), {
      'enabled': false,
      'paths': [],
    });
    await next.setEnabled(true);
    await next.remember('/new');
    expect(next.paths, ['/new']);
  });

  test('Windows paths compare case and separator independently', () async {
    final recent = RecentVaults(supportDirectory: root, pathContext: p.windows);
    await recent.remember(r'C:\Folder');
    await recent.remember('c:/folder/');
    await recent.remember(r'\relative');
    expect(recent.paths, hasLength(1));
    await recent.forget('C:/FOLDER');
    expect(recent.paths, isEmpty);
  });

  test('filters malformed paths and fails closed on corrupt data', () async {
    await file.create(recursive: true);
    await file.writeAsString(
      jsonEncode({
        'enabled': true,
        'paths': [null, 1, 'relative', '/bad\x00', '/valid'],
      }),
    );
    final recent = open();
    await recent.remember('relative');
    expect(recent.paths, ['/valid']);
    for (final bad in ['{', 'x' * 70000]) {
      await file.writeAsString(bad);
      final next = open();
      await next.remember('/ignored');
      expect(next.paths, isEmpty);
      expect(next.enabled, isFalse);
    }
  });

  test('unavailable storage never breaks the operation queue', () async {
    await File(file.parent.path).create();
    final recent = open();
    await recent.load();
    await recent.setEnabled(true);
    await recent.remember('/a');
    await recent.clear();
    expect(recent.paths, isEmpty);
  });
  test(
    'retains original paths even across possible symlink boundaries',
    () async {
      final recent = open();
      await recent.remember('/b');
      await recent.remember('/link/../b/');
      final next = open();
      await next.load();
      expect(next.paths, ['/link/../b/', '/b']);
      await next.forget('/b');
      expect(next.paths, ['/link/../b/']);
    },
  );

  test('failed clear warns until persistence succeeds', () async {
    final recent = open();
    await recent.remember('/old');
    final flags = <bool>[];
    recent.addListener(() => flags.add(recent.saveFailed));
    final backup = await file.rename('${file.path}.old');
    await Directory(file.path).create();
    await recent.clear();
    expect(recent.saveFailed, isTrue);
    expect(flags.last, isTrue);
    await Directory(file.path).delete();
    await backup.rename(file.path);
    expect(await file.readAsString(), contains('/old'));
    await recent.clear();
    expect(flags.last, isFalse);
    expect(await file.readAsString(), isNot(contains('/old')));
  });

  test('refuses symlink destinations', () async {
    final recent = open();
    await recent.load();
    final target = await File(
      p.join(root.path, 'target'),
    ).writeAsString('untouched');
    await Link(file.path).create(target.path);
    await recent.setEnabled(false);
    expect(recent.saveFailed, isTrue);
    expect(await target.readAsString(), 'untouched');
    expect(await FileSystemEntity.isLink(file.path), isTrue);
  }, skip: Platform.isWindows);
  test(
    'a stale instance respects another instance’s forget and opt-out',
    () async {
      final first = open();
      final second = open();
      await first.remember('/private');
      await second.load();
      await first.forget('/private');
      await second.remember('/other');
      expect(second.paths, ['/other']);
      await first.setEnabled(false);
      await second.remember('/ignored');
      expect(second.enabled, isFalse);
      expect(second.paths, isEmpty);
      final restarted = open();
      await restarted.load();
      expect(restarted.enabled, isFalse);
      expect(restarted.paths, isEmpty);
    },
  );
}
