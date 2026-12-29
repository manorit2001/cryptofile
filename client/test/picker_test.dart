import 'dart:ffi';
import 'dart:io';

import 'package:cryptofile/picker.dart';
import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  test('desktop controls are available on Linux, macOS and Windows only', () {
    addTearDown(() => debugDefaultTargetPlatformOverride = null);
    for (final platform in TargetPlatform.values) {
      debugDefaultTargetPlatformOverride = platform;
      expect(
        desktopPicker,
        [
          TargetPlatform.linux,
          TargetPlatform.macOS,
          TargetPlatform.windows,
        ].contains(platform),
      );
    }
  });

  test(
    'macOS routes folder, import, save and recent vault grants separately',
    () async {
      debugDefaultTargetPlatformOverride = TargetPlatform.macOS;
      const channel = MethodChannel('cryptofile/folders');
      final messenger =
          TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
      addTearDown(() {
        debugDefaultTargetPlatformOverride = null;
        messenger.setMockMethodCallHandler(channel, null);
      });
      final calls = <MethodCall>[];
      messenger.setMockMethodCallHandler(channel, (call) async {
        calls.add(call);
        return switch (call.method) {
          'choose' => '/Users/me/vault',
          'open' => '/Users/me/資料',
          _ => null,
        };
      });
      expect(await pickFolder(), '/Users/me/vault');
      expect(await pickFile(save: false), '/Users/me/資料');
      expect(await pickFile(save: true), isNull);
      await syncVaultBookmarks(['/Users/me/vault']);
      await restoreVaultBookmark('/Users/me/vault');
      await releaseVaultBookmark();
      await syncVaultBookmarks([]);
      expect(calls.map((c) => c.method), [
        'choose',
        'open',
        'save',
        'syncBookmarks',
        'restoreBookmark',
        'restoreBookmark',
        'syncBookmarks',
      ]);
      expect(calls[3].arguments, ['/Users/me/vault']);
      expect(calls[4].arguments, '/Users/me/vault');
      expect(calls.last.arguments, isEmpty);
    },
  );

  test('open requires an existing file and returns the full UTF-16 path', () {
    const path = r'C:\資料\🔑.txt';
    final result = runFileDialog(false, (options) {
      final data = options.ref;
      expect(data.size, sizeOf<IntPtr>() == 8 ? 152 : 88);
      expect(data.flags & 0x1002, 0x1000);
      expect(data.maxFile, 32768);
      final buffer = data.file.cast<Uint16>().asTypedList(data.maxFile);
      buffer.setAll(0, path.codeUnits);
      return 1;
    }, () => fail('Unexpected error lookup'));
    expect(result, path);
  });

  test('save prompts before overwrite and cancellation returns null', () {
    final result = runFileDialog(true, (options) {
      expect(options.ref.flags & 0x1002, 0x2);
      return 0;
    }, () => 0);
    expect(result, isNull);
  });

  test('dialog errors preserve the native error code', () {
    expect(
      () => runFileDialog(false, (_) => 0, () => 0x3003),
      throwsA(isA<OSError>().having((e) => e.errorCode, 'code', 0x3003)),
    );
  });
}
