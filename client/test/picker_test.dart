import 'dart:ffi';
import 'dart:io';

import 'package:cryptofile/picker.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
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
