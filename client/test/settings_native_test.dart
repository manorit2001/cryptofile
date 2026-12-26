import 'dart:io';

import 'package:cryptofile/native.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  if (Platform.isWindows && const bool.fromEnvironment('REQUIRE_TRANSPORTS')) {
    test('packaged bridge exposes setup before a vault exists', () async {
      final result = await nativeRequest(Directory.current.path, {
        'op': 'get-config',
      });
      expect(result['ok'], isTrue);
      expect(result['hardware_available'], isTrue);
      expect(result['drive_available'], isTrue);
      expect(result.containsKey('google_secret'), isFalse);
    });
  }
}
