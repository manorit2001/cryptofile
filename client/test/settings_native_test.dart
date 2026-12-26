import 'dart:ffi';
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
      final apiVersion =
          DynamicLibrary.open(
            '${Platform.environment['SystemRoot']}\\System32\\webauthn.dll',
          ).lookupFunction<Uint32 Function(), int Function()>(
            'WebAuthNGetApiVersionNumber',
          );
      expect(result['enrollment_available'], apiVersion() >= 6);
      expect(result['hardware_available'], apiVersion() >= 6);
      for (final key in [
        'hardware_available',
        'enrollment_available',
        'drive_available',
        'google_configured',
      ]) {
        expect(result[key], isA<bool>());
      }
      expect(result.keys.toSet(), {
        'ok',
        'hardware_available',
        'enrollment_available',
        'drive_available',
        'google_configured',
      });
    });
  }
}
