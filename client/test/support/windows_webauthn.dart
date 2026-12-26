import 'dart:ffi';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';

void expectWindowsWebAuthn(Map<String, dynamic> result) {
  final apiVersion =
      DynamicLibrary.open(
        '${Platform.environment['SystemRoot']}\\System32\\webauthn.dll',
      ).lookupFunction<Uint32 Function(), int Function()>(
        'WebAuthNGetApiVersionNumber',
      );
  final version = apiVersion();
  expect(
    result['enrollment_available'],
    version >= 6,
    reason: 'Windows WebAuthn API $version',
  );
  expect(result['hardware_available'], version >= 6);
}
