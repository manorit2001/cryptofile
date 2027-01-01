import 'dart:ffi';

import 'package:flutter_test/flutter_test.dart';

import 'native_test.dart' as native;

void main() {
  native.main();
  testWidgets('flush Rust counters before Android stops the app', (_) async {
    final bridge = DynamicLibrary.open('libvault_bridge.so');
    final flush = bridge.lookupFunction<Int32 Function(), int Function()>(
      'vault_flush_coverage',
    );
    expect(flush(), 0);
  });
}
