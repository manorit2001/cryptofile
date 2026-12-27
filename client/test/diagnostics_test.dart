import 'dart:ffi';
import 'dart:io';

import 'package:cryptofile/diagnostics.dart';
import 'package:cryptofile/main.dart';
import 'package:cryptofile/vault.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  setUp(diagnostics.clear);

  test('missing symbols leave only bounded allowlisted events in memory', () {
    final log = Diagnostics()..configure(DynamicLibrary.process(), null);
    for (var i = 0; i < 150; i++) {
      log.event(DiagnosticEvent.paused);
    }
    log.operation('list\n/path/to/secret');
    log.operation('list');
    final lines = log.read().split('\n');
    expect(lines, hasLength(128));
    expect(lines.toSet(), {'paused', 'op.list'});
    log.clear();
    expect(log.read(), isEmpty);
  });

  test(
    'transport errors preserve exceptions but never include their details',
    () async {
      const error = VaultError('/private/secret');
      await expectLater(
        traceTransport(true, {
          'op': 'unlock',
          'secret': 'private',
        }, () async => throw error),
        throwsA(same(error)),
      );
      expect(
        diagnostics.read(),
        'op.unlock\nnativeStart\nnativeFailed\nvaultFailure',
      );
      final allowed = File(
        '../bridge/src/flutter_events.txt',
      ).readAsLinesSync();
      expect(allowed, containsAll(DiagnosticEvent.values.map((e) => e.name)));
    },
  );

  testWidgets('locked diagnostics copy and clear without provider details', (
    tester,
  ) async {
    const channel = DiagnosticChannel('private');
    final messenger = tester.binding.defaultBinaryMessenger;
    messenger.setMockMethodCallHandler(
      channel,
      (_) async =>
          throw PlatformException(code: 'sensitive', message: 'secret'),
    );
    await expectLater(
      channel.invokeMethod<void>('secret'),
      throwsA(isA<PlatformException>()),
    );
    String? copied;
    messenger.setMockMethodCallHandler(SystemChannels.platform, (call) async {
      if (call.method == 'Clipboard.setData') {
        copied = call.arguments['text'] as String;
      }
      return null;
    });
    await tester.pumpWidget(VaultApp(transport: (_, _) async => {}));
    await tester.tap(find.byTooltip('Diagnostics'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Copy'));
    await tester.pumpAndSettle();
    expect(copied, 'channelStart\nchannelFailed\nplatformFailure');
    await tester.tap(find.text('Clear'));
    await tester.pumpAndSettle();
    expect(find.text('No events.'), findsOneWidget);
    expect(diagnostics.read(), isEmpty);
  });
}
