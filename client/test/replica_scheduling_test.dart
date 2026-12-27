import 'dart:async';

import 'package:cryptofile/main.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:path/path.dart' as p;

void main() {
  testWidgets('periodic sync skips busy ticks and lock cancels the timer', (
    tester,
  ) async {
    final calls = <Map<String, Object>>[];
    final pending = Completer<Map<String, dynamic>>();
    var ticks = 0;
    await tester.pumpWidget(
      VaultApp(
        hardware: true,
        root: p.absolute('vault'),
        transport: (_, request) async {
          calls.add(request);
          switch (request['op']) {
            case 'unlock':
              return {
                'session': 'de' * 32,
                'versions': [],
                'header': 'ab' * 32,
                'driveConfigured': true,
              };
            case 'start-replica':
              return {'ok': true, 'replica': 'cd' * 32};
            case 'replica-tick':
              ticks++;
              if (ticks == 2) return pending.future;
              return {'ok': true, 'status': 'current'};
            default:
              throw StateError('unexpected request: $request');
          }
        },
      ),
    );
    await tester.ensureVisible(find.text('Unlock with primary key'));
    await tester.tap(find.text('Unlock with primary key'));
    await tester.pumpAndSettle();
    final dynamic state = tester.state(find.byType(Home));
    state.run(state.startReplica);
    await tester.pump();
    await tester.pump(const Duration(seconds: 1));
    await tester.tap(find.text('Sync all versions'));
    await tester.pump();
    await tester.pump(const Duration(seconds: 1));
    expect(calls[1]['hardware'], 'primary');
    expect(ticks, 1);
    expect(calls.last, {
      'op': 'replica-tick',
      'session': 'cd' * 32,
      'manual': true,
    });

    await tester.pump(const Duration(minutes: 2));
    expect(ticks, 2);
    expect(calls.last.containsKey('manual'), isFalse);
    await tester.pump(const Duration(minutes: 2));
    expect(ticks, 2);
    state.arm();
    pending.complete({'ok': true, 'status': 'current'});
    await tester.pump();
    await tester.pump(const Duration(minutes: 2));
    expect(ticks, 3);

    await tester.tap(find.text('Lock'));
    await tester.pump();
    await tester.pump(const Duration(minutes: 4));
    expect(ticks, 3);
    await tester.pumpWidget(const SizedBox());
  });

  testWidgets('a replica response after lock cannot change the locked screen', (
    tester,
  ) async {
    final pending = Completer<Map<String, dynamic>>();
    var ticks = 0;
    await tester.pumpWidget(
      VaultApp(
        hardware: true,
        root: p.absolute('vault'),
        transport: (_, request) async {
          switch (request['op']) {
            case 'unlock':
              return {
                'session': 'de' * 32,
                'versions': [],
                'header': 'ab' * 32,
                'driveConfigured': true,
              };
            case 'start-replica':
              return {'ok': true, 'replica': 'cd' * 32};
            case 'replica-tick':
              ticks++;
              return pending.future;
            default:
              throw StateError('unexpected request: $request');
          }
        },
      ),
    );
    await tester.ensureVisible(find.text('Unlock with primary key'));
    await tester.tap(find.text('Unlock with primary key'));
    await tester.pumpAndSettle();
    final dynamic state = tester.state(find.byType(Home));
    state.run(state.startReplica);
    await tester.pump();
    await tester.pump(const Duration(seconds: 1));
    await tester.tap(find.text('Sync all versions'));
    await tester.pump();
    await tester.pump(const Duration(seconds: 1));
    expect(ticks, 1);
    await tester.tap(find.text('Lock'));
    await tester.pump();
    pending.complete({'ok': true, 'status': 'changed'});
    await tester.pump();
    expect(find.text('Unlock with primary key'), findsOneWidget);
    expect(
      find.text('Incoming versions verified. Unlock to review.'),
      findsNothing,
    );
    await tester.pump(const Duration(minutes: 4));
    expect(ticks, 1);
    await tester.pumpWidget(const SizedBox());
  });

  testWidgets('a delayed start after lock never schedules sync', (
    tester,
  ) async {
    final start = Completer<Map<String, dynamic>>();
    var ticks = 0;
    await tester.pumpWidget(
      VaultApp(
        hardware: true,
        root: p.absolute('vault'),
        transport: (_, request) async {
          switch (request['op']) {
            case 'unlock':
              return {
                'session': 'de' * 32,
                'versions': [],
                'header': 'ab' * 32,
                'driveConfigured': true,
              };
            case 'start-replica':
              return start.future;
            case 'replica-tick':
              ticks++;
              return {'ok': true, 'status': 'current'};
            default:
              throw StateError('unexpected request: $request');
          }
        },
      ),
    );
    await tester.ensureVisible(find.text('Unlock with primary key'));
    await tester.tap(find.text('Unlock with primary key'));
    await tester.pumpAndSettle();
    final dynamic state = tester.state(find.byType(Home));
    state.run(state.startReplica);
    await tester.pump();
    await tester.pump(const Duration(seconds: 1));
    await tester.tap(find.text('Sync all versions'));
    await tester.pump();
    await tester.pump(const Duration(seconds: 1));
    await tester.tap(find.text('Lock'));
    await tester.pump();
    start.complete({'ok': true, 'replica': 'cd' * 32});
    await tester.pump();
    await tester.pump(const Duration(minutes: 4));
    expect(ticks, 0);
    expect(find.text('Unlock with primary key'), findsOneWidget);
    await tester.pumpWidget(const SizedBox());
  });
}
