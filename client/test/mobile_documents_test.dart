import 'dart:io';

import 'package:cryptofile/documents.dart';
import 'package:cryptofile/vault.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  const channel = MethodChannel('cryptofile/documents');
  final messenger =
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
  tearDown(() => messenger.setMockMethodCallHandler(channel, null));

  test(
    'cancelled, unsafe and oversized selections cannot be imported',
    () async {
      Object? selection;
      messenger.setMockMethodCallHandler(channel, (_) async => selection);
      expect(await openDocument(), isNull);
      selection = {'name': '../file', 'bytes': Uint8List(1)};
      await expectLater(openDocument(), throwsFormatException);
      selection = {'name': 'file', 'bytes': Uint8List(4194305)};
      await expectLater(openDocument(), throwsFormatException);
    },
  );

  test('selected binary replacement keeps target and snapshot', () async {
    messenger.setMockMethodCallHandler(
      channel,
      (_) async => {
        'name': 'source',
        'bytes': Uint8List.fromList([0, 255]),
      },
    );
    final selected = (await openDocument())!;
    final calls = <Map<String, Object>>[];
    final vault = Vault(Directory.current.path, (_, request) async {
      calls.add(request);
      return {'ok': true};
    });
    const target = (name: 'target', size: 3);
    const version = (
      snapshot: 'head',
      generation: 1,
      head: true,
      files: [target],
    );
    await vault.replaceEntry(
      'primary',
      version,
      target,
      document: selected.bytes,
    );
    expect(calls.single, {
      'op': 'replace',
      'hardware': 'primary',
      'snapshot': 'head',
      'name': 'target',
      'data': 'AP8=',
    });
    await expectLater(
      vault.replaceEntry(
        'primary',
        version,
        target,
        text: '',
        document: selected.bytes,
      ),
      throwsA(isA<VaultError>()),
    );
    expect(calls, hasLength(1));
  });

  test('choosing a destination writes nothing until explicit export', () async {
    final calls = <MethodCall>[];
    messenger.setMockMethodCallHandler(channel, (call) async {
      calls.add(call);
      return call.method == 'chooseDestination' ? true : null;
    });
    expect(await chooseDestination('export'), isTrue);
    expect(calls.single.method, 'chooseDestination');
    expect(
      () => writeDestination(Uint8List(4194305), 'file'),
      throwsArgumentError,
    );
    await writeDestination(Uint8List(0), 'file');
    expect(calls.last.method, 'writeDestination');
    expect(calls.last.arguments['name'], 'file');
    await cancelDestination();
    expect(calls.last.method, 'cancelDestination');
  });
}
