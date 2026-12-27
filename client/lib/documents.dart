import 'diagnostics.dart';
import 'package:flutter/services.dart';

const _channel = DiagnosticChannel('cryptofile/documents');
const _limit = 4 * 1024 * 1024;

Future<({String name, Uint8List bytes})?> openDocument() async {
  final document = await _channel.invokeMapMethod<String, Object>(
    'openDocument',
  );
  if (document == null) return null;
  return (
    name: document['name'] as String,
    bytes: document['bytes'] as Uint8List,
  );
}

Future<bool> chooseDestination(String name) async =>
    (await _channel.invokeMethod<bool>('chooseDestination', {'name': name}))!;

Future<void> cancelDestination() =>
    _channel.invokeMethod<void>('cancelDestination');

Future<void> writeDestination(Uint8List bytes) {
  if (bytes.length > _limit) throw ArgumentError('Document exceeds 4 MiB');
  return _channel.invokeMethod<void>('writeDestination', {'bytes': bytes});
}
