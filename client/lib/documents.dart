import 'dart:io';

import 'diagnostics.dart';
import 'package:flutter/services.dart';

const _channel = DiagnosticChannel('cryptofile/documents');
const _limit = 4 * 1024 * 1024;

bool get mobileDocuments => Platform.isAndroid || Platform.isIOS;

typedef SelectedDocument = ({String name, Uint8List bytes});

Future<SelectedDocument?> openDocument() async {
  final document = await _channel.invokeMapMethod<String, Object>(
    'openDocument',
  );
  if (document == null) return null;
  final name = document['name'];
  final bytes = document['bytes'] as Uint8List;
  if (bytes.length > _limit ||
      name is! String ||
      name.trim().isEmpty ||
      name == '.' ||
      name == '..' ||
      RegExp(r'[/\\\x00-\x1f]').hasMatch(name)) {
    bytes.fillRange(0, bytes.length, 0);
    throw const FormatException('Invalid document');
  }
  return (name: name, bytes: bytes);
}

Future<bool> chooseDestination(String name) async =>
    (await _channel.invokeMethod<bool>('chooseDestination', {'name': name}))!;

Future<void> cancelDestination() =>
    _channel.invokeMethod<void>('cancelDestination');

Future<void> writeDestination(Uint8List bytes, String name) {
  if (bytes.length > _limit) throw ArgumentError('Document exceeds 4 MiB');
  return _channel.invokeMethod<void>('writeDestination', {
    'bytes': bytes,
    'name': name,
  });
}
