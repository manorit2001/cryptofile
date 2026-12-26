import 'dart:convert';
import 'dart:ffi';
import 'dart:io';
import 'dart:isolate';

import 'package:ffi/ffi.dart';

import 'vault.dart';

const _configuredLibrary = String.fromEnvironment('VAULT_LIBRARY');
final libraryPath = Platform.isWindows && _configuredLibrary.isEmpty
    ? File(
        Platform.resolvedExecutable,
      ).parent.uri.resolve('vault_bridge.dll').toFilePath()
    : _configuredLibrary;
DynamicLibrary _library() => DynamicLibrary.open(
  Platform.isAndroid ? 'libvault_bridge.so' : libraryPath,
);

bool get nativeAvailable {
  if (!Platform.isAndroid && !File(libraryPath).isAbsolute) return false;
  try {
    final lib = _library();
    return lib.providesSymbol('vault_request') &&
        lib.providesSymbol('vault_free');
  } catch (_) {
    return false;
  }
}

Future<Map<String, dynamic>> nativeRequest(
  String root,
  Map<String, Object> request,
) => Isolate.run(() => _call(root, request));

Map<String, dynamic> _call(String root, Map<String, Object> request) {
  if (root.contains('\u0000')) throw const VaultError();
  final lib = _library();
  final call = lib
      .lookupFunction<
        Pointer<Utf8> Function(Pointer<Utf8>, Pointer<Utf8>),
        Pointer<Utf8> Function(Pointer<Utf8>, Pointer<Utf8>)
      >('vault_request');
  final release = lib
      .lookupFunction<
        Void Function(Pointer<Utf8>),
        void Function(Pointer<Utf8>)
      >('vault_free');
  return using((arena) {
    final path = root.toNativeUtf8(allocator: arena);
    final input = jsonEncode(request).toNativeUtf8(allocator: arena);
    try {
      final result = call(path, input);
      if (result == nullptr) throw const VaultError();
      try {
        final value = jsonDecode(result.toDartString()) as Map<String, dynamic>;
        if (value.containsKey('error')) {
          throw VaultError(
            "${request['op']}: ${value['error']} (${value['os']})",
          );
        }
        return value;
      } finally {
        release(result);
      }
    } finally {
      final length = input.length;
      input.cast<Uint8>().asTypedList(length).fillRange(0, length, 0);
    }
  });
}
