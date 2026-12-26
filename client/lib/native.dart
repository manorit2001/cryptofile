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
bool get _apple =>
    (Platform.isIOS || Platform.isMacOS) && _configuredLibrary.isEmpty;
DynamicLibrary _library() => _apple
    ? DynamicLibrary.process()
    : DynamicLibrary.open(
        Platform.isAndroid ? 'libvault_bridge.so' : libraryPath,
      );

bool get prfConfigured {
  if (!Platform.isWindows || !nativeAvailable) return false;
  final lib = _library();
  return lib.providesSymbol('vault_prf_configured') &&
      lib.lookupFunction<Bool Function(), bool Function()>(
        'vault_prf_configured',
      )();
}

bool get nativeAvailable {
  if (!_apple && !Platform.isAndroid && !File(libraryPath).isAbsolute) {
    return false;
  }
  try {
    final lib = _library();
    return lib.providesSymbol('vault_request_at') &&
        lib.providesSymbol('vault_generation') &&
        lib.providesSymbol('vault_lock') &&
        lib.providesSymbol('vault_free');
  } catch (_) {
    return false;
  }
}

void lockNative() =>
    _library().lookupFunction<Void Function(), void Function()>('vault_lock')();
Future<Map<String, dynamic>> nativeRequest(
  String root,
  Map<String, Object> request,
) {
  final generation = _library()
      .lookupFunction<Uint64 Function(), int Function()>('vault_generation')();
  return Isolate.run(() => _call(root, request, generation));
}

Map<String, dynamic> _call(
  String root,
  Map<String, Object> request,
  int generation,
) {
  if (root.contains('\u0000')) throw const VaultError();
  final lib = _library();
  final call = lib
      .lookupFunction<
        Pointer<Utf8> Function(Pointer<Utf8>, Pointer<Utf8>, Uint64),
        Pointer<Utf8> Function(Pointer<Utf8>, Pointer<Utf8>, int)
      >('vault_request_at');
  final release = lib
      .lookupFunction<
        Void Function(Pointer<Utf8>),
        void Function(Pointer<Utf8>)
      >('vault_free');
  return using((arena) {
    final path = root.toNativeUtf8(allocator: arena);
    final input = jsonEncode(request).toNativeUtf8(allocator: arena);
    try {
      final result = call(path, input, generation);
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
