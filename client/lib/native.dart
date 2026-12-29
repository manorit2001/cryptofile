import 'diagnostics.dart';
import 'dart:async';
import 'dart:convert';
import 'dart:ffi';
import 'dart:io';
import 'dart:isolate';

import 'package:ffi/ffi.dart';

import 'package:flutter/foundation.dart' show kDebugMode;
import 'package:flutter/services.dart';
import 'package:path_provider/path_provider.dart';

import 'browser_passkeys.dart';
import 'vault.dart';

const _configuredLibrary = String.fromEnvironment('VAULT_LIBRARY');
final libraryPath =
    (Platform.isWindows || Platform.isLinux) && _configuredLibrary.isEmpty
    ? File(Platform.resolvedExecutable).parent.uri
          .resolve(
            Platform.isWindows ? 'vault_bridge.dll' : 'lib/libvault_bridge.so',
          )
          .toFilePath()
    : _configuredLibrary;
bool get _apple =>
    (Platform.isIOS || Platform.isMacOS) && _configuredLibrary.isEmpty;
DynamicLibrary _library() => _apple
    ? DynamicLibrary.process()
    : DynamicLibrary.open(
        Platform.isAndroid ? 'libvault_bridge.so' : libraryPath,
      );

void configureDiagnostics(String? directory) =>
    diagnostics.configure(_library(), directory);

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
    return (!(Platform.isAndroid || Platform.isIOS) ||
            lib.providesSymbol('vault_configure_mobile')) &&
        lib.providesSymbol('vault_request_at') &&
        lib.providesSymbol('vault_generation') &&
        lib.providesSymbol('vault_lock') &&
        lib.providesSymbol('vault_free');
  } catch (_) {
    return false;
  }
}

const _rp = String.fromEnvironment('CRYPTOFILE_PASSKEY_RP');
const _androidOrigin = String.fromEnvironment('CRYPTOFILE_ANDROID_ORIGIN');
const _channel = DiagnosticChannel('cryptofile/passkeys');
final _browser = BrowserPasskeys();
typedef _Notify = Void Function(Uint64, Pointer<Utf8>);
typedef _Prompt = (String, String, int);

Future<String?> _origin() async {
  if (_rp.isEmpty) return null;
  if (Platform.isWindows) return 'https://$_rp';
  if (Platform.isLinux) {
    if (_rp == 'cryptofile-app.github.io') return 'ctap2';
    if (!kDebugMode || _rp != 'localhost' || !await _browser.available()) {
      return null;
    }
    return _browser.origin;
  }
  if (Platform.isAndroid && _androidOrigin.isEmpty) return null;
  try {
    if (await _channel.invokeMethod<bool>('available') != true) return null;
    return Platform.isAndroid ? _androidOrigin : 'https://$_rp';
  } on PlatformException {
    return null;
  } on MissingPluginException {
    return null;
  }
}

void lockNative() {
  _library().lookupFunction<Void Function(), void Function()>('vault_lock')();
  if (_rp.isEmpty || Platform.isWindows) return;
  if (Platform.isLinux) {
    unawaited(_browser.cancel());
  } else {
    unawaited(_channel.invokeMethod<void>('cancel').catchError((_) {}));
  }
}

typedef SetupConfirmation = Future<bool> Function(String step);
typedef SetupTransport =
    Future<Map<String, dynamic>> Function(
      String root,
      Map<String, Object> request, {
      SetupConfirmation? confirmSetup,
    });

Future<void> _prompt(
  int id,
  Pointer<Utf8> data,
  int generation,
  SetupConfirmation? confirmSetup,
) async {
  final lib = _library();
  final reply = lib
      .lookupFunction<
        Void Function(Uint64, Pointer<Utf8>),
        void Function(int, Pointer<Utf8>)
      >('vault_passkey_reply');
  String? result;
  try {
    final text = data.toDartString();
    final split = text.indexOf('\n');
    final method = text.substring(0, split);
    if (_generation() != generation) return;
    final options = text.substring(split + 1);
    if (method == 'setup' && confirmSetup != null) {
      if (await confirmSetup(options)) result = 'continue';
      return;
    }
    if (method != 'create' && method != 'get') return;
    result = Platform.isLinux
        ? await _browser.exchange(method, options)
        : await _channel.invokeMethod<String>(method, options);
  } catch (_) {
    // Cancellation and provider failures both terminate this request.
  } finally {
    lib.lookupFunction<
      Void Function(Pointer<Utf8>),
      void Function(Pointer<Utf8>)
    >('vault_free')(data);
    if (result == null ||
        result.isEmpty ||
        result.length > 65536 ||
        result.contains('\u0000') ||
        _generation() != generation) {
      reply(id, nullptr);
    } else {
      final bytes = result.toNativeUtf8();
      try {
        reply(id, bytes);
      } finally {
        bytes
            .cast<Uint8>()
            .asTypedList(bytes.length)
            .fillRange(0, bytes.length, 0);
        malloc.free(bytes);
      }
    }
  }
}

int _generation() => _library()
    .lookupFunction<Uint64 Function(), int Function()>('vault_generation')();
Future<Map<String, dynamic>> nativeRequest(
  String root,
  Map<String, Object> request, {
  SetupConfirmation? confirmSetup,
}) => traceTransport(
  true,
  request,
  () => _nativeRequest(root, request, confirmSetup),
);

// Integration tests and secondary engines can call nativeRequest before main.
final _mobileConfigured = _configureMobile();

Future<void> _configureMobile() async {
  final support = (await getApplicationSupportDirectory()).path;
  if (support.contains('\u0000')) throw const VaultError();
  final configure = _library()
      .lookupFunction<
        Bool Function(Pointer<Utf8>),
        bool Function(Pointer<Utf8>)
      >('vault_configure_mobile');
  if (!using((arena) => configure(support.toNativeUtf8(allocator: arena)))) {
    throw const VaultError();
  }
}

Future<Map<String, dynamic>> _nativeRequest(
  String root,
  Map<String, Object> request,
  SetupConfirmation? confirmSetup,
) async {
  final generation = _generation();
  if (Platform.isAndroid || Platform.isIOS) await _mobileConfigured;
  final origin =
      _rp.isNotEmpty &&
          (request.containsKey('hardware') || request['op'] == 'get-config')
      ? await _origin()
      : null;
  if (origin == null && confirmSetup == null) {
    return _worker(root, request, generation, null);
  }
  final listener = NativeCallable<_Notify>.listener((
    int id,
    Pointer<Utf8> data,
  ) {
    unawaited(_prompt(id, data, generation, confirmSetup));
  });
  try {
    return await _worker(root, request, generation, (
      origin == null ? '' : _rp,
      origin ?? '',
      listener.nativeFunction.address,
    ));
  } finally {
    listener.close();
  }
}

Future<Map<String, dynamic>> _worker(
  String root,
  Map<String, Object> request,
  int generation,
  _Prompt? prompt,
) => Isolate.run(() => _call(root, request, generation, prompt));

Map<String, dynamic> _call(
  String root,
  Map<String, Object> request,
  int generation,
  _Prompt? prompt,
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
      final result = prompt == null
          ? call(path, input, generation)
          : lib.lookupFunction<
              Pointer<Utf8> Function(
                Pointer<Utf8>,
                Pointer<Utf8>,
                Uint64,
                Pointer<Utf8>,
                Pointer<Utf8>,
                Pointer<NativeFunction<_Notify>>,
              ),
              Pointer<Utf8> Function(
                Pointer<Utf8>,
                Pointer<Utf8>,
                int,
                Pointer<Utf8>,
                Pointer<Utf8>,
                Pointer<NativeFunction<_Notify>>,
              )
            >('vault_passkey_request')(
              path,
              input,
              generation,
              prompt.$1.toNativeUtf8(allocator: arena),
              prompt.$2.toNativeUtf8(allocator: arena),
              Pointer.fromAddress(prompt.$3),
            );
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
