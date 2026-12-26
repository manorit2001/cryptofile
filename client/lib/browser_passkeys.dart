import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math';

import 'package:flutter/services.dart';

class BrowserPasskeys {
  BrowserPasskeys({Future<void> Function(Uri)? launcher})
    : _launcher = launcher ?? _open;

  final Future<void> Function(Uri) _launcher;
  HttpServer? _server;
  Future<bool>? _binding;
  int _generation = 0;
  Completer<String>? _operation;
  String? _token;
  String? _method;
  String? _json;
  bool _optionsRead = false;

  static Future<void> _open(Uri uri) async {
    await Process.start('xdg-open', [uri.toString()]);
  }

  String get origin {
    final server = _server;
    if (server == null) throw StateError('Server is not available');
    return 'http://localhost:${server.port}';
  }

  Future<bool> available() => _binding ??= _bind();

  Future<bool> _bind() async {
    final generation = _generation;
    try {
      final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
      if (generation != _generation) {
        await server.close(force: true);
        return false;
      }
      _server = server;
      server.listen(_handle);
      return true;
    } catch (_) {
      if (generation == _generation) _binding = null;
      return false;
    }
  }

  Future<String> exchange(String method, String json) async {
    if (method != 'create' && method != 'get') {
      throw ArgumentError.value(method, 'method');
    }
    if (_operation != null) {
      throw StateError('Passkey operation already in progress');
    }
    final operation = Completer<String>();
    _operation = operation;
    Future<void> launch() async {
      if (!await available()) throw StateError('Passkey server unavailable');
      if (!identical(_operation, operation)) {
        throw StateError('Passkey operation cancelled');
      }
      final random = Random.secure();
      _token = base64Url
          .encode(List<int>.generate(32, (_) => random.nextInt(256)))
          .replaceAll('=', '');
      _method = method;
      _json = json;
      _optionsRead = false;
      await _launcher(Uri.parse('$origin/#$_token'));
    }

    try {
      return await Future.any([
        operation.future,
        launch().then((_) => operation.future),
      ]).timeout(const Duration(seconds: 90));
    } finally {
      if (identical(_operation, operation)) {
        _operation = null;
        _token = null;
        _method = null;
        _json = null;
      }
    }
  }

  Future<void> cancel() async {
    final operation = _operation;
    _operation = null;
    _token = null;
    _method = null;
    _json = null;
    if (operation != null && !operation.isCompleted) {
      operation.completeError(StateError('Passkey operation cancelled'));
    }
    // Detach synchronously: unlock can start before the old socket closes.
    _generation++;
    final server = _server;
    _server = null;
    _binding = null;
    await server?.close(force: true);
  }

  Future<void> _handle(HttpRequest request) async {
    final response = request.response;
    response.headers.set('Cache-Control', 'no-store');
    response.headers.set(
      'Content-Security-Policy',
      "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
    );
    response.headers.set('X-Content-Type-Options', 'nosniff');
    try {
      final path = request.uri.path;
      if (request.method == 'GET' &&
          (path == '/' || path == '/ceremony.mjs' || path == '/passkeys.mjs')) {
        final asset = path == '/' ? 'passkey.html' : path.substring(1);
        response.headers.contentType = path == '/'
            ? ContentType.html
            : ContentType('text', 'javascript', charset: 'utf-8');
        response.write(await rootBundle.loadString('web/$asset'));
      } else if (request.method == 'POST' &&
          (path == '/options' || path == '/result')) {
        if (request.headers.value('origin') != origin ||
            request.headers.value('host') != 'localhost:${_server?.port}' ||
            _token == null ||
            request.headers.value('authorization') != 'Bearer $_token') {
          response.statusCode = HttpStatus.forbidden;
        } else {
          final requestToken = _token;
          final requestOperation = _operation;
          final bytes = <int>[];
          await for (final chunk in request) {
            if (bytes.length + chunk.length > 65536) {
              response.statusCode = HttpStatus.requestEntityTooLarge;
              break;
            }
            bytes.addAll(chunk);
          }
          if (requestToken != _token ||
              !identical(requestOperation, _operation)) {
            response.statusCode = HttpStatus.forbidden;
          } else if (response.statusCode != HttpStatus.requestEntityTooLarge) {
            if (path == '/options' && !_optionsRead) {
              _optionsRead = true;
              response.headers.contentType = ContentType.json;
              response.write(jsonEncode({'method': _method, 'json': _json}));
            } else if (path == '/result' &&
                _operation != null &&
                !_operation!.isCompleted) {
              final result = utf8.decode(bytes);
              _token = null;
              if (result.isEmpty) {
                _operation!.completeError(
                  StateError('Passkey operation cancelled'),
                );
              } else {
                _operation!.complete(result);
              }
            } else {
              response.statusCode = HttpStatus.conflict;
            }
          }
        }
      } else {
        response.statusCode = HttpStatus.notFound;
      }
    } catch (_) {
      response.statusCode = HttpStatus.badRequest;
    } finally {
      await response.close();
    }
  }
}
