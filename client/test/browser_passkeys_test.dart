import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:cryptofile/browser_passkeys.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  test('immediate unlock after cancellation binds a live server', () async {
    final adapter = BrowserPasskeys();
    addTearDown(adapter.cancel);
    expect(await adapter.available(), isTrue);
    final closing = adapter.cancel();
    expect(await adapter.available(), isTrue);
    await closing;
    expect(Uri.parse(adapter.origin).port, greaterThan(0));
  });
  test(
    'checks origin, host and token, then completes and reuses server',
    () async {
      final launched = StreamController<Uri>.broadcast();
      final adapter = BrowserPasskeys(
        launcher: (uri) async => launched.add(uri),
      );
      addTearDown(() async {
        await adapter.cancel();
        await launched.close();
      });
      expect(await adapter.available(), isTrue);
      final origin = adapter.origin;
      final client = HttpClient()..findProxy = (_) => 'DIRECT';
      addTearDown(client.close);
      Future<(int, String)> post(
        Uri uri,
        String path, {
        String? originHeader,
        String? host,
        String? token,
        String body = '',
      }) async {
        final request = await client.postUrl(Uri.parse('$origin$path'));
        request.headers.set('Origin', originHeader ?? origin);
        request.headers.set('Host', host ?? uri.authority);
        request.headers.set('Authorization', 'Bearer ${token ?? uri.fragment}');
        request.write(body);
        final response = await request.close();
        return (response.statusCode, await utf8.decoder.bind(response).join());
      }

      final next = launched.stream.first;
      final result = adapter.exchange('get', '{"challenge":"test"}');
      final uri = await next;
      expect(uri.fragment, hasLength(43));
      expect(
        (await post(uri, '/options', originHeader: 'http://evil.test')).$1,
        403,
      );
      expect((await post(uri, '/options', host: 'evil.test')).$1, 403);
      expect((await post(uri, '/options', token: 'wrong')).$1, 403);
      final options = await post(uri, '/options');
      expect(options.$1, 200);
      expect(jsonDecode(options.$2), {
        'method': 'get',
        'json': '{"challenge":"test"}',
      });
      expect((await post(uri, '/result', body: '{"ok":true}')).$1, 200);
      expect(await result, '{"ok":true}');
      final second = launched.stream.first;
      final cancelled = adapter.exchange('create', '{}');
      final error = expectLater(cancelled, throwsStateError);
      final secondUri = await second;
      expect(adapter.origin, origin);
      expect(secondUri.fragment, isNot(uri.fragment));
      expect((await post(secondUri, '/result')).$1, 200);
      await error;
    },
  );

  test('cancel closes server and cancels pending operation', () async {
    final launched = Completer<void>();
    final adapter = BrowserPasskeys(
      launcher: (_) async {
        launched.complete();
      },
    );
    final future = adapter.exchange('get', '{}');
    final error = expectLater(future, throwsStateError);
    await launched.future;
    await adapter.cancel();
    await error;
    expect(() => adapter.origin, throwsStateError);
  });
}
