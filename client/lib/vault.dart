import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:path/path.dart' as p;

const executable = String.fromEnvironment('VAULT_CLI');
bool get supported =>
    (Platform.isWindows || Platform.isLinux) && p.isAbsolute(executable);
bool validKey(String s) => RegExp(r'^[0-9a-fA-F]{64}$').hasMatch(s);

typedef Entry = ({String name, int size});
typedef Version = ({
  String snapshot,
  int generation,
  bool head,
  List<Entry> files,
});
typedef Transport =
    Future<Map<String, dynamic>> Function(
      String repo,
      Map<String, Object> request,
    );

Future<Map<String, dynamic>> send(
  String repo,
  Map<String, Object> request,
) async {
  if (!supported) throw UnsupportedError('Desktop CLI required');
  if (request['op'] == 'export') {
    final destination = request['path'] as String;
    final root = await Directory(repo).resolveSymbolicLinks();
    final parent = await Directory(
      p.dirname(destination),
    ).resolveSymbolicLinks();
    if (p.equals(root, parent) || p.isWithin(root, parent)) {
      throw const VaultError();
    }
  }
  final process = await Process.start(executable, ['client', repo]);
  final bytes = Uint8List.fromList(utf8.encode(jsonEncode(request)));
  try {
    final results = await Future.wait<Object?>([
      process.stdout.transform(utf8.decoder).join(),
      process.stderr.drain<void>(),
      process.stdin
          .addStream(Stream.value(bytes))
          .whenComplete(process.stdin.close),
      process.exitCode,
    ]);
    if (results.last != 0) throw const VaultError();
    return jsonDecode(results.first as String) as Map<String, dynamic>;
  } finally {
    bytes.fillRange(0, bytes.length, 0);
  }
}

class VaultError implements Exception {
  const VaultError([this.detail = 'Vault operation failed']);
  final String detail;
  @override
  String toString() => detail;
}

class Vault {
  Vault(this.repo, this.transport) {
    if (!p.isAbsolute(repo)) throw const VaultError();
  }
  final String repo;
  final Transport transport;

  Future<String> init() async {
    final secret = (await transport(repo, {'op': 'init'}))['secret'] as String;
    if (!validKey(secret)) throw const VaultError();
    return secret;
  }

  Future<Map<String, dynamic>> _request(
    String op,
    String secret,
    Map<String, Object> fields,
  ) async {
    if (!validKey(secret)) throw const VaultError();
    final result = await transport(repo, {
      'op': op,
      'secret': secret,
      ...fields,
    });
    if (op != 'list' && result['ok'] != true) throw const VaultError();
    return result;
  }

  Future<List<Version>> list(String secret) async {
    final result = await _request('list', secret, {});
    return [for (final v in result['versions'] as List) _version(v)];
  }

  Version _version(Map<String, dynamic> v) {
    final id = v['snapshot'] as String;
    if (!validKey(id)) throw const VaultError();
    final files = <Entry>[];
    for (final f in v['files'] as List) {
      final size = f['size'] as int;
      if (size < 0) throw const VaultError();
      files.add((name: f['name'] as String, size: size));
    }
    return (
      snapshot: id,
      generation: v['generation'] as int,
      head: v['head'] as bool,
      files: files,
    );
  }

  Future<void> verify(String secret, Version version) async {
    await _request('verify', secret, {'snapshot': version.snapshot});
  }

  Future<void> transfer(
    String secret,
    String path, {
    Version? version,
    String? name,
  }) async {
    if (!p.isAbsolute(path)) throw const VaultError();
    await _request(version == null ? 'import' : 'export', secret, {
      'path': path,
      if (version != null) ...{'snapshot': version.snapshot, 'name': name!},
    });
  }

  Future<void> capture(String secret, String name, String text) async {
    if (name.isEmpty ||
        p.basename(name) != name ||
        name.contains(RegExp(r'[/\\]')) ||
        text.isEmpty) {
      throw const VaultError();
    }
    final bytes = utf8.encode(text);
    try {
      await _request('capture', secret, {
        'name': name,
        'data': base64Encode(bytes),
      });
    } finally {
      bytes.fillRange(0, bytes.length, 0);
    }
  }
}
