import 'diagnostics.dart';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:path/path.dart' as p;

const executable = String.fromEnvironment('VAULT_CLI');
bool get supported =>
    (Platform.isWindows || Platform.isLinux) && p.isAbsolute(executable);
bool validKey(String s) => RegExp(r'^[0-9a-fA-F]{64}$').hasMatch(s);

typedef RecoverySetup = ({String secret, String header, String proof});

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

Future<Map<String, dynamic>> send(String repo, Map<String, Object> request) =>
    traceTransport(false, request, () => _send(repo, request));

Future<Map<String, dynamic>> _send(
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
  Vault(this.repo, this.transport, {this.offlineRestore = false}) {
    if (!p.isAbsolute(repo)) throw const VaultError();
  }
  final String repo;
  final bool offlineRestore;
  final Transport transport;

  Future<String?> createHardware({
    required bool recovery,
    bool passkey = false,
    bool deferBackup = false,
  }) async {
    final result = await transport(repo, {
      'op': 'init',
      if (deferBackup) 'defer_backup': true,
      'hardware': passkey
          ? (recovery ? 'passkey-with-recovery' : 'passkey-only')
          : recovery
          ? 'with-recovery'
          : 'hardware-only',
    });
    final value = result['secret'];
    if (result['ok'] != true ||
        (recovery ? value is! String || !validKey(value) : value != null)) {
      throw const VaultError();
    }
    return value as String?;
  }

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
    final hardware = secret == 'primary' || secret == 'backup';
    // The prefix is local only. Send the opaque handle without a role or key.
    final session = secret.startsWith('session:');
    if (!hardware && !validKey(session ? secret.substring(8) : secret)) {
      throw const VaultError();
    }
    final result = await transport(repo, {
      'op': op,
      if (offlineRestore) 'offline_restore': true,
      if (hardware)
        'hardware': secret
      else if (session)
        'session': secret.substring(8)
      else
        'secret': secret,
      ...fields,
    });
    if (op != 'list' &&
        op != 'unlock' &&
        op != 'add-recovery-key' &&
        result['ok'] != true) {
      throw const VaultError();
    }
    return result;
  }

  Future<void> addBackupKey() async {
    await _request('add-backup-key', 'primary', {});
  }

  Future<RecoverySetup> addRecoveryKey() async {
    final result = await _request('add-recovery-key', 'primary', {});
    final value = result['secret'],
        header = result['header'],
        proof = result['proof'];
    if (value is! String ||
        !validKey(value) ||
        header is! String ||
        !validKey(header) ||
        proof is! String ||
        proof.isEmpty) {
      throw const VaultError();
    }
    return (secret: value, header: header, proof: proof);
  }

  Future<void> confirmRecoveryKey(String key, RecoverySetup setup) async {
    await _request('confirm-recovery-key', 'primary', {
      'secret': key,
      'header': setup.header,
      'proof': setup.proof,
    });
  }

  bool hasRecoveryKey = false, needsBackupKey = false, canAddRecovery = false;
  bool needsDrill = false, recoveryOnly = false, driveConfigured = false;
  Future<void> backup(String secret, String path) async {
    await _request('backup', secret, {'path': path});
  }

  Future<void> drill(String path) async {
    await _request('drill', 'backup', {'path': path});
  }

  bool scrubDue = false;
  bool? driveConnected;
  String? handle, header, maintenance;
  int? maintenancePending;
  Future<List<Version>> list(
    String secret, {
    bool unlock = false,
    bool autoScrub = false,
    bool autoUpload = false,
    String? headerPin,
  }) async {
    final result = await _request(unlock ? 'unlock' : 'list', secret, {
      if (!unlock && autoScrub) 'auto_scrub': true,
      if (!unlock && autoUpload) 'auto_upload': true,
      if (!unlock && (autoScrub || autoUpload) && headerPin != null)
        'header': headerPin,
    });
    return _versions(result, unlock: unlock);
  }

  Future<List<Version>> finishPair() async {
    final result = await transport(repo, {
      'op': 'pair-finish',
      'hardware': 'primary',
    });
    return _versions(result, unlock: true);
  }

  List<Version> _versions(Map<String, dynamic> result, {required bool unlock}) {
    maintenance = result['maintenance'] as String?;
    maintenancePending = result['pending'] as int?;
    if (unlock) {
      final token = result['session'];
      if (token is! String || !validKey(token)) throw const VaultError();
      handle = 'session:$token';
    }
    scrubDue = result['scrubDue'] == true;
    header = result['header'] as String?;
    driveConfigured = result['driveConfigured'] == true;
    driveConnected = result['driveConnected'] as bool?;
    canAddRecovery = result['can_add_recovery'] == true;
    hasRecoveryKey = result['hasRecoveryKey'] == true;
    needsBackupKey = result['needsBackupKey'] == true;
    needsDrill = result['needsDrill'] == true;
    recoveryOnly = result['recoveryOnly'] == true;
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

  Future<void> rotate(
    String role,
    Version version,
    String destination,
    String ownerPin,
  ) async {
    await _request('rotate', role, {
      'snapshot': version.snapshot,
      'path': destination,
      'header': ownerPin,
    });
  }

  Future<String> approve(
    String role,
    String pin,
    String request,
    String code,
  ) async {
    final result = await _request('approve', role, {
      'header': pin,
      'data': request.trim(),
      'name': code.trim(),
    });
    return result['grant'] as String;
  }

  Future<Map<String, dynamic>> peer(
    String pin, {
    String? snapshot,
    String? grant,
    String? file,
    String? output,
  }) async {
    if (!validKey(pin) || (snapshot != null && !validKey(snapshot))) {
      throw const VaultError();
    }
    final response = await transport(repo, {
      'op': snapshot == null
          ? 'peer-request'
          : file == null
          ? 'peer-list'
          : 'peer-export',
      'header': pin,
      'snapshot': ?snapshot,
      'data': ?grant,
      if (file != null) ...{'name': file, 'path': output!},
    });
    if (response['ok'] != true) throw const VaultError();
    return response;
  }

  Future<String> saveInventory(
    String secret,
    Version version,
    String path,
  ) async {
    final result = await _request('inventory', secret, {
      'snapshot': version.snapshot,
      'path': path,
    });
    final pin = result['pin'];
    if (pin is! String || !validKey(pin)) throw const VaultError();
    return pin;
  }

  Future<void> enrollCopy(String pin, String head) async {
    await _request('enroll-copy', 'primary', {'header': pin, 'snapshot': head});
  }

  Future<String> startReplica(
    String role,
    String pin, {
    String? reviewed,
  }) async {
    final result = await _request('start-replica', role, {
      'header': pin,
      'snapshot': ?reviewed,
    });
    final handle = result['replica'];
    if (handle is! String || !validKey(handle)) throw const VaultError();
    return handle;
  }

  Future<Map<String, dynamic>> replicaTick(
    String handle, {
    bool manual = false,
  }) =>
      _request('replica-tick', 'session:$handle', {if (manual) 'manual': true});

  Future<void> connectDrive(String secret) async {
    await _request('connect-drive', secret, {});
  }

  Future<String> beginDrive(String secret) async {
    final url = (await _request('begin-drive', secret, {}))['url'];
    if (url is! String || url.isEmpty) throw const VaultError();
    return url;
  }

  Future<void> finishDrive(String secret, String callbackUrl) async {
    await _request('finish-drive', secret, {'path': callbackUrl});
  }

  Future<void> disconnectDrive(String secret) async {
    await _request('disconnect-drive', secret, {});
  }

  Future<String> checkDrive(String secret, Version version) async {
    final report = await _request('check-drive', secret, {
      'snapshot': version.snapshot,
    });
    return "Drive: ${report['verified']} of ${report['total']} encrypted objects matched version ${version.generation}.";
  }

  Future<int> syncDrive(String secret, Version version) async =>
      (await _request('sync-drive', secret, {
            'snapshot': version.snapshot,
          }))['pending']
          as int;
  Future<void> importDocument(
    String secret,
    String name,
    Uint8List bytes,
  ) async {
    if (bytes.length > 4 * 1024 * 1024) throw const VaultError();
    await _request('capture', secret, {
      'name': name,
      'data': base64Encode(bytes),
    });
  }

  Future<Uint8List> exportDocument(
    String secret,
    Version version,
    Entry file,
  ) async {
    if (file.size > 4 * 1024 * 1024) throw const VaultError();
    final response = await _request('document', secret, {
      'name': file.name,
      'snapshot': version.snapshot,
    });
    return base64Decode(response['data'] as String);
  }

  Future<void> moveEntry(
    String secret,
    Version version,
    Entry file,
    String destination,
  ) async {
    await _request('move', secret, {
      'snapshot': version.snapshot,
      'name': file.name,
      'data': destination,
    });
  }

  Future<String?> readNote(String secret, Version version, Entry file) async {
    final bytes = await exportDocument(secret, version, file);
    try {
      if (bytes.contains(0)) return null;
      return utf8.decode(bytes);
    } on FormatException {
      return null;
    } finally {
      bytes.fillRange(0, bytes.length, 0);
    }
  }

  Future<void> replaceEntry(
    String secret,
    Version version,
    Entry file, {
    String? source,
    String? text,
    Uint8List? document,
  }) async {
    if ([source, text, document].nonNulls.length != 1 ||
        (source != null && !p.isAbsolute(source))) {
      throw const VaultError();
    }
    final bytes = text == null ? document : utf8.encode(text);
    try {
      if (bytes != null && bytes.length > 4 * 1024 * 1024) {
        throw const VaultError();
      }
      await _request('replace', secret, {
        'snapshot': version.snapshot,
        'name': file.name,
        'path': ?source,
        if (bytes != null) 'data': base64Encode(bytes),
      });
    } finally {
      if (text != null) bytes?.fillRange(0, bytes.length, 0);
    }
  }

  Future<void> deleteEntry(String secret, Version version, Entry file) async {
    await _request('delete', secret, {
      'snapshot': version.snapshot,
      'name': file.name,
    });
  }

  Future<void> restoreVersion(
    String secret,
    Version version,
    Version head,
  ) async {
    await _request('restore-version', secret, {
      'snapshot': version.snapshot,
      'heads': [head.snapshot],
    });
  }

  Future<void> resolve(
    String secret,
    Version chosen,
    List<Version> versions,
  ) async {
    await _request('resolve', secret, {
      'snapshot': chosen.snapshot,
      'heads': [
        for (final v in versions)
          if (v.head) v.snapshot,
      ],
    });
  }

  Future<Map<String, dynamic>> review(String secret) async =>
      (await _request('review', secret, {}))['review'] as Map<String, dynamic>;
  Future<int> stageRepair(String secret, String path) async =>
      (await _request('stage-repair', secret, {'path': path}))['layouts']
          as int;

  Future<int?> verify(String secret, Version version) async {
    final report = await _request('verify', secret, {
      'snapshot': version.snapshot,
    });
    return report['verifiedBytes'] as int?;
  }

  Future<String> scrub(String secret) async {
    final report = await _request('scrub', secret, {});
    return "Verified ${report['snapshots']} snapshots and ${report['layouts']} parity layouts locally.";
  }

  Future<int> protect(String secret, Version version, int percent) async {
    final report = await _request('protect', secret, {
      'snapshot': version.snapshot,
      'percent': percent,
    });
    return report['layouts'] as int;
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

Future<Map<String, dynamic>> traceTransport(
  bool native,
  Map<String, Object> request,
  Future<Map<String, dynamic>> Function() call,
) async {
  diagnostics.operation(request['op']);
  diagnostics.event(
    native ? DiagnosticEvent.nativeStart : DiagnosticEvent.cliStart,
  );
  try {
    final result = await call();
    diagnostics.event(
      native ? DiagnosticEvent.nativeDone : DiagnosticEvent.cliDone,
    );
    return result;
  } catch (e) {
    diagnostics.event(
      native ? DiagnosticEvent.nativeFailed : DiagnosticEvent.cliFailed,
    );
    diagnostics.event(
      e is VaultError ? DiagnosticEvent.vaultFailure : failureType(e),
    );
    rethrow;
  }
}
