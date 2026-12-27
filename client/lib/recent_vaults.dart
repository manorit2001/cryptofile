import 'dart:convert';
import 'dart:io';

import 'package:flutter/foundation.dart';
import 'package:path/path.dart' as p;
import 'package:path_provider/path_provider.dart';

class RecentVaults extends ChangeNotifier {
  RecentVaults({Directory? supportDirectory, p.Context? pathContext})
    : _support = supportDirectory,
      _context = pathContext ?? p.context;

  final Directory? _support;
  final p.Context _context;
  final _paths = <String>[];
  bool _enabled = true;
  bool _saveFailed = false;
  bool get saveFailed => _saveFailed;
  bool _loaded = false;
  Future<void> _pending = Future.value();
  static const _limit = 6;
  static const _maxBytes = 65536;

  List<String> get paths => List.unmodifiable(_paths);
  bool get enabled => _enabled;

  bool _valid(String path) =>
      path.length <= 4096 &&
      utf8.encode(jsonEncode(path)).length <= 10000 &&
      !path.contains('\x00') &&
      _context.isAbsolute(path) &&
      !_context.isRootRelative(path);

  // Keep '..' components: resolving them lexically can cross a symlink.
  String _key(String path) {
    final key = _context.joinAll(
      _context.split(path).where((part) => part != '.'),
    );
    return _context.style == p.Style.windows
        ? key.replaceAll('/', r'\').toLowerCase()
        : key;
  }

  bool _same(String a, String b) => _key(a) == _key(b);

  Future<void> load() => _queue();

  Future<void> remember(String path) => _queue(() {
    if (!_enabled || !_valid(path)) return false;
    _paths.removeWhere((item) => _same(item, path));
    _paths.insert(0, path);
    if (_paths.length > _limit) _paths.removeLast();
    return true;
  });

  Future<void> forget(String path) => _queue(() {
    if (!_valid(path)) return false;
    _paths.removeWhere((item) => _same(item, path));
    return true;
  });

  Future<void> clear() => _queue(() {
    _paths.clear();
    return true;
  });

  Future<void> setEnabled(bool value) => _queue(() {
    _enabled = value;
    if (!value) _paths.clear();
    return true;
  }, true);

  Future<void> _queue([
    bool Function()? change,
    bool explicitPreference = false,
  ]) => _pending = _pending.then((_) async {
    try {
      if (_loaded && change == null) return;
      var readable = true;
      try {
        await _read();
      } catch (_) {
        readable = false;
        // Keep session changes, but never write stale history over an unknown preference.
        if (!_loaded) _enabled = false;
        if (explicitPreference) _paths.clear();
      }
      _loaded = true;
      final persist = change?.call() ?? false;
      if (hasListeners) notifyListeners();
      if (persist) {
        final wasFailed = _saveFailed;
        try {
          if (!readable && !explicitPreference) {
            throw const FileSystemException();
          }
          await _save();
          _saveFailed = false;
        } catch (_) {
          _saveFailed = true;
        }
        if (wasFailed != _saveFailed && hasListeners) notifyListeners();
      }
    } catch (_) {
      // Local history is optional; never interrupt vault operations.
    }
  });

  Future<void> _private(String path, String mode) async {
    if (Platform.isWindows) return;
    final result = await Process.run('/bin/chmod', [mode, path]);
    if (result.exitCode != 0) throw const FileSystemException();
  }

  Future<File> _file() async {
    final support = _support ?? await getApplicationSupportDirectory();
    final dir = Directory(p.join(support.path, 'recent_vaults'));
    await dir.create(recursive: true);
    if (await FileSystemEntity.isLink(dir.path)) {
      throw const FileSystemException();
    }
    await _private(dir.path, '700');
    return File(p.join(dir.path, 'history.json'));
  }

  Future<void> _read() async {
    final file = await _file();
    final type = await FileSystemEntity.type(file.path, followLinks: false);
    if (type == FileSystemEntityType.notFound) {
      _paths.clear();
      return;
    }
    if (type != FileSystemEntityType.file) throw const FormatException();
    await _private(file.path, '600');
    final bytes = await file
        .openRead(0, _maxBytes + 1)
        .fold<List<int>>([], (b, chunk) => b..addAll(chunk));
    if (bytes.length > _maxBytes) throw const FormatException();
    final data = jsonDecode(utf8.decode(bytes)) as Map<String, dynamic>;
    final enabled = data['enabled'] as bool;
    final fresh = <String>[];
    for (final item in enabled ? data['paths'] as List : const []) {
      if (item is String &&
          _valid(item) &&
          !fresh.any((old) => _same(old, item))) {
        fresh.add(item);
        if (fresh.length == _limit) break;
      }
    }
    // A failed opt-out or removal must not be undone by refreshing stale disk data.
    if (_saveFailed) {
      fresh.removeWhere((item) => !_paths.any((old) => _same(old, item)));
    }
    _enabled = enabled && (!_saveFailed || _enabled);
    _paths
      ..clear()
      ..addAll(fresh);
  }

  Future<void> _save() async {
    final file = await _file();
    final type = await FileSystemEntity.type(file.path, followLinks: false);
    if (type != FileSystemEntityType.notFound &&
        type != FileSystemEntityType.file) {
      throw const FileSystemException();
    }
    // Replace the directory entry without opening a potentially swapped target.
    final staging = await file.parent.createTemp('.save-');
    try {
      final temp = await File(
        p.join(staging.path, 'history.json'),
      ).create(exclusive: true);
      await _private(temp.path, '600');
      await temp.writeAsString(
        jsonEncode({'enabled': _enabled, 'paths': _paths}),
        flush: true,
      );
      await temp.rename(file.path);
    } finally {
      await staging.delete(recursive: true);
    }
  }
}
