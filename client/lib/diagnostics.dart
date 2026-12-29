import 'dart:collection';
import 'dart:ffi';
import 'dart:io';
import 'dart:ui' show PlatformDispatcher;

import 'package:ffi/ffi.dart';
import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';

enum DiagnosticEvent {
  startup,
  resumed,
  inactive,
  hidden,
  paused,
  detached,
  frameworkError,
  uncaughtError,
  actionFailed,
  vaultFailure,
  platformFailure,
  pluginMissing,
  ioFailure,
  formatFailure,
  otherFailure,
  nativeStart,
  nativeDone,
  nativeFailed,
  cliStart,
  cliDone,
  cliFailed,
  channelStart,
  channelDone,
  channelFailed,
  deviceRemoved,
}

const _operations = {
  'init',
  'add-backup-key',
  'add-recovery-key',
  'confirm-recovery-key',
  'backup',
  'drill',
  'unlock',
  'list',
  'rotate',
  'approve',
  'peer-request',
  'peer-list',
  'peer-export',
  'inventory',
  'enroll-copy',
  'start-replica',
  'pair-offer',
  'pair-check',
  'pair-send',
  'pair-begin',
  'pair-join',
  'pair-receive',
  'pair-finish',
  'pair-cancel',

  'replica-tick',
  'connect-drive',
  'begin-drive',
  'finish-drive',
  'disconnect-drive',
  'check-drive',
  'sync-drive',
  'capture',
  'document',
  'move',
  'delete',
  'restore-version',
  'resolve',
  'review',
  'stage-repair',
  'verify',
  'scrub',
  'protect',
  'import',
  'export',
  'get-config',
  'restore-drive',
};

final diagnostics = Diagnostics();
typedef _Write = Void Function(Pointer<Utf8>);
typedef _DartWrite = void Function(Pointer<Utf8>);

class Diagnostics {
  final _recent = ListQueue<String>();
  _DartWrite? _emit;
  _DartWrite? _free;
  Pointer<Utf8> Function()? _read;
  void Function()? _clear;

  void configure(DynamicLibrary library, String? directory) {
    try {
      final emit = library.lookupFunction<_Write, _DartWrite>(
        'vault_diagnostics_event',
      );
      _free = library.lookupFunction<_Write, _DartWrite>('vault_free');
      _read = library
          .lookupFunction<Pointer<Utf8> Function(), Pointer<Utf8> Function()>(
            'vault_diagnostics_read',
          );
      _clear = library.lookupFunction<Void Function(), void Function()>(
        'vault_diagnostics_clear',
      );
      if (directory != null) {
        final configure = library.lookupFunction<_Write, _DartWrite>(
          'vault_diagnostics_configure',
        );
        using((arena) => configure(directory.toNativeUtf8(allocator: arena)));
      }
      _emit = emit;
      while (_recent.isNotEmpty) {
        _record(_recent.removeFirst());
      }
    } catch (_) {
      _emit = null;
    }
  }

  void event(DiagnosticEvent event) => _record(event.name);
  void operation(Object? op) {
    if (op is String && _operations.contains(op)) _record('op.$op');
  }

  void _record(String value) {
    final emit = _emit;
    if (emit != null) {
      using((arena) => emit(value.toNativeUtf8(allocator: arena)));
      return;
    }
    if (_recent.length == 128) _recent.removeFirst();
    _recent.add(value);
  }

  String read() {
    if (_emit == null) return _recent.join('\n');
    final data = _read!();
    if (data == nullptr) return '';
    try {
      return data.toDartString();
    } on FormatException {
      return '';
    } finally {
      _free!(data);
    }
  }

  void clear() {
    _recent.clear();
    if (_emit != null) _clear!();
  }
}

void installDiagnostics() {
  FlutterError.onError = (_) =>
      diagnostics.event(DiagnosticEvent.frameworkError);
  PlatformDispatcher.instance.onError = (_, _) {
    diagnostics.event(DiagnosticEvent.uncaughtError);
    return true;
  };
  diagnostics.event(DiagnosticEvent.startup);
  AppLifecycleListener(
    onStateChange: (state) {
      diagnostics.event(DiagnosticEvent.values.byName(state.name));
    },
  );
}

class DiagnosticChannel extends MethodChannel {
  const DiagnosticChannel(super.name);

  @override
  Future<T?> invokeMethod<T>(String method, [dynamic arguments]) async {
    diagnostics.event(DiagnosticEvent.channelStart);
    try {
      final result = await super.invokeMethod<T>(method, arguments);
      diagnostics.event(DiagnosticEvent.channelDone);
      return result;
    } catch (error) {
      diagnostics.event(DiagnosticEvent.channelFailed);
      diagnostics.event(
        error is MissingPluginException
            ? DiagnosticEvent.pluginMissing
            : DiagnosticEvent.platformFailure,
      );
      rethrow;
    }
  }
}

DiagnosticEvent failureType(Object error) {
  if (error is PlatformException) return DiagnosticEvent.platformFailure;
  if (error is MissingPluginException) return DiagnosticEvent.pluginMissing;
  if (error is IOException) return DiagnosticEvent.ioFailure;
  if (error is FormatException) return DiagnosticEvent.formatFailure;
  return DiagnosticEvent.otherFailure;
}

class DiagnosticsButton extends StatelessWidget {
  const DiagnosticsButton({super.key});
  @override
  Widget build(BuildContext context) => IconButton(
    tooltip: 'Diagnostics',
    icon: const Icon(Icons.bug_report_outlined),
    onPressed: () {
      var text = diagnostics.read();
      showDialog<void>(
        context: context,
        builder: (context) => StatefulBuilder(
          builder: (context, update) => AlertDialog(
            title: const Text('Local diagnostics'),
            content: SingleChildScrollView(
              child: Text(text.isEmpty ? 'No events.' : text),
            ),
            actions: [
              TextButton(
                onPressed: text.isEmpty
                    ? null
                    : () async {
                        try {
                          await Clipboard.setData(ClipboardData(text: text));
                        } catch (_) {
                          diagnostics.event(DiagnosticEvent.platformFailure);
                        }
                      },
                child: const Text('Copy'),
              ),
              TextButton(
                onPressed: () {
                  diagnostics.clear();
                  update(() => text = '');
                },
                child: const Text('Clear'),
              ),
              TextButton(
                onPressed: () => Navigator.pop(context),
                child: const Text('Close'),
              ),
            ],
          ),
        ),
      );
    },
  );
}
