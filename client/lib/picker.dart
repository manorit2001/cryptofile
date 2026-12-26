import 'dart:ffi';
import 'dart:io';
import 'dart:isolate';

import 'package:ffi/ffi.dart';
import 'package:flutter/foundation.dart' show visibleForTesting;

Future<String?> pickFile({required bool save}) async {
  if (!Platform.isWindows) {
    throw UnsupportedError('File selection requires Windows');
  }
  return Isolate.run(() {
    final dialogs = DynamicLibrary.open('comdlg32.dll');
    final show = dialogs
        .lookupFunction<
          Int32 Function(Pointer<OpenFileName>),
          int Function(Pointer<OpenFileName>)
        >(save ? 'GetSaveFileNameW' : 'GetOpenFileNameW');
    final error = dialogs.lookupFunction<Uint32 Function(), int Function()>(
      'CommDlgExtendedError',
    );
    return runFileDialog(save, show, error);
  });
}

@visibleForTesting
String? runFileDialog(
  bool save,
  int Function(Pointer<OpenFileName>) show,
  int Function() error,
) => using((arena) {
  const noChangeDir = 0x8;
  const hideReadOnly = 0x4;
  const pathMustExist = 0x800;
  const fileMustExist = 0x1000;
  const overwritePrompt = 0x2;
  const capacity = 32768;
  final options = arena<OpenFileName>();
  options.ref
    ..size = sizeOf<OpenFileName>()
    ..file = arena<Uint16>(capacity).cast<Utf16>()
    ..maxFile = capacity
    ..flags =
        noChangeDir |
        hideReadOnly |
        pathMustExist |
        (save ? overwritePrompt : fileMustExist);
  if (show(options) != 0) return options.ref.file.toDartString();
  final code = error();
  if (code == 0) return null;
  throw OSError('Windows file dialog failed', code);
});

// OPENFILENAMEW from commdlg.h. The arena zeroes all optional fields.
@visibleForTesting
final class OpenFileName extends Struct {
  @Uint32()
  external int size;
  external Pointer<Void> owner;
  external Pointer<Void> instance;
  external Pointer<Utf16> filter;
  external Pointer<Utf16> customFilter;
  @Uint32()
  external int maxCustomFilter;
  @Uint32()
  external int filterIndex;
  external Pointer<Utf16> file;
  @Uint32()
  external int maxFile;
  external Pointer<Utf16> fileTitle;
  @Uint32()
  external int maxFileTitle;
  external Pointer<Utf16> initialDir;
  external Pointer<Utf16> title;
  @Uint32()
  external int flags;
  @Uint16()
  external int fileOffset;
  @Uint16()
  external int fileExtension;
  external Pointer<Utf16> defaultExtension;
  @IntPtr()
  external int customData;
  external Pointer<Void> hook;
  external Pointer<Utf16> templateName;
  external Pointer<Void> reserved;
  @Uint32()
  external int reservedSize;
  @Uint32()
  external int flagsEx;
}
