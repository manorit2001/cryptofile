part of 'main.dart';

const _ink = Color(0xff102238);
const _teal = Color(0xff007764);
const _mint = Color(0xff63eac2);
const _line = Color(0xffdae4e8);

ThemeData _vaultTheme() {
  final colors = ColorScheme.fromSeed(
    seedColor: _teal,
    primary: _teal,
    onSurface: _ink,
    surface: Colors.white,
    outlineVariant: _line,
  );
  final border = OutlineInputBorder(
    borderRadius: BorderRadius.circular(14),
    borderSide: const BorderSide(color: Color(0xff889ca7)),
  );
  final shape = RoundedRectangleBorder(borderRadius: BorderRadius.circular(13));
  return ThemeData(
    colorScheme: colors,
    scaffoldBackgroundColor: const Color(0xfff3f7f9),
    appBarTheme: const AppBarTheme(
      backgroundColor: _ink,
      foregroundColor: Colors.white,
      centerTitle: false,
      scrolledUnderElevation: 0,
      toolbarHeight: 68,
    ),
    textTheme: const TextTheme(
      headlineSmall: TextStyle(
        fontSize: 29,
        fontWeight: FontWeight.w700,
        letterSpacing: -.9,
      ),
      titleLarge: TextStyle(
        fontSize: 20,
        fontWeight: FontWeight.w700,
        letterSpacing: -.4,
      ),
      bodyMedium: TextStyle(height: 1.5),
    ),
    inputDecorationTheme: InputDecorationTheme(
      filled: true,
      fillColor: Colors.white,
      border: border,
      enabledBorder: border,
    ),
    filledButtonTheme: FilledButtonThemeData(
      style: FilledButton.styleFrom(
        minimumSize: const Size(48, 48),
        shape: shape,
      ),
    ),
    outlinedButtonTheme: OutlinedButtonThemeData(
      style: OutlinedButton.styleFrom(
        minimumSize: const Size(48, 48),
        shape: shape,
        side: const BorderSide(color: Color(0xff94afa9)),
      ),
    ),
    expansionTileTheme: const ExpansionTileThemeData(
      childrenPadding: EdgeInsets.symmetric(vertical: 12),
      tilePadding: EdgeInsets.symmetric(horizontal: 4),
    ),
  );
}

class _Brand extends StatelessWidget {
  const _Brand();
  @override
  Widget build(BuildContext context) => Row(
    mainAxisSize: MainAxisSize.min,
    children: [
      Container(
        padding: const EdgeInsets.all(7),
        decoration: BoxDecoration(
          color: _mint,
          borderRadius: BorderRadius.circular(11),
        ),
        child: const Icon(Icons.folder_special_rounded, color: _ink, size: 23),
      ),
      const SizedBox(width: 10),
      const Flexible(
        child: Text(
          'Cryptofile',
          maxLines: 1,
          overflow: TextOverflow.ellipsis,
          style: TextStyle(
            fontWeight: FontWeight.w800,
            letterSpacing: -.6,
            fontSize: 21,
          ),
        ),
      ),
    ],
  );
}

Widget _panel(List<Widget> children) => Material(
  color: Colors.white,
  shape: RoundedRectangleBorder(
    borderRadius: BorderRadius.circular(20),
    side: const BorderSide(color: _line),
  ),
  child: Padding(
    padding: const EdgeInsets.all(20),
    child: Column(
      spacing: 14,
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: children,
    ),
  ),
);

Widget _notice(String text) => Container(
  padding: const EdgeInsets.all(14),
  decoration: BoxDecoration(
    color: const Color(0xfffff2d9),
    borderRadius: BorderRadius.circular(14),
  ),
  child: Row(
    crossAxisAlignment: CrossAxisAlignment.start,
    children: [
      const Icon(Icons.info_outline, color: Color(0xff875413)),
      const SizedBox(width: 12),
      Expanded(child: Text(text)),
    ],
  ),
);
Widget _emptyFiles(bool writable) => _panel([
  const SizedBox(height: 10),
  const Icon(Icons.folder_open_rounded, color: _teal, size: 54),
  Text(
    writable
        ? 'Your vault is empty. Add a file or write a note to get started.'
        : 'There are no files in this vault.',
    textAlign: TextAlign.center,
  ),
  const SizedBox(height: 10),
]);

enum _Page {
  files('Files', Icons.folder_outlined),
  drive('Google Drive', Icons.cloud_outlined),
  settings('Vault settings', Icons.tune_rounded);

  const _Page(this.label, this.icon);
  final String label;
  final IconData icon;
}

extension _Workspace on _HomeState {
  Widget _workspace(List<Widget> children) => LayoutBuilder(
    builder: (context, box) {
      final wide = box.maxWidth >= 900;
      final unlocked = secret != null && !needsDrill;
      final navigation = [
        for (final item in _Page.values)
          if (item != _Page.drive ||
              (driveReady && !offlineRestore && !recoveryOnly))
            Semantics(
              selected: page == item,
              child: TextButton(
                style: TextButton.styleFrom(
                  alignment: Alignment.centerLeft,
                  minimumSize: const Size(48, 52),
                  foregroundColor: page == item ? _teal : _ink,
                  backgroundColor: page == item
                      ? const Color(0xffd3f6eb)
                      : Colors.transparent,
                  shape: RoundedRectangleBorder(
                    borderRadius: BorderRadius.circular(14),
                  ),
                ),
                onPressed: busy || choosingDocument
                    ? null
                    : () => selectPage(item),
                child: Flex(
                  direction: wide ? Axis.horizontal : Axis.vertical,
                  mainAxisSize: MainAxisSize.min,
                  spacing: wide ? 12 : 4,
                  children: [
                    Icon(item.icon, size: 22),
                    Flexible(
                      fit: FlexFit.loose,
                      child: Text(
                        item.label,
                        textAlign: wide ? TextAlign.left : TextAlign.center,
                        style: TextStyle(
                          fontWeight: page == item
                              ? FontWeight.w700
                              : FontWeight.w500,
                          fontSize: wide ? 15 : 12,
                        ),
                      ),
                    ),
                  ],
                ),
              ),
            ),
      ];
      final content = Align(
        alignment: Alignment.topCenter,
        child: ConstrainedBox(
          constraints: BoxConstraints(
            maxWidth: needsDrill
                ? 580
                : unlocked
                ? 880
                : 1152,
          ),
          child: SingleChildScrollView(
            key: ValueKey((unlocked, page, epoch)),
            padding: EdgeInsets.all(wide ? 36 : 16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              spacing: 14,
              children: children,
            ),
          ),
        ),
      );
      if (!unlocked) return content;
      if (!wide) {
        return Column(
          children: [
            Expanded(child: content),
            Material(
              color: Colors.white,
              child: Padding(
                padding: const EdgeInsets.all(6),
                child: Row(
                  children: [
                    for (final button in navigation) Expanded(child: button),
                  ],
                ),
              ),
            ),
          ],
        );
      }
      return Row(
        children: [
          Material(
            color: Colors.white,
            child: Container(
              width: 234,
              alignment: Alignment.topCenter,
              child: SingleChildScrollView(
                padding: const EdgeInsets.symmetric(
                  horizontal: 16,
                  vertical: 36,
                ),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  spacing: 8,
                  children: [
                    const Padding(
                      padding: EdgeInsets.fromLTRB(14, 0, 0, 12),
                      child: Text(
                        'WORKSPACE',
                        style: TextStyle(
                          fontWeight: FontWeight.w700,
                          fontSize: 11,
                          letterSpacing: 1.6,
                          color: Color(0xff526879),
                        ),
                      ),
                    ),
                    ...navigation,
                  ],
                ),
              ),
            ),
          ),
          Expanded(child: content),
        ],
      );
    },
  );
}
