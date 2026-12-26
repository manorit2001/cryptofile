import 'dart:async';
import 'dart:io';
import 'package:path_provider/path_provider.dart';
import 'package:path/path.dart' as p;
import 'native.dart';

import 'package:material_ui/material_ui.dart';

import 'vault.dart';

void main() async {
  WidgetsFlutterBinding.ensureInitialized();
  final transport = nativeAvailable ? nativeRequest : (supported ? send : null);
  final root = Platform.isAndroid && transport != null
      ? p.join((await getApplicationSupportDirectory()).path, 'vault')
      : null;
  runApp(VaultApp(transport: transport, root: root));
}

class VaultApp extends StatelessWidget {
  const VaultApp({super.key, required this.transport, this.root});
  final String? root;
  final Transport? transport;

  @override
  Widget build(BuildContext context) => MaterialApp(
    title: 'Cryptofile',
    debugShowCheckedModeBanner: false,
    theme: ThemeData(colorSchemeSeed: Colors.teal, useMaterial3: true),
    home: transport == null
        ? Scaffold(
            appBar: AppBar(title: const Text('Cryptofile')),
            body: const Center(
              child: Text(
                'Vault access unavailable.\nInstall a build with the native Rust library or a trusted desktop VAULT_CLI.',
                textAlign: TextAlign.center,
              ),
            ),
          )
        : Home(transport: transport!, root: root),
  );
}

class Home extends StatefulWidget {
  const Home({super.key, required this.transport, this.root});
  final String? root;
  final Transport transport;
  @override
  State<Home> createState() => _HomeState();
}

class _HomeState extends State<Home> with WidgetsBindingObserver {
  final repo = TextEditingController(),
      key = TextEditingController(),
      path = TextEditingController(),
      name = TextEditingController(),
      note = TextEditingController();
  String? pending, secret;
  String message = '';
  bool busy = false, shortLock = false;
  int epoch = 0;
  List<Version> versions = [];
  Version? selected;
  Entry? restore;
  String? verified;
  Timer? timer;
  Vault get vault => Vault(repo.text, widget.transport);

  @override
  void initState() {
    super.initState();
    repo.text = widget.root ?? '';
    WidgetsBinding.instance.addObserver(this);
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    timer?.cancel();
    for (final field in [repo, key, path, name, note]) {
      field.dispose();
    }
    super.dispose();
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    if (state == AppLifecycleState.hidden ||
        state == AppLifecycleState.paused ||
        state == AppLifecycleState.detached) {
      lock();
    }
  }

  void lock() => setState(() {
    epoch++;
    timer?.cancel();
    pending = secret = verified = null;
    versions = [];
    selected = null;
    restore = null;
    for (final field in [repo, key, path, name, note]) {
      field.clear();
    }
    repo.text = widget.root ?? '';
    shortLock = false;
    message = busy
        ? 'Locked. The outstanding operation may still finish.'
        : 'Locked';
  });

  void arm() {
    timer?.cancel();
    timer = Timer(Duration(minutes: shortLock ? 1 : 5), lock);
  }

  Future<void> run(Future<void> Function(int) task) async {
    if (busy) return;
    final token = epoch;
    setState(() {
      busy = true;
      message = '';
    });
    try {
      await task(token);
    } catch (_) {
      if (mounted && token == epoch) {
        message =
            'Operation failed. Check the key, vault, and file paths. Refresh before retrying.';
      }
    } finally {
      if (mounted) {
        setState(() {
          busy = false;
        });
      }
    }
  }

  Future<void> refresh(int token) async {
    final candidate = secret ?? key.text;
    if (pending != null && pending != candidate) {
      message = 'Recovery key does not match.';
      return;
    }
    final result = await vault.list(candidate);
    if (!mounted || token != epoch) return;
    secret = candidate;
    pending = null;
    key.clear();
    versions = result;
    selected = result.firstOrNull;
    restore = null;
    verified = null;
    path.clear();
    arm();
  }

  Widget input(
    TextEditingController controller,
    String label, {
    bool hidden = false,
    int lines = 1,
  }) => TextField(
    controller: controller,
    obscureText: hidden,
    maxLines: lines,
    autocorrect: false,
    enableSuggestions: false,
    enableIMEPersonalizedLearning: false,
    smartDashesType: SmartDashesType.disabled,
    smartQuotesType: SmartQuotesType.disabled,
    decoration: InputDecoration(labelText: label),
    onChanged: (_) => arm(),
  );

  List<Widget> onboarding() => [
    if (pending == null) ...[
      const Text(
        'Open a local vault or create one in a new directory. Keep a separate offline copy of the recovery key. Anyone with the key can read the vault.',
      ),
      if (widget.root == null)
        input(repo, 'Absolute vault directory')
      else
        const Text(
          'This device • app-private vault. Uninstalling removes local data.',
        ),
      OutlinedButton(
        onPressed: () => run((token) async {
          final result = await vault.init();
          if (mounted && token == epoch) {
            key.clear();
            pending = result;
            arm();
          }
        }),
        child: const Text('Create vault'),
      ),
    ] else ...[
      const Text(
        'Record this recovery key offline now. It disappears on lock or minimize. Retype it below to confirm.',
      ),
      Text(
        pending!,
        style: const TextStyle(fontFamily: 'monospace', fontSize: 18),
      ),
    ],
    input(key, 'Recovery key', hidden: true),
    FilledButton(
      onPressed: () => run(refresh),
      child: Text(pending == null ? 'Unlock' : 'Confirm key and open'),
    ),
  ];

  List<Widget> browser() {
    final version = selected;
    final target = restore;
    final conflict = versions.where((v) => v.head).length > 1;
    return [
      Text(repo.text, style: Theme.of(context).textTheme.titleLarge),
      const Text('Local vault • Upload status unknown'),
      if (conflict)
        const Text(
          'Conflicting versions. Import is paused. Review and export each branch separately.',
        ),
      OutlinedButton(
        onPressed: () => run(refresh),
        child: const Text('Refresh history'),
      ),
      if (version == null)
        const Text('No snapshots stored.')
      else ...[
        DropdownButton<Version>(
          value: version,
          isExpanded: true,
          items: [
            for (final v in versions)
              DropdownMenuItem(
                value: v,
                child: Text(
                  'Version ${v.generation}${v.head ? (conflict ? " (branch ${v.snapshot.substring(0, 8)})" : " (latest)") : ""}',
                ),
              ),
          ],
          onChanged: (v) => setState(() {
            selected = v;
            restore = null;
            path.clear();
          }),
        ),
        Text(
          'Stored locally • ${verified == version.snapshot ? "Verified this session" : "Integrity unchecked"}',
        ),
        Text(version.snapshot, style: Theme.of(context).textTheme.bodySmall),
        OutlinedButton(
          onPressed: () => run((token) async {
            setState(() {
              verified = null;
            });
            await vault.verify(secret!, version);
            if (mounted && token == epoch) verified = version.snapshot;
          }),
          child: const Text('Verify snapshot'),
        ),
        if (target == null)
          for (final f in version.files)
            ListTile(
              title: Text(f.name),
              subtitle: Text('${f.size} bytes'),
              trailing: const Icon(Icons.restore),
              onTap: () => setState(() {
                restore = f;
                path.clear();
              }),
            ),
      ],
      if (target != null && version != null) ...[
        Text(
          'Restore preview: ${target.name} • ${target.size} bytes • version ${version.generation}',
        ),
        const Text(
          'Export writes an unencrypted copy. Choose a new file outside your vault.',
        ),
        input(path, 'Absolute destination file'),
        FilledButton(
          onPressed: () => run((token) async {
            await vault.transfer(
              secret!,
              path.text,
              version: version,
              name: target.name,
            );
            if (mounted && token == epoch) {
              restore = null;
              path.clear();
              message = 'Export complete.';
            }
          }),
          child: const Text('Export plaintext'),
        ),
        TextButton(
          onPressed: () => setState(() {
            restore = null;
            path.clear();
          }),
          child: const Text('Cancel'),
        ),
      ] else if (!conflict) ...[
        input(path, 'Absolute source file'),
        FilledButton(
          onPressed: () => run((token) async {
            await vault.transfer(secret!, path.text);
            if (mounted && token == epoch) await refresh(token);
          }),
          child: const Text('Import file'),
        ),
        const Text(
          'Capture a text note in memory. Camera, microphone and locked capture unavailable.',
        ),
        input(name, 'Note filename'),
        input(note, 'Note', lines: 3),
        OutlinedButton(
          onPressed: () => run((token) async {
            await vault.capture(secret!, name.text, note.text);
            if (mounted && token == epoch) {
              name.clear();
              note.clear();
              await refresh(token);
            }
          }),
          child: const Text('Encrypt note'),
        ),
      ],
      const Divider(),
      const Text('Vault settings • this session'),
      SwitchListTile(
        title: const Text('Lock after 1 minute instead of 5'),
        value: shortLock,
        onChanged: (value) => setState(() {
          shortLock = value;
          arm();
        }),
      ),
      const Text('Device approval unavailable with this local CLI.'),
    ];
  }

  @override
  Widget build(BuildContext context) => Scaffold(
    appBar: AppBar(
      title: const Text('Cryptofile'),
      actions: [TextButton(onPressed: lock, child: const Text('Lock'))],
    ),
    body: Listener(
      onPointerDown: (_) => arm(),
      child: Align(
        alignment: Alignment.topCenter,
        child: ConstrainedBox(
          constraints: const BoxConstraints(maxWidth: 680),
          child: SingleChildScrollView(
            padding: const EdgeInsets.all(20),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              spacing: 12,
              children: [
                if (message.isNotEmpty) Text(message, semanticsLabel: message),
                if (busy)
                  const LinearProgressIndicator()
                else if (secret == null)
                  ...onboarding()
                else
                  ...browser(),
              ],
            ),
          ),
        ),
      ),
    ),
  );
}
