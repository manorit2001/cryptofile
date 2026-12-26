import 'dart:async';
import 'dart:io';
import 'package:path_provider/path_provider.dart';
import 'package:path/path.dart' as p;
import 'native.dart';
import 'documents.dart';
import 'picker.dart';
import 'package:flutter/services.dart';

import 'package:material_ui/material_ui.dart';

import 'vault.dart';

void main() async {
  WidgetsFlutterBinding.ensureInitialized();
  final transport = nativeAvailable
      ? nativeRequest
      : (!Platform.isWindows && supported ? send : null);
  final root = (Platform.isAndroid || Platform.isIOS) && transport != null
      ? p.join((await getApplicationSupportDirectory()).path, 'vault')
      : null;
  runApp(
    VaultApp(
      transport: transport,
      root: root,
      hardware: Platform.isWindows,
      configured: transport == nativeRequest ? false : prfConfigured,
      runtimeConfig: transport == nativeRequest,
    ),
  );
}

class VaultApp extends StatelessWidget {
  const VaultApp({
    super.key,
    required this.transport,
    this.root,
    this.hardware = false,
    this.configured = true,
    this.runtimeConfig = false,
  });
  final bool hardware, configured, runtimeConfig;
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
        : Home(
            transport: transport!,
            root: root,
            hardware: hardware,
            configured: configured,
            runtimeConfig: runtimeConfig,
          ),
  );
}

class Home extends StatefulWidget {
  const Home({
    super.key,
    required this.transport,
    this.root,
    this.hardware = false,
    this.configured = true,
    this.runtimeConfig = false,
  });
  final bool hardware, configured, runtimeConfig;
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
      search = TextEditingController(),
      destination = TextEditingController(),
      stage = TextEditingController(),
      rotationPath = TextEditingController(),
      note = TextEditingController();
  bool? hardwareAvailable,
      enrollmentAvailable,
      driveAvailable,
      googleConfigured;
  bool get nfc => widget.root != null && hardwareAvailable == true;
  String get drillPath => p.join(p.dirname(repo.text), 'backup-key-drill');
  bool get hardwareReady =>
      hardwareAvailable ?? (!widget.runtimeConfig && widget.configured);
  bool get driveReady => widget.runtimeConfig
      ? driveAvailable == true && googleConfigured == true
      : driveConfigured;
  bool mobileOAuth = false, authorizingDrive = false, playServices = false;
  static const oauth = MethodChannel('cryptofile/oauth');
  Map<String, dynamic>? review;
  String? confirmBranch;
  String? pending, secret, ownerPin, pairingOutput, confirmation;
  bool scrubDue = false, autoScrub = false, autoUpload = false;
  String? maintenanceMessage;
  final pairHeader = TextEditingController(),
      pairSnapshot = TextEditingController(),
      pairData = TextEditingController(),
      pairCode = TextEditingController();
  List<String> peerFiles = [];
  bool pairingOpen = false;
  final recoveryKit = TextEditingController(),
      recoveryPin = TextEditingController();
  String? inventoryPin;
  bool driveConfigured = false,
      choosingDocument = false,
      destinationReady = false;
  ({String name, Uint8List bytes})? incoming;
  void clearDocuments() {
    final document = incoming;
    if (document != null) document.bytes.fillRange(0, document.bytes.length, 0);
    incoming = null;
    if (destinationReady || (Platform.isAndroid && busy)) {
      unawaited(cancelDestination());
    }
    destinationReady = false;
  }

  Future<void> pickDocument(bool save) async {
    lock();
    final token = epoch;
    setState(() => choosingDocument = true);
    try {
      if (save) {
        final ready = await chooseDestination('export');
        if (!mounted || token != epoch) {
          if (ready) await cancelDestination();
          return;
        }
        destinationReady = ready;
      } else {
        final document = await openDocument();
        if (!mounted || token != epoch) {
          document?.bytes.fillRange(0, document.bytes.length, 0);
          return;
        }
        incoming = document;
      }
      if (mounted && token == epoch) {
        message = destinationReady || incoming != null
            ? 'Unlock to finish the document transfer.'
            : '';
        arm();
      }
    } catch (_) {
      if (mounted && token == epoch) {
        message = 'Document unavailable or over 4 MiB.';
      }
    } finally {
      if (mounted) setState(() => choosingDocument = false);
    }
  }

  bool needsDrill = false, offlineRestore = false, recoveryOnly = false;
  final backupPath = TextEditingController();
  String message = '';
  bool busy = false,
      shortLock = false,
      offlineRecovery = false,
      hardwarePending = false;
  static const lifecycle = MethodChannel('cryptofile/lifecycle');
  bool unlockingHardware = false, awaitingDrill = false;
  int epoch = 0;
  List<Version> versions = [];
  Version? selected;
  Entry? restore;
  String? verified;
  int? verifiedBytes;
  int parity = 0;
  Timer? timer, replicaTimer;
  String? replicaStatus;
  void endReplica(String reason) {
    final root = repo.text;
    lock();
    setState(() {
      repo.text = root;
      message = reason;
    });
  }

  Future<void> startReplica(int token) async {
    final pin = ownerPin!;
    final version = selected;
    final canReview =
        version != null && version.head && verified == version.snapshot;
    final choice = await showDialog<String>(
      context: context,
      builder: (context) => AlertDialog(
        scrollable: true,
        title: const Text('Sync all versions with Drive?'),
        content: const Text(
          'This includes deleted files and earlier versions. Bind this vault to the connected Google account. Rust keeps this vault unlocked until lock or stop. On AC power, sync runs every two minutes. Incoming changes lock the vault for review.',
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(context),
            child: const Text('Cancel'),
          ),
          if (canReview)
            TextButton(
              onPressed: () => Navigator.pop(context, 'reviewed'),
              child: Text(
                'I reviewed replacements and deletions in version ${version.generation}. Approve this version and sync all history.',
              ),
            ),
          FilledButton(
            onPressed: () => Navigator.pop(context, 'sync'),
            child: const Text('Sync all versions'),
          ),
        ],
      ),
    );
    if (!mounted || token != epoch || choice == null) return;
    final session = vault;
    final handle = await session.startReplica(
      secret!,
      pin,
      reviewed: choice == 'reviewed' ? version!.snapshot : null,
    );
    if (!mounted || token != epoch) return;
    autoUpload = false;
    Future<void> tick(int t) async {
      try {
        final result = await session.replicaTick(handle);
        if (!mounted || t != epoch) return;
        switch (result['status']) {
          case 'review':
            endReplica(
              'Sync paused for bulk changes. Unlock, review replacements and deletions, verify the current version, then start sync and explicitly approve that version.',
            );
            return;
          case 'changed':
            endReplica('Incoming versions verified. Unlock to review.');
            return;
          case 'conflict':
            endReplica(
              'Conflicting versions preserved. Unlock to review both branches.',
            );
            return;
          case 'battery':
            replicaStatus = 'Sync paused until AC power is confirmed.';
          case 'pending':
            replicaStatus =
                '${result["pending"]} objects pending. Sync will continue while unlocked.';
          case 'current':
            replicaStatus =
                'Sync checked. Remote backup coverage is unverified.';
          default:
            throw const VaultError();
        }
      } catch (_) {
        if (mounted && t == epoch) {
          endReplica(
            'Sync stopped. Check Drive access, account binding and local history before retrying.',
          );
        }
      }
    }

    replicaTimer = Timer.periodic(const Duration(minutes: 2), (_) {
      if (mounted && token == epoch && !busy) run(tick);
    });
    await tick(token);
  }

  Vault get vault =>
      Vault(repo.text, widget.transport, offlineRestore: offlineRestore);

  @override
  void initState() {
    super.initState();
    repo.text = widget.root ?? '';
    WidgetsBinding.instance.addObserver(this);
    if (widget.runtimeConfig) loadConfig();
    if (widget.hardware || widget.runtimeConfig) {
      lifecycle.setMethodCallHandler((call) async {
        if (call.method == 'deviceRemoved' &&
            mounted &&
            (unlockingHardware || secret == 'primary' || secret == 'backup')) {
          lock();
        }
      });
    }
  }

  @override
  void dispose() {
    epoch++;
    cancelDriveAuthorization();
    if (widget.transport == nativeRequest) lockNative();
    if (widget.hardware || widget.runtimeConfig) {
      lifecycle.setMethodCallHandler(null);
    }
    clearDocuments();
    replicaTimer?.cancel();
    WidgetsBinding.instance.removeObserver(this);
    timer?.cancel();
    for (final field in [
      repo,
      key,
      path,
      name,
      note,
      backupPath,
      search,
      destination,
      stage,
      rotationPath,
      pairHeader,
      pairSnapshot,
      pairData,
      pairCode,
      recoveryKit,
      recoveryPin,
    ]) {
      field.dispose();
    }
    super.dispose();
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    if (choosingDocument &&
        secret == null &&
        state != AppLifecycleState.detached) {
      return;
    }
    if (state == AppLifecycleState.hidden ||
        state == AppLifecycleState.paused ||
        state == AppLifecycleState.detached) {
      lock();
    }
  }

  void cancelDriveAuthorization() {
    if (!authorizingDrive) return;
    authorizingDrive = false;
    unawaited(oauth.invokeMethod<void>('cancel').catchError((_) {}));
  }

  void lock() => setState(() {
    cancelDriveAuthorization();
    if (widget.transport == nativeRequest) lockNative();
    epoch++;
    clearDocuments();
    ownerPin = pairingOutput = confirmation = inventoryPin = null;
    pairingOpen = false;
    peerFiles = [];
    driveConfigured = autoScrub = autoUpload = false;
    maintenanceMessage = null;
    replicaTimer?.cancel();
    replicaTimer = null;
    replicaStatus = null;
    timer?.cancel();
    pending = secret = verified = null;
    awaitingDrill = recoveryOnly = needsDrill = false;
    verifiedBytes = null;
    parity = 0;
    versions = [];
    review = null;
    confirmBranch = null;
    selected = null;
    restore = null;
    for (final field in [
      repo,
      key,
      path,
      name,
      note,
      backupPath,
      search,
      destination,
      stage,
      rotationPath,
      pairHeader,
      pairSnapshot,
      pairData,
      pairCode,
      recoveryKit,
      recoveryPin,
    ]) {
      field.clear();
    }
    repo.text = widget.root ?? '';
    shortLock = offlineRecovery = hardwarePending = offlineRestore = false;
    message = busy
        ? 'Locked. The outstanding operation may still finish.'
        : 'Locked';
  });

  Future<void> loadConfig() async {
    try {
      final result = await widget.transport(p.absolute('.'), {
        'op': 'get-config',
      });
      if (!mounted ||
          result['ok'] != true ||
          result['google_configured'] is! bool ||
          result['hardware_available'] is! bool ||
          result['enrollment_available'] is! bool ||
          result['drive_available'] is! bool) {
        return;
      }
      setState(() {
        hardwareAvailable = result['hardware_available'] as bool;
        enrollmentAvailable = result['enrollment_available'] as bool;
        driveAvailable = result['drive_available'] as bool;
        googleConfigured = result['google_configured'] as bool;
        mobileOAuth = result['mobile_oauth'] == true;
        playServices = result['play_services'] == true;
      });
    } catch (_) {
      // Unsupported transports do not expose settings.
    }
  }

  void arm() {
    timer?.cancel();
    timer = Timer(Duration(minutes: shortLock ? 1 : 5), lock);
  }

  Future<void> run(Future<void> Function(int) task) async {
    if (busy || choosingDocument) return;
    final token = epoch;
    setState(() {
      busy = true;
      message = '';
    });
    try {
      await task(token);
    } catch (e) {
      if (mounted && token == epoch) {
        message = e is VaultError && e.detail.startsWith('restore-drive:')
            ? 'Drive recovery failed. Check the Google client, account, inventory fingerprint and a new destination directory.'
            : e is VaultError && e.detail.contains('Unsupported')
            ? 'Security key unavailable. Check Windows WebAuthn and USB key PRF support.'
            : 'Operation failed. Check the key, vault, and file paths. Refresh before retrying.';
      }
    } finally {
      if (mounted) {
        setState(() {
          unlockingHardware = busy = false;
        });
      }
    }
  }

  Future<void> refresh(
    int token, [
    String? hardware,
    bool afterWrite = false,
  ]) async {
    unlockingHardware = hardware != null;
    final candidate = hardware ?? secret ?? key.text;
    if (pending == null &&
        hardware == null &&
        secret == null &&
        !validKey(candidate)) {
      message = 'Enter a valid recovery key.';
      return;
    }
    if (pending != null && pending != candidate) {
      message = 'Recovery key does not match.';
      return;
    }
    final session = vault;
    final maintenance =
        Platform.isWindows &&
        afterWrite &&
        secret != null &&
        hardware == null &&
        ownerPin != null &&
        !needsDrill &&
        !offlineRestore &&
        !recoveryOnly &&
        versions.where((v) => v.head).length <= 1 &&
        (autoScrub || autoUpload);
    late final List<Version> result;
    try {
      result = await session.list(
        candidate,
        autoScrub: maintenance && autoScrub,
        autoUpload: maintenance && autoUpload,
        headerPin: maintenance ? ownerPin : null,
        unlock:
            widget.transport == nativeRequest &&
            !hardwarePending &&
            secret == null &&
            hardware == null,
      );
    } catch (_) {
      if (afterWrite && mounted && token == epoch) {
        final root = repo.text;
        lock();
        repo.text = root;
        message =
            'Local edit saved. Refresh failed. Unlock again to review the current version and check backup status.';
        return;
      }
      rethrow;
    }
    if (!mounted || token != epoch) return;
    if (maintenance) {
      maintenanceMessage = switch (session.maintenance) {
        'battery' =>
          'Automatic maintenance skipped. AC power could not be confirmed.',
        'blocked' =>
          'Automatic maintenance blocked. Review the vault before retrying.',
        'failed' =>
          'Automatic maintenance failed. Review the vault before retrying.',
        'scrubbed' => 'Automatic integrity check completed.',
        'current' => 'Automatic maintenance is current.',
        'uploaded' =>
          'Automatic upload completed; remote restore is not verified.',
        'pending' =>
          session.maintenancePending == null
              ? 'Objects pending. Use Upload or resume to continue.'
              : '${session.maintenancePending} objects pending. Use Upload or resume to continue.',
        _ => null,
      };
      if (session.maintenance == 'failed' || session.maintenance == 'blocked') {
        autoScrub = autoUpload = false;
      }
    }
    if (hardwarePending) {
      pending = null;
      hardwarePending = false;
      key.clear();
      message = 'Recovery confirmed. Insert the primary key to unlock.';
      return;
    }
    ownerPin = session.header;
    pairingOutput = null;
    peerFiles = [];
    pairData.clear();
    pairCode.clear();
    pairingOpen = false;
    scrubDue = session.scrubDue;
    driveConfigured = session.driveConfigured;
    needsDrill = session.needsDrill;
    recoveryOnly = session.recoveryOnly;
    secret = session.handle ?? candidate;
    pending = null;
    key.clear();
    review = null;
    confirmBranch = null;
    search.clear();
    destination.clear();
    versions = result;
    selected = result.firstOrNull;
    inventoryPin = null;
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
    onChanged: (_) {
      arm();
      if (controller == repo ||
          controller == pairHeader ||
          controller == pairSnapshot ||
          controller == pairData ||
          controller == pairCode) {
        setState(() {
          peerFiles = [];
          if (ownerPin != null ||
              controller == repo ||
              controller == pairHeader) {
            pairingOutput = confirmation = null;
          }
        });
      }
    },
  );

  Widget browse({required bool save}) => OutlinedButton(
    onPressed: () => run((token) async {
      final selected = await pickFile(save: save);
      if (selected != null && mounted && token == epoch) path.text = selected;
    }),
    child: Text(save ? 'Choose destination' : 'Choose source file'),
  );

  Widget pairing({required bool owner}) => ExpansionTile(
    initiallyExpanded: pairingOpen,
    onExpansionChanged: (open) => pairingOpen = open,
    title: Text(
      owner ? 'Approve another Windows device' : 'Set up another Windows PC',
    ),
    children: [
      if (owner) ...[
        const Text(
          'Share this header fingerprint and the selected snapshot ID over a trusted channel. Verify the confirmation code directly on the other device. A grant allows access to this vault epoch, including future copies until rotation.',
        ),
        SelectableText(ownerPin!),
        if (selected != null) SelectableText(selected!.snapshot),
        input(pairData, 'Device request', lines: 3),
        input(pairCode, 'Code from the other device'),
        OutlinedButton(
          onPressed: () => run((t) async {
            pairingOutput = null;
            final grant = await vault.approve(
              secret!,
              ownerPin!,
              pairData.text,
              pairCode.text,
            );
            if (mounted && t == epoch) {
              pairingOutput = grant;
            }
          }),
          child: const Text('Verify key and grant access'),
        ),
      ] else ...[
        const Text(
          'Use an offline copy. Obtain both fingerprints directly from the owner. Save the returned grant for later access. The device key stays on this Windows account.',
        ),
        input(pairHeader, 'Trusted header fingerprint'),
        OutlinedButton(
          onPressed: () => run((t) async {
            final result = await vault.peer(pairHeader.text.trim());
            if (mounted && t == epoch) {
              pairingOutput = result['request'] as String;
              confirmation = result['code'] as String;
              arm();
            }
          }),
          child: const Text('Show device request'),
        ),
        input(pairSnapshot, 'Trusted snapshot ID'),
        if (hardwareReady &&
            (enrollmentAvailable ?? !widget.runtimeConfig) &&
            !offlineRestore) ...[
          const Text(
            'Owner setup: use a separate full backup, the current head ID and the primary security key. Keep the original backup offline. Verify a new backup before editing.',
          ),
          OutlinedButton(
            onPressed: () => run((t) async {
              final pin = pairHeader.text.trim(),
                  head = pairSnapshot.text.trim();
              if (!validKey(pin) || !validKey(head)) throw const VaultError();
              await vault.enrollCopy(pin, head);
              if (mounted && t == epoch) {
                endReplica(
                  'Owner copy verified. Unlock with your primary key and complete the backup check.',
                );
              }
            }),
            child: const Text('Register full backup as an owner copy'),
          ),
        ],
        input(pairData, 'Grant from owner', lines: 3),
        OutlinedButton(
          onPressed: () => run((t) async {
            peerFiles = [];
            final r = await vault.peer(
              pairHeader.text.trim(),
              snapshot: pairSnapshot.text.trim(),
              grant: pairData.text.trim(),
            );
            if (mounted && t == epoch) {
              peerFiles = [
                for (final f in r['files'] as List) f['name'] as String,
              ];
              arm();
            }
          }),
          child: const Text('Read pinned snapshot'),
        ),
        if (peerFiles.isNotEmpty) ...[
          input(path, 'New plaintext destination file'),
          browse(save: true),
          for (final file in peerFiles)
            TextButton(
              onPressed: () => run((t) async {
                await vault.peer(
                  pairHeader.text.trim(),
                  snapshot: pairSnapshot.text.trim(),
                  grant: pairData.text.trim(),
                  file: file,
                  output: path.text,
                );
                if (mounted && t == epoch) {
                  path.clear();
                  message = 'Export complete.';
                }
              }),
              child: Text('Export plaintext: $file'),
            ),
        ],
      ],
      if (pairingOutput != null) ...[
        Text(
          owner
              ? 'Grant to send to the device'
              : 'Request to send to the owner',
        ),
        SelectableText(pairingOutput!),
        if (!owner && confirmation != null) ...[
          const Text('Confirm separately'),
          SelectableText(confirmation!),
        ],
      ],
    ],
  );

  List<Widget> onboarding() {
    if (awaitingDrill) {
      return [
        Text(
          nfc
              ? 'Use the backup NFC key to verify the local drill copy.'
              : 'Remove the primary key and insert the backup key. Verify this copy before importing files.',
        ),
        if (!nfc) input(backupPath, 'Absolute backup directory'),
        verifyBackup(),
        TextButton(onPressed: lock, child: const Text('Cancel and lock')),
      ];
    }
    return [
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
        if (Platform.isAndroid) ...[
          const Text(
            'Choose a file or a new plaintext destination before unlocking. Limit: 4 MiB. Cancelling may leave an empty destination.',
          ),
          OutlinedButton(
            onPressed: () => pickDocument(false),
            child: const Text('Choose document to import'),
          ),
          OutlinedButton(
            onPressed: () => pickDocument(true),
            child: const Text('Choose export destination'),
          ),
        ],
        if (Platform.isWindows && widget.transport == nativeRequest)
          pairing(owner: false),
        if (driveReady && !mobileOAuth)
          ExpansionTile(
            initiallyExpanded: recoveryKit.text.isNotEmpty,
            title: const Text('Restore from Google Drive recovery kit'),
            children: [
              const Text(
                'Choose an offline recovery kit and enter its fingerprint from an independent trusted source. The vault directory above must be an absolute path to a new, non-existing directory.',
              ),
              input(recoveryKit, 'Recovery inventory file'),
              OutlinedButton(
                onPressed: () => run((token) async {
                  final file = await pickFile(save: false);
                  if (mounted && token == epoch && file != null) {
                    recoveryKit.text = file;
                  }
                }),
                child: const Text('Choose recovery inventory'),
              ),
              input(recoveryPin, 'Trusted inventory fingerprint'),
              FilledButton(
                onPressed: () => run((token) async {
                  final root = repo.text.trim(),
                      kit = recoveryKit.text.trim(),
                      pin = recoveryPin.text.trim();
                  if (!p.isAbsolute(root) ||
                      !p.isAbsolute(kit) ||
                      !validKey(pin) ||
                      await FileSystemEntity.type(root, followLinks: false) !=
                          FileSystemEntityType.notFound) {
                    throw const VaultError();
                  }
                  if (!mounted || token != epoch) return;
                  final result = await widget.transport(root, {
                    'op': 'restore-drive',
                    'path': kit,
                    'header': pin,
                  });
                  if (!mounted || token != epoch) return;
                  final snapshot = result['snapshot'];
                  if (result['ok'] != true ||
                      snapshot is! String ||
                      !validKey(snapshot)) {
                    throw const VaultError();
                  }
                  repo.text = root;
                  offlineRestore = true;
                  recoveryKit.clear();
                  recoveryPin.clear();
                  message =
                      'Restored snapshot $snapshot. Unlock read-only and verify the snapshot independently.';
                }),
                child: const Text('Authorize browser and restore from Drive'),
              ),
            ],
          ),
        if (widget.hardware || hardwareAvailable == true) ...[
          SwitchListTile(
            title: const Text('Read-only recovery from a separate backup'),
            subtitle: const Text(
              'Skips local history checkpoints. Verify the snapshot ID independently; the backup may be old.',
            ),
            value: offlineRestore,
            onChanged: (v) => setState(() => offlineRestore = v),
          ),
          if (!hardwareReady)
            const Text(
              'Security key setup is unavailable: hardware support is unavailable in this build. Only explicit offline recovery is available.',
            )
          else ...[
            FilledButton(
              onPressed: () => run((t) => refresh(t, 'primary')),
              child: const Text('Unlock with primary key'),
            ),
            OutlinedButton(
              onPressed: () => run((t) => refresh(t, 'backup')),
              child: const Text('Use backup key'),
            ),
            if (!offlineRestore &&
                (enrollmentAvailable ?? !widget.runtimeConfig)) ...[
              Text(
                nfc
                    ? 'Use two different NFC security keys. Enter the backup key PIN first and hold the key near the phone until prompted for the primary key. Losing both keys without offline recovery loses access.'
                    : 'New vault: have two different USB security keys ready. Register the backup first, then the primary. Each operation requires verification. Without offline recovery, losing both keys loses access.',
              ),
              SwitchListTile(
                title: const Text(
                  'Also create an independent offline recovery key',
                ),
                value: offlineRecovery,
                onChanged: (v) => setState(() => offlineRecovery = v),
              ),
              OutlinedButton(
                onPressed: () => run((token) async {
                  final result = await vault.createHardware(
                    recovery: offlineRecovery,
                  );
                  if (!mounted || token != epoch) return;
                  key.clear();
                  pending = result;
                  hardwarePending = result != null;
                  if (result == null) {
                    message =
                        'Hardware-only vault created. Unlock with the primary key.';
                  }
                  arm();
                }),
                child: const Text('Create with two security keys'),
              ),
            ],
          ],
          const Divider(),
          const Text(
            'Explicit offline recovery or existing recovery-only vault',
          ),
        ] else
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
          'Save this recovery key offline, then enter it below to confirm. Locking or minimizing hides the key here. Copies may remain in clipboard history.',
        ),
        SelectableText(
          pending!,
          style: const TextStyle(fontFamily: 'monospace', fontSize: 18),
        ),
      ],
      input(key, 'Recovery key', hidden: true),
      FilledButton(
        onPressed: () => run(refresh),
        child: Text(
          hardwarePending
              ? 'Confirm recovery key'
              : pending == null
              ? (widget.hardware || hardwareAvailable == true
                    ? 'Recover with offline key'
                    : 'Unlock')
              : 'Confirm key and open',
        ),
      ),
    ];
  }

  void prepareDrill() {
    final root = repo.text, copy = nfc ? drillPath : backupPath.text;
    lock();
    repo.text = root;
    backupPath.text = copy;
    awaitingDrill = true;
    message = '';
    arm();
  }

  Widget verifyBackup() => OutlinedButton(
    onPressed: () => run((t) async {
      await vault.drill(backupPath.text);
      if (mounted && t == epoch) {
        lock();
        message = 'Backup verified. Unlock with the primary key.';
      }
    }),
    child: const Text('Verify with backup key'),
  );

  List<Widget> browser() {
    final version = selected;
    final target = restore;
    final writable = !needsDrill && !offlineRestore && !recoveryOnly;
    final conflict = versions.where((v) => v.head).length > 1;
    return [
      Text(repo.text, style: Theme.of(context).textTheme.titleLarge),
      const Text('Local vault • Upload status unknown'),
      if (maintenanceMessage != null) Text(maintenanceMessage!),
      if (widget.runtimeConfig && !driveReady && writable)
        const Text(
          'Google Drive unavailable: publisher setup is required for this build.',
        ),
      if (writable && driveReady)
        ExpansionTile(
          initiallyExpanded: inventoryPin != null,
          title: const Text('Google Drive'),
          children: [
            Text(
              playServices
                  ? 'Google Play services handles consent. If the vault locks during consent, unlock and connect again. Access clears on lock.'
                  : mobileOAuth
                  ? 'Connect in your browser. Upload keeps local data. Drive authorization lasts only until the vault locks. Manage Google permissions separately.'
                  : 'Connect in your browser. Upload keeps local data. Disconnect removes this vault’s saved token on this PC. Manage Google permissions separately.',
            ),
            if (Platform.isWindows &&
                ownerPin != null &&
                !conflict &&
                replicaTimer == null)
              OutlinedButton(
                onPressed: () => run(startReplica),
                child: const Text('Start two-way sync while unlocked'),
              ),
            if (replicaTimer != null) ...[
              Text(replicaStatus ?? 'Checking Drive…'),
              OutlinedButton(
                onPressed: () => endReplica('Sync stopped. Vault locked.'),
                child: const Text('Stop sync and lock'),
              ),
            ],
            if (Platform.isWindows)
              SwitchListTile(
                title: const Text(
                  'Automatically upload current head after local edits',
                ),
                subtitle: const Text(
                  'Upload manually first to bind your Google account. While unlocked on AC power, upload up to 64 objects per edit. Resume pending uploads manually.',
                ),
                value: autoUpload,
                onChanged: replicaTimer != null
                    ? null
                    : (value) => setState(() => autoUpload = value),
              ),
            OutlinedButton(
              onPressed: () => run((t) async {
                if (mobileOAuth) {
                  final url = await vault.beginDrive(secret!);
                  if (!mounted || t != epoch) return;
                  authorizingDrive = true;
                  String? callbackUrl;
                  try {
                    callbackUrl = await oauth.invokeMethod<String>(
                      'authorize',
                      url,
                    );
                  } finally {
                    if (t == epoch) authorizingDrive = false;
                  }
                  if (!mounted ||
                      t != epoch ||
                      callbackUrl == null ||
                      callbackUrl.isEmpty) {
                    return;
                  }
                  await vault.finishDrive(secret!, callbackUrl);
                } else {
                  await vault.connectDrive(secret!);
                }
                if (mounted && t == epoch) {
                  message = 'Google Drive connected. No upload started.';
                }
              }),
              child: const Text('Connect Google Drive'),
            ),
            if (version != null)
              OutlinedButton(
                onPressed: () => run((t) async {
                  final report = await vault.checkDrive(secret!, version);
                  if (mounted && t == epoch) {
                    message = report;
                  }
                }),
                child: const Text('Download and verify remote objects'),
              ),
            if (!conflict && version != null)
              FilledButton(
                onPressed: () => run((t) async {
                  final left = await vault.syncDrive(secret!, version);
                  if (mounted && t == epoch) {
                    message = left == 0
                        ? 'Upload queue empty. Remote restore has not been verified.'
                        : '$left objects pending. Continue upload to resume.';
                  }
                }),
                child: const Text('Upload or resume'),
              ),
            if (Platform.isWindows && version != null) ...[
              const Text(
                'Upload and verify the remote objects first. Save the recovery kit offline and keep its fingerprint independently.',
              ),
              OutlinedButton(
                onPressed: () => run((t) async {
                  final file = await pickFile(save: true);
                  if (!mounted ||
                      t != epoch ||
                      selected?.snapshot != version.snapshot ||
                      file == null) {
                    return;
                  }
                  final pin = await vault.saveInventory(secret!, version, file);
                  if (!mounted ||
                      t != epoch ||
                      selected?.snapshot != version.snapshot) {
                    return;
                  }
                  inventoryPin = pin;
                  message =
                      'Recovery inventory saved. Keep its fingerprint separately.';
                }),
                child: const Text(
                  'Save offline recovery inventory to a new file',
                ),
              ),
              if (inventoryPin != null) ...[
                const Text('Recovery inventory fingerprint (keep separately)'),
                SelectableText(inventoryPin!),
              ],
            ],
            TextButton(
              onPressed: () => run((t) async {
                await vault.disconnectDrive(secret!);
                if (mounted && t == epoch && replicaTimer != null) {
                  endReplica("Drive disconnected. Vault locked.");
                  return;
                }
                if (mounted && t == epoch) {
                  autoUpload = false;
                  message = 'Drive disconnected locally.';
                }
              }),
              child: const Text('Disconnect locally'),
            ),
          ],
        ),
      if (recoveryOnly)
        const Text(
          'Offline key • restore only. Unlock with a security key to make changes.',
        ),
      if (offlineRestore) const Text('Read-only recovery • freshness unknown'),
      if ((widget.hardware || hardwareAvailable == true) &&
          !offlineRestore &&
          !recoveryOnly) ...[
        if (needsDrill)
          Text(
            nfc
                ? 'Before importing, verify the backup key on a local copy. Uninstalling deletes both copies. Keep a separate off-device backup.'
                : 'Imports locked. Create a fresh backup on separate offline storage before switching keys.',
          ),
        if (!nfc || !needsDrill) input(backupPath, 'Absolute backup directory'),
        OutlinedButton(
          onPressed: () => run((t) async {
            await vault.backup(
              secret!,
              nfc && needsDrill ? drillPath : backupPath.text,
            );
            if (mounted && t == epoch) {
              if (needsDrill) prepareDrill();
              message = nfc && awaitingDrill
                  ? 'Local drill copy ready.'
                  : 'Backup written. Keep this copy separate.';
            }
          }),
          child: Text(
            nfc && needsDrill
                ? 'Create local drill copy'
                : 'Create offline backup',
          ),
        ),
        if (needsDrill)
          TextButton(
            onPressed: prepareDrill,
            child: const Text('Verify an existing backup'),
          ),
      ],
      if (writable && versions.isNotEmpty && scrubDue)
        const Text(
          'Weekly integrity check due. Keep this device powered during the check.',
        ),
      OutlinedButton(
        onPressed: () => run((token) async {
          final report = await vault.scrub(secret!);
          if (mounted && token == epoch) {
            review = null;
            scrubDue = false;
            message = report;
          }
        }),
        child: const Text('Check all local snapshots and parity'),
      ),
      if (writable)
        ExpansionTile(
          initiallyExpanded: review != null,
          title: const Text('Maintenance and retention'),
          children: [
            if (Platform.isWindows)
              SwitchListTile(
                title: const Text('Automatic weekly integrity check'),
                subtitle: const Text(
                  'Only while unlocked and on AC power, after local edits.',
                ),
                value: autoScrub,
                onChanged: (value) => setState(() => autoScrub = value),
              ),
            OutlinedButton(
              onPressed: () => run((t) async {
                final r = await vault.review(secret!);
                if (mounted && t == epoch) review = r;
              }),
              child: const Text('Review local protection'),
            ),
            if (review case final r?) ...[
              Text(
                r['due'] == true
                    ? 'Weekly integrity check due.'
                    : 'Integrity check recorded within the past week.',
              ),
              Text(
                "${(r['layouts'] as List).length} parity layouts. Suggested versions to keep (nothing is deleted):",
              ),
              for (final v in versions)
                if (v.head || (r['targets'] as List).contains(v.snapshot))
                  TextButton(
                    onPressed: () => setState(() {
                      selected = v;
                      inventoryPin = null;
                      restore = null;
                      confirmBranch = null;
                      path.clear();
                    }),
                    child: Text(
                      'View version ${v.generation} • ${v.snapshot.substring(0, 8)}',
                    ),
                  ),
              if ((r['layouts'] as List).isNotEmpty) ...[
                input(stage, 'New repair directory outside vault'),
                OutlinedButton(
                  onPressed: () => run((t) async {
                    final count = await vault.stageRepair(secret!, stage.text);
                    if (mounted && t == epoch) {
                      message =
                          'Reconstructed $count encrypted layouts. Original files unchanged.';
                    }
                  }),
                  child: const Text('Stage encrypted repairs'),
                ),
              ],
            ],
          ],
        ),
      if (conflict) ...[
        const Text(
          'Conflicting versions. Review each branch before choosing which complete file list to keep as current. All prior versions remain available.',
        ),
        if (writable && version != null && version.head)
          OutlinedButton(
            onPressed: confirmBranch == version.snapshot
                ? () => run((t) async {
                    await vault.resolve(secret!, version, versions);
                    if (mounted && t == epoch) await refresh(t, null, true);
                  })
                : () => setState(() => confirmBranch = version.snapshot),
            child: Text(
              confirmBranch == version.snapshot
                  ? 'Confirm this branch as current'
                  : 'Use selected branch',
            ),
          ),
      ],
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
            inventoryPin = null;
            restore = null;
            path.clear();
          }),
        ),
        if (writable &&
            ownerPin != null &&
            !conflict &&
            !version.head &&
            versions.where((v) => v.head).length == 1)
          OutlinedButton(
            onPressed: () async {
              final token = epoch;
              final head = versions.singleWhere((v) => v.head);
              final confirmed = await showDialog<bool>(
                context: context,
                builder: (context) => AlertDialog(
                  title: const Text('Restore this version as current?'),
                  content: const Text(
                    'This creates a new current version. Earlier versions remain available.',
                  ),
                  actions: [
                    TextButton(
                      onPressed: () => Navigator.pop(context, false),
                      child: const Text('Cancel'),
                    ),
                    TextButton(
                      onPressed: () => Navigator.pop(context, true),
                      child: const Text('Restore version'),
                    ),
                  ],
                ),
              );
              if (confirmed != true ||
                  !mounted ||
                  token != epoch ||
                  selected?.snapshot != version.snapshot ||
                  versions.where((v) => v.head).length != 1 ||
                  versions.singleWhere((v) => v.head).snapshot !=
                      head.snapshot ||
                  needsDrill ||
                  offlineRestore ||
                  recoveryOnly ||
                  ownerPin == null) {
                return;
              }
              await run((t) async {
                await vault.restoreVersion(secret!, version, head);
                if (mounted && t == epoch) await refresh(t, null, true);
              });
            },
            child: const Text('Restore version as current'),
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
            final bytes = await vault.verify(secret!, version);
            if (mounted && token == epoch) {
              verified = version.snapshot;
              verifiedBytes = bytes;
            }
          }),
          child: const Text('Verify snapshot'),
        ),
        if (verified == version.snapshot && verifiedBytes != null)
          Text(
            '$verifiedBytes encrypted bytes verified locally • Drive coverage unknown',
          ),
        if (!offlineRestore && !needsDrill && !conflict && !recoveryOnly)
          ExpansionTile(
            title: const Text('Local parity for this snapshot'),
            children: [
              const Text(
                'Extra storage depends on padding and stripe size. A copy on this disk cannot cover device loss. Existing parity is retained.',
              ),
              DropdownButton<int>(
                value: parity,
                items: [
                  for (final rate in [0, 10, 20, 50])
                    DropdownMenuItem(
                      value: rate,
                      child: Text(rate == 0 ? 'Off' : '$rate%'),
                    ),
                ],
                onChanged: (v) => setState(() => parity = v!),
              ),
              OutlinedButton(
                onPressed: parity == 0
                    ? null
                    : () => run((token) async {
                        final count = await vault.protect(
                          secret!,
                          version,
                          parity,
                        );
                        if (mounted && token == epoch) {
                          message =
                              'Created $count parity layouts. Make a new offline backup.';
                        }
                      }),
                child: const Text('Add parity'),
              ),
            ],
          ),
        if (target == null && version.files.length > 1)
          TextField(
            controller: search,
            onChanged: (_) => setState(() {}),
            decoration: const InputDecoration(
              labelText: 'Search names and folders',
            ),
          ),
        if (target == null)
          for (final f in version.files.where(
            (f) => f.name.toLowerCase().contains(search.text.toLowerCase()),
          ))
            ListTile(
              title: Text(f.name),
              subtitle: Text('${f.size} bytes'),
              trailing: const Icon(Icons.restore),
              onTap: () => setState(() {
                destination.text = f.name;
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
        if (writable && !conflict && version.head)
          ExpansionTile(
            title: const Text('Move or rename in vault'),
            children: [
              input(destination, 'Vault path, e.g. Work/notes.txt'),
              OutlinedButton(
                onPressed: () => run((t) async {
                  await vault.moveEntry(
                    secret!,
                    version,
                    target,
                    destination.text,
                  );
                  if (mounted && t == epoch) await refresh(t, null, true);
                }),
                child: const Text('Save new path'),
              ),
            ],
          ),
        if (writable && ownerPin != null && !conflict && version.head)
          OutlinedButton(
            onPressed: () async {
              final token = epoch;
              final confirmed = await showDialog<bool>(
                context: context,
                builder: (context) => AlertDialog(
                  title: const Text('Delete this file?'),
                  content: Text(
                    'Delete ${target.name} from the current version? Earlier versions remain available.',
                  ),
                  actions: [
                    TextButton(
                      onPressed: () => Navigator.pop(context, false),
                      child: const Text('Cancel'),
                    ),
                    TextButton(
                      onPressed: () => Navigator.pop(context, true),
                      child: const Text('Delete file'),
                    ),
                  ],
                ),
              );
              if (confirmed != true ||
                  !mounted ||
                  token != epoch ||
                  selected?.snapshot != version.snapshot ||
                  restore != target ||
                  versions.where((v) => v.head).length != 1 ||
                  versions.singleWhere((v) => v.head).snapshot !=
                      version.snapshot ||
                  needsDrill ||
                  offlineRestore ||
                  recoveryOnly ||
                  ownerPin == null) {
                return;
              }
              await run((t) async {
                await vault.deleteEntry(secret!, version, target);
                if (mounted && t == epoch) await refresh(t, null, true);
              });
            },
            child: const Text('Delete from current version'),
          ),
        if (Platform.isAndroid && destinationReady)
          FilledButton(
            onPressed: target.size > 4 * 1024 * 1024
                ? null
                : () => run((t) async {
                    final bytes = await vault.exportDocument(
                      secret!,
                      version,
                      target,
                    );
                    try {
                      if (!mounted || t != epoch) return;
                      destinationReady = false;
                      await writeDestination(bytes);
                      if (mounted && t == epoch) message = 'Document exported.';
                    } finally {
                      bytes.fillRange(0, bytes.length, 0);
                    }
                  }),
            child: const Text('Write plaintext to selected document'),
          ),
        if (Platform.isAndroid && !destinationReady)
          const Text(
            'Lock and choose a document destination before unlocking to export through Android.',
          ),
        input(path, 'Absolute destination file'),
        if (Platform.isWindows) browse(save: true),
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
            if (destinationReady) clearDocuments();
            restore = null;
            path.clear();
          }),
          child: const Text('Cancel'),
        ),
      ] else if (!conflict &&
          !needsDrill &&
          !offlineRestore &&
          !recoveryOnly) ...[
        if (incoming case final document?)
          FilledButton(
            onPressed: () => run((t) async {
              await vault.importDocument(
                secret!,
                document.name,
                document.bytes,
              );
              if (mounted && t == epoch) {
                clearDocuments();
                await refresh(t, null, true);
              }
            }),
            child: Text('Import ${document.name}'),
          ),
        input(path, 'Absolute source file'),
        if (Platform.isWindows) browse(save: false),
        FilledButton(
          onPressed: () => run((token) async {
            await vault.transfer(secret!, path.text);
            if (mounted && token == epoch) await refresh(token, null, true);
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
              await refresh(token, null, true);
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
      if (Platform.isWindows &&
          writable &&
          ownerPin != null &&
          !conflict &&
          versions.where((v) => v.head).length == 1 &&
          version != null &&
          version.head)
        ExpansionTile(
          title: const Text('Revoke all peer grants'),
          children: [
            input(
              rotationPath,
              'New absolute vault directory (must not exist)',
            ),
            OutlinedButton(
              onPressed: () => run((token) async {
                final destination = rotationPath.text.trim();
                if (!p.isAbsolute(destination)) {
                  message =
                      'Enter an absolute path for the new vault directory.';
                  return;
                }
                final confirmed = await showDialog<bool>(
                  context: context,
                  builder: (context) => AlertDialog(
                    scrollable: true,
                    title: const Text('Create a new vault copy?'),
                    content: const Text(
                      'The old directory and its history remain readable by existing peers. Stop using the old directory for writes. The new copy contains only current files, using the same hardware keys and optional recovery. You must complete a fresh backup drill, reconnect Drive, and reapprove devices.',
                    ),
                    actions: [
                      TextButton(
                        onPressed: () => Navigator.pop(context, false),
                        child: const Text('Cancel'),
                      ),
                      FilledButton(
                        onPressed: () => Navigator.pop(context, true),
                        child: const Text('I understand, create copy'),
                      ),
                    ],
                  ),
                );
                if (confirmed != true || !mounted || token != epoch) return;
                await vault.rotate(secret!, version, destination, ownerPin!);
                if (!mounted || token != epoch) return;
                lock();
                setState(() {
                  repo.text = destination;
                  message =
                      'New vault copy created. Unlock it and complete a fresh backup drill.';
                });
              }),
              child: const Text('Revoke grants by creating a new copy'),
            ),
          ],
        ),
      if (writable && ownerPin != null) pairing(owner: true),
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
                if (busy || choosingDocument)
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
