import 'diagnostics.dart';
import 'dart:async';
import 'dart:io';
import 'package:path_provider/path_provider.dart';
import 'package:path/path.dart' as p;
import 'native.dart';
import 'documents.dart';
import 'picker.dart';
import 'package:flutter/services.dart';
import 'package:flutter/foundation.dart'
    show defaultTargetPlatform, TargetPlatform;

import 'package:material_ui/material_ui.dart';

import 'vault.dart';

void _actionFailed(Object error) {
  diagnostics.event(DiagnosticEvent.actionFailed);
  diagnostics.event(
    error is VaultError ? DiagnosticEvent.vaultFailure : failureType(error),
  );
}

void main() async {
  WidgetsFlutterBinding.ensureInitialized();
  installDiagnostics();
  final transport = nativeAvailable
      ? nativeRequest
      : (!Platform.isWindows && supported ? send : null);
  String? directory;
  if ((Platform.isAndroid || Platform.isIOS) && transport != null) {
    try {
      directory = (await getApplicationSupportDirectory()).path;
    } catch (error) {
      diagnostics.event(failureType(error));
    }
    if (directory == null) {
      runApp(const VaultApp(transport: null));
      return;
    }
  }
  if (nativeAvailable) configureDiagnostics(directory);
  final root = directory == null ? null : p.join(directory, 'vault');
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
    theme: ThemeData(
      colorSchemeSeed: const Color(0xff006b61),
      useMaterial3: true,
      inputDecorationTheme: const InputDecorationTheme(
        border: OutlineInputBorder(),
      ),
      filledButtonTheme: FilledButtonThemeData(
        style: FilledButton.styleFrom(minimumSize: const Size(48, 48)),
      ),
    ),
    home: transport == null
        ? Scaffold(
            appBar: AppBar(
              title: const Text('Cryptofile'),
              actions: const [DiagnosticsButton()],
            ),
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
      replacement = TextEditingController(),
      editedNote = TextEditingController(),
      note = TextEditingController();
  bool passkeyAvailable = false, usePasskeys = true;
  bool? hardwareAvailable,
      enrollmentAvailable,
      driveAvailable,
      googleConfigured;
  bool get nfc =>
      widget.root != null && (hardwareAvailable == true || passkeyAvailable);
  String get drillPath => p.join(p.dirname(repo.text), 'backup-key-drill');
  bool get hardwareReady =>
      passkeyAvailable ||
      (hardwareAvailable ?? (!widget.runtimeConfig && widget.configured));
  bool get driveReady => widget.runtimeConfig
      ? driveAvailable == true && googleConfigured == true
      : driveConfigured;
  bool mobileOAuth = false, authorizingDrive = false, playServices = false;
  static const oauth = DiagnosticChannel('cryptofile/oauth');
  Map<String, dynamic>? review;
  String? confirmBranch;
  RecoverySetup? recoverySetup;
  String? pending, secret, ownerPin, pairingOutput, confirmation;
  String? hardwareRole;
  String get privilegedCredential => hardwareRole ?? secret!;
  bool scrubDue = false, autoScrub = false, autoUpload = false;
  String? maintenanceMessage;
  final pairHeader = TextEditingController(),
      pairSnapshot = TextEditingController(),
      pairData = TextEditingController(),
      pairCode = TextEditingController();
  List<String> peerFiles = [];
  bool pairingOpen = false;
  final recoveryKit = TextEditingController(),
      driveDestination = TextEditingController(),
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
    } catch (e) {
      _actionFailed(e);
      if (mounted && token == epoch) {
        message = 'Document unavailable or over 4 MiB.';
      }
    } finally {
      if (mounted) setState(() => choosingDocument = false);
    }
  }

  bool deferBackup = true, needsBackupKey = false, canAddRecovery = false;
  bool needsDrill = false, offlineRestore = false, recoveryOnly = false;
  final backupPath = TextEditingController();
  String message = '';
  bool busy = false,
      shortLock = false,
      offlineRecovery = false,
      hardwarePending = false;
  static const lifecycle = DiagnosticChannel('cryptofile/lifecycle');
  String? adding;
  bool creating = false, recovering = false, justCreated = false;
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
  Future<void> Function(int, {bool manual})? syncNow;
  String? syncHeader;
  bool get replicaSupported => syncHeader != null && hardwareRole != null;

  bool get syncBlocked =>
      adding != null ||
      restore != null ||
      incoming != null ||
      destinationReady ||
      choosingDocument ||
      review != null ||
      confirmBranch != null ||
      selected?.head == false ||
      pairingOpen ||
      inventoryPin != null ||
      note.text.isNotEmpty ||
      name.text.isNotEmpty ||
      path.text.isNotEmpty ||
      editedNote.text.isNotEmpty ||
      replacement.text.isNotEmpty ||
      destination.text.isNotEmpty ||
      rotationPath.text.isNotEmpty ||
      stage.text.isNotEmpty ||
      pairData.text.isNotEmpty ||
      pairCode.text.isNotEmpty ||
      ModalRoute.of(context)?.isCurrent == false;

  void endReplica(String reason) {
    final root = repo.text;
    lock();
    setState(() {
      repo.text = root;
      message = reason;
    });
  }

  Future<void> startReplica(int token) async {
    if (syncBlocked ||
        !replicaSupported ||
        needsBackupKey ||
        needsDrill ||
        offlineRestore ||
        recoveryOnly) {
      message = 'Finish editing or reviewing your vault before starting sync.';
      return;
    }
    final pin = syncHeader!;
    final version = selected;
    final canReview =
        version != null && version.head && verified == version.snapshot;
    final choice = await showDialog<String>(
      context: context,
      builder: (context) => AlertDialog(
        scrollable: true,
        title: const Text('Sync all versions with Drive?'),
        content: Text(
          'This includes deleted files and earlier versions. Bind this vault to the connected Google account. Sync runs now, even on battery. '
          '${mobileOAuth ? 'Use Sync now again to send or receive changes.' : 'While unlocked on AC power, it runs after each save and every two minutes.'} Conflicts or bulk changes lock the vault for review.',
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
      privilegedCredential,
      pin,
      reviewed: choice == 'reviewed' ? version!.snapshot : null,
    );
    if (!mounted || token != epoch) return;
    autoUpload = false;
    Future<void> tick(int t, {bool manual = false}) async {
      if (syncBlocked) {
        replicaStatus =
            'Finish editing or reviewing your vault, then use Sync now.';
        return;
      }
      try {
        final result = await session.replicaTick(handle, manual: manual);
        if (!mounted || t != epoch) return;
        switch (result['status']) {
          case 'review':
            endReplica(
              'Sync paused for bulk changes. Unlock, review replacements and deletions, verify the current version, then start sync and explicitly approve that version.',
            );
            return;
          case 'changed':
            if (secret?.startsWith('session:') != true) {
              endReplica('Incoming versions verified. Unlock to review.');
              return;
            }
            await refresh(t, null, false, true);
            if (!mounted || t != epoch) return;
            replicaStatus = 'Incoming versions verified. Files updated.';
            return;
          case 'conflict':
            endReplica(
              'Conflicting versions preserved. Unlock to review both branches.',
            );
            return;
          case 'battery':
            replicaStatus =
                'Automatic sync paused: AC power unconfirmed. Use Sync now to check for pending changes.';
          case 'pending':
            replicaStatus =
                '${result["pending"]} objects pending. Use Sync now to continue.';
          case 'current':
            replicaStatus =
                'Sync checked. Remote backup coverage is unverified.';
          default:
            throw const VaultError();
        }
      } catch (e) {
        _actionFailed(e);
        if (mounted && t == epoch) {
          endReplica(
            'Sync stopped. Check Drive access, account binding and local history before retrying.',
          );
        }
      }
    }

    syncNow = tick;
    if (!mobileOAuth) {
      replicaTimer = Timer.periodic(const Duration(minutes: 2), (_) {
        if (mounted && token == epoch && !busy && !syncBlocked) run(tick);
      });
    }
    await tick(token, manual: true);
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
        if (call.method != 'deviceRemoved') return;
        diagnostics.event(DiagnosticEvent.deviceRemoved);
        if (mounted && (unlockingHardware || hardwareRole != null)) {
          lock();
        }
      });
    }
  }

  @override
  void dispose() {
    epoch++;
    cancelDriveAuthorization();
    finishSetupStep(false);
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
      replacement,
      editedNote,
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
      driveDestination,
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
    finishSetupStep(false);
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
    syncNow = null;
    syncHeader = null;
    replicaStatus = null;
    timer?.cancel();
    recoverySetup = null;
    pending = secret = hardwareRole = verified = null;
    deferBackup = true;
    canAddRecovery = needsBackupKey = false;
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
      replacement,
      editedNote,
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
      driveDestination,
      recoveryPin,
    ]) {
      field.clear();
    }
    repo.text = widget.root ?? '';
    adding = null;
    creating = recovering = justCreated = false;
    usePasskeys = true;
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
        passkeyAvailable = result['passkey_available'] == true;
        hardwareAvailable = result['hardware_available'] as bool;
        enrollmentAvailable = result['enrollment_available'] as bool;
        driveAvailable = result['drive_available'] as bool;
        googleConfigured = result['google_configured'] as bool;
        mobileOAuth = result['mobile_oauth'] == true;
        playServices = result['play_services'] == true;
      });
    } catch (e) {
      _actionFailed(e);
      // Unsupported transports do not expose settings.
    }
  }

  void arm() {
    timer?.cancel();
    timer = Timer(Duration(minutes: shortLock ? 1 : 5), lock);
  }

  bool get passkeys =>
      passkeyAvailable && (usePasskeys || enrollmentAvailable != true);

  Completer<bool>? setupDecision;
  String setupButton = 'Verify';

  void finishSetupStep(bool approved) {
    setupDecision?.complete(approved);
    setupDecision = null;
  }

  Vault setupVault(int token) {
    final transport = widget.transport;
    if (defaultTargetPlatform != TargetPlatform.windows ||
        transport is! SetupTransport) {
      return vault;
    }
    var check = 0;
    Future<bool> confirm(String step) async {
      if (!mounted || token != epoch || !busy || setupDecision != null) {
        return false;
      }
      final register = step == 'register-primary';
      final backup = step == 'verify-backup';
      if (!register && !backup && step != 'verify-primary') return false;
      final keyName = backup ? 'backup' : 'primary';
      final count = !backup && offlineRecovery ? 3 : 2;
      check = register ? 0 : check + 1;
      final decision = Completer<bool>();
      setState(() {
        setupDecision = decision;
        setupButton = register ? 'Register primary key' : 'Verify';
        message = register
            ? 'Backup key verified. Switch to your primary key to register it.'
            : check == 1
            ? 'Your $keyName key is registered. Verify 1 of $count: choose the same key to protect this vault.'
            : check == 2
            ? 'Verify 2 of $count: choose the same $keyName key to confirm it can reopen the vault.'
            : 'Verify 3 of 3: choose your primary key to add offline recovery.';
      });
      return decision.future;
    }

    return Vault(
      repo.text,
      (root, request) => transport(root, request, confirmSetup: confirm),
    );
  }

  String credentialError(bool picker) {
    const warning = 'A credential may already have been registered.';
    if (!picker) {
      return 'Could not finish vault creation. Check that your security key supports FIDO2 and hmac-secret and has a PIN. $warning';
    }
    const hint =
        'Could not finish vault creation. Check that your provider supports passkey PRF. $warning';
    if (defaultTargetPlatform == TargetPlatform.windows &&
        enrollmentAvailable == true) {
      return '$hint To use a USB security key directly, turn off “Use the passkey picker”.';
    }
    return hint;
  }

  Future<void> run(Future<void> Function(int) task) async {
    if (busy || choosingDocument) return;
    final creationPicker = creating ? passkeys : null;
    final token = epoch;
    setState(() {
      busy = true;
      message = '';
    });
    try {
      await task(token);
    } catch (e) {
      _actionFailed(e);
      if (mounted && token == epoch) {
        if (secret?.startsWith('session:') == true &&
            e is VaultError &&
            e.detail.contains(': PermissionDenied')) {
          final root = repo.text;
          lock();
          repo.text = root;
          message = 'Vault access denied. Unlock again to continue.';
          return;
        }
        message = e is VaultError && e.detail.startsWith('restore-drive:')
            ? 'Drive recovery failed. Check the Google client, account, inventory fingerprint and a new destination directory.'
            : e is VaultError &&
                  creationPicker != null &&
                  defaultTargetPlatform == TargetPlatform.windows &&
                  e.detail.startsWith('init: Interrupted')
            ? 'Windows verification was cancelled or timed out. Setup stopped before saving the vault. A credential may already be registered.'
            : e is VaultError && e.detail.contains('Unsupported')
            ? creationPicker != null
                  ? credentialError(creationPicker)
                  : passkeyAvailable
                  ? 'Credential unavailable. Check that your provider supports passkey PRF.'
                  : 'Security key unavailable. Check that your key supports FIDO2 and hmac-secret, and that you have set a PIN.'
            : creating
            ? 'Could not create the vault. Choose a new folder name in a writable location and check your keys.'
            : awaitingDrill
            ? 'Could not verify the backup. Check the backup folder and use the backup security key.'
            : secret == null && unlockingHardware
            ? passkeyAvailable
                  ? 'Could not unlock. Check the vault folder and choose the matching credential in the prompt.'
                  : 'Could not unlock. Check the vault folder, connect the matching security key and follow the PIN prompt.'
            : 'Operation failed. Check the key, vault, and file paths. Refresh before retrying.';
      }
    } finally {
      if (mounted) {
        setState(() {
          finishSetupStep(false);
          unlockingHardware = busy = false;
        });
      }
    }
  }

  Future<void> refresh(
    int token, [
    String? hardware,
    bool afterWrite = false,
    bool fromSync = false,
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
    final setup = recoverySetup;
    if (setup != null) {
      recoverySetup = null;
      pending = null;
      hardwarePending = false;
      key.clear();
      await session.confirmRecoveryKey(candidate, setup);
      if (mounted && token == epoch) {
        message =
            'Recovery key added. Unlock with your primary key and make a fresh backup.';
      }
      return;
    }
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
            !hardwarePending &&
            secret == null &&
            (hardware != null || widget.transport == nativeRequest),
      );
    } catch (e) {
      _actionFailed(e);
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
      message = 'Recovery confirmed. Use your primary key to unlock.';
      return;
    }
    justCreated = false;
    syncHeader = session.header;
    // Drive identity alone does not grant Windows peer or file permissions.
    ownerPin = Platform.isWindows || !widget.runtimeConfig
        ? session.header
        : null;
    pairingOutput = null;
    peerFiles = [];
    pairData.clear();
    pairCode.clear();
    pairingOpen = false;
    scrubDue = session.scrubDue;
    driveConfigured = session.driveConfigured;
    needsBackupKey = session.needsBackupKey;
    canAddRecovery = session.canAddRecovery;
    needsDrill = session.needsDrill;
    recoveryOnly = session.recoveryOnly;
    hardwareRole ??= hardware;
    secret = session.handle ?? candidate;
    pending = null;
    key.clear();
    review = null;
    confirmBranch = null;
    search.clear();
    destination.clear();
    editedNote.clear();
    replacement.clear();
    adding = null;
    versions = result;
    selected = result.firstOrNull;
    inventoryPin = null;
    restore = null;
    verified = null;
    path.clear();
    if (!fromSync) arm();
    if (afterWrite && syncNow != null) {
      if (mobileOAuth) {
        replicaStatus = 'Saved locally. Use Sync now to send changes.';
      } else {
        await syncNow!(token);
      }
    }
  }

  Widget input(
    TextEditingController controller,
    String label, {
    bool hidden = false,
    int lines = 1,
    Widget? suffix,
  }) => TextField(
    controller: controller,
    obscureText: hidden,
    maxLines: lines,
    autocorrect: false,
    enableSuggestions: false,
    enableIMEPersonalizedLearning: false,
    smartDashesType: SmartDashesType.disabled,
    smartQuotesType: SmartQuotesType.disabled,
    decoration: InputDecoration(labelText: label, suffixIcon: suffix),
    onChanged: (_) {
      arm();
      if (controller == key) setState(() {});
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
              privilegedCredential,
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

  Widget heading(String title) => Semantics(
    header: true,
    child: Text(
      title,
      style: Theme.of(
        context,
      ).textTheme.headlineSmall?.copyWith(fontWeight: FontWeight.w600),
    ),
  );

  Widget folder(
    TextEditingController field,
    String label, {
    String? suggested,
  }) => input(
    field,
    label,
    suffix: defaultTargetPlatform == TargetPlatform.windows
        ? IconButton(
            tooltip: suggested == null
                ? 'Browse folders'
                : 'Choose parent folder',
            icon: const Icon(Icons.folder_open_outlined),
            onPressed: () => run((token) async {
              final selected = await const DiagnosticChannel(
                'cryptofile/folders',
              ).invokeMethod<String>('choose');
              if (!mounted ||
                  token != epoch ||
                  selected == null ||
                  !p.isAbsolute(selected)) {
                return;
              }
              field.text = suggested == null
                  ? selected
                  : p.join(selected, suggested);
              if (field == repo) {
                peerFiles = [];
                pairingOutput = confirmation = null;
              }
            }),
          )
        : null,
  );

  void withLocation(Future<void> Function(int) action) {
    if (!p.isAbsolute(repo.text)) {
      setState(
        () => message = 'Choose a vault folder or enter its full path first.',
      );
      return;
    }
    run(action);
  }

  String get driveUnavailable => driveAvailable == null
      ? 'Drive support could not be confirmed. Restart the app to retry.'
      : 'Use a build configured for Google Drive by the publisher. Offline backups remain available.';

  Widget driveNotice(String reason) => ListTile(
    leading: const Icon(Icons.cloud_off_outlined),
    title: const Text('Google Drive sync and backup'),
    subtitle: Text(reason),
  );

  String get pickerHint {
    if (creating && passkeyAvailable && !passkeys) {
      return 'Use your security key directly. The system passkey picker is off.';
    }
    if (Platform.isLinux) {
      return passkeyAvailable
          ? 'This Linux debug build opens the browser for passkeys.'
          : 'This Linux build has no system passkey picker. Browser passkeys are available in debug builds only.';
    }
    if (passkeyAvailable) {
      if (Platform.isIOS || Platform.isMacOS) {
        return 'Choose a platform passkey in the Apple prompt. Your provider must support PRF. External keys use a separate flow where available.';
      }
      return 'Choose a provider in the system prompt. Available options depend on your device. Vaults require passkey PRF support.';
    }
    if (const String.fromEnvironment('CRYPTOFILE_PASSKEY_RP').isEmpty) {
      return 'The system passkey picker is unavailable because this build has no passkey domain.';
    }
    if (Platform.isWindows) {
      return 'Passkeys require Windows WebAuthn API 6 or later.';
    }
    if (Platform.isAndroid) {
      return 'Passkeys require Android 14 or later and a configured app signing identity.';
    }
    return 'Passkeys require iOS 18 or macOS 15 or later and a signed app with an associated domain.';
  }

  List<Widget> onboarding() {
    final hardware =
        widget.hardware || hardwareAvailable == true || passkeyAvailable;
    final canCreate =
        (!widget.runtimeConfig || hardwareAvailable != null) &&
        (passkeyAvailable ||
            !hardware ||
            (hardwareReady && (enrollmentAvailable ?? !widget.runtimeConfig)));

    if (awaitingDrill) {
      return [
        heading('Verify your backup'),
        const LinearProgressIndicator(value: 1),
        Text(
          passkeyAvailable
              ? 'Use your backup credential when prompted to check that it opens the copy.'
              : nfc
              ? 'Hold the backup key near your phone when prompted. This checks that it can open the local copy.'
              : 'Remove the primary key. Insert the backup key and verify that it opens the copy below.',
        ),
        if (!nfc) folder(backupPath, 'Backup folder'),
        verifyBackup(),
        TextButton(onPressed: lock, child: const Text('Cancel and lock')),
      ];
    }
    return [
      if (pending == null) ...[
        if (canCreate && !justCreated)
          SegmentedButton<bool>(
            showSelectedIcon: false,
            segments: const [
              ButtonSegment(value: false, label: Text('Open vault')),
              ButtonSegment(value: true, label: Text('New vault')),
            ],
            selected: {creating},
            onSelectionChanged: (choice) => setState(() {
              creating = choice.single;
              recovering = offlineRestore = offlineRecovery = false;
              deferBackup = true;
              key.clear();
              message = '';
            }),
          ),
        heading(
          creating
              ? 'Create a vault'
              : justCreated
              ? 'Unlock your new vault'
              : 'Open your vault',
        ),
        if (widget.root == null) ...[
          Text(
            creating
                ? 'Choose a location for your encrypted files. Give the vault a new folder name.'
                : 'Choose the folder that contains your encrypted vault.',
          ),
          folder(
            repo,
            creating ? 'New vault folder' : 'Vault folder',
            suggested: creating ? 'Cryptofile Vault' : null,
          ),
        ] else
          const Text(
            'Stored privately on this device. Uninstalling the app deletes local files.',
          ),
        if (!creating &&
            !justCreated &&
            driveReady &&
            !mobileOAuth &&
            widget.root == null)
          ExpansionTile(
            leading: const Icon(Icons.cloud_download_outlined),
            subtitle: const Text('Import an encrypted vault into a new folder'),
            initiallyExpanded: recoveryKit.text.isNotEmpty,
            title: const Text('Restore from Google Drive recovery kit'),
            children: [
              const Text(
                'Use the Google account that holds this backup, the offline inventory and its independently trusted fingerprint. You still need a vault credential. Only the recorded snapshot is restored, read-only.',
              ),
              folder(
                driveDestination,
                'New restore folder',
                suggested: 'Cryptofile Restore',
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
                  final root = driveDestination.text.trim(),
                      kit = recoveryKit.text.trim(),
                      pin = recoveryPin.text.trim();
                  if (!p.isAbsolute(root) ||
                      !p.isAbsolute(kit) ||
                      !validKey(pin) ||
                      await FileSystemEntity.type(root, followLinks: false) !=
                          FileSystemEntityType.notFound) {
                    if (mounted && token == epoch) {
                      message =
                          'Enter full paths to a folder that does not exist and the inventory file, plus its trusted 64-digit hexadecimal fingerprint.';
                    }
                    return;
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
                    throw const VaultError('restore-drive: invalid response');
                  }
                  repo.text = root;
                  offlineRestore = true;
                  driveDestination.clear();
                  recoveryKit.clear();
                  recoveryPin.clear();
                  message =
                      'Restored snapshot $snapshot. Unlock read-only and verify the snapshot independently.';
                }),
                child: const Text('Authorize browser and restore from Drive'),
              ),
            ],
          ),
        if (widget.runtimeConfig && !justCreated) Text(pickerHint),
        if (creating && canCreate && hardware) ...[
          if (passkeyAvailable && enrollmentAvailable == true)
            SwitchListTile(
              contentPadding: EdgeInsets.zero,
              title: const Text('Use the passkey picker'),
              subtitle: const Text(
                'Turn off to require a direct security key.',
              ),
              value: usePasskeys,
              onChanged: (v) => setState(() => usePasskeys = v),
            ),
          SwitchListTile(
            contentPadding: EdgeInsets.zero,
            title: const Text('Set up two keys now'),
            subtitle: const Text(
              'Start with one key and add a backup later in Vault settings. If you lose it without an offline recovery key, your files are permanently lost.',
            ),
            value: !deferBackup,
            onChanged: (v) => setState(() => deferBackup = !v),
          ),
          if (deferBackup) ...[
            Text(
              passkeys
                  ? 'Create your primary passkey now. Use a separate provider for your backup passkey later.'
                  : 'Register your primary key now. Keep it safe: you’ll need it to add a different backup key later.',
            ),
          ] else if (passkeys) ...[
            const Text(
              'Create the backup passkey first, then your primary passkey. Choose separate providers so losing one account won’t lock you out. You’ll be asked to verify each one.',
            ),
            const Text(
              'Your provider may sync passkeys to other devices. Both providers must support the PRF extension.',
            ),
          ] else ...[
            const Divider(),
            const Text(
              '1. Register your backup key',
              style: TextStyle(fontWeight: FontWeight.bold),
            ),
            Text(
              nfc
                  ? 'Have two different NFC keys ready. Enter the backup PIN and hold the key near your phone.'
                  : Platform.isWindows
                  ? 'Connect only your backup USB key. Enter its PIN only in Windows Security and touch the key when prompted.'
                  : 'Connect only your backup USB key. Enter its FIDO2 PIN and touch the key when prompted.',
            ),
            const Text(
              '2. Switch to your primary key',
              style: TextStyle(fontWeight: FontWeight.bold),
            ),
            const Text(
              'Wait for the next prompt before switching. You’ll use the primary key for everyday access.',
            ),
          ],
          SwitchListTile(
            contentPadding: EdgeInsets.zero,
            title: const Text('Add an offline recovery key'),
            subtitle: Text(
              deferBackup
                  ? 'Without it, losing your only key means losing access.'
                  : 'Optional. Without it, losing both security keys means losing access.',
            ),
            value: offlineRecovery,
            onChanged: (v) => setState(() => offlineRecovery = v),
          ),
          if (defaultTargetPlatform == TargetPlatform.windows)
            const Text(
              'After registration, select Verify before each Windows prompt. Each key needs two checks. Offline recovery adds one more.',
            ),
          FilledButton(
            onPressed: () => withLocation((token) async {
              final result = await setupVault(token).createHardware(
                recovery: offlineRecovery,
                passkey: passkeys,
                deferBackup: deferBackup,
              );
              if (!mounted || token != epoch) return;
              key.clear();
              pending = result;
              hardwarePending = result != null;
              creating = false;
              justCreated = true;
              if (result == null) {
                message = deferBackup
                    ? 'Primary key registered. Unlock to use your vault or add a backup key.'
                    : 'Both keys registered. Unlock to make and verify your backup.';
              }
              arm();
            }),
            child: Text(
              deferBackup
                  ? (passkeys
                        ? 'Create with one passkey'
                        : 'Create with one security key')
                  : passkeys
                  ? 'Create with two passkeys'
                  : 'Create with two security keys',
            ),
          ),
        ] else if (creating && canCreate) ...[
          const Text(
            'You’ll receive a recovery key. Keep it safe: anyone with it can open your vault.',
          ),
          FilledButton(
            onPressed: () => withLocation((token) async {
              final result = await vault.init();
              if (mounted && token == epoch) {
                creating = false;
                key.clear();
                pending = result;
                arm();
              }
            }),
            child: const Text('Create vault'),
          ),
        ] else ...[
          if (hardware && hardwareReady) ...[
            if (passkeyAvailable)
              const Text(
                'Your vault determines which credential to use. Follow the system or browser prompt.',
              ),
            if (Platform.isWindows && !passkeyAvailable)
              const Text(
                'Use your USB security key. Enter its PIN only in Windows Security.',
              ),
            if (offlineRestore)
              const Text(
                'Read-only recovery is on. This copy may be out of date.',
              ),
            FilledButton.icon(
              icon: const Icon(Icons.key),
              onPressed: () => withLocation((t) => refresh(t, 'primary')),
              label: Text(
                passkeyAvailable
                    ? 'Unlock with primary credential'
                    : 'Unlock with primary key',
              ),
            ),
            OutlinedButton(
              onPressed: () => withLocation((t) => refresh(t, 'backup')),
              child: Text(
                passkeyAvailable ? 'Use backup credential' : 'Use backup key',
              ),
            ),
            TextButton(
              onPressed: () => setState(() {
                recovering = !recovering;
                if (!recovering) {
                  offlineRestore = false;
                  key.clear();
                }
              }),
              child: Text(
                recovering ? 'Hide recovery options' : 'Recovery options',
              ),
            ),
          ] else if (hardware)
            const Text(
              'Security key hardware support is unavailable. Use your offline recovery key if you have one.',
            ),
          if (hardware && (recovering || !hardwareReady))
            SwitchListTile(
              title: const Text('Read-only recovery from a separate backup'),
              subtitle: const Text(
                'Skips local history checkpoints. Verify the snapshot ID independently; the backup may be old.',
              ),
              value: offlineRestore,
              onChanged: (v) => setState(() => offlineRestore = v),
            ),
        ],
      ] else ...[
        heading('Save your recovery key'),
        if (recoverySetup != null)
          const Text(
            'This key is inactive until you confirm it with your primary credential. Cancel before confirmation to discard it.',
          ),
        const Text(
          'Save this recovery key offline, then enter it below to confirm. Locking or minimizing hides the key here. Copies may remain in clipboard history.',
        ),
        SelectableText(
          pending!,
          style: const TextStyle(fontFamily: 'monospace', fontSize: 18),
        ),
      ],
      if (pending != null ||
          (!creating && (!hardware || recovering || !hardwareReady))) ...[
        input(key, 'Recovery key', hidden: true),
        FilledButton(
          onPressed: () => withLocation(refresh),
          child: Text(
            hardwarePending
                ? 'Confirm recovery key'
                : pending != null
                ? 'Confirm key and open'
                : hardware
                ? 'Recover with offline key'
                : 'Unlock',
          ),
        ),
      ],
      if (widget.runtimeConfig &&
          pending == null &&
          !justCreated &&
          (creating || !driveReady || mobileOAuth || widget.root != null))
        driveNotice(
          !driveReady
              ? driveUnavailable
              : creating
              ? 'Select Open vault to restore a Drive backup. Connect after setup to upload.'
              : 'Unlock to connect Drive. Manual sync requires an enrolled hardware vault. Restore a recovery kit on desktop.',
        ),
      if (recoverySetup != null)
        TextButton(onPressed: lock, child: const Text('Cancel and lock')),
      if (!creating && pending == null && !justCreated) ...[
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
        if ((driveReady || Platform.isWindows) &&
            !mobileOAuth &&
            hardwareReady &&
            (passkeyAvailable || enrollmentAvailable == true) &&
            !offlineRestore &&
            widget.root == null)
          ExpansionTile(
            title: Text(
              driveReady
                  ? 'Set up two-way sync on another device'
                  : 'Register another owner copy',
            ),
            children: [
              const Text(
                'Select a full backup in Vault folder above. A Drive recovery snapshot cannot become a syncing owner copy.',
              ),
              input(pairHeader, 'Owner header fingerprint'),
              input(pairSnapshot, 'Owner snapshot ID'),
              const Text(
                'Owner setup: use a separate full backup, the current head ID and the primary security key. Keep the original backup offline. Verify a new backup before editing.',
              ),
              OutlinedButton(
                onPressed: () => run((t) async {
                  final pin = pairHeader.text.trim(),
                      head = pairSnapshot.text.trim();
                  if (!p.isAbsolute(repo.text) ||
                      !validKey(pin) ||
                      !validKey(head)) {
                    message =
                        'Choose the full backup folder and enter both trusted 64-digit hexadecimal IDs.';
                    return;
                  }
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
          ),
        if (Platform.isWindows && widget.transport == nativeRequest)
          pairing(owner: false),
      ],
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

  Widget verifyBackup() => FilledButton(
    onPressed: () => run((t) async {
      await vault.drill(backupPath.text);
      if (mounted && t == epoch) {
        final root = repo.text;
        lock();
        repo.text = root;
        message = 'Backup verified. Unlock with the primary key.';
      }
    }),
    child: const Text('Verify with backup key'),
  );

  void closeEntry() {
    restore = null;
    if (adding == 'edit') adding = null;
    editedNote.clear();
    replacement.clear();
    path.clear();
  }

  bool canChangeEntry(Version version, Entry target, int token) =>
      mounted &&
      token == epoch &&
      selected?.snapshot == version.snapshot &&
      restore == target &&
      versions.where((v) => v.head).singleOrNull?.snapshot ==
          version.snapshot &&
      !needsDrill &&
      !offlineRestore &&
      !recoveryOnly;

  Future<void> changeEntry(
    Version version,
    Entry target, {
    String? source,
    String? text,
  }) async {
    final token = epoch;
    final deleting = source == null && text == null;
    final confirmed = await showDialog<bool>(
      context: context,
      builder: (context) => AlertDialog(
        title: Text(deleting ? 'Delete this file?' : 'Replace contents?'),
        scrollable: true,
        content: Text(
          deleting
              ? 'Delete ${target.name} from the current version? Earlier versions remain available.'
              : 'Replace ${target.name} with ${source ?? "the edited text"}? Earlier versions remain available.',
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(context, false),
            child: const Text('Cancel'),
          ),
          TextButton(
            onPressed: () => Navigator.pop(context, true),
            child: Text(deleting ? 'Delete file' : 'Replace'),
          ),
        ],
      ),
    );
    if (confirmed != true || !canChangeEntry(version, target, token)) return;
    await run((t) async {
      if (deleting) {
        await vault.deleteEntry(secret!, version, target);
      } else {
        await vault.replaceEntry(
          secret!,
          version,
          target,
          source: source,
          text: text,
        );
      }
      if (mounted && t == epoch) await refresh(t, null, true);
    });
  }

  bool alreadyStored(String filename) {
    if (!versions.any(
      (v) => v.head && v.files.any((f) => f.name == filename),
    )) {
      return false;
    }
    message = 'This name already exists. Open its file actions to replace it.';
    return true;
  }

  List<Widget> browser() {
    final version = selected;
    final target = restore;
    final writable = !needsDrill && !offlineRestore && !recoveryOnly;
    final conflict = versions.where((v) => v.head).length > 1;
    final canManageKeys =
        writable &&
        hardwareRole == 'primary' &&
        target == null &&
        adding == null &&
        incoming == null &&
        syncNow == null;
    final backup = <Widget>[
      if ((widget.hardware || hardwareAvailable == true || passkeyAvailable) &&
          !offlineRestore &&
          !recoveryOnly) ...[
        if (needsDrill)
          Text(
            nfc
                ? 'Before editing, verify the backup key on a local copy. Uninstalling deletes both copies. Keep a separate off-device backup.'
                : 'Choose a new folder on a separate drive. Use your primary credential when prompted.',
          ),
        if (!nfc || !needsDrill)
          folder(
            backupPath,
            'New backup folder',
            suggested: 'Cryptofile Backup',
          ),
        OutlinedButton(
          onPressed: () => run((t) async {
            await vault.backup(
              privilegedCredential,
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
    ];
    if (needsDrill && backup.isNotEmpty) {
      return [
        heading('Make a backup'),
        const LinearProgressIndicator(value: 0.75),
        const Text(
          'Verify a fresh backup with your second key before adding or editing files.',
        ),
        ...backup,
        if (widget.runtimeConfig || driveReady)
          driveNotice(
            driveReady
                ? 'Verify your offline backup first to enable Drive.'
                : driveUnavailable,
          ),
      ];
    }
    return [
      heading(target == null ? 'My files' : 'File options'),
      Text(
        widget.root == null ? repo.text : 'On this device',
        style: Theme.of(context).textTheme.bodySmall,
      ),
      if (canManageKeys && needsBackupKey)
        const Text(
          'No backup key. If you lose your primary key without an offline recovery key, your files are permanently lost.',
        ),
      if (writable && !needsBackupKey && driveReady)
        ExpansionTile(
          leading: const Icon(Icons.cloud_outlined),
          subtitle: Text(
            replicaStatus ??
                (replicaSupported
                    ? 'Two-way sync, backup and verification'
                    : 'Back up and verify encrypted files'),
          ),
          initiallyExpanded: inventoryPin != null || syncNow != null,
          title: const Text('Google Drive'),
          children: [
            Text(
              playServices
                  ? 'Google Play services handles consent. If the vault locks during consent, unlock and connect again. Access clears on lock.'
                  : mobileOAuth
                  ? 'Connect in your browser. Upload keeps local data. Drive authorization lasts only until the vault locks. Manage Google permissions separately.'
                  : 'Connect in your browser. Upload keeps local data. Disconnect removes this vault’s saved token on this PC. Manage Google permissions separately.',
            ),
            OutlinedButton(
              onPressed: () => run((t) async {
                if (mobileOAuth) {
                  final url = await vault.beginDrive(privilegedCredential);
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
                  await vault.finishDrive(privilegedCredential, callbackUrl);
                } else {
                  await vault.connectDrive(privilegedCredential);
                }
                if (mounted && t == epoch) {
                  message = 'Google Drive connected. No upload started.';
                }
              }),
              child: const Text('Connect Google Drive'),
            ),
            if (syncBlocked)
              const Text(
                'Finish file actions, transfers or review and select the current version before syncing.',
              ),
            if (syncNow != null) ...[
              FilledButton(
                onPressed: syncBlocked
                    ? null
                    : () => run((t) => syncNow!(t, manual: true)),
                child: const Text('Sync now'),
              ),
              OutlinedButton(
                onPressed: () => endReplica('Sync stopped. Vault locked.'),
                child: const Text('Stop sync and lock'),
              ),
            ] else if (!replicaSupported)
              const Text(
                'Two-way sync requires a registered owner copy unlocked with a hardware credential. Manual backup does not pull changes.',
              )
            else if (conflict)
              const Text(
                'Review both branches below and resolve the conflict before restarting sync.',
              )
            else ...[
              if (mobileOAuth)
                const Text(
                  'Manual sync only. Connect the same Google account on an already enrolled copy of this vault. Adding another owner copy requires desktop setup.',
                )
              else
                const Text(
                  'First device: connect Drive and start sync. On another supported desktop, register a separate full backup as an owner copy, then connect the same Google account. A restored snapshot stays read-only.',
                ),
              if (!mobileOAuth && version != null && version.head) ...[
                const Text(
                  'Verify these IDs directly on the other device before enrollment. Header fingerprint:',
                ),
                SelectableText(syncHeader!),
                const Text('Current snapshot ID:'),
                SelectableText(version.snapshot),
              ],
              FilledButton(
                onPressed: syncBlocked ? null : () => run(startReplica),
                child: const Text('Start two-way sync while unlocked'),
              ),
              const Text(
                'Sync now pushes and pulls encrypted versions, including deletions. Conflicts pause sync for review.',
              ),
              if (Platform.isWindows)
                SwitchListTile(
                  title: const Text(
                    'Automatically upload current head after local edits',
                  ),
                  subtitle: const Text(
                    'Upload only: bind your account with a manual upload first. Up to 64 objects per edit on AC power. Starting two-way sync turns this off.',
                  ),
                  value: autoUpload,
                  onChanged: (value) => setState(() => autoUpload = value),
                ),
            ],
            const Text(
              'Manual backup and verification do not pull new versions. To restore a recovery kit, lock the vault and use desktop recovery.',
            ),
            if (version != null)
              OutlinedButton(
                onPressed: () => run((t) async {
                  final report = await vault.checkDrive(
                    privilegedCredential,
                    version,
                  );
                  if (mounted && t == epoch) {
                    message = report;
                  }
                }),
                child: const Text('Download and verify remote objects'),
              ),
            if (!conflict && version != null)
              FilledButton(
                onPressed: () => run((t) async {
                  final left = await vault.syncDrive(
                    privilegedCredential,
                    version,
                  );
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
                  final pin = await vault.saveInventory(
                    privilegedCredential,
                    version,
                    file,
                  );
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
                TextButton(
                  onPressed: () => setState(() => inventoryPin = null),
                  child: const Text('I saved the fingerprint'),
                ),
              ],
            ],
            TextButton(
              onPressed: () => run((t) async {
                await vault.disconnectDrive(privilegedCredential);
                if (mounted && t == epoch && syncNow != null) {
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
        )
      else if (widget.runtimeConfig || driveReady)
        driveNotice(
          !driveReady
              ? driveUnavailable
              : !writable
              ? 'Unlock the original vault with your primary credential to upload.'
              : 'Add a backup key in Vault settings and verify a backup to enable Drive.',
        ),
      ExpansionTile(
        title: const Text('Vault settings'),
        leading: const Icon(Icons.settings),
        subtitle: const Text('Keys, lock, sync and maintenance'),
        initiallyExpanded: review != null || pairingOpen,
        children: [
          if (canManageKeys && needsBackupKey) ...[
            const Text(
              'To add a backup key, verify your primary key again, then register a different key. For passkeys, use a separate provider. You’ll need to verify a new backup before editing again.',
            ),
            OutlinedButton(
              onPressed: () {
                // Lock before the key swap so device removal cannot cancel enrollment.
                final root = repo.text;
                lock();
                repo.text = root;
                run((t) async {
                  await vault.addBackupKey();
                  if (mounted && t == epoch) {
                    message =
                        'Backup key registered. Unlock with the primary key to make and verify a backup.';
                  }
                });
              },
              child: const Text('Add backup key'),
            ),
          ],
          if (canManageKeys && canAddRecovery) ...[
            const Text(
              'Verify your primary key to generate a recovery key. Anyone with it can open your vault. Save it offline and make a fresh backup.',
            ),
            OutlinedButton(
              onPressed: () {
                final root = repo.text;
                lock();
                repo.text = root;
                run((t) async {
                  final result = await vault.addRecoveryKey();
                  if (!mounted || t != epoch) return;
                  recoverySetup = result;
                  pending = result.secret;
                  hardwarePending = true;
                  arm();
                });
              },
              child: const Text('Add offline recovery key'),
            ),
          ],
          SwitchListTile(
            title: const Text('Lock after 1 minute instead of 5'),
            value: shortLock,
            onChanged: (value) => setState(() {
              shortLock = value;
              arm();
            }),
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
                if (Platform.isWindows && !needsBackupKey)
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
                    final r = await vault.review(privilegedCredential);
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
                          closeEntry();
                          confirmBranch = null;
                        }),
                        child: Text(
                          'View version ${v.generation} • ${v.snapshot.substring(0, 8)}',
                        ),
                      ),
                  if ((r['layouts'] as List).isNotEmpty) ...[
                    input(stage, 'New repair directory outside vault'),
                    OutlinedButton(
                      onPressed: () => run((t) async {
                        final count = await vault.stageRepair(
                          privilegedCredential,
                          stage.text,
                        );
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
          if (Platform.isWindows &&
              writable &&
              !needsBackupKey &&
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
                    await vault.rotate(
                      privilegedCredential,
                      version,
                      destination,
                      ownerPin!,
                    );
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
          if (Platform.isWindows &&
              writable &&
              !needsBackupKey &&
              ownerPin != null)
            pairing(owner: true),
        ],
      ),
      if (maintenanceMessage != null) Text(maintenanceMessage!),
      if (recoveryOnly)
        const Text(
          'Offline key • restore only. Unlock with a security key to make changes.',
        ),
      if (offlineRestore) const Text('Read-only recovery • freshness unknown'),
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
      if (target == null && writable && !conflict) ...[
        if (incoming case final document?)
          FilledButton(
            onPressed: () => run((t) async {
              if (alreadyStored(document.name)) return;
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
        Wrap(
          spacing: 10,
          runSpacing: 6,
          children: [
            FilledButton.icon(
              icon: const Icon(Icons.file_upload_outlined),
              label: const Text('Add file'),
              onPressed: () =>
                  setState(() => adding = adding == 'file' ? null : 'file'),
            ),
            OutlinedButton.icon(
              icon: const Icon(Icons.edit_note),
              label: const Text('New note'),
              onPressed: () =>
                  setState(() => adding = adding == 'note' ? null : 'note'),
            ),
          ],
        ),
        if (adding == 'file') ...[
          const Text(
            'Choose a file to encrypt. The original stays where it is.',
          ),
          input(path, 'File to import'),
          if (Platform.isWindows) browse(save: false),
          FilledButton(
            onPressed: () => run((token) async {
              if (alreadyStored(p.basename(path.text))) return;
              await vault.transfer(secret!, path.text);
              if (mounted && token == epoch) await refresh(token, null, true);
            }),
            child: const Text('Import file'),
          ),
        ],
        if (adding == 'note') ...[
          input(name, 'Note filename'),
          input(note, 'Note', lines: 3),
          OutlinedButton(
            onPressed: () => run((token) async {
              if (alreadyStored(name.text)) return;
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
      ],
      if (version == null)
        Text(
          writable
              ? 'Your vault is empty. Add a file or write a note to get started.'
              : 'There are no files in this vault.',
        )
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
            closeEntry();
          }),
        ),
        if (writable &&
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
                  recoveryOnly) {
                return;
              }
              await run((t) async {
                await vault.restoreVersion(secret!, version, head);
                if (mounted && t == epoch) await refresh(t, null, true);
              });
            },
            child: const Text('Restore version as current'),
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
              leading: const Icon(Icons.insert_drive_file_outlined),
              trailing: const Text('File actions'),
              onTap: () => setState(() {
                adding = null;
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
        if (writable && !conflict && version.head) ...[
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
          ExpansionTile(
            title: const Text('Replace contents'),
            children: [
              input(replacement, 'Replacement file path'),
              if (Platform.isWindows)
                OutlinedButton(
                  onPressed: () => run((token) async {
                    final file = await pickFile(save: false);
                    if (file != null &&
                        canChangeEntry(version, target, token)) {
                      replacement.text = file;
                    }
                  }),
                  child: const Text('Choose replacement file'),
                ),
              FilledButton(
                onPressed: () =>
                    changeEntry(version, target, source: replacement.text),
                child: const Text('Replace with file'),
              ),
            ],
          ),
          if (target.size <= 4 * 1024 * 1024)
            if (adding != 'edit')
              OutlinedButton(
                onPressed: () => run((token) async {
                  final text = await vault.readNote(secret!, version, target);
                  if (!canChangeEntry(version, target, token)) return;
                  if (text == null) {
                    message = 'This file is not a UTF-8 text note.';
                    return;
                  }
                  editedNote.text = text;
                  adding = 'edit';
                }),
                child: const Text('Edit as text'),
              )
            else ...[
              input(editedNote, 'Edit note', lines: 5),
              FilledButton(
                onPressed: () =>
                    changeEntry(version, target, text: editedNote.text),
                child: const Text('Save note'),
              ),
            ],
          OutlinedButton(
            onPressed: () => changeEntry(version, target),
            child: const Text('Delete from current version'),
          ),
        ],
        const Text(
          'Export writes an unencrypted copy. Choose a new file outside your vault.',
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
        input(path, 'Save unencrypted copy to'),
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
              closeEntry();
              message = 'Export complete.';
            }
          }),
          child: const Text('Export plaintext'),
        ),
        TextButton(
          onPressed: () => setState(() {
            if (destinationReady) clearDocuments();
            closeEntry();
          }),
          child: const Text('Cancel'),
        ),
      ],
      if (version != null)
        ExpansionTile(
          key: const ValueKey('version-tools'),
          initiallyExpanded: verified == version.snapshot,
          title: const Text('Version details and integrity'),
          children: [
            Text(
              'Stored locally • ${verified == version.snapshot ? "Verified this session" : "Integrity unchecked"}',
            ),
            Text(
              version.snapshot,
              style: Theme.of(context).textTheme.bodySmall,
            ),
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
                              privilegedCredential,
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
          ],
        ),
      OutlinedButton(
        onPressed: () => run(refresh),
        child: const Text('Refresh history'),
      ),
      if (backup.isNotEmpty)
        ExpansionTile(title: const Text('Offline backup'), children: backup),
      if (writable && versions.isNotEmpty && scrubDue)
        const Text(
          'Weekly integrity check due. Open Vault settings to run it.',
        ),
    ];
  }

  @override
  Widget build(BuildContext context) => Scaffold(
    appBar: AppBar(
      title: const Text('Cryptofile'),
      actions: [
        const DiagnosticsButton(),
        if (secret != null ||
            pending != null ||
            busy ||
            awaitingDrill ||
            justCreated ||
            recovering ||
            key.text.isNotEmpty ||
            pairingOpen ||
            incoming != null ||
            destinationReady)
          TextButton.icon(
            onPressed: lock,
            icon: const Icon(Icons.lock_outline),
            label: const Text('Lock'),
          ),
      ],
    ),
    body: Listener(
      onPointerDown: (_) => arm(),
      child: Align(
        alignment: Alignment.topCenter,
        child: ConstrainedBox(
          constraints: BoxConstraints(
            maxWidth: secret == null || needsDrill ? 560 : 840,
          ),
          child: SingleChildScrollView(
            padding: const EdgeInsets.all(20),
            child: Card.filled(
              color: Theme.of(context).colorScheme.surfaceContainerLow,
              child: Padding(
                padding: const EdgeInsets.all(16),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  spacing: 14,
                  children: [
                    if (message.isNotEmpty)
                      Semantics(liveRegion: true, child: Text(message)),
                    if (setupDecision != null) ...[
                      Text(repo.text),
                      FilledButton(
                        onPressed: () => setState(() {
                          finishSetupStep(true);
                          message = 'Follow the Windows Security prompt.';
                        }),
                        child: Text(setupButton),
                      ),
                      TextButton(
                        onPressed: () => setState(() => finishSetupStep(false)),
                        child: const Text('Cancel setup'),
                      ),
                    ] else if (busy || choosingDocument)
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
      ),
    ),
  );
}
