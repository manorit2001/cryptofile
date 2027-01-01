part of 'main.dart';

extension _Onboarding on _HomeState {
  List<Widget> onboarding(StateSetter update) {
    final recent =
        widget.root == null &&
        !Platform.isAndroid &&
        !Platform.isIOS &&
        !creating &&
        !justCreated &&
        pending == null &&
        !awaitingDrill &&
        !offlineRestore;
    final form = Material(
      color: Colors.white,
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(22),
        side: const BorderSide(color: Color(0xffdbe4e8)),
      ),
      child: Padding(
        padding: EdgeInsets.all(
          MediaQuery.sizeOf(context).width < 480 ? 16 : 28,
        ),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          spacing: 16,
          children: _fields(update),
        ),
      ),
    );
    if (!recent) {
      return [
        Center(
          child: ConstrainedBox(
            constraints: const BoxConstraints(maxWidth: 640),
            child: form,
          ),
        ),
      ];
    }
    final history = _recentVaults();
    return [
      LayoutBuilder(
        builder: (context, constraints) {
          if (constraints.maxWidth < 780) {
            return Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              spacing: 24,
              children: [form, history],
            );
          }
          return Row(
            crossAxisAlignment: CrossAxisAlignment.start,
            spacing: 32,
            children: [
              Expanded(flex: 6, child: form),
              Expanded(flex: 5, child: history),
            ],
          );
        },
      ),
    ];
  }

  Widget _recentVaults() => ListenableBuilder(
    listenable: recentVaults,
    builder: (context, _) {
      final paths = recentVaults.paths;
      final enabled = recentVaults.enabled;
      return Padding(
        padding: const EdgeInsets.symmetric(vertical: 12),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          spacing: 12,
          children: [
            Wrap(
              alignment: WrapAlignment.spaceBetween,
              crossAxisAlignment: WrapCrossAlignment.center,
              children: [
                heading('Recent vaults'),
                if (paths.isNotEmpty)
                  TextButton(
                    onPressed: recentVaults.clear,
                    child: const Text('Clear history'),
                  ),
              ],
            ),
            if (recentVaults.saveFailed)
              Semantics(
                liveRegion: true,
                child: Text(
                  'Couldn’t save recent vaults. Previously saved folders may still appear after restarting.',
                  style: TextStyle(color: Theme.of(context).colorScheme.error),
                ),
              ),
            if (paths.isEmpty)
              Container(
                padding: const EdgeInsets.all(24),
                decoration: BoxDecoration(
                  color: const Color(0xff102a3c),
                  borderRadius: BorderRadius.circular(18),
                ),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  spacing: 12,
                  children: [
                    Icon(
                      enabled
                          ? Icons.folder_open_outlined
                          : Icons.visibility_off_outlined,
                      color: const Color(0xff5ce4bf),
                      size: 36,
                    ),
                    Text(
                      enabled ? 'No recent vaults' : 'History is off',
                      style: const TextStyle(
                        fontSize: 20,
                        fontWeight: FontWeight.w700,
                        color: Colors.white,
                      ),
                    ),
                    Text(
                      enabled
                          ? 'Unlock a vault to add its folder here. Next time, select it to fill in the path.'
                          : 'You can still open any vault by entering its folder path.',
                      style: const TextStyle(
                        color: Color(0xffd7e6ec),
                        height: 1.5,
                      ),
                    ),
                  ],
                ),
              ),
            for (final location in paths)
              Material(
                color: Colors.white,
                borderRadius: BorderRadius.circular(14),
                child: Row(
                  children: [
                    Expanded(
                      child: Tooltip(
                        message: location,
                        child: InkWell(
                          borderRadius: BorderRadius.circular(14),
                          onTap: () {
                            FocusScope.of(context).unfocus();
                            Scrollable.maybeOf(context)?.position.jumpTo(0);
                            lock();
                            repo.text = location;
                            message = '';
                          },
                          child: Padding(
                            padding: const EdgeInsets.all(14),
                            child: Row(
                              spacing: 12,
                              children: [
                                const Icon(
                                  Icons.folder_outlined,
                                  color: Color(0xff007961),
                                ),
                                Expanded(
                                  child: Column(
                                    crossAxisAlignment:
                                        CrossAxisAlignment.start,
                                    spacing: 4,
                                    children: [
                                      Text(
                                        p.basename(location),
                                        maxLines: 1,
                                        overflow: TextOverflow.ellipsis,
                                        style: const TextStyle(
                                          fontWeight: FontWeight.w700,
                                          fontSize: 16,
                                        ),
                                      ),
                                      Text(
                                        location,
                                        maxLines: 1,
                                        overflow: TextOverflow.ellipsis,
                                        textDirection: TextDirection.ltr,
                                        style: Theme.of(
                                          context,
                                        ).textTheme.bodySmall,
                                      ),
                                    ],
                                  ),
                                ),
                              ],
                            ),
                          ),
                        ),
                      ),
                    ),
                    IconButton(
                      tooltip: 'Forget $location',
                      onPressed: () => recentVaults.forget(location),
                      icon: const Icon(Icons.close, size: 20),
                    ),
                  ],
                ),
              ),
            SwitchListTile(
              contentPadding: EdgeInsets.zero,
              title: const Text('Remember vault folders'),
              subtitle: const Text(
                'Folder paths are visible here while locked. Turning this off clears local history. Vault files stay in place.',
              ),
              value: enabled,
              onChanged: recentVaults.setEnabled,
            ),
          ],
        ),
      );
    },
  );

  List<Widget> _fields(StateSetter setState) {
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
          if (!passkeys)
            const Text(
              'Direct mode requires a native app and the enrolled security key. '
              'It cannot unlock a vault in the browser. Using the same key across '
              'Windows and Linux, Android or iOS has not been verified.',
            ),
          SwitchListTile(
            contentPadding: EdgeInsets.zero,
            title: const Text('Set up two keys now'),
            subtitle: const Text(
              'Optional. You can add a backup later in Vault settings. Drive sync works with one primary key when available.',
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
                  ? 'Optional. Without recovery, if you lose your only key your files are permanently lost, even with a Drive copy.'
                  : 'Optional. Without it, losing both security keys means losing access.',
            ),
            value: offlineRecovery,
            onChanged: (v) => setState(() => offlineRecovery = v),
          ),
          if (defaultTargetPlatform == TargetPlatform.windows)
            const Text(
              'After registration, select Verify before each Windows prompt. Each key needs two checks. Offline recovery adds one more.',
            )
          else if (widget.transport is SetupTransport &&
              !(defaultTargetPlatform == TargetPlatform.linux && passkeys))
            const Text(
              'After registration, select Verify before each prompt. Each key needs two checks. Offline recovery adds one more.',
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
      if (!creating &&
          pending == null &&
          !justCreated &&
          !offlineRestore &&
          driveReady &&
          hardwareReady)
        ExpansionTile(
          leading: const Icon(Icons.devices),
          title: const Text('Open from Google Drive'),
          children: [
            const Text(
              'Sign in to Google Drive, choose a vault and unlock it with your primary credential. Setup expires after 10 minutes.',
            ),
            if (widget.root == null)
              folder(
                pairDestination,
                'New vault folder',
                suggested: 'Cryptofile Vault',
              ),
            FilledButton(
              onPressed: () => run((token) => pairDrive(token, owner: false)),
              child: const Text('Find vaults on Google Drive'),
            ),
          ],
        ),
      if (widget.runtimeConfig &&
          pending == null &&
          !justCreated &&
          (creating || !driveReady || mobileOAuth || widget.root != null))
        driveNotice(
          !driveReady
              ? driveUnavailable
              : creating
              ? 'Select Open vault to restore a Drive backup. Connect after setup to upload.'
              : 'Unlock a local vault to connect Drive, or open a synced vault from Drive. Recovery kits require desktop.',
        ),
      if (recoverySetup != null)
        TextButton(onPressed: lock, child: const Text('Cancel and lock')),
      if (!creating &&
          pending == null &&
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
      if (!creating && pending == null && !justCreated) ...[
        if (mobileDocuments) ...[
          Text(
            Platform.isIOS
                ? 'Choose a file to import or replace contents, or a folder for a new plaintext copy. Limit: 4 MiB.'
                : 'Choose a file or a new plaintext destination before unlocking. Limit: 4 MiB. Cancelling may leave an empty destination.',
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
                'Owner setup: use a separate full backup, the current head ID and the primary security key. Keep the original backup offline. If prompted, verify a new backup before editing.',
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
                      'Owner copy verified. Unlock with your primary key. Complete the backup check if prompted.',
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
}
