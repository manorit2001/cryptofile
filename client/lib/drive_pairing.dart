part of 'main.dart';

extension _DrivePairing on _HomeState {
  Future<String?> authorizeDrive(int token, String url) async {
    authorizingDrive = true;
    try {
      final callback = await _HomeState.oauth.invokeMethod<String>(
        'authorize',
        url,
      );
      return mounted &&
              token == epoch &&
              callback != null &&
              callback.isNotEmpty
          ? callback
          : null;
    } finally {
      if (token == epoch) authorizingDrive = false;
    }
  }

  Future<bool> pairPrompt(
    String instructions,
    String action, {
    String? code,
  }) async {
    try {
      final dialog = DialogRoute<bool>(
        context: context,
        builder: (context) {
          return AlertDialog(
            scrollable: true,
            title: Text(code == null ? 'Add device' : 'Compare codes'),
            content: Column(
              mainAxisSize: MainAxisSize.min,
              spacing: 16,
              children: [
                Text(instructions),
                if (code != null)
                  Text(
                    code,
                    textDirection: TextDirection.ltr,
                    style: Theme.of(context).textTheme.titleLarge,
                  ),
              ],
            ),
            actions: [
              TextButton(
                onPressed: () => Navigator.pop(context, false),
                child: const Text('Cancel'),
              ),
              FilledButton(
                onPressed: () {
                  arm();
                  Navigator.pop(context, true);
                },
                child: Text(action),
              ),
            ],
          );
        },
      );
      pairingDialog = dialog;
      return await Navigator.of(context).push(dialog) ?? false;
    } finally {
      pairingDialog = null;
    }
  }

  Future<String?> chooseDriveVault(List<String> ids) async {
    final dialog = DialogRoute<String>(
      context: context,
      builder: (context) => AlertDialog(
        scrollable: true,
        title: const Text('Choose a Drive vault'),
        content: Column(
          mainAxisSize: MainAxisSize.min,
          children: [
            if (ids.isEmpty)
              const Text('No vaults found on this Google account.'),
            for (final id in ids)
              ListTile(
                title: Text(id),
                onTap: () => Navigator.pop(context, id),
              ),
          ],
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(context),
            child: const Text('Cancel'),
          ),
          TextButton(
            onPressed: () => Navigator.pop(context, 'invite'),
            child: const Text('Pair with another device'),
          ),
        ],
      ),
    );
    pairingDialog = dialog;
    try {
      return await Navigator.of(context).push(dialog);
    } finally {
      pairingDialog = null;
    }
  }

  Future<void> pairDrive(int token, {required bool owner}) async {
    final root = owner ? repo.text : widget.root ?? pairDestination.text.trim();
    final transport = widget.transport;
    bool active() => mounted && token == epoch;
    if (!owner &&
        (!p.isAbsolute(root) ||
            await FileSystemEntity.type(root, followLinks: false) !=
                FileSystemEntityType.notFound)) {
      if (active()) {
        message = widget.root == null
            ? 'Choose a new folder that does not exist yet.'
            : 'A local vault already exists. Unlock it to continue.';
      }
      return;
    }
    if (!active()) return;
    Future<Map<String, dynamic>> request(
      String op, [
      Map<String, Object> fields = const {},
    ]) async {
      if (!active()) throw const VaultError();
      final result = await transport(root, {'op': op, ...fields});
      if (!active() || result['ok'] != true) throw const VaultError();
      return result;
    }

    if (!owner) {
      pairingTarget = true;
      timer?.cancel();
      timer = Timer(const Duration(minutes: 10), lock);
    }
    var complete = false;
    try {
      Map<String, dynamic> result;
      var compareCodes = owner;
      if (owner) {
        await request('pair-offer', {
          'hardware': hardwareRole!,
          'header': syncHeader!,
        });
        do {
          if (!active()) return;
          if (!await pairPrompt(
            'On the new device, choose Open from Google Drive and sign in with the same account. Choose Pair with another device. Check when its code appears. Setup expires after 10 minutes.',
            'Check for device',
          )) {
            return;
          }
          result = await request('pair-check');
        } while (result['waiting'] == true);
      } else {
        String? callback;
        if (mobileOAuth) {
          final url = (await request('pair-begin'))['url'];
          if (url is! String || url.isEmpty) throw const VaultError();
          callback = await authorizeDrive(token, url);
          if (callback == null) return;
        }
        final ids = (await request('pair-list', {'data': ?callback}))['vaults'];
        final validId = RegExp(r'^[0-9a-f]{32}$');
        if (ids is! List ||
            ids.any((id) => id is! String || !validId.hasMatch(id))) {
          throw const VaultError();
        }
        if (!active()) return;
        final selection = await chooseDriveVault(ids.cast<String>());
        if (selection == null) return;
        compareCodes = selection == 'invite';
        result = compareCodes
            ? await request('pair-invite')
            : await request('pair-select', {'data': selection});
      }
      if (compareCodes) {
        final code = result['code'];
        if (code is! String ||
            !RegExp(r'^[A-F0-9]{4}( [A-F0-9]{4}){5}$').hasMatch(code)) {
          throw const VaultError();
        }
        if (owner) {
          if (!await pairPrompt(
            'Compare every group on both devices. Approve access to this vault only if all six match. Otherwise cancel.',
            'Codes match',
            code: code,
          )) {
            return;
          }
          await request('pair-send');
          message = 'Device approved. Finish setup on the new device.';
        } else {
          var waiting = false;
          do {
            if (!active()) return;
            if (!await pairPrompt(
              '${waiting ? 'Waiting for approval. ' : ''}Choose Check for device on the other device. Compare all six groups on both screens. If they match, approve there first, then continue here with your primary credential. Otherwise cancel.',
              'Codes match',
              code: code,
            )) {
              return;
            }
            result = await request('pair-receive');
            waiting = result['waiting'] == true;
          } while (waiting);
        }
      }
      if (!owner) {
        if (result['ready'] != true) throw const VaultError();
        final session = Vault(root, transport);
        unlockingHardware = true;
        // The vault download can outlast the setup window.
        timer?.cancel();
        final versions = await session.finishPair();
        if (!active()) return;
        final lifecycle = WidgetsBinding.instance.lifecycleState;
        if (lifecycle == AppLifecycleState.hidden ||
            lifecycle == AppLifecycleState.paused) {
          lock();
          return;
        }
        repo.text = root;
        pairDestination.clear();
        applySession(session, versions, 'primary', 'primary');
        recovering = offlineRecovery = false;
        message = 'Vault opened. Reconnect Google Drive for ongoing sync.';
      }
      complete = true;
    } catch (error) {
      _actionFailed(error);
      if (active()) {
        message = owner
            ? 'Could not add the device. Sync one current version to Drive and try again within 10 minutes.'
            : 'Could not open the vault. Check the account, primary credential and new folder, then try again.';
      }
    } finally {
      if (!complete) {
        try {
          await transport(root, {'op': 'pair-cancel'});
        } catch (error) {
          _actionFailed(error);
        }
      }
      pairingTarget = false;
      if (!owner && active()) arm();
    }
  }
}
