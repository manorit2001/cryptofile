import { backupArchive } from './archive.mjs';
import { openDriveHistory, syncVault, SyncError } from './sync.mjs';
import init, * as core from './pkg/vault_core.js';
import { connectDrive } from './drive.mjs';
import { openDownloads } from './download.mjs';
import { joinVault } from './pairing.mjs';
import { openVaultStorage } from './storage.mjs';
import { openBackup, recoverVault, unlockVault, verifyBackup } from './unlock.mjs';

export async function setupVaults({ $, run, show, message, lock, download }) {
  await init();
  // Paired revisions use the signed history path. Disable generic writes.
  const storage = await openVaultStorage(() => false);
  let controller, join, account, current;
  const connect = (signal, vaultId, permissionId) => connectDrive({
    localProxy: true, signal, vaultId, permissionId,
    bindAccount: () => confirm('Use the connected Google Drive account for this vault?'),
  });
  const unlock = (signal, writer = false, evidence) => header =>
    unlockVault(core, storage, header, signal, false, writer, evidence);

  async function checkpoint(action, { session, head }, signal, next) {
    const response = await fetch('/vault/checkpoint', {
      method: 'POST', cache: 'no-store', redirect: 'error', signal,
      headers: { 'Content-Type': 'application/json', 'X-Cryptofile': '1' },
      body: JSON.stringify({ action, vault: session.vault_id(), header: session.header_id(), head, next }),
    });
    if (!response.ok) throw Error();
    const result = await response.json();
    if (result.ok !== true) throw Error();
    signal.throwIfAborted();
    return result;
  }

  async function enableWriterOption(opened, signal, paired = false) {
    try {
      const status = await fetch('/drive/status', { cache: 'no-store', signal });
      if (!status.ok || (await status.json()).writerEnabled !== true) return;
      signal.throwIfAborted();
      // Finish only accepts the exact reserved head or an already committed one.
      await checkpoint(paired ? 'pair' : 'finish', opened, signal);
      if (current === opened) {
        $('drill-proof').hidden = !core.has_backup(opened.header);
        $('edit-vault').hidden = false;
      }
    } catch {
      if (!signal.aborted && current === opened) message('Read-only snapshot. Local writer checkpoint unavailable.');
    }
  }

  function reset() {
    controller?.abort();
    current?.objects.free();
    current?.session.dispose();
    controller = join = account = current = undefined;
    $('backup-download').hidden = true;
    $('drill-proof').hidden = $('edit-vault').hidden = $('local-edits').hidden = true;
    $('vault-import').value = '';
    for (const details of $('paired').querySelectorAll('details')) details.open = false;
    $('drive-vault-list').replaceChildren();
    $('pair-code').textContent = '';
    $('vault-revision').replaceChildren();
    $('vault-files').replaceChildren();
  }

  function operation(task, failure) {
    return run(async () => {
      const pending = task();
      const owner = controller;
      try { await pending; }
      catch (error) {
        if (controller && controller === owner && !controller.signal.aborted) {
          lock();
          message(error instanceof SyncError ? error.message : error.name === 'NotAllowedError' ? 'Passkey verification cancelled.' : failure, true);
        }
      }
    }, failure, 'file_operation_failed');
  }

  async function list() {
    const ids = await storage.pairedVaults();
    const rows = await Promise.all(ids.map(async id => {
      const row = document.createElement('div');
      function action(text, mode, input, parent = row) {
        const button = document.createElement('button');
        button.textContent = text;
        button.disabled = !!controller;
        button.onclick = () => operation(async () => {
          const { signal } = controller = new AbortController();
          const secret = input && new TextEncoder().encode(input.value);
          for (const field of $('paired').querySelectorAll('input')) field.value = '';
          try {
            const opened = await storage.reopenHistory(core, id, header => secret
              ? recoverVault(core, header, secret, signal)
              : unlockVault(core, storage, header, signal, mode === 'backup'), signal);
            opened.recoveryOnly = mode !== 'primary';
            display(opened, signal);
            if (mode === 'primary') await enableWriterOption(opened, signal);
          } finally {
            secret?.fill(0);
          }
        }, 'Could not verify the saved vault. Check the enrolled credential and local storage.');
        parent.append(button);
      }
      action(`Open vault ${id.slice(0, 8)}`, 'primary');
      try {
        const header = await storage.pairedHeader(id);
        if (core.has_backup(header)) action('Open with backup passkey', 'backup');
        if (location.hostname === 'localhost' && core.has_recovery(header)) {
          const details = document.createElement('details');
          const summary = document.createElement('summary');
          summary.textContent = 'Use offline recovery key';
          const input = document.createElement('input');
          input.type = 'password';
          input.autocomplete = 'off';
          input.maxLength = 64;
          input.setAttribute('aria-label', '64-digit hexadecimal recovery key');
          details.append(summary, input);
          details.ontoggle = () => { if (!details.open) input.value = ''; };
          row.append(details);
          action('Recover read-only', 'recovery', input, details);
        }
      } catch { /* A damaged checkpoint must not hide other vaults. */ }
      return row;
    }));
    $('paired-list').replaceChildren(...rows);
  }

  const folder = $('native-backup');
  folder.hidden = location.hostname !== 'localhost';
  folder.ontoggle = () => {
    if (!folder.open) $('backup-key').value = $('backup-folder').value = '';
  };
  $('backup-method').onchange = () => {
    $('backup-key').value = '';
    $('backup-key-label').hidden = $('backup-method').value !== 'recovery';
  };
  const restoreFolder = repair => operation(async () => {
    const files = Array.from($('backup-folder').files);
    const mode = $('backup-method').value;
    if (!files.length) return message('Choose the folder containing the native backup header and refs.', true);
    const { signal } = controller = new AbortController();
    const secret = new TextEncoder().encode($('backup-key').value);
    for (const field of $('paired').querySelectorAll('input')) field.value = '';
    try {
      display(await openBackup(core, storage, files, signal, mode, secret, repair), signal);
    } finally {
      secret.fill(0);
    }
  }, repair ? 'Could not repair this backup. Check the credential, layout files and available shards. No copy was exported.' :
    'Could not verify the native backup. Check the credential and complete folder, or use the native app for large backups.');

  $('backup-open').onclick = () => restoreFolder(false);
  $('backup-repair').onclick = () => restoreFolder(true);
  $('backup-download').onclick = () => operation(async () => {
    download(backupArchive(current.repairedFiles()), 'repaired-backup.zip');
    message('Extract the encrypted backup into a new folder. Keep the original until you verify the copy.');
  }, 'Could not package the repaired backup.');

  $('find-vaults').onclick = () => operation(async () => {
    const { signal } = controller = new AbortController();
    const drive = await connect(signal);
    const saved = new Set(await storage.pairedVaults());
    const ids = (await drive.vaults()).filter(id => !saved.has(id));
    signal.throwIfAborted();
    if (!ids.length) {
      reset();
      return message('No new vaults found. Open a saved vault or pair with another device.');
    }
    account = drive.permissionId;
    for (const id of ids) {
      const button = document.createElement('button');
      button.textContent = `Unlock ${id}`;
      button.onclick = () => operation(async () => {
        const scoped = await connect(signal, id, account);
        const headers = await scoped.headers();
        if (!headers.size || headers.size > 64) throw Error();
        const candidates = new Map();
        for (const [digest, remote] of headers) candidates.set(digest, await scoped.retrieveHeader(remote));
        signal.throwIfAborted();
        const header = core.select_drive_header(id, candidates);
        const opened = await storage.installHistory(core, { header: () => header },
          session => openDriveHistory(core, scoped, session, header, signal), unlock(signal), signal, account);
        display(opened, signal);
        $('drive-vault-list').replaceChildren();
        await enableWriterOption(opened, signal, true);
        await list();
      }, 'Could not verify this vault. Check the primary YubiKey or pair with another device.');
      $('drive-vault-list').append(button);
    }
    show('drive-vaults', 'Choose a vault to unlock with your primary YubiKey.');
  }, 'Could not list vaults. Check the connected Drive account.');

  $('pair').onclick = () => operation(async () => {
    const { signal } = controller = new AbortController();
    const drive = await connect(signal);
    const pending = await joinVault(core, drive, signal);
    signal.throwIfAborted();
    if (!pending) {
      reset();
      return message('Start pairing on the other device using this same Drive account, then try again.');
    }
    account = drive.permissionId;
    join = pending;
    $('pair-code').textContent = pending.code;
    show('compare', 'Approve only if the codes match exactly.');
  }, 'Could not join pairing. Check the Drive account and start a fresh offer.');

  $('receive').onclick = () => operation(async () => {
    const { signal } = controller;
    const invitation = await join.receive();
    if (signal.aborted) { invitation?.free(); return; }
    if (!invitation) return message('Waiting for approval. Approve on the other device, then continue.');
    join = undefined;
    try {
      const opened = await storage.installHistory(core, invitation, async session => {
        const id = session.vault_id();
        const fetchObject = await openDownloads(await connect(signal, id, account), invitation, id);
        const announcement = await fetchObject(invitation.announcement());
        signal.throwIfAborted();
        const inventory = new Set(JSON.parse(session.verify_announcement(announcement, invitation)));
        async function* history() {
          const revisions = new Set([invitation.head()]);
          for (const hash of revisions) {
            if (!inventory.has(hash)) throw Error();
            const bytes = await fetchObject(hash);
            signal.throwIfAborted();
            for (const parent of JSON.parse(session.snapshot_parents(bytes, hash))) revisions.add(parent);
            if (revisions.size > 4096) throw Error();
            yield bytes;
          }
        }
        return { inventory, revisions: history() };
      }, unlock(signal), signal, account);
      display(opened, signal);
      await enableWriterOption(opened, signal, true);
      await list();
    } finally {
      invitation.free();
    }
  }, 'Pairing failed. Check the primary passkey, Drive copy and whether this vault is already paired.');

  $('edit-vault').onclick = () => operation(async () => {
    const { signal } = controller;
    const original = current;
    await checkpoint('check', original, signal);
    let evidence, opened;
    if (core.has_backup(original.header)) {
      const [file] = $('drill-receipt').files;
      const files = Array.from($('drill-copy').files);
      if (!files.length || file?.size !== 64) return message('Select the native backup folder and its matching vault receipt.', true);
      $('drill-receipt').value = $('drill-copy').value = '';
      const receipt = new Uint8Array(await file.arrayBuffer());
      const drill = await verifyBackup(core, storage, original.header, files, signal);
      evidence = { receipt, drill };
    }
    try {
      opened = await storage.reopenHistory(core, original.session.vault_id(), unlock(signal, true, evidence), signal);
    } finally {
      if (evidence?.drill) evidence.drill.free();
    }
    try {
      if (original.head !== opened.head || original.session.header_id() !== opened.session.header_id()) throw Error();
      await checkpoint('check', opened, signal);
    } catch (error) {
      opened.objects.free();
      opened.session.dispose();
      throw error;
    }
    original.objects.free();
    original.session.dispose();
    opened.writable = true;
    display(opened, signal);
  }, 'Local editing requires the primary passkey, a matching checkpoint and a supported backup configuration.');

  $('vault-sync').onclick = () => operation(async () => {
    const { signal } = controller;
    const opened = current;
    const drive = await connect(signal, opened.session.vault_id(), opened.permissionId);
    const result = await syncVault(core, storage, drive, opened, checkpoint, signal,
      latest => confirm(`Publish revision ${latest.generation} (${latest.files.length} files) and its encrypted history to Drive?`));
    signal.throwIfAborted();
    display(opened, signal);
    message(result);
  }, 'Drive sync could not be verified. Reopen the vault and retry with the original account.');

  async function change(kind, name, file, target = '') {
    const { signal } = controller;
    const opened = current;
    if (!opened.writable || file?.size > 64 * 1024 * 1024) throw Error();
    await checkpoint('check', opened, signal);
    const data = file instanceof Uint8Array ? file
      : file ? new Uint8Array(await file.arrayBuffer()) : new Uint8Array();
    let revision;
    try {
      signal.throwIfAborted();
      revision = opened.session.edit(opened.objects, opened.head, kind, name, target, data);
    } finally {
      data.fill(0);
    }
    const encrypted = new Map();
    let head, history;
    try {
      head = revision.head();
      for (const id of JSON.parse(revision.ids())) encrypted.set(id, revision.take(id));
      if (opened.objects.add(encrypted.get(head), true) !== head) throw Error();
      history = JSON.parse(opened.session.verify_history(opened.objects, head));
    } finally {
      revision.free();
    }
    await checkpoint('prepare', opened, signal, head);
    await storage.commitRevision(opened.session.vault_id(), opened.head, head, history[0].generation, encrypted, signal);
    opened.head = head;
    opened.history = history;
    for (const id of encrypted.keys()) opened.inventory.add(id);
    await checkpoint('finish', opened, signal);
    display(opened, signal);
    message(`Saved revision ${history[0].generation} locally. Drive has not been updated.`);
  }

  const editFailure = 'Could not confirm the local revision. Reopen and check the saved files before retrying.';
  $('vault-import').onchange = () => {
    const [file] = $('vault-import').files;
    $('vault-import').value = '';
    if (!file || !current?.writable) return;
    if (file.size > 64 * 1024 * 1024) return message('Choose a file up to 64 MiB.', true);
    const exists = current.history[0].files.some(entry => entry.name === file.name);
    if (exists && !confirm(`Replace ${file.name} in the local vault?`)) return;
    return operation(() => change(exists ? 'replace' : 'add', file.name, file), editFailure);
  };

  function display(opened, signal) {
    if (signal.aborted) {
      opened.objects.free();
      opened.session.dispose();
      return;
    }
    current = opened;
    $('drill-proof').hidden = $('edit-vault').hidden = true;
    $('backup-download').hidden = !opened.repairedFiles;
    $('vault-history').hidden = opened.history.length < 2;
    $('vault-revision').replaceChildren(...opened.history.map(({ generation, changed }, index) =>
      new Option(`${index || opened.standalone ? '' : 'Latest · '}${generation} · ${changed}`, String(index))));
    showRevision(opened, signal, 0);
  }

  $('vault-revision').onchange = () => operation(async () => {
    const index = Number($('vault-revision').value);
    if (!current.standalone) current.objects.select_revision(current.head, current.history[index].snapshot);
    showRevision(current, controller.signal, index);
  }, 'Could not verify the selected revision.');

  function showRevision(opened, signal, index) {
    const { generation, files } = opened.history[index];
    if (opened.standalone) opened.revision = opened.history[index].snapshot;
    $('local-edits').hidden = !opened.writable || index !== 0;
    $('vault-files').replaceChildren(...files.map(({ name, size }) => {
      const row = document.createElement('li');
      const label = document.createElement('span');
      label.textContent = `${name} · ${size} bytes`;
      const button = document.createElement('button');
      button.textContent = 'Download';
      button.onclick = () => operation(() => restore(opened, signal, name),
        opened.standalone ? 'Could not restore this file. Try the native app for large files.' :
        opened.recoveryOnly ? 'Recovery requires a verified copy saved offline in this browser.' :
          'Download failed. Reconnect the original Drive account and check the file is still available.');
      const save = document.createElement('button');
      save.textContent = 'Save offline';
      save.onclick = () => operation(() => restore(opened, signal, name, true),
        'Could not save the encrypted file. Check Drive access and available browser storage.');
      row.append(label, button);
      if (!opened.recoveryOnly) row.append(save);
      if (opened.writable && index !== 0) {
        const recover = document.createElement('button');
        recover.textContent = 'Restore to latest';
        recover.onclick = () => {
          const exists = opened.history[0].files.some(entry => entry.name === name);
          if (!confirm(`${exists ? 'Replace' : 'Restore'} ${name} in a new local revision?`)) return;
          return operation(() => restore(opened, signal, name, false, exists ? 'replace' : 'add'), editFailure);
        };
        row.append(recover);
      }
      if (opened.writable && index === 0) {
        const rename = document.createElement('button');
        rename.textContent = 'Rename';
        rename.onclick = () => {
          const target = prompt('New file name', name);
          if (target && target !== name) return operation(() => change('rename', name, null, target), editFailure);
        };
        const remove = document.createElement('button');
        remove.textContent = 'Delete';
        remove.onclick = () => {
          if (confirm(`Delete ${name} from the local revision?`)) return operation(() => change('delete', name), editFailure);
        };
        row.append(rename, remove);
      }
      for (const action of row.querySelectorAll('button')) action.disabled = true;
      return row;
    }));
    show('snapshot', opened.recoveryOnly ? `Read-only recovery · Saved revision ${generation} · Freshness unknown` :
      `Verified revision ${generation} · ${files.length} files`);
  }

  async function restore({ session, objects, head, permissionId, inventory, recoveryOnly, revision }, signal, name, saveOffline = false, recover) {
    if (revision) {
      signal.throwIfAborted();
      const bytes = session.restore_backup_file(objects, revision, name);
      try { download(new Blob([bytes]), name); }
      finally { bytes.fill(0); }
      return message('Downloaded an unencrypted copy.');
    }
    const id = session.vault_id();
    const encrypted = saveOffline ? new Map() : null;
    let fetchObject;
    async function stage(hash) {
      if (!inventory.has(hash)) throw Error();
      let bytes = await storage.read(id, hash);
      signal.throwIfAborted();
      if (!bytes) {
        if (recoveryOnly) throw Error();
        fetchObject ??= await openDownloads(await connect(signal, id, permissionId), { head: () => head }, id);
        bytes = await fetchObject(hash);
        encrypted?.set(hash, bytes);
        signal.throwIfAborted();
      }
      if (objects.add(bytes, false) !== hash) throw Error();
    }
    try {
      await stage(session.file_manifest(objects, head, name));
      for (const hash of new Set(JSON.parse(session.file_chunks(objects, head, name)))) await stage(hash);
      signal.throwIfAborted();
      const bytes = session.restore_snapshot(objects, head, name);
      try {
        if (recover) {
          objects.clear_files();
          return await change(recover, name, bytes);
        }
        if (!saveOffline) download(new Blob([bytes]), name);
      } finally {
        bytes.fill(0);
      }
      if (encrypted?.size) {
        await storage.cacheFile(id, head, encrypted, signal);
        signal.throwIfAborted();
      }
    } finally {
      if (!signal.aborted) objects.clear_files();
    }
    message(saveOffline ? 'Saved an encrypted copy in this browser.' : 'Downloaded an unencrypted copy.');
  }

  $('vault-lock').onclick = lock;
  await list();
  return { lock: reset, comparing: () => !!join || !$('drive-vaults').hidden, active: () => !!controller };
}
