import init, * as core from './pkg/vault_core.js';
import { connectDrive } from './drive.mjs';
import { openDownloads } from './download.mjs';
import { joinVault } from './pairing.mjs';
import { openVaultStorage } from './storage.mjs';
import { unlockVault } from './unlock.mjs';

export async function setupVaults({ $, run, show, message, lock, download }) {
  await init();
  // Generic writes stay disabled. Only installHistory may publish paired data.
  const storage = await openVaultStorage(() => false);
  let controller, join, account, current;
  const connect = (signal, vaultId, permissionId) => connectDrive({
    localProxy: true, signal, vaultId, permissionId,
    bindAccount: () => confirm('Use the connected Google Drive account for this pairing?'),
  });
  const unlock = signal => header => unlockVault(core, storage, header, signal);

  function reset() {
    controller?.abort();
    current?.objects.free();
    current?.session.dispose();
    controller = join = account = current = undefined;
    $('pair-code').textContent = '';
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
          message(error.name === 'NotAllowedError' ? 'Passkey verification cancelled.' : failure, true);
        }
      }
    }, failure, 'file_operation_failed');
  }

  async function list() {
    const ids = await storage.pairedVaults();
    $('paired-list').replaceChildren(...ids.map(id => {
      const button = document.createElement('button');
      button.textContent = `Open vault ${id.slice(0, 8)}`;
      button.onclick = () => operation(async () => {
        const { signal } = controller = new AbortController();
        const opened = await storage.reopenHistory(core, id, unlock(signal), signal);
        display(opened, signal);
      }, 'Could not verify the saved vault. Check the enrolled passkey and local storage.');
      return button;
    }));
  }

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
      await list();
    } finally {
      invitation.free();
    }
  }, 'Pairing failed. Check the primary passkey, Drive copy and whether this vault is already paired.');

  function display(opened, signal) {
    if (signal.aborted) {
      opened.objects.free();
      opened.session.dispose();
      return;
    }
    current = opened;
    const files = opened.history[0].files;
    $('vault-files').replaceChildren(...files.map(({ name, size }) => {
      const row = document.createElement('li');
      const label = document.createElement('span');
      label.textContent = `${name} · ${size} bytes`;
      const button = document.createElement('button');
      button.textContent = 'Download';
      button.onclick = () => operation(() => restore(opened, signal, name),
        'Download failed. Reconnect the original Drive account and check the file is still available.');
      const save = document.createElement('button');
      save.textContent = 'Save offline';
      save.onclick = () => operation(() => restore(opened, signal, name, true),
        'Could not save the encrypted file. Check Drive access and available browser storage.');
      row.append(label, button, save);
      return row;
    }));
    show('snapshot', `Verified revision ${opened.history[0].generation} · ${files.length} files`);
  }

  async function restore({ session, objects, head, permissionId, inventory }, signal, name, saveOffline = false) {
    const id = session.vault_id();
    const encrypted = saveOffline ? new Map() : null;
    let fetchObject;
    async function stage(hash) {
      if (!inventory.has(hash)) throw Error();
      let bytes = saveOffline ? null : await storage.read(id, hash);
      signal.throwIfAborted();
      if (!bytes) {
        fetchObject ??= await openDownloads(await connect(signal, id, permissionId), { head: () => head }, id);
        bytes = await fetchObject(hash);
        signal.throwIfAborted();
      }
      if (objects.add(bytes, false) !== hash) throw Error();
      encrypted?.set(hash, bytes);
    }
    try {
      await stage(session.file_manifest(objects, head, name));
      for (const hash of new Set(JSON.parse(session.file_chunks(objects, head, name)))) await stage(hash);
      signal.throwIfAborted();
      const bytes = session.restore_snapshot(objects, head, name);
      try {
        if (!saveOffline) download(new Blob([bytes]), name);
      } finally {
        bytes.fill(0);
      }
      if (saveOffline) {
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
  return { lock: reset, comparing: () => !!join, active: () => !!controller };
}
