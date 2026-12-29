import { recordDiagnostic, browserDiagnostics, clearBrowserDiagnostics } from './diagnostics.mjs';
import { random, encode, decode, limit, createLocker, encryptFiles, openLocker, headerOf } from './crypto.mjs';

const $ = id => document.getElementById(id);
const sections = document.querySelectorAll('section');
let vaults;
let db, adapter, record, incoming, setup, session, active, timer;
function message(text, error = false) {
  $('status').textContent = text;
  $('status').className = error ? 'error' : '';
  if (error) $('status').focus();
}
function show(page, text) {
  for (const section of sections) section.hidden = section.id !== page;
  $('recover').hidden = page !== 'locked' && page !== 'recover';
  $('cancel').hidden = !['setup', 'enroll', 'recover'].includes(page);
  $('drive-backups').replaceChildren();
  $('paired').hidden = !vaults || !['home', 'locked'].includes(page);
  $('drive').hidden = !['home', 'locked', 'open'].includes(page);
  message(text);
}
function idle() {
  clearTimeout(timer);
  if (session || setup || active || incoming || vaults?.active() || $('paired').querySelector('input:focus, details[open]')) timer = setTimeout(lock, 300000);
}
function lock() {
  vaults?.lock();
  adapter?.cancel();
  $('drive-auto').checked = false;
  $('drive-pending').hidden = true;
  active = session = incoming = undefined;
  setup?.recovery.fill(0);
  setup = undefined;
  clearTimeout(timer);
  $('list').replaceChildren();
  $('usage').textContent = $('key').textContent = '';
  for (const input of document.querySelectorAll('input')) input.value = '';
  $('restore').textContent = 'Unlock with recovery key';
  show(record ? 'locked' : 'home', record ? 'Verify to view your files.' : 'Local only · No cloud sync');
  busy(false);
  driveStatus();
}
function busy(value) {
  for (const el of document.querySelectorAll('button, input, select')) {
    if (!['lock', 'cancel', 'vault-lock'].includes(el.id)) el.disabled = value;
  }
  if (value) {
    $('cancel').hidden = !!session;
    message('Working… Follow any prompts on your device.');
  }
}
function guard(token) {
  if (active !== token || document.hidden) throw Error();
}
async function run(task, failure, event) {
  if (active) return;
  const token = active = {};
  busy(true);
  idle();
  try { await task(token); }
  catch (error) {
    if (active === token) {
      recordDiagnostic(event);
      message(error.name === 'NotAllowedError' ? 'Verification cancelled or denied. Try again.' : failure, true);
    }
  } finally {
    if (active === token) {
      active = undefined;
      busy(false);
      $('cancel').hidden = !(incoming || setup || vaults?.comparing());
      idle();
    }
  }
}
function database() {
  return new Promise((resolve, reject) => {
    const request = indexedDB.open('localhost-file-locker', 1);
    request.onupgradeneeded = () => request.result.createObjectStore('locker');
    request.onerror = () => { recordDiagnostic('indexeddb_failed'); reject(request.error); };
    request.onsuccess = () => {
      db = request.result;
      const get = db.transaction('locker').objectStore('locker').get(1);
      get.onsuccess = () => resolve(get.result);
      get.onerror = () => { recordDiagnostic('indexeddb_failed'); reject(get.error); };
    };
  });
}
function save(next, token) {
  guard(token);
  return new Promise((resolve, reject) => {
    const tx = db.transaction('locker', 'readwrite');
    const store = tx.objectStore('locker');
    const get = store.get(1);
    get.onsuccess = () => {
      // A second tab must never overwrite a newer snapshot.
      if (active !== token || get.result?.payload.iv !== record?.payload.iv) tx.abort();
      else store.put(next, 1);
    };
    tx.onabort = () => { recordDiagnostic('indexeddb_failed'); reject(tx.error || new Error()); };
    tx.oncomplete = () => {
      record = next;
      if (active !== token) lock();
      resolve();
    };
  });
}
const saveError = 'Could not save. Check available storage or reload if another tab changed the locker.';
const passError = 'Verification failed. Use a passkey provider with PRF support or try recovery.';
const fresh = () => encode(random());
async function verify({ id, salt }) {
  const result = JSON.parse(await adapter.get(JSON.stringify({
    challenge: fresh(), rpId: 'localhost', userVerification: 'required',
    allowCredentials: [{ type: 'public-key', id }], extensions: { prf: { eval: { first: salt } } },
  })));
  if (result.id !== id) throw Error();
  return result.clientExtensionResults.prf.results.first;
}
$('create').onclick = () => {
  setup = { recovery: random(), salt: fresh() };
  $('key').textContent = encode(setup.recovery);
  $('saved').hidden = false;
  $('confirm').hidden = true;
  show('setup', 'Step 1 of 2 · Save your recovery key');
  idle();
};
$('saved').onclick = () => {
  $('key').textContent = '';
  $('saved').hidden = true;
  $('confirm').hidden = false;
  $('check').focus();
};
$('confirm').onsubmit = event => {
  event.preventDefault();
  if ($('check').value.trim() !== encode(setup.recovery)) {
    message('Key does not match. Try again or cancel to start over.', true);
    return;
  }
  $('check').value = '';
  run(async token => {
    const result = JSON.parse(await adapter.create(JSON.stringify({
      challenge: fresh(), rp: { id: 'localhost', name: 'Local File Locker' },
      user: { id: fresh(), name: 'Local File Locker', displayName: 'Local File Locker' },
      pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
      authenticatorSelection: { residentKey: 'required', userVerification: 'required' }, extensions: { prf: {} },
    })));
    guard(token);
    if (!result.id || !result.clientExtensionResults?.prf?.enabled) throw Error();
    setup.id = result.id;
    show('enroll', 'Step 2 of 2 · Passkey created');
  }, passError, 'passkey_register_failed');
};
$('finish').onclick = () => run(async token => {
  const prf = await verify(setup);
  guard(token);
  const { key, header } = await createLocker(setup.id, setup.salt, prf, setup.recovery);
  await save(await encryptFiles(key, header, []), token);
  guard(token);
  setup.recovery.fill(0);
  setup = undefined;
  session = { key, header, files: [] };
  render('Locker created. Export a backup after adding files.');
}, passError + ' ' + saveError, 'passkey_register_failed');
$('unlock').onclick = () => run(async token => {
  const prf = await verify(record);
  guard(token);
  const opened = await openLocker(record, prf);
  guard(token);
  session = opened;
  render('Unlocked with passkey.');
}, passError, 'passkey_unlock_failed');
$('backup').onchange = () => {
  const [file] = $('backup').files;
  $('backup').value = '';
  if (!file) return;
  run(token => prepareRestore(file, token), 'Choose a valid File Locker backup under 32 MiB.', 'backup_restore_failed');
};
async function prepareRestore(file, token) {
  if (file.size > 32 * 1024 * 1024) throw Error();
  const data = JSON.parse(await file.text());
  guard(token);
  incoming = { ...headerOf(data), payload: { iv: data.payload.iv, data: data.payload.data } };
  $('secret').value = '';
  $('restore').textContent = record ? 'Decrypt and review replacement' : 'Decrypt and restore';
  show('recover', 'Enter the recovery key for this backup.');
}
$('recovery').onsubmit = event => {
  event.preventDefault();
  run(async token => {
    const secret = $('secret').value.trim();
    $('secret').value = '';
    const opened = await openLocker(incoming || record, secret, true);
    guard(token);
    if (incoming && record && !confirm(`Replace the entire local locker with ${opened.files.length} files from this backup? Local changes will be lost. Cancel to export them first.`)) {
      lock();
      return;
    }
    if (incoming) await save(incoming, token);
    guard(token);
    incoming = undefined;
    session = opened;
    render('Recovered. Passkey unlock still requires the original passkey.');
  }, 'Check your recovery key and backup integrity. Restoration also needs free local storage.', 'recovery_failed');
};
function download(blob, name) {
  const link = document.createElement('a');
  link.href = URL.createObjectURL(blob);
  link.download = name;
  link.click();
  const url = link.href;
  setTimeout(() => URL.revokeObjectURL(url), 10000);
}
let statusRequest;
async function driveStatus() {
  const request = statusRequest = {};
  for (const id of ['drive-option', 'drive-connect', 'drive-upload', 'drive-import', 'drive-disconnect']) $(id).hidden = true;
  try {
    const response = await fetch('/drive/status', { cache: 'no-store' });
    if (!response.ok) throw Error();
    const { configured, connected } = await response.json();
    if (request !== statusRequest) return;
    $('drive-status').textContent = connected ? 'Google Drive connected. ' + (session
      ? 'Lock to import changes from another browser. Backups never merge automatically.'
      : 'Import a browser backup with its recovery key. Replacing local files requires confirmation.')
      : configured ? 'Google Drive is optional; connect to import or upload browser backups.' : 'Google Drive is not configured.';
    $('find-vaults').hidden = $('pair').hidden = !connected;
    $('drive-connect').hidden = !configured || connected;
    $('drive-option').hidden = $('drive-upload').hidden = !connected || !session;
    if (!connected) $('drive-auto').checked = false;
    $('drive-import').hidden = !connected || !!session;
    $('drive-disconnect').hidden = !connected;
  } catch {
    if (request !== statusRequest) return;
    $('drive-auto').checked = false;
    $('find-vaults').hidden = $('pair').hidden = true;
    $('drive-status').textContent = 'Google Drive backup unavailable offline.';
  }
}
async function drivePost(path, body = '') {
  const response = await fetch('/drive/' + path, { method: 'POST', headers: { 'X-Cryptofile': '1', 'Content-Type': 'application/json' }, body });
  if (!response.ok) throw Error();
  return path === 'download' ? response.blob() : response.json();
}
$('drive-import').onclick = () => run(async token => {
  const list = $('drive-backups');
  list.replaceChildren();
  const { files } = await drivePost('list');
  guard(token);
  const choices = document.createDocumentFragment();
  for (const { id, modifiedTime, size } of files) {
    const button = document.createElement('button');
    button.className = 'secondary';
    button.textContent = `files.locker · ${new Date(modifiedTime).toLocaleString()} · ${size.toLocaleString()} B`;
    button.onclick = () => run(async current => {
      const file = await drivePost('download', id);
      guard(current);
      await prepareRestore(file, current);
    }, 'Could not load this browser backup. Check your Drive connection and backup format.', 'backup_restore_failed');
    choices.append(button);
  }
  list.append(choices);
  message(files.length ? 'Choose a browser backup (up to 50, newest first).' : 'No browser backups found in this Drive account.');
}, 'Could not list backups. Check your Drive connection.', 'backup_restore_failed');
$('drive-connect').onclick = () => run(async token => {
  const { url } = await drivePost('start');
  guard(token);
  location.assign(url);
}, 'Could not start Google Drive sign-in.', 'drive_authorization_failed');
$('drive-disconnect').onclick = () => run(async token => {
  $('drive-backups').replaceChildren();
  $('drive-auto').checked = false;
  await drivePost('disconnect');
  guard(token);
  await driveStatus();
  guard(token);
  message('Google Drive disconnected. Existing backups remain in Drive.');
}, 'Could not disconnect Google Drive.', 'drive_disconnect_failed');
async function upload(token) {
  const snapshot = record;
  message('Uploading encrypted backup…');
  try {
    const result = await drivePost('upload', JSON.stringify(snapshot));
    if (result.uploaded !== true) throw Error();
  } catch {
    guard(token);
    recordDiagnostic('drive_upload_failed');
    $('drive-pending').hidden = false;
    message('Drive upload failed. Your local locker is unchanged.', true);
    await driveStatus();
    return;
  }
  guard(token);
  if (snapshot !== record) return;
  $('drive-pending').hidden = true;
  message('Encrypted backup uploaded to Google Drive.');
}
$('drive-upload').onclick = () => run(upload, 'Google Drive upload failed.', 'drive_upload_failed');
$('export').onclick = () => {
  try { download(new Blob([JSON.stringify(record)], { type: 'application/octet-stream' }), 'files.locker'); }
  catch { recordDiagnostic('backup_export_failed'); message('Could not export backup.', true); }
};
const total = files => files.reduce((sum, file) => sum + file.size, 0);
async function update(files, token) {
  await save(await encryptFiles(session.key, session.header, files), token);
  guard(token);
  session.files = files;
  render('Saved locally. Export a new backup to keep this version.');
  if ($('drive-auto').checked) {
    busy(true);
    await upload(token);
  }
}
$('files').onchange = () => {
  changeFiles($('files'));
};
function changeFiles(input, previous) {
  const added = Array.from(input.files);
  input.value = '';
  if (!added.length || !session || (previous && !session.files.includes(previous))) return;
  const files = session.files.filter(file => file !== previous);
  if (files.length + added.length > 100 || total(files) + total(added) > limit ||
      added.some(file => file.name.length > 255)) {
    recordDiagnostic('file_operation_failed');
    message('Limit: 100 files, 16 MiB combined, 255 characters per name.', true);
    return;
  }
  if (previous && !confirm(`Replace “${previous.name}” with “${added[0].name}” in this locker?`)) return;
  run(async token => {
    for (const file of added) {
      const bytes = new Uint8Array(await file.arrayBuffer());
      guard(token);
      const index = previous ? session.files.indexOf(previous) : files.length;
      files.splice(index, 0, { name: file.name, size: file.size, data: encode(bytes) });
    }
    await update(files, token);
  }, saveError, 'file_operation_failed');
}
function render(text) {
  if ($('open').hidden) driveStatus();
  show('open', text);
  const { files } = session;
  $('usage').textContent = `${files.length} / 100 files · ${(total(files) / 1048576).toFixed(2)} / 16 MiB`;
  $('list').replaceChildren();
  for (const file of files) {
    const row = document.createElement('li');
    const name = document.createElement('span');
    name.textContent = `${file.name} · ${file.size.toLocaleString()} B`;
    const replacement = document.createElement('input');
    replacement.type = 'file';
    replacement.hidden = true;
    replacement.onchange = () => changeFiles(replacement, file);
    row.append(name, replacement);
    for (const label of ['Download', 'Replace', 'Delete']) {
      const button = document.createElement('button');
      button.textContent = label;
      button.setAttribute('aria-label', label + ' ' + file.name);
      button.onclick = () => {
        if (label === 'Download') {
          try { download(new Blob([decode(file.data)], { type: 'application/octet-stream' }), file.name); }
          catch { recordDiagnostic('file_operation_failed'); message('Could not download file.', true); }
        }
        else if (label === 'Replace') replacement.click();
        else if (confirm(`Delete “${file.name}” from this locker?`)) {
          run(token => update(files.filter(item => item !== file), token), saveError, 'file_operation_failed');
        }
      };
      row.append(button);
    }
    $('list').append(row);
  }
}
$('lock').onclick = $('cancel').onclick = lock;
async function start() {
  if (location.hostname !== 'localhost' || window.top !== window || !window.isSecureContext ||
      !location.pathname.startsWith('/preview/')) {
    message('Open directly at http://localhost:PORT/preview/.', true);
    return;
  }
  const manifest = document.createElement('link');
  manifest.rel = 'manifest';
  manifest.href = 'manifest.webmanifest';
  document.head.append(manifest);
  if ('serviceWorker' in navigator) {
    navigator.serviceWorker.register('/preview/sw.js', { scope: '/preview/' })
      .then(() => navigator.serviceWorker.ready)
      .then(() => { $('offline').textContent = 'Available offline. Install from your browser menu.'; })
      .catch(() => { $('offline').textContent = 'Offline installation unavailable.'; });
  }
  const { createPasskeyAdapter } = await import('../passkeys.mjs');
  adapter = createPasskeyAdapter({ rpId: 'localhost', origin: location.origin });
  record = await database();
  lock();
  document.addEventListener('visibilitychange', () => { if (document.hidden) lock(); });
  window.addEventListener('pagehide', lock);
  for (const event of ['pointerdown', 'keydown', 'input', 'scroll']) document.addEventListener(event, idle);
  import('../vault/ui.mjs').then(async ({ setupVaults }) => {
    vaults = await setupVaults({ $, run, show, message, lock, download });
    $('paired').hidden = $('home').hidden && $('locked').hidden;
  }).catch(() => {
    $('vault-status').textContent = 'Native vault support unavailable. Check the local WebAssembly build.';
  });
  if (!await adapter.available()) message('Passkey PRF unavailable. You can still recover an existing locker.', true);
}
start().catch(() => { recordDiagnostic('indexeddb_failed'); message('Cannot open local storage. Check browser permissions and reload.', true); });

async function showDiagnostics() {
  let server = [];
  try {
    const response = await fetch('/diagnostics', { cache: 'no-store' });
    if (response.ok) server = (await response.json()).events;
  } catch {}
  $('diagnostics-output').value = [...browserDiagnostics(), ...(Array.isArray(server) ? server.filter(event => ['authorization_failed', 'upload_failed', 'disconnect_failed'].includes(event)) : [])].join('\n') || 'No diagnostic events.';
}
$('diagnostics-view').onclick = showDiagnostics;
$('diagnostics-copy').onclick = async () => {
  await showDiagnostics();
  try { await navigator.clipboard.writeText($('diagnostics-output').value); $('diagnostics-status').textContent = 'Diagnostics copied.'; }
  catch { $('diagnostics-status').textContent = 'Copy unavailable. Select and copy the text instead.'; }
};
$('diagnostics-clear').onclick = async () => {
  clearBrowserDiagnostics();
  try {
    const response = await fetch('/diagnostics/clear', { method: 'POST', headers: { 'X-Cryptofile': '1' } });
    if (!response.ok) throw Error();
    $('diagnostics-status').textContent = 'Diagnostics cleared.';
  } catch { $('diagnostics-status').textContent = 'Browser diagnostics cleared; server diagnostics unavailable.'; }
  await showDiagnostics();
};
