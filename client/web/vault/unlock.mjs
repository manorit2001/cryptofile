import { createPasskeyAdapter } from '../passkeys.mjs';

// Writer headers must be pinned by pairing and the local checkpoint.
export async function unlockVault(core, storage, header, signal, backup = false, writer = false, evidence) {
  signal.throwIfAborted();
  const { origin, hostname: rpId } = window.location;
  const adapter = createPasskeyAdapter({ origin, rpId });
  // The current counter can change during the prompt. Compare it atomically
  // after signature verification, before the caller can use the session.
  if (writer && backup) throw new Error('Primary passkey required');
  let request;
  if (!writer) request = core.PasskeyRequest.begin(header, backup, origin, 0);
  else if (evidence) {
    const { drill, receipt } = evidence;
    evidence.drill = null; // wasm-bindgen consumes the one-use proof, even on failure.
    request = core.PasskeyRequest.begin_verified_writer(header, origin, 0, receipt, drill);
  }
  else request = core.PasskeyRequest.begin_writer(header, origin, 0);
  let session;
  signal.addEventListener('abort', adapter.cancel, { once: true });
  try {
    const options = request.options();
    const { allowCredentials: [{ id }] } = JSON.parse(options);
    const reply = await adapter.get(options);
    signal.throwIfAborted();
    const pending = request;
    request = null; // wasm-bindgen consumes self even on verification failure.
    session = pending.finish(reply);
    await storage.acceptCounter(rpId, id, session.counter());
    signal.throwIfAborted();
    return manageSession(session, signal);
  } catch (error) {
    session?.lock();
    session?.free();
    throw error;
  } finally {
    request?.free();
    signal.removeEventListener('abort', adapter.cancel);
  }
}

export function recoverVault(core, header, secret, signal, legacy = false) {
  signal.throwIfAborted();
  const recover = legacy ? core.VaultSession.recover_legacy : core.VaultSession.recover;
  return manageSession(recover(header, window.location.origin, secret), signal);
}

function manageSession(session, signal) {
  const lock = () => session.lock();
  signal.addEventListener('abort', lock, { once: true });
  session.dispose = () => {
    signal.removeEventListener('abort', lock);
    session.lock();
    session.free();
  };
  return session;
}

async function stageBackup(core, files, signal, expectedHeader, repair = false) {
  if (!files.length || files.length > 16386) throw Error();
  const entries = new Map();
  const root = files[0].webkitRelativePath.split('/')[0];
  for (const file of files) {
    const path = file.webkitRelativePath;
    if (!root || !path.startsWith(`${root}/`)) throw Error();
    const name = path.slice(root.length + 1);
    if (entries.has(name)) throw Error();
    entries.set(name, file);
  }
  async function read(file, limit) {
    signal.throwIfAborted();
    if (!file || file.size > limit) throw Error();
    const bytes = new Uint8Array(await file.arrayBuffer());
    signal.throwIfAborted();
    return bytes;
  }
  const legacy = entries.has('header-v1');
  if (legacy === entries.has('header-v2') || (legacy && entries.has('drill-v2'))) throw Error();
  const header = await read(entries.get(legacy ? 'header-v1' : 'header-v2'), 24576);
  if (expectedHeader && (legacy || header.length !== expectedHeader.length ||
      !header.every((byte, i) => byte === expectedHeader[i]))) throw Error();
  const marker = legacy ? new Uint8Array() : await read(entries.get('drill-v2'), 32);
  if (!legacy && marker.length !== 32) throw Error();
  const layouts = [];
  const refs = new Set();
  for (const path of entries.keys()) {
    if (!path.startsWith('refs/')) continue;
    const match = /^refs\/([0-9a-f]{64})\.(ref|stripe)$/.exec(path);
    if (!match || entries.get(path).size !== 0) throw Error();
    if (match[2] === 'stripe') layouts.push(match[1]);
    else refs.add(match[1]);
  }
  if (!refs.size || refs.size > 4096 || layouts.length > 4096) throw Error();
  const objects = new core.SnapshotObjects();
  const ids = new Set();
  const damaged = new Set();
  let damagedBytes = 0;
  try {
    for (const [name, file] of entries) {
      if (!/^[0-9a-f]{64}$/.test(name)) continue;
      // Maximum native ciphertext plus the parity shard prefix.
      const bytes = await read(file, 4 * 1024 * 1024 + 54 + 'vault-parity-v1'.length);
      if (repair && core.object_id(bytes) !== name) {
        damagedBytes += bytes.length;
        if (damagedBytes > 104 * 1024 * 1024) throw Error();
        damaged.add(name);
        continue;
      }
      if (objects.add(bytes, refs.delete(name)) !== name) throw Error();
      if (repair) ids.add(name);
    }
    if (!repair && refs.size) throw Error();
    return { objects, header, marker, layouts, legacy, ids, damaged, missing: [...refs] };
  } catch (error) {
    objects.free();
    throw error;
  }
}

export async function verifyBackup(core, storage, header, files, signal) {
  const { objects, marker, layouts } = await stageBackup(core, files, signal, header);
  let backup;
  try {
    backup = await unlockVault(core, storage, header, signal, true);
    return backup.verify_backup_copy(header, marker, objects, layouts);
  } finally {
    backup?.dispose();
    objects.free();
  }
}

export async function openBackup(core, storage, files, signal, mode, secret, repair) {
  const { objects, header, marker, layouts, legacy, ids, damaged, missing } =
    await stageBackup(core, files, signal, undefined, repair);
  let session;
  try {
    if (mode === 'recovery') session = recoverVault(core, header, secret, signal, legacy);
    else {
      if (legacy || !['primary', 'backup'].includes(mode)) throw Error();
      session = await unlockVault(core, storage, header, signal, mode === 'backup');
    }
    signal.throwIfAborted();
    if (repair) {
      const restored = JSON.parse(session.repair_backup(objects, layouts, missing));
      for (const id of restored) {
        ids.add(id);
        damaged.delete(id);
      }
      if (damaged.size) throw Error();
    }
    const history = JSON.parse(session.backup_history(header, marker, objects, layouts));
    function* repairedFiles() {
      for (const id of ids) yield [id, objects.backup_object(id)];
      for (const { snapshot } of history) yield [`refs/${snapshot}.ref`, new Uint8Array()];
      for (const id of layouts) yield [`refs/${id}.stripe`, new Uint8Array()];
      if (!legacy) yield ['drill-v2', marker];
      yield [legacy ? 'header-v1' : 'header-v2', header];
    }
    return { session, objects, history, standalone: true, recoveryOnly: true,
      repairedFiles: repair ? repairedFiles : undefined };
  } catch (error) {
    session?.dispose();
    objects.free();
    throw error;
  }
}
