import { createPasskeyAdapter } from '../passkeys.mjs';

// Only pass a header pinned by the pairing channel or a trusted local checkpoint.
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

export function recoverVault(core, header, secret, signal) {
  signal.throwIfAborted();
  return manageSession(core.VaultSession.recover(header, window.location.origin, secret), signal);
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

// A receipt alone says nothing about this device's access to a separate copy.
export async function verifyBackup(core, storage, header, files, signal) {
  if (!files.length || files.length > 12290) throw Error();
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
  if (entries.has('header-v1')) throw Error();
  const copy = await read(entries.get('header-v2'), 24576);
  if (copy.length !== header.length || !copy.every((byte, i) => byte === header[i])) throw Error();
  const marker = await read(entries.get('drill-v2'), 32);
  if (marker.length !== 32) throw Error();
  const refs = new Set();
  for (const path of entries.keys()) {
    if (!path.startsWith('refs/')) continue;
    const match = /^refs\/([0-9a-f]{64})\.ref$/.exec(path);
    if (!match) throw Error(); // Redundancy layouts require native scrub support.
    refs.add(match[1]);
  }
  const objects = new core.SnapshotObjects();
  try {
    for (const [name, file] of entries) {
      if (!/^[0-9a-f]{64}$/.test(name)) continue;
      const bytes = await read(file, 4 * 1024 * 1024 + 54);
      if (objects.add(bytes, refs.delete(name)) !== name) throw Error();
    }
    if (refs.size) throw Error();
    const backup = await unlockVault(core, storage, copy, signal, true);
    try {
      return backup.verify_backup_copy(copy, marker, objects);
    } finally {
      backup.dispose();
    }
  } finally {
    objects.free();
  }
}
