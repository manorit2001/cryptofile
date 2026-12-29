// src/lib.rs: chunk prefix, XChaCha nonce and tag, plus at most MAX_CHUNK.
const overhead = 'vault-chunk-v1'.length + 24 + 16;
const maxObject = overhead + 4 * 1024 * 1024;
// src/manifest.rs: one MAX_FILE, its manifest and an encrypted checkpoint.
const maxObjects = 16 + 2;

function vaultKey(id) {
  if (typeof id !== 'string' || !/^[0-9a-f]{32}$/.test(id)) throw new TypeError('Invalid vault ID');
  return id;
}

function objectKey(id) {
  if (typeof id !== 'string' || !/^[0-9a-f]{64}$/.test(id)) throw new TypeError('Invalid object ID');
  return id;
}

function checkSize(size) {
  if (size < overhead || size > maxObject) throw new RangeError('Invalid encrypted object size');
}

function result(request) {
  return new Promise((resolve, reject) => {
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
  });
}

// The caller must bind the shared Rust verifier. It must authenticate every
// supplied ID and the transition from expected (null for creation) to checkpoint.
export async function openVaultStorage(verify) {
  if (typeof verify !== 'function') throw new TypeError('Vault verifier required');
  const request = indexedDB.open('cryptofile-vault', 2);
  request.onupgradeneeded = ({ oldVersion }) => {
    if (oldVersion === 0) {
      request.result.createObjectStore('objects');
      request.result.createObjectStore('checkpoints');
    }
    request.result.createObjectStore('counters');
  };
  const db = await result(request);
  db.onversionchange = () => db.close();

  async function checkpoint(vaultId) {
    const key = vaultKey(vaultId);
    const id = await result(db.transaction('checkpoints').objectStore('checkpoints').get(key));
    return id === undefined ? null : objectKey(typeof id === 'string' ? id : id.head);
  }

  async function read(vaultId, id) {
    const key = [vaultKey(vaultId), objectKey(id)];
    const blob = await result(db.transaction('objects').objectStore('objects').get(key));
    if (blob === undefined) return null;
    if (!(blob instanceof Blob)) throw new TypeError('Invalid encrypted object');
    checkSize(blob.size);
    return new Uint8Array(await blob.arrayBuffer());
  }

  async function publish({ vaultId, expected, checkpoint, objects }) {
    vaultKey(vaultId);
    if (expected !== null) objectKey(expected);
    objectKey(checkpoint);
    if (!(objects instanceof Map) || objects.size > maxObjects) throw new RangeError('Invalid batch');
    const pending = new Map();
    for (const [id, bytes] of objects) {
      objectKey(id);
      if (!(bytes instanceof Uint8Array)) throw new TypeError('Expected encrypted bytes');
      checkSize(bytes.byteLength);
      // Snapshot before yielding: neither the producer nor verifier can change what we commit.
      pending.set(id, new Blob([bytes]));
    }
    if (!pending.has(checkpoint)) throw new Error('Missing checkpoint object');
    const verified = await verify({
      vaultId, expected, checkpoint, ids: [...pending.keys()],
      async read(id) {
        const blob = pending.get(id);
        return blob ? new Uint8Array(await blob.arrayBuffer()) : read(vaultId, id);
      },
    });
    if (verified !== true) throw new Error('Vault verification failed');

    // IndexedDB can auto-commit across awaits. Queue all writes in the CAS callback.
    return new Promise((resolve, reject) => {
      const tx = db.transaction(['checkpoints', 'objects'], 'readwrite', { durability: 'strict' });
      tx.oncomplete = () => resolve(checkpoint);
      tx.onabort = () => reject(tx.error ?? new Error('Stale checkpoint'));
      const heads = tx.objectStore('checkpoints');
      const current = heads.get(vaultId);
      current.onsuccess = () => {
        if (current.result !== (expected ?? undefined)) return tx.abort();
        const store = tx.objectStore('objects');
        for (const [id, blob] of pending) store.add(blob, [vaultId, id]);
        heads.put(checkpoint, vaultId);
      };
    });
  }

  // Pairing installs a complete signed history, independently of file batches.
  async function installHistory(core, invitation, snapshots, unlock, signal) {
    signal.throwIfAborted();
    const head = objectKey(invitation.head());
    const header = invitation.header();
    const session = await unlock(header);
    let staged;
    const pending = new Map();
    let size = 0;
    try {
      const vaultId = vaultKey(session.vault_id());
      staged = new core.SnapshotObjects();
      for (const bytes of snapshots) {
        signal.throwIfAborted();
        if (!(bytes instanceof Uint8Array)) throw new TypeError('Expected snapshot bytes');
        checkSize(bytes.byteLength);
        size += bytes.byteLength;
        if (size > 32 * 1024 * 1024 || pending.size >= 4096) throw new RangeError('History too large');
        const copy = new Uint8Array(bytes);
        pending.set(objectKey(staged.add(copy, true)), new Blob([copy]));
      }
      const [latest] = JSON.parse(session.verify_history(staged, head));
      if (latest.snapshot !== head || !Number.isSafeInteger(latest.generation)) {
        throw new Error('Invalid checkpoint');
      }
      const record = { head, header, generation: latest.generation, ids: [...pending.keys()] };
      signal.throwIfAborted();
      await new Promise((resolve, reject) => {
        const tx = db.transaction(['checkpoints', 'objects'], 'readwrite', { durability: 'strict' });
        const abort = () => tx.abort();
        signal.addEventListener('abort', abort, { once: true });
        tx.onabort = tx.oncomplete = event => {
          signal.removeEventListener('abort', abort);
          if (event.type === 'abort') reject(tx.error ?? new Error('Pairing cancelled'));
          else resolve();
        };
        tx.objectStore('checkpoints').add(record, vaultId);
        const store = tx.objectStore('objects');
        for (const [id, blob] of pending) store.add(blob, [vaultId, id]);
      });
      return vaultId;
    } finally {
      staged?.free();
      session.dispose();
    }
  }

  async function reopenHistory(core, vaultId, unlock, signal) {
    const record = await result(db.transaction('checkpoints').objectStore('checkpoints').get(vaultKey(vaultId)));
    if (!record || !Array.isArray(record.ids) || record.ids.length > 4096 ||
        !Number.isSafeInteger(record.generation) || !(record.header instanceof Uint8Array) ||
        record.header.length > 24576) throw new Error('Invalid checkpoint');
    const head = objectKey(record.head);
    signal.throwIfAborted();
    const session = await unlock(record.header);
    let objects;
    try {
      if (session.vault_id() !== vaultId) throw new Error('Wrong vault');
      objects = new core.SnapshotObjects();
      for (const id of record.ids) {
        signal.throwIfAborted();
        const bytes = await read(vaultId, id);
        if (!bytes || objects.add(bytes, true) !== id) throw new Error('Invalid snapshot');
      }
      signal.throwIfAborted();
      const history = JSON.parse(session.verify_history(objects, head, record.generation));
      return { session, objects, history, head };
    } catch (error) {
      objects?.free();
      session.dispose();
      throw error;
    }
  }

  // Serialize the comparison and write across tabs, including counterless keys.
  function acceptCounter(rp, id, counter) {
    if (!Number.isInteger(counter) || counter < 0 || counter > 0xffffffff) {
      throw new Error('Invalid passkey counter');
    }
    return new Promise((resolve, reject) => {
      const tx = db.transaction('counters', 'readwrite', { durability: 'strict' });
      tx.oncomplete = () => resolve();
      tx.onabort = () => reject(tx.error ?? new Error('Stale passkey counter'));
      const store = tx.objectStore('counters');
      const current = store.get([rp, id]);
      current.onsuccess = () => {
        const previous = current.result ?? 0;
        if (!Number.isInteger(previous) || previous < 0 || (previous && counter <= previous)) {
          return tx.abort();
        }
        if (counter) store.put(counter, [rp, id]);
      };
    });
  }

  return { checkpoint, read, publish, installHistory, reopenHistory, acceptCounter, close: () => db.close() };
}
