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
    return id === undefined ? null : objectKey(id);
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

  return { checkpoint, read, publish, acceptCounter, close: () => db.close() };
}
