// src/lib.rs: chunk prefix, XChaCha nonce and tag, plus at most MAX_CHUNK.
const overhead = 'vault-chunk-v1'.length + 24 + 16;
const maxObject = overhead + 4 * 1024 * 1024;
// src/manifest.rs: one MAX_FILE, its manifest and an encrypted checkpoint.
const maxObjects = 16 + 2;
const maxHistoryBytes = 32 * 1024 * 1024;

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

function encryptedBatch(objects, limit, remaining = Infinity) {
  if (!(objects instanceof Map) || !objects.size || objects.size > limit) throw new RangeError('Invalid batch');
  const pending = new Map();
  for (const [id, bytes] of objects) {
    objectKey(id);
    if (!(bytes instanceof Uint8Array)) throw new TypeError('Expected encrypted bytes');
    checkSize(bytes.byteLength);
    remaining -= bytes.byteLength;
    if (remaining < 0) throw new RangeError('History too large');
    // Snapshot before yielding: neither the producer nor verifier can change what we commit.
    pending.set(id, new Blob([bytes]));
  }
  return pending;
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
    const pending = encryptedBatch(objects, maxObjects);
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
  async function installHistory(core, invitation, snapshots, unlock, signal, permissionId) {
    signal.throwIfAborted();
    const header = invitation.header();
    const session = await unlock(header);
    let staged;
    const pending = new Map();
    let size = 0;
    try {
      const vaultId = vaultKey(session.vault_id());
      staged = new core.SnapshotObjects();
      const { inventory, revisions, head: discovered } = await snapshots(session);
      const head = objectKey(invitation.head ? invitation.head() : discovered);
      for await (const bytes of revisions) {
        signal.throwIfAborted();
        if (!(bytes instanceof Uint8Array)) throw new TypeError('Expected snapshot bytes');
        checkSize(bytes.byteLength);
        size += bytes.byteLength;
        if (size > maxHistoryBytes || pending.size >= 4096) throw new RangeError('History too large');
        const copy = new Uint8Array(bytes);
        const id = objectKey(staged.add(copy, true));
        if (!inventory.has(id)) throw new Error('Missing snapshot in signed inventory');
        pending.set(id, new Blob([copy]));
      }
      const history = JSON.parse(session.verify_history(staged, head));
      const [latest] = history;
      if (latest.snapshot !== head || !Number.isSafeInteger(latest.generation)) {
        throw new Error('Invalid checkpoint');
      }
      const record = {
        head, header, permissionId, inventory, historyBytes: size, generation: latest.generation, ids: [...pending.keys()],
      };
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
      signal.throwIfAborted();
      return { session, objects: staged, history, head, header, snapshotIds: record.ids, permissionId, inventory };
    } catch (error) {
      staged?.free();
      session.dispose();
      throw error;
    }
  }

  function pairedHead(record) {
    if (!record || !(record.inventory instanceof Set) || !Array.isArray(record.ids) || record.ids.length > 4096 ||
        !Number.isSafeInteger(record.generation) || !(record.header instanceof Uint8Array) ||
        record.header.length > 24576) throw new Error('Invalid checkpoint');
    return objectKey(record.head);
  }

  // Rust has already restored this file and authenticated its ciphertext IDs.
  async function cacheFile(vaultId, head, encrypted, signal) {
    signal.throwIfAborted();
    vaultKey(vaultId);
    objectKey(head);
    const pending = encryptedBatch(encrypted, maxObjects - 1);
    const ids = [...pending.keys()];
    // Blob reads can outlive a transaction. Compare repeats outside it and
    // use add for new IDs so a racing writer can never be overwritten.
    for (const [id, blob] of pending) {
      const existing = await read(vaultId, id);
      signal.throwIfAborted();
      if (!existing) continue;
      const bytes = new Uint8Array(await blob.arrayBuffer());
      if (existing.length !== bytes.length || existing.some((byte, i) => byte !== bytes[i])) {
        throw new Error('Encrypted object collision');
      }
      pending.delete(id);
    }
    return writePaired(vaultId, head, pending, signal, record => {
      for (const id of ids) {
        if (!record.inventory.has(id)) throw new Error('Missing object in signed inventory');
        if (id === head || record.ids.includes(id)) throw new Error('Reserved snapshot ID');
      }
    });
  }

  // Only for a revision produced and verified by Rust, including its signed head.
  async function commitRevision(vaultId, expectedHead, head, generation, encrypted, signal) {
    return appendHistory(vaultId, expectedHead, head, generation, encrypted, signal, null);
  }

  // Rust verified the remote history, including any merged branches, and its inventory.
  async function commitRemote(vaultId, expectedHead, head, generation, encrypted, inventory, signal) {
    signal.throwIfAborted();
    if (!(inventory instanceof Set)) throw new TypeError('Invalid inventory');
    for (const id of inventory) objectKey(id);
    return appendHistory(vaultId, expectedHead, head, generation, encrypted, signal, new Set(inventory));
  }

  function appendHistory(vaultId, expectedHead, head, generation, encrypted, signal, inventory) {
    signal.throwIfAborted();
    vaultKey(vaultId);
    objectKey(expectedHead);
    objectKey(head);
    const pending = inventory ? encryptedBatch(encrypted, 4096, maxHistoryBytes) : encryptedBatch(encrypted, maxObjects);
    if (!pending.has(head)) throw new Error('Missing checkpoint object');
    return writePaired(vaultId, expectedHead, pending, signal, async (record, store, heads) => {
      if (!Number.isSafeInteger(generation) ||
          (inventory ? generation <= record.generation : generation !== record.generation + 1)) {
        throw new Error('Invalid generation');
      }
      const snapshots = inventory ? [...pending.keys()] : [head];
      if (record.ids.length + snapshots.length > 4096) throw new RangeError('History too large');
      for (const id of pending.keys()) {
        if (record.inventory.has(id)) throw new Error('Encrypted object collision');
      }
      if (inventory) {
        for (const id of [...record.ids, ...snapshots]) {
          if (!inventory.has(id)) throw new Error('Missing snapshot in signed inventory');
        }
        record.inventory = inventory;
      } else {
        for (const id of pending.keys()) record.inventory.add(id);
      }
      // Older pairings predate the byte count. Only await requests on this transaction.
      if (record.historyBytes === undefined) {
        const blobs = await Promise.all(record.ids.map(id => result(store.get([vaultId, objectKey(id)]))));
        record.historyBytes = blobs.reduce((size, blob) => size + blob.size, 0);
      }
      const historyBytes = snapshots.reduce((size, id) => size + pending.get(id).size, record.historyBytes);
      if (!Number.isSafeInteger(historyBytes) || record.historyBytes < 0 || historyBytes > maxHistoryBytes) {
        throw new RangeError('History too large');
      }
      record.ids.push(...snapshots);
      heads.put({ ...record, head, generation, historyBytes }, vaultId);
    });
  }

  async function writePaired(vaultId, expectedHead, pending, signal, update) {
    signal.throwIfAborted();
    await new Promise((resolve, reject) => {
      const tx = db.transaction(['checkpoints', 'objects'], 'readwrite', { durability: 'strict' });
      const abort = () => tx.abort();
      signal.addEventListener('abort', abort, { once: true });
      let failure;
      tx.onabort = tx.oncomplete = event => {
        signal.removeEventListener('abort', abort);
        if (event.type === 'abort') reject(signal.reason ?? failure ?? tx.error);
        else resolve();
      };
      const heads = tx.objectStore('checkpoints');
      const current = heads.get(vaultId);
      current.onsuccess = async () => {
        try {
          const record = current.result;
          if (pairedHead(record) !== expectedHead) throw new Error('Stale checkpoint');
          const store = tx.objectStore('objects');
          await update(record, store, heads);
          for (const [id, blob] of pending) store.add(blob, [vaultId, id]);
        } catch (error) {
          failure = error;
          if (!signal.aborted) tx.abort();
        }
      };
    });
  }

  async function pairedRecord(vaultId) {
    const record = await result(db.transaction('checkpoints').objectStore('checkpoints').get(vaultKey(vaultId)));
    pairedHead(record);
    return record;
  }

  async function pairedHeader(vaultId) {
    return (await pairedRecord(vaultId)).header;
  }

  async function reopenHistory(core, vaultId, unlock, signal) {
    const record = await pairedRecord(vaultId);
    const head = record.head;
    signal.throwIfAborted();
    const session = await unlock(record.header);
    let objects;
    try {
      if (session.vault_id() !== vaultId) throw new Error('Wrong vault');
      objects = new core.SnapshotObjects();
      for (const id of record.ids) {
        signal.throwIfAborted();
        const bytes = await read(vaultId, id);
        if (!record.inventory.has(id) || !bytes || objects.add(bytes, true) !== id) throw new Error('Invalid snapshot');
      }
      signal.throwIfAborted();
      const history = JSON.parse(session.verify_history(objects, head, record.generation));
      return { session, objects, history, head, header: record.header, snapshotIds: record.ids,
        permissionId: record.permissionId, inventory: record.inventory };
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

  async function pairedVaults() {
    const store = db.transaction('checkpoints').objectStore('checkpoints');
    return (await result(store.getAllKeys())).map(vaultKey);
  }

  return { checkpoint, read, publish, cacheFile, commitRevision, commitRemote, pairedVaults, pairedHeader, installHistory, reopenHistory, acceptCounter, close: () => db.close() };
}
