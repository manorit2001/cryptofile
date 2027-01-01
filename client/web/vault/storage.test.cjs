// Run with the same Playwright installation as preview/browser.test.cjs.
const { chromium } = require('playwright');
const { join } = require('node:path');
const test = require('node:test');

test('IndexedDB publishes verified objects and a checkpoint atomically', async (t) => {
  const browser = await chromium.launch();
  t.after(() => browser.close());
  const page = await browser.newPage();
  await page.route('http://localhost/**', (route) => route.request().url().endsWith('storage.mjs')
    ? route.fulfill({ path: join(__dirname, 'storage.mjs'), contentType: 'text/javascript' })
    : route.fulfill({ body: '<!doctype html>', contentType: 'text/html' }));
  const stopCoverage = await require('../../test/browser_coverage.cjs')(page);
  await page.goto('http://localhost/');
  await page.evaluate(async () => {
    const { openVaultStorage } = await import('/vault/storage.mjs');
    function check(ok, message) {
      if (!ok) throw new Error(message);
    }
    async function rejects(promise, pattern) {
      try { await promise; } catch (error) {
        if (pattern.test(String(error))) return;
        throw error;
      }
      throw new Error(`Expected ${pattern}`);
    }
    const vaultId = 'a'.repeat(32);
    const other = 'b'.repeat(32);
    const [a, b, c, d] = ['1', '2', '3', '4'].map((x) => x.repeat(64));
    const bytes = (value) => new Uint8Array(54).fill(value);
    const batch = (expected, checkpoint, data = bytes(1)) => ({
      vaultId, expected, checkpoint, objects: new Map([[checkpoint, data]]),
    });
    // Stand in for Rust so the adapter's failure and mutation paths are deterministic.
    const verify = async ({ ids, read, expected }) => {
      if (expected) check(await read(expected), 'missing previous checkpoint');
      for (const id of ids) {
        const data = await read(id);
        if (!data[0]) return false;
        data[0] = 9;
      }
      return true;
    };
    await rejects(openVaultStorage(), /verifier required/);
    const db = await openVaultStorage(verify);
    check(await db.checkpoint(vaultId) === null, 'expected empty vault');
    await rejects(db.publish(batch(null, a, bytes(0))), /verification failed/);
    check(await db.read(vaultId, a) === null, 'failed verification leaked an object');
    for (const id of ['A'.repeat(64), 'g'.repeat(64), a.slice(1), a + '0']) {
      await rejects(db.publish(batch(null, id)), /Invalid object ID/);
      await rejects(db.read(vaultId, id), /Invalid object ID/);
    }
    for (const size of [53, 4194304 + 55]) {
      await rejects(db.publish(batch(null, a, new Uint8Array(size))), /object size/);
    }
    const huge = batch(null, a);
    for (let i = 0; i < 18; i++) huge.objects.set(i.toString(16).padStart(64, '0'), bytes(1));
    await rejects(db.publish(huge), /Invalid batch/);
    await rejects(db.publish({ ...batch(null, a), checkpoint: b }), /Missing checkpoint/);
    const input = bytes(2);
    const creating = db.publish(batch(null, a, input));
    input.fill(3);
    await creating;
    check((await db.read(vaultId, a))[0] === 2, 'snapshot mutated');
    check(await db.read(other, a) === null, 'cross-vault read');
    await db.publish({ ...batch(null, a), vaultId: other });
    await rejects(db.publish(batch(null, b)), /Stale checkpoint/);
    const collision = batch(a, b);
    collision.objects.set(a, bytes(4));
    await rejects(db.publish(collision), /ConstraintError/);
    check(await db.checkpoint(vaultId) === a && await db.read(vaultId, b) === null,
      'partial collision commit');
    check((await db.read(vaultId, a))[0] === 2, 'immutable object overwritten');
    const tab = await openVaultStorage(verify);
    const writes = await Promise.allSettled([db.publish(batch(a, b)), tab.publish(batch(a, c))]);
    check(writes.filter((w) => w.status === 'fulfilled').length === 1, 'expected one winner');
    check(writes.some((w) => /Stale checkpoint/.test(w.reason)), 'expected stale writer');
    const winner = await db.checkpoint(vaultId);
    check(await tab.read(vaultId, winner), 'missing winning object');
    check(await db.read(vaultId, winner === b ? c : b) === null, 'losing object leaked');
    const update = batch(winner, d, new Uint8Array(4194304 + 54).fill(1));
    const extra = 'e'.repeat(64);
    update.objects.set(extra, bytes(5));
    await tab.publish(update);
    tab.close();
    db.close();
    const reopened = await openVaultStorage(verify);
    check(await reopened.checkpoint(vaultId) === d && await reopened.checkpoint(other) === a,
      'checkpoints lost after reopening');
    check((await reopened.read(vaultId, d)).length === 4194304 + 54, 'truncated object');
    check((await reopened.read(vaultId, extra))[0] === 5, 'missing second object');
    const rival = await openVaultStorage(verify);
    const attempts = await Promise.allSettled([reopened, rival].map(
      store => store.acceptCounter('localhost', 'primary', 7)));
    check(attempts.filter(a => a.status === 'fulfilled').length === 1, 'counter race');
    rival.close();
    reopened.close();
    const restored = await openVaultStorage(verify);
    for (const value of [0, 6, 7]) {
      await rejects(restored.acceptCounter('localhost', 'primary', value), /Stale/);
    }
    await restored.acceptCounter('localhost', 'primary', 8);
    await restored.acceptCounter('localhost', 'backup', 0);
    await restored.acceptCounter('localhost', 'backup', 0);
    await restored.acceptCounter('example.com', 'primary', 1);
    const paired = 'f'.repeat(32);
    const controller = new AbortController();
    const branch = '8'.repeat(64);
    const remote = '9'.repeat(64);
    const core = { SnapshotObjects: class {
      ids = [];
      add(data) {
        const id = [null, a, b, c, d, extra, null, null, branch, remote][data[0]];
        this.ids.push(id);
        return id;
      }
      free() {}
    } };
    let disposed = 0;
    const unlock = async header => {
      check(header[0] === 42, 'lost paired header');
      return {
        vault_id: () => paired, dispose: () => disposed++,
        verify_history(objects, head, generation) {
          if (head === remote) {
            check(generation === 5 && objects.ids.join() === [a, b, extra, branch, remote].join(), 'wrong remote history');
            return JSON.stringify([{ snapshot: head, generation }]);
          }
          if (head === extra) {
            check(generation === 3 && objects.ids.join() === [a, b, extra].join(), 'wrong history');
            return JSON.stringify([{ snapshot: head, generation }]);
          }
          if (head !== b) throw new Error('Wrong pin');
          check(generation === undefined || generation === 2, 'lost generation');
          return JSON.stringify([{ snapshot: head, generation: 2 }]);
        },
      };
    };
    const install = head => restored.installHistory(core, {
      header: () => new Uint8Array([42]), head: () => head,
    }, () => ({ inventory: new Set([a, b, c, d]), revisions: [bytes(1), bytes(2)] }), unlock, controller.signal, 'account');
    await rejects(install(a), /Wrong pin/);
    check(await restored.checkpoint(paired) === null, 'failed pairing was committed');
    const installed = await install(b);
    check(installed.header instanceof Uint8Array && installed.header[0] === 42 &&
      installed.snapshotIds.join() === [a, b].join(), 'missing installed history metadata');
    installed.session.dispose();
    installed.objects.free();
    await rejects(install(b), /Constraint/);
    const file = new Map([[c, bytes(3)], [d, bytes(4)]]);
    const cache = (objects = file, signal = controller.signal) => restored.cacheFile(paired, b, objects, signal);
    await rejects(restored.cacheFile(other, a, file, controller.signal), /Invalid checkpoint/);
    await rejects(restored.cacheFile(paired, a, file, controller.signal), /Stale checkpoint/);
    await rejects(cache(new Map([...file, [extra, bytes(5)]])), /inventory/);
    await rejects(cache(new Map([...file, [a, bytes(1)]])), /snapshot ID/);
    await rejects(cache(new Map()), /Invalid batch/);
    huge.objects.delete(a); // 18 objects fit a publish batch but exceed one file.
    await rejects(cache(huge.objects), /Invalid batch/);
    await rejects(cache(new Map([[c, new Uint8Array(53)]])), /object size/);
    await rejects(cache(file, AbortSignal.abort()), /AbortError/);
    async function abortAfterAdd(write) {
      const cancel = new AbortController();
      const add = IDBObjectStore.prototype.add;
      IDBObjectStore.prototype.add = function (...args) {
        const request = add.apply(this, args);
        request.onsuccess = () => cancel.abort();
        return request;
      };
      try {
        await rejects(write(cancel.signal), /AbortError/);
      } finally {
        IDBObjectStore.prototype.add = add;
      }
    }
    await abortAfterAdd(signal => cache(file, signal));
    check(!await restored.read(paired, c) && !await restored.read(paired, d), 'partial file committed');
    await cache(new Map([[d, bytes(4)]]));
    await rejects(cache(new Map([[c, bytes(3)], [d, bytes(5)]])), /collision/);
    check(!await restored.read(paired, c), 'collision committed part of a file');
    const saving = cache();
    file.get(c).fill(9);
    await saving;
    await rejects(cache(), /collision/);
    file.get(c).fill(3);
    await cache();
    check(await restored.checkpoint(paired) === b, 'cache moved checkpoint');
    restored.close();
    const fresh = await openVaultStorage(verify);
    check((await fresh.read(paired, c))[0] === 3 && (await fresh.read(paired, d))[0] === 4,
      'cached ciphertext changed');
    const reopen = () => fresh.reopenHistory(core, paired, unlock, controller.signal);
    const opened = await reopen();
    check(opened.head === b && opened.history[0].generation === 2, 'lost paired head');
    opened.session.dispose();
    opened.objects.free();
    const manifest = '6'.repeat(64);
    const revision = new Map([[extra, bytes(5)], [manifest, bytes(6)]]);
    const commit = (objects = revision, signal = controller.signal) =>
      fresh.commitRevision(paired, b, extra, 3, objects, signal);
    await rejects(fresh.commitRevision(other, a, extra, 3, revision, controller.signal), /Invalid checkpoint/);
    for (const generation of [2, 4, 3.5]) {
      await rejects(fresh.commitRevision(paired, b, extra, generation, revision, controller.signal), /generation/);
    }
    await rejects(commit(file), /Missing checkpoint/);
    await rejects(commit(new Map([...huge.objects, ...revision])), /Invalid batch/);
    await rejects(commit(new Map([...revision, [c, bytes(7)]])), /collision/);
    await abortAfterAdd(signal => commit(revision, signal));
    const raw = await new Promise(resolve => {
      const request = indexedDB.open('cryptofile-vault');
      request.onsuccess = () => resolve(request.result);
    });
    async function historySize(historyBytes) {
      const tx = raw.transaction('checkpoints', 'readwrite');
      const store = tx.objectStore('checkpoints');
      const request = store.get(paired);
      request.onsuccess = () => {
        const record = request.result;
        if (historyBytes === undefined) delete record.historyBytes;
        else record.historyBytes = historyBytes;
        store.put(record, paired);
      };
      await new Promise(resolve => { tx.oncomplete = resolve; });
    }
    await historySize(32 * 1024 * 1024);
    await rejects(commit(), /History too large/);
    await historySize(undefined); // Pairing saved before history byte counts.
    check(await fresh.checkpoint(paired) === b && !await fresh.read(paired, extra) &&
      !await fresh.read(paired, manifest), 'partial revision committed');
    const second = await openVaultStorage(verify);
    const losing = '7'.repeat(64);
    const writing = commit();
    revision.get(manifest).fill(0);
    await rejects(second.commitRevision(paired, b, losing, 3, new Map([[losing, bytes(7)]]), controller.signal),
      /Stale checkpoint/);
    await writing;
    check(!await second.read(paired, losing), 'stale revision leaked');
    const advanced = await second.reopenHistory(core, paired, unlock, controller.signal);
    check(advanced.head === extra && advanced.permissionId === 'account' && advanced.inventory.size === 6 &&
      [a, b, c, d, extra, manifest].every(id => advanced.inventory.has(id)), 'lost paired metadata');
    check((await second.read(paired, manifest))[0] === 6 && (await second.read(paired, c))[0] === 3,
      'lost or mutated ciphertext');
    advanced.session.dispose();
    advanced.objects.free();
    const additions = new Map([[branch, bytes(8)], [remote, bytes(9)]]);
    const inventory = new Set([...advanced.inventory, branch, remote, losing]);
    const pull = (signal = controller.signal, ids = inventory, objects = additions, generation = 5) =>
      second.commitRemote(paired, extra, remote, generation, objects, ids, signal);
    await rejects(pull(undefined, undefined, additions, 3), /generation/);
    await rejects(pull(undefined, new Set([branch, remote])), /inventory/);
    await rejects(pull(undefined, new Set([...advanced.inventory, remote])), /inventory/);
    await rejects(pull(undefined, inventory, new Map([...additions, [c, bytes(3)]])), /collision/);
    await historySize(32 * 1024 * 1024 - 54);
    await rejects(pull(), /History too large/);
    await historySize(undefined);
    await abortAfterAdd(pull);
    check(await fresh.checkpoint(paired) === extra && !await fresh.read(paired, branch) &&
      !await fresh.read(paired, remote), 'partial remote history committed');
    const retry = pull();
    additions.get(branch).fill(0);
    inventory.clear();
    await retry;
    await rejects(fresh.commitRemote(paired, extra, losing, 4, new Map([[losing, bytes(7)]]),
      new Set([...advanced.inventory, losing]), controller.signal), /Stale checkpoint/);
    check(!await fresh.read(paired, losing), 'stale pull leaked');
    const synced = await reopen();
    check(synced.header instanceof Uint8Array && synced.header[0] === 42 && synced.permissionId === 'account' &&
      synced.snapshotIds.join() === [a, b, extra, branch, remote].join() && synced.inventory.has(losing) &&
      (await fresh.read(paired, c))[0] === 3, 'lost remote metadata or cached file');
    synced.session.dispose();
    synced.objects.free();
    second.close();
    const tx = raw.transaction('objects', 'readwrite');
    tx.objectStore('objects').put(new Blob([bytes(2)]), [paired, a]);
    await new Promise(resolve => { tx.oncomplete = resolve; });
    raw.close();
    await rejects(reopen(), /Invalid snapshot/);
    check(disposed === 7, 'unlocked session leaked');
    fresh.close();
  });
  await stopCoverage();
});
