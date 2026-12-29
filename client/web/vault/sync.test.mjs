import { test } from 'node:test';
import assert from 'node:assert/strict';
import { openDriveHistory } from './sync.mjs';

// Model authenticated Rust results; Drive may reorder, omit or change entries.
function open(heads, { missing, changed } = {}) {
  const parents = { first: [], second: ['first'], fork: ['first'] };
  const core = {
    object_id: id => id,
    SnapshotObjects: class { add(id) { return id; } free() {} },
  };
  const session = {
    vault_id: () => 'vault', sync_prefix: () => 'prefix',
    inspect_announcement: head => JSON.stringify({ head, inventory: [head, ...parents[head], 'body'] }),
    snapshot_parents: id => JSON.stringify(parents[id]),
  };
  let listed = false;
  const drive = {
    vaultId: 'vault',
    announcements() {
      const list = listed && changed ? ['first'] : heads;
      listed = true;
      return new Map(list.map(id => [id, id]));
    },
    discover: ids => new Map([...ids].filter(id => id !== missing).map(id => [id, id])),
    download: id => id,
  };
  return openDriveHistory(core, drive, session, null, new AbortController().signal);
}

test('first open resolves signed ancestry independently of listing order', async () => {
  const result = await open(['second', 'first']);
  assert.equal(result.head, 'second');
  assert.deepEqual([...result.revisions], ['second', 'first']);
  assert.ok(result.inventory.has('body'));
});

test('first open rejects forks, incomplete inventories and changing listings', async () => {
  await assert.rejects(open(['second', 'fork']), /Conflicting/);
  await assert.rejects(open(['second'], { missing: 'body' }), /verification failed/);
  await assert.rejects(open(['second'], { changed: true }), /verification failed/);
});
