import assert from 'node:assert/strict';
import test from 'node:test';
import { connectDrive } from './drive.mjs';
import { openDownloads } from './download.mjs';

const vault = '07'.repeat(16);
const head = '01'.repeat(32);
const announcement = '02'.repeat(32);
const prefix = `cf-head-v1-${'ab'.repeat(32)}-`;
const invitation = { head: () => head, announcement: () => announcement, announcement_prefix: () => prefix };
const folders = { files: [{ id: 'z' }, { id: 'a' }] };
const scoped = "trashed = false and ('root' in parents or 'a' in parents or 'z' in parents)";
const ciphertext = new Uint8Array(64).fill(0xff);

async function fixture(t, ...responses) {
  const calls = [];
  responses.unshift({ user: { permissionId: 'account' } });
  t.mock.method(globalThis, 'fetch', async (url, options) => {
    assert.equal(options.method, 'GET');
    const { pathname, searchParams } = new URL(url);
    if (pathname === '/drive/v3/files') assert.equal(searchParams.get('spaces'), 'drive');
    calls.push(searchParams.get('q') ?? pathname);
    assert.ok(responses.length, `unexpected request: ${url}`);
    const response = responses.shift();
    return response instanceof Uint8Array ? new Response(response) : Response.json(response);
  });
  t.after(() => assert.equal(responses.length, 0));
  const drive = await connectDrive({ accessToken: 'test', permissionId: 'account', vaultId: vault });
  return { calls, drive };
}

test('selects only the pinned native announcement and exact bare object name', async t => {
  const { drive, calls } = await fixture(t, folders, { files: [
    { id: 'bare', name: announcement },
    { id: 'otherHeader', name: `cf-head-v1-${head}-${announcement}` },
    { id: 'otherPin', name: prefix + head },
    { id: 'pinned', name: prefix + announcement },
    { id: 'retry', name: prefix + announcement },
  ] }, ciphertext, folders, { files: [
    { id: 'decoy', name: prefix + head }, { id: 'snapshot', name: head },
  ] }, ciphertext);
  const fetchObject = await openDownloads(drive, invitation, vault);
  assert.deepEqual(await fetchObject(announcement), ciphertext);
  assert.deepEqual(await fetchObject(head), ciphertext);
  assert.ok(calls[1].includes(`key='cryptofileVault' and value='${vault}'`));
  assert.equal(calls[2], scoped);
  assert.equal(calls[3], '/drive/v3/files/pinned');
  assert.equal(calls[5], scoped);
  assert.equal(calls[6], '/drive/v3/files/snapshot');
});

test('reopen uses only the checkpoint and supports native legacy object recovery', async t => {
  const { drive, calls } = await fixture(t, folders, { files: [] },
    { files: [{ id: 'legacy', name: head }] }, ciphertext);
  const fetchObject = await openDownloads(drive, { head: () => head }, vault);
  assert.deepEqual(await fetchObject(head), ciphertext);
  assert.deepEqual(calls.slice(2), [scoped, 'trashed = false', '/drive/v3/files/legacy']);
});

test('never falls back to an ordinary object for a missing announcement', async t => {
  const { drive } = await fixture(t, folders, { files: [{ id: 'bare', name: announcement }] });
  await assert.rejects(openDownloads(drive, invitation, vault), /announcement listing/);
});

test('wrong vault, malformed pins, missing and duplicate objects fail before media access', async t => {
  const { drive } = await fixture(t, folders, { files: [] }, { files: [] }, folders,
    { files: [{ id: 'one', name: head }, { id: 'two', name: head }] });
  await assert.rejects(openDownloads(drive, invitation, '00'.repeat(16)), /vault mismatch/);
  await assert.rejects(openDownloads(drive, { head: () => 'bad' }, vault), /object ID/);
  const fetchObject = await openDownloads(drive, { head: () => head }, vault);
  await assert.rejects(fetchObject(prefix + announcement), /object ID/);
  await assert.rejects(fetchObject(head), /Missing Drive object/);
  await assert.rejects(fetchObject(head), /Invalid Drive/);
});
