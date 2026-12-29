import test from 'node:test';
import assert from 'node:assert/strict';
import { connectDrive } from './drive.mjs';

const name = 'ab'.repeat(32);
const prefix = `cf-head-v1-${'0'.repeat(64)}-`;
const auth = { accessToken: 'ya29.test', permissionId: 'user_1' };
const about = { user: { permissionId: auth.permissionId } };
const bytes = Uint8Array.of(0, 255, 13, 10);

function mockDrive(t, ...responses) {
  const calls = [];
  t.mock.method(globalThis, 'fetch', async (url, options) => {
    const parsed = new URL(url);
    assert.equal(parsed.origin, 'https://www.googleapis.com');
    assert.equal(options.redirect, 'error');
    assert.equal(options.credentials, 'omit');
    assert.equal(options.cache, 'no-store');
    assert.equal(options.headers.Authorization, `Bearer ${auth.accessToken}`);
    calls.push({ path: parsed.pathname, query: Object.fromEntries(parsed.searchParams), ...options });
    assert.ok(responses.length, `unexpected ${url}`);
    const next = responses.shift();
    return next instanceof Response ? next : Response.json(next);
  });
  t.after(() => assert.equal(responses.length, 0));
  return calls;
}

test('requires an authorized token and Rust binding or an existing permission ID', async t => {
  const calls = mockDrive(t, about, about, about);
  await assert.rejects(connectDrive({ ...auth, accessToken: '' }));
  await assert.rejects(connectDrive({ accessToken: auth.accessToken }));
  await assert.rejects(connectDrive({ ...auth, permissionId: 'other' }), /account mismatch/);
  await assert.rejects(connectDrive({ accessToken: auth.accessToken, bindAccount: () => false }));
  const drive = await connectDrive({ accessToken: auth.accessToken, bindAccount: async id => id === 'user_1' });
  assert.equal(drive.permissionId, 'user_1');
  assert.equal(drive.accessToken, undefined);
  for (const call of calls) {
    assert.equal(call.path, '/drive/v3/about');
    assert.deepEqual(call.query, { fields: 'user(permissionId)' });
  }
});

test('discovers native names across pages and accepts repeated announcements only', async t => {
  const object = { id: 'obj-1', name };
  const announcement = { id: 'first', name: prefix + name };
  const calls = mockDrive(t, about,
    { files: [announcement], nextPageToken: 'next+/=' }, { files: [object] },
    { files: [announcement, { ...announcement, id: 'second' }, object] },
    { files: [object, object] }, { files: [], incompleteSearch: true },
    { files: [], nextPageToken: 'x' }, { files: [], nextPageToken: 'x' });
  const drive = await connectDrive(auth);
  assert.deepEqual(await drive.discover([name]), new Map([[name, object.id]]));
  assert.equal(calls[1].query.spaces, 'appDataFolder');
  assert.equal(calls[2].query.pageToken, 'next+/=');
  assert.deepEqual(await drive.announcements(prefix), new Map([[name, 'first']]));
  for (let i = 0; i < 3; i++) await assert.rejects(drive.discover([name]), /Invalid Drive/);
});

async function checkCreate(generate, upload, name, id, data) {
  assert.equal(generate.path, '/drive/v3/files/generateIds');
  assert.deepEqual(generate.query, { count: '1', space: 'appDataFolder' });
  assert.equal(upload.path, '/upload/drive/v3/files');
  assert.equal(upload.method, 'POST');
  assert.deepEqual(upload.query, { uploadType: 'multipart', fields: 'id' });
  const boundary = upload.headers['Content-Type'].split('boundary=')[1];
  const metadata = JSON.stringify({ id, name, parents: ['appDataFolder'] });
  assert.deepEqual(Buffer.from(await upload.body.arrayBuffer()), Buffer.concat([
    Buffer.from(`--${boundary}\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n${metadata}\r\n`),
    Buffer.from(`--${boundary}\r\nContent-Type: application/octet-stream\r\n\r\n`),
    data, Buffer.from(`\r\n--${boundary}--\r\n`),
  ]));
}

test('creates immutable objects and heads; returns opaque media to Rust', async t => {
  const calls = mockDrive(t, about, { ids: ['obj'] }, { id: 'obj' }, new Response(bytes),
    { ids: ['head'] }, { id: 'head' }, { ids: ['new'] }, new Response(null, { status: 409 }));
  const drive = await connectDrive(auth);
  assert.equal(await drive.upload(name, bytes), 'obj');
  await checkCreate(calls[1], calls[2], name, 'obj', bytes);
  assert.deepEqual(await drive.download('obj'), bytes);
  assert.equal(calls[3].path, '/drive/v3/files/obj');
  assert.equal(calls[3].query.alt, 'media');
  assert.equal(await drive.upload(prefix + name, bytes), 'head');
  await checkCreate(calls[4], calls[5], prefix + name, 'head', bytes);
  await assert.rejects(drive.upload(name, bytes), /409/);
  await assert.rejects(drive.pairingDelete('obj'));
});

test('reads newest mailbox entry and deletes only confirmed creates in this connection', async t => {
  const calls = mockDrive(t, about, { files: [] }, { files: [{ id: 'peer' }] }, new Response(bytes),
    { ids: ['mine'] }, { id: 'mine' }, { ids: ['unknown'] }, { id: 'wrong' },
    new Response(null, { status: 503 }), new Response(null, { status: 204 }));
  const drive = await connectDrive(auth);
  assert.deepEqual(await drive.pairingGet('offer'), []);
  assert.deepEqual(calls[1].query, { spaces: 'appDataFolder', pageSize: '1',
    q: "name = 'cf-pair-v1-offer' and trashed = false", orderBy: 'createdTime desc',
    fields: 'files(id),incompleteSearch' });
  assert.deepEqual(await drive.pairingGet(name), [bytes]);
  assert.equal(calls[3].path, '/drive/v3/files/peer');
  const empty = new Uint8Array();
  assert.equal(await drive.pairingPut(name, empty), 'mine');
  await checkCreate(calls[4], calls[5], `cf-pair-v1-${name}`, 'mine', empty);
  await assert.rejects(drive.pairingPut('offer', bytes));
  for (const id of ['peer', 'unknown', 'wrong']) await assert.rejects(drive.pairingDelete(id));
  await assert.rejects(drive.pairingDelete('mine'), /503/);
  await drive.pairingDelete('mine');
  assert.equal(calls.at(-1).method, 'DELETE');
  assert.equal(calls.at(-1).path, '/drive/v3/files/mine');
  await assert.rejects(drive.pairingDelete('mine'));
});

test('rejects malformed names, paths, oversized streams, and partial responses', async t => {
  const limit = 4 * 1024 * 1024 + 54;
  const oversized = new Uint8Array(limit + 1);
  mockDrive(t, about, { files: [{ id: 'a' }, { id: 'b' }] }, new Response(' '.repeat(16385)),
    { files: [{ id: 'a' }] }, new Response(new Uint8Array(96 * 1024 + 1)),
    new Response(oversized), new Response(bytes, { status: 206 }));
  const drive = await connectDrive(auth);
  await assert.rejects(drive.download('../about'));
  await assert.rejects(drive.upload(name.toUpperCase(), bytes));
  await assert.rejects(drive.upload(name, oversized));
  await assert.rejects(drive.pairingPut('offer', oversized));
  await assert.rejects(drive.pairingGet("offer' or '"));
  for (let i = 0; i < 3; i++) await assert.rejects(drive.pairingGet('offer'), /Invalid Drive/);
  await assert.rejects(drive.download('a'), /Invalid Drive/);
  await assert.rejects(drive.download('a'), /206/);
});

test('forwards cancellation and stops before creating or reading more files', async t => {
  const controller = new AbortController();
  const calls = mockDrive(t, about, { ids: ['unused'] });
  const drive = await connectDrive({ ...auth, signal: controller.signal });
  const pending = drive.pairingPut('offer', bytes);
  controller.abort();
  await assert.rejects(pending, { name: 'AbortError' });
  await assert.rejects(drive.download('obj'), { name: 'AbortError' });
  assert.equal(calls[1].signal, controller.signal);
});
