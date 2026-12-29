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
  assert.equal(calls[1].query.spaces, 'drive');
  assert.equal(calls[2].query.pageToken, 'next+/=');
  assert.deepEqual(await drive.announcements(prefix), new Map([[name, 'first']]));
  for (let i = 0; i < 3; i++) await assert.rejects(drive.discover([name]), /Invalid Drive/);
});

async function checkCreate(generate, upload, name, id, data) {
  assert.equal(generate.path, '/drive/v3/files/generateIds');
  assert.deepEqual(generate.query, { count: '1' });
  assert.equal(upload.path, '/upload/drive/v3/files');
  assert.equal(upload.method, 'POST');
  assert.deepEqual(upload.query, { uploadType: 'multipart', fields: 'id' });
  const boundary = upload.headers['Content-Type'].split('boundary=')[1];
  assert.match(boundary, /^cf-[0-9a-f]{32}$/);
  const metadata = JSON.stringify({ id, name });
  assert.deepEqual(Buffer.from(await upload.body.arrayBuffer()), Buffer.concat([
    Buffer.from(`--${boundary}\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n${metadata}\r\n`),
    Buffer.from(`--${boundary}\r\nContent-Type: application/octet-stream\r\n\r\n`),
    data, Buffer.from(`\r\n--${boundary}--\r\n`),
  ]));
}

const vaultId = '07'.repeat(16);
const mimeType = 'application/vnd.google-apps.folder';
const object = new Uint8Array(54);
object.set(new TextEncoder().encode('vault-chunk-v1'));
const location = 'https://www.googleapis.com/upload/drive/v3/files?upload_id=123';
const start = () => new Response(null, { headers: { location } });
const folders = { files: [{ id: 'zfolder' }, { id: 'afolder' }] };

function checkFolderQuery(call) {
  assert.equal(call.path, '/drive/v3/files');
  assert.deepEqual(call.query, {
    q: `trashed = false and mimeType = '${mimeType}' and appProperties has { key='cryptofileVault' and value='${vaultId}' }`,
    spaces: 'drive', pageSize: '100', fields: 'nextPageToken,incompleteSearch,files(id)',
  });
}

test('lists only vault IDs across scoped folder pages, sorted and deduplicated', async t => {
  const folder = cryptofileVault => ({ appProperties: { cryptofileVault } });
  const other = 'ab'.repeat(16);
  const nextPageToken = 'a+b/=&fields=*';
  const calls = mockDrive(t, about,
    { files: [{}, { appProperties: { other: vaultId } }, folder(other),
      folder('A'.repeat(32)), folder(vaultId + '0'), folder('a'), folder([vaultId])], nextPageToken },
    { files: [folder(vaultId), folder(other)] }, { files: [] });
  const drive = await connectDrive(auth);
  assert.deepEqual(await drive.vaults(), [vaultId, other]);
  assert.deepEqual(await drive.vaults(), []);
  const query = { spaces: 'drive', pageSize: '100', q: `trashed = false and mimeType = '${mimeType}'`,
    fields: 'nextPageToken,incompleteSearch,files(appProperties)' };
  assert.equal(calls[1].path, '/drive/v3/files');
  assert.deepEqual(calls[1].query, query);
  assert.deepEqual(calls[2].query, { ...query, pageToken: nextPageToken });
});

test('rejects malformed or incomplete vault metadata without returning partial IDs', async t => {
  const pages = [{ files: [null] }, { files: [{ appProperties: [] }] }, { files: Array(101).fill({}) },
    { files: [], incompleteSearch: true }, { files: [], nextPageToken: 'x'.repeat(2049) }];
  const repeated = { files: [{ appProperties: { cryptofileVault: vaultId } }], nextPageToken: 'same' };
  mockDrive(t, about, ...pages, repeated, repeated,
    ...Array.from({ length: 100 }, (_, i) => ({ files: [], nextPageToken: String(i) })));
  const drive = await connectDrive(auth);
  for (let i = 0; i <= pages.length; i++) await assert.rejects(drive.vaults(), /Invalid Drive data/);
  await assert.rejects(drive.vaults(), /page limit exceeded/);
});

test('native recovery lists root and all matching folders, then only fills missing names', async t => {
  const missing = 'cd'.repeat(32);
  const calls = mockDrive(t, about, folders, { files: [{ id: 'first', name }] },
    { files: [{ id: 'duplicate', name }, { id: 'legacy', name: missing }] },
    folders, { files: [{ id: 'head', name: prefix + name }] });
  const drive = await connectDrive({ ...auth, vaultId });
  assert.deepEqual(await drive.discover([name, missing]), new Map([[name, 'first'], [missing, 'legacy']]));
  checkFolderQuery(calls[1]);
  assert.deepEqual(calls[2].query, {
    q: "trashed = false and ('root' in parents or 'afolder' in parents or 'zfolder' in parents)",
    spaces: 'drive', pageSize: '100', fields: 'nextPageToken,incompleteSearch,files(id,name)',
  });
  assert.equal(calls[3].query.q, 'trashed = false');
  assert.deepEqual(await drive.announcements(prefix), new Map([[name, 'head']]));
  assert.deepEqual(calls[5].query, calls[2].query);
  await assert.rejects(drive.pairingGet('offer'));
  await assert.rejects(drive.pairingPut(name, bytes));
});

test('rejects malformed vault IDs and ambiguous or incomplete folder searches', async t => {
  mockDrive(t, about, { files: [], nextPageToken: 'next' }, { files: [], incompleteSearch: true },
    { files: [{ id: 'a' }, { id: 'a' }] }, { files: [{ id: "bad'" }] });
  await assert.rejects(connectDrive({ ...auth, vaultId: name }));
  const drive = await connectDrive({ ...auth, vaultId });
  for (let i = 0; i < 4; i++) await assert.rejects(drive.discover([name]), /Invalid Drive/);
});

test('native resumable creates use the lowest folder ID and continue from acknowledged bytes', async t => {
  const calls = mockDrive(t, about, { ids: ['obj'] }, folders, start(),
    new Response(null, { status: 308, headers: { Range: 'bytes=0-19' } }), { id: 'obj' },
    new Response(object), { ids: ['head'] }, start(), { id: 'head' });
  const drive = await connectDrive({ ...auth, vaultId });
  assert.equal(await drive.upload(name, object), 'obj');
  assert.deepEqual(calls[1].query, { count: '1' });
  checkFolderQuery(calls[2]);
  assert.equal(calls[3].path, '/upload/drive/v3/files');
  assert.equal(calls[3].method, 'POST');
  assert.deepEqual(calls[3].query, { uploadType: 'resumable' });
  assert.deepEqual(JSON.parse(calls[3].body), { id: 'obj', name, parents: ['afolder'] });
  assert.equal(calls[3].headers['X-Upload-Content-Type'], 'application/octet-stream');
  assert.equal(calls[3].headers['X-Upload-Content-Length'], '54');
  for (const [index, offset] of [[4, 0], [5, 20]]) {
    const call = calls[index];
    assert.equal(call.method, 'PUT');
    assert.equal(call.path, '/upload/drive/v3/files');
    assert.deepEqual(call.query, { upload_id: '123' });
    assert.equal(call.headers['Content-Range'], `bytes ${offset}-53/54`);
    assert.deepEqual(new Uint8Array(await call.body.arrayBuffer()), object.slice(offset));
  }
  assert.deepEqual(await drive.download('obj'), object);
  assert.equal(calls[6].path, '/drive/v3/files/obj');
  assert.equal(calls[6].query.alt, 'media');
  assert.equal(await drive.upload(prefix + name, object), 'head');
  assert.deepEqual(JSON.parse(calls[8].body), { id: 'head', name: prefix + name, parents: ['afolder'] });
  await assert.rejects(drive.pairingDelete('obj'));
});

test('creates the native Cryptofile folder only when absent', async t => {
  const calls = mockDrive(t, about, { ids: ['obj'] }, { files: [] }, { id: 'folder123' }, start(), { id: 'obj' });
  const drive = await connectDrive({ ...auth, vaultId });
  await drive.upload(name, object);
  assert.equal(calls[3].path, '/drive/v3/files');
  assert.equal(calls[3].method, 'POST');
  assert.deepEqual(calls[3].query, { fields: 'id' });
  assert.deepEqual(JSON.parse(calls[3].body), { name: 'Cryptofile', mimeType, appProperties: { cryptofileVault: vaultId } });
  assert.deepEqual(JSON.parse(calls[4].body).parents, ['folder123']);
});

test('unscoped maximum-size uploads omit parents and never overwrite a conflict', async t => {
  const calls = mockDrive(t, about, { ids: ['obj'] }, start(), new Response(null, { status: 409 }));
  const drive = await connectDrive(auth);
  const limit = 4 * 1024 * 1024 + 54;
  const data = new Uint8Array(limit);
  data.set(object);
  await assert.rejects(drive.upload(name, data), /409/);
  assert.deepEqual(JSON.parse(calls[2].body), { id: 'obj', name });
  assert.equal(calls[3].headers['Content-Range'], `bytes 0-${limit - 1}/${limit}`);
});

test('refuses foreign sessions, invalid offsets and wrong completion IDs', async t => {
  mockDrive(t, about, { ids: ['obj'] }, new Response(null, { headers: { location: 'https://example.org/upload/drive/v3/files' } }),
    { ids: ['obj'] }, start(), new Response(null, { status: 308, headers: { Range: 'bytes=0-53' } }),
    { ids: ['obj'] }, start(), { id: 'other' });
  const drive = await connectDrive(auth);
  for (let i = 0; i < 3; i++) await assert.rejects(drive.upload(name, object), /Invalid Drive/);
});

test('reads newest mailbox entry and deletes only confirmed creates in this connection', async t => {
  const calls = mockDrive(t, about, { files: [] }, { files: [{ id: 'peer' }] }, new Response(bytes),
    { ids: ['mine'] }, { id: 'mine' }, { ids: ['unknown'] }, { id: 'wrong' },
    new Response(null, { status: 503 }), new Response(null, { status: 204 }));
  const drive = await connectDrive(auth);
  assert.deepEqual(await drive.pairingGet('offer'), []);
  assert.deepEqual(calls[1].query, { spaces: 'drive', pageSize: '1',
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
  await assert.rejects(drive.upload(name.toUpperCase(), object));
  await assert.rejects(drive.upload(name, bytes));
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

const headerName = `cf-header-v1-${vaultId}-${name}`;

test('scoped headers filter names and reuse only identical stored bytes', async t => {
  const page = { files: [{ id: 'header', name: headerName }, { id: 'bad', name: headerName + 'x' },
    { id: 'foreign', name: headerName.replace(vaultId, 'a'.repeat(32)) }, { id: 'object', name }] };
  const calls = mockDrive(t, about, folders, { files: [], nextPageToken: 'next' }, page,
    folders, page, new Response(bytes), folders, page, new Response(bytes.slice().reverse()));
  const drive = await connectDrive({ ...auth, vaultId });
  assert.deepEqual(await drive.headers(), new Map([[name, 'header']]));
  checkFolderQuery(calls[1]);
  assert.equal(calls[2].query.q, "trashed = false and ('root' in parents or 'afolder' in parents or " +
    `'zfolder' in parents) and name contains 'cf-header-v1-${vaultId}-'`);
  assert.equal(calls[3].query.pageToken, 'next');
  assert.equal(await drive.ensureHeader(bytes, name), 'header');
  await assert.rejects(drive.ensureHeader(bytes, name));
  assert.ok(calls.every(call => call.method === 'GET'));
});

test('creates immutable headers in the vault and verifies the readback', async t => {
  const data = new Uint8Array(24576).fill(42);
  const calls = mockDrive(t, about, folders, { files: [] }, { ids: ['fresh'] }, folders, start(),
    { id: 'fresh' }, new Response(data), folders, { files: [] }, { ids: ['second'] }, start(),
    { id: 'second' }, new Response(bytes));
  const drive = await connectDrive({ ...auth, vaultId });
  assert.equal(await drive.ensureHeader(data, name), 'fresh');
  assert.deepEqual(JSON.parse(calls[5].body), { id: 'fresh', name: headerName, parents: ['afolder'] });
  assert.deepEqual(new Uint8Array(await calls[6].body.arrayBuffer()), data);
  assert.equal(calls[7].path, '/drive/v3/files/fresh');
  assert.deepEqual(calls[7].query, { alt: 'media' });
  await assert.rejects(drive.ensureHeader(data, name));
});

test('rejects unscoped, malformed and oversized headers without relaxing object validation', async t => {
  const oversized = new Uint8Array(24577);
  mockDrive(t, about, about, new Response(oversized), new Response(new Uint8Array()), new Response(bytes));
  const unscoped = await connectDrive(auth);
  await assert.rejects(unscoped.headers());
  await assert.rejects(unscoped.ensureHeader(bytes, name));
  await assert.rejects(unscoped.retrieveHeader('remote'));
  const drive = await connectDrive({ ...auth, vaultId });
  await assert.rejects(drive.upload(headerName, object));
  await assert.rejects(drive.ensureHeader(oversized, name));
  await assert.rejects(drive.ensureHeader(new Uint8Array(), name));
  await assert.rejects(drive.ensureHeader(bytes, name.toUpperCase()));
  await assert.rejects(drive.retrieveHeader('../file'));
  await assert.rejects(drive.retrieveHeader('remote'));
  await assert.rejects(drive.retrieveHeader('remote'));
  assert.deepEqual(await drive.retrieveHeader('remote'), bytes);
});

test('local header create binds the account and uses a separate path', async t => {
  globalThis.location = { hostname: 'localhost' };
  t.after(() => { delete globalThis.location; });
  const results = [about, folders, { files: [] }, { id: 'fresh' }, new Response(bytes)];
  const calls = [];
  t.mock.method(globalThis, 'fetch', async (url, options) => {
    calls.push({ url, ...options });
    const next = results.shift();
    return next instanceof Response ? next : Response.json(next);
  });
  const drive = await connectDrive({ localProxy: true, permissionId: auth.permissionId, vaultId });
  assert.equal(await drive.ensureHeader(bytes, name), 'fresh');
  assert.equal(calls[3].url, `/drive/vault/headers/${vaultId}/${name}`);
  for (const call of calls.slice(1)) assert.equal(call.headers['X-Vault-Account'], auth.permissionId);
  assert.deepEqual(new Uint8Array(await calls[3].body.arrayBuffer()), bytes);
  assert.equal(calls[4].url, '/drive/vault/drive/v3/files/fresh?alt=media');
});

test('local uploads bind encrypted objects and announcements to the connected account and vault', async t => {
  globalThis.location = { hostname: 'localhost' };
  t.after(() => { delete globalThis.location; });
  const calls = [];
  t.mock.method(globalThis, 'fetch', async (url, options) => {
    if (url === '/drive/vault/drive/v3/about?fields=user(permissionId)') return Response.json(about);
    calls.push({ url, ...options });
    return Response.json({ id: 'fresh' });
  });
  const local = { localProxy: true, permissionId: auth.permissionId };
  const drive = await connectDrive({ ...local, vaultId });
  const data = new Uint8Array(54);
  data.set(new TextEncoder().encode('vault-chunk-v1'));
  await assert.rejects((await connectDrive(local)).uploadObject(name, data));
  await assert.rejects(drive.uploadObject(prefix + name, data));
  await assert.rejects(drive.uploadAnnouncement('bad', name, data));
  await assert.rejects(drive.uploadObject(name, new Uint8Array(54)));
  assert.equal(await drive.uploadObject(name, data), 'fresh');
  assert.equal(await drive.uploadAnnouncement(prefix, name, data), 'fresh');
  assert.deepEqual(calls.map(c => c.url), [name, prefix + name].map(n => `/drive/vault/objects/${vaultId}/${n}`));
  for (const call of calls) {
    assert.equal(call.method, 'POST');
    assert.equal(call.credentials, 'same-origin');
    assert.deepEqual(call.headers, { 'X-Vault-Method': 'POST', 'X-Vault-Account': auth.permissionId,
      'X-Cryptofile': '1', 'Content-Type': 'application/octet-stream' });
    assert.deepEqual(new Uint8Array(await call.body.arrayBuffer()), data);
  }
});
