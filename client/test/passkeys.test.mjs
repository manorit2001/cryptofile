import { test, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { unlockVault } from '../web/vault/unlock.mjs';
import { createPasskeyAdapter } from '../web/passkeys.mjs';

const original = Object.fromEntries(['window', 'navigator', 'PublicKeyCredential'].map(k => [k, Object.getOwnPropertyDescriptor(globalThis, k)]));
afterEach(() => {
  for (const [key, descriptor] of Object.entries(original)) {
    if (descriptor) Object.defineProperty(globalThis, key, descriptor);
    else delete globalThis[key];
  }
});

function setup() {
  const window = { location: { origin: 'https://example.com' }, isSecureContext: true };
  window.top = window;
  class Credential {
    static parseCreationOptionsFromJSON(options) { return options; }
    static parseRequestOptionsFromJSON(options) { return options; }
    static async getClientCapabilities() { return { 'extension:prf': true }; }
    getClientExtensionResults() { return { prf: { results: { first: new ArrayBuffer(32) } } }; }
    toJSON() { return { id: 'credential', clientExtensionResults: { prf: { results: { first: 'encoded' } } } }; }
  }
  const credentials = { create: async () => new Credential(), get: async () => new Credential() };
  for (const [key, value] of Object.entries({ window, navigator: { credentials }, PublicKeyCredential: Credential })) {
    Object.defineProperty(globalThis, key, { configurable: true, writable: true, value });
  }
  return { window, credentials, Credential, adapter: createPasskeyAdapter({ rpId: 'example.com', origin: 'https://example.com' }) };
}
const creation = { challenge: 'abc', rp: { id: 'example.com' }, authenticatorSelection: { userVerification: 'required' }, pubKeyCredParams: [{ type: 'public-key', alg: -7 }], excludeCredentials: [{ type: 'public-key', id: 'excluded' }] };
const request = { challenge: 'abc', rpId: 'example.com', userVerification: 'required', extensions: { prf: { eval: { first: 'salt' } } }, allowCredentials: [{ type: 'public-key', id: 'allowed' }] };

test('creates and gets without dropping credential lists', async () => {
  const { adapter, credentials, Credential } = setup();
  credentials.create = async ({ publicKey }) => { assert.deepEqual(publicKey.excludeCredentials, creation.excludeCredentials); return new Credential(); };
  credentials.get = async ({ publicKey }) => { assert.deepEqual(publicKey.allowCredentials, request.allowCredentials); return new Credential(); };
  assert.equal(await adapter.available(), true);
  assert.equal(JSON.parse(await adapter.create(JSON.stringify(creation))).id, 'credential');
  assert.equal(JSON.parse(await adapter.get(JSON.stringify(request))).id, 'credential');
});

test('serializes Chrome empty PRF JSON without losing other fields', async () => {
  const { adapter, credentials } = setup();
  credentials.get = async () => ({
    getClientExtensionResults() {
      return { prf: { results: { first: Uint8Array.from({ length: 32 }, (_, i) => 224 + i).buffer } } };
    },
    toJSON() { return { id: 'credential', clientExtensionResults: { prf: {}, other: true } }; },
  });
  assert.deepEqual(JSON.parse(await adapter.get(JSON.stringify(request))), {
    id: 'credential',
    clientExtensionResults: {
      prf: { results: { first: '4OHi4-Tl5ufo6err7O3u7_Dx8vP09fb3-Pn6-_z9_v8' } },
      other: true,
    },
  });
});

test('rejects mismatched origin, RP ID and invalid options', async () => {
  const { adapter, window } = setup();
  window.location.origin = 'https://other.example.com';
  assert.equal(await adapter.available(), false);
  window.location.origin = 'https://example.com';
  assert.equal(await createPasskeyAdapter({ rpId: 'com', origin: 'https://example.com' }).available(), false);
  await assert.rejects(adapter.get(JSON.stringify({ ...request, rpId: 'other' })), /Invalid/);
  await assert.rejects(adapter.get(JSON.stringify({ ...request, extensions: {} })), /Invalid/);
  await assert.rejects(adapter.create(JSON.stringify({ ...creation, pubKeyCredParams: [{ type: 'public-key', alg: -257 }] })), /Invalid/);
  await assert.rejects(adapter.get(JSON.stringify({ ...request, userVerification: 'preferred' })), /Invalid/);
});

test('detects explicit and unknown PRF capability', async () => {
  const { adapter, Credential } = setup();
  for (const [capabilities, expected] of [
    [{ 'extension:prf': false }, false],
    [{}, true],
    [{ 'extension:prf': true }, true],
  ]) {
    Credential.getClientCapabilities = async () => capabilities;
    assert.equal(await adapter.available(), expected);
  }
  Credential.getClientCapabilities = undefined;
  assert.equal(await adapter.available(), true);
});

test('rejects unsupported environments and missing PRF results', async () => {
  const { adapter, Credential, credentials, window } = setup();
  Credential.getClientCapabilities = async () => ({});
  window.top = {};
  assert.equal(await adapter.available(), false);
  window.top = window;
  credentials.get = async () => ({ toJSON() { return {}; }, getClientExtensionResults() { return {}; } });
  await assert.rejects(adapter.get(JSON.stringify(request)), /PRF/);
  credentials.get = async () => ({ toJSON() { return {}; }, getClientExtensionResults() { return { prf: { results: { first: new ArrayBuffer(31) } } }; } });
  await assert.rejects(adapter.get(JSON.stringify(request)), /PRF/);
});

test('cancels pending operations', async () => {
  const { adapter, credentials } = setup();
  let started;
  const ready = new Promise(resolve => { started = resolve; });
  credentials.get = ({ signal }) => new Promise((resolve, reject) => {
    signal.addEventListener('abort', () => reject(new DOMException('Aborted', 'AbortError')));
    started();
  });
  const result = adapter.get(JSON.stringify(request));
  await ready;
  adapter.cancel();
  await assert.rejects(result, { name: 'AbortError' });
});

test('allows only explicit localhost over HTTP', async () => {
  const { window } = setup();
  window.location.origin = 'http://localhost:3000';
  assert.equal(await createPasskeyAdapter({ rpId: 'localhost', origin: 'http://localhost:3000' }).available(), true);
  window.location.origin = 'http://example.com';
  assert.equal(await createPasskeyAdapter({ rpId: 'example.com', origin: 'http://example.com' }).available(), false);
});


test('paired unlock checks the signed counter before returning and locks on abort', async () => {
  const { window } = setup();
  window.location.hostname = 'example.com';
  const events = [];
  const session = {
    counter: () => 7,
    lock: () => events.push('lock'),
    free: () => events.push('free'),
  };
  const core = { PasskeyRequest: { begin: () => ({
    options: () => JSON.stringify(request),
    finish: () => { events.push('verified'); return session; },
  }) } };
  const controller = new AbortController();
  const storage = { async acceptCounter(...args) {
    assert.deepEqual(args, ['example.com', 'allowed', 7]);
    events.push('checked');
    throw new Error('Stale counter');
  } };
  await assert.rejects(unlockVault(core, storage, [], controller.signal), /Stale/);
  assert.deepEqual(events, ['verified', 'checked', 'lock', 'free']);
  events.length = 0;
  storage.acceptCounter = async () => events.push('accepted');
  assert.equal(await unlockVault(core, storage, [], controller.signal), session);
  controller.abort();
  assert.deepEqual(events, ['verified', 'accepted', 'lock']);
});
