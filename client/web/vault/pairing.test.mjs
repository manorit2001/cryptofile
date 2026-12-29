import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { joinVault, offerVault } from './pairing.mjs';

const core = createRequire(import.meta.url)(process.env.VAULT_WASM_NODE);
// CFPAIR01: BLAKE3 of the synthetic header "abc", head, announcement, header.
const envelope = Buffer.concat([
  Buffer.from('CFPAIR01'),
  Buffer.from('6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85', 'hex'),
  Buffer.alloc(32, 1), Buffer.alloc(32, 2), Buffer.from('abc'),
]);

function mailbox() {
  const entries = new Map();
  return {
    permissionId: 'alice',
    async pairingGet(label) { return entries.has(label) ? [entries.get(label)] : []; },
    async pairingPut(label, bytes) { entries.set(label, bytes); return label; },
    async pairingDelete(label) { entries.delete(label); },
  };
}

test('WASM pairs once and preserves the native invitation pins', async (t) => {
  const drive = mailbox();
  const sender = await offerVault(core, drive, t.signal);
  assert.equal(await sender.compare(), null);
  await assert.rejects(sender.approve(envelope));
  const destination = await joinVault(core, drive, t.signal);
  assert.equal(await sender.compare(), destination.code);
  assert.equal(await destination.receive(), null);
  await sender.approve(envelope);
  const pins = await destination.receive();
  assert.equal(pins.head(), '01'.repeat(32));
  assert.equal(pins.announcement(), '02'.repeat(32));
  assert.equal(pins.announcement_prefix(), `cf-head-v1-${envelope.subarray(8, 40).toString('hex')}-`);
  assert.equal(Buffer.from(pins.header()).toString(), 'abc');
  pins.free();
  await assert.rejects(destination.receive());
  await assert.rejects(sender.approve(envelope));
  assert.equal(await joinVault(core, drive, t.signal), null);
});

test('a different account or lock stops pairing', async (t) => {
  const drive = mailbox();
  const sender = await offerVault(core, drive, t.signal);
  const destination = await joinVault(core, { ...drive, permissionId: 'bob' }, t.signal);
  assert.notEqual(await sender.compare(), destination.code);
  await sender.approve(envelope);
  await assert.rejects(destination.receive());
  const lock = new AbortController();
  const locked = await offerVault(core, drive, lock.signal);
  lock.abort();
  await assert.rejects(locked.compare());
  assert.equal(await joinVault(core, drive, t.signal), null);
});
