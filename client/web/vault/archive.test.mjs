import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import test from 'node:test';
import { backupArchive } from './archive.mjs';

const id = 'ab'.repeat(32);

test('Python reads stored backup entries even when the generator reuses a buffer', async () => {
  const names = ['header-v2', 'drill-v2', id, `refs/${id}.ref`, `refs/${id}.stripe`];
  function* entries() {
    const bytes = new Uint8Array([0, 0, 255]);
    for (const [i, name] of names.entries()) {
      bytes[1] = i;
      yield [name, bytes];
    }
  }
  const zip = backupArchive(entries());
  assert.equal(zip.type, 'application/zip');
  execFileSync('python3', ['-c', `
import io, sys, zipfile
with zipfile.ZipFile(io.BytesIO(sys.stdin.buffer.read())) as z:
    assert z.namelist() == sys.argv[1:]
    for i, info in enumerate(z.infolist()):
        assert info.compress_type == zipfile.ZIP_STORED
        assert z.read(info) == bytes([0, i, 255])
`, ...names], { input: new Uint8Array(await zip.arrayBuffer()) });
});

test('rejects unsafe paths, duplicates and invalid payloads', () => {
  const bytes = new Uint8Array();
  for (const name of ['../header-v1', '/header-v1', 'header-v3', 'header-v1\0', id.toUpperCase(),
    id.slice(1), `refs\\${id}.ref`, `refs/${id}.txt`, `${id}.stripe`, ['header-v1']]) {
    assert.throws(() => backupArchive([[name, bytes]]), /Invalid backup entry/);
  }
  assert.throws(() => backupArchive([[id, bytes], [id, bytes]]), /Invalid backup entry/);
  assert.throws(() => backupArchive([[id, 'data']]), /Invalid backup entry/);
});

test('bounds entry count and final ZIP size including metadata', () => {
  function* many() {
    for (let i = 0; i < 16387; i++) yield [i.toString(16).padStart(64, '0'), new Uint8Array()];
  }
  assert.throws(() => backupArchive(many()), /Backup too large/);
  const bytes = new Uint8Array(110 * 1024 * 1024);
  assert.throws(() => backupArchive([['header-v1', bytes]]), /Backup too large/);
});
