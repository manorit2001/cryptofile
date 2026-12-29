import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { runInNewContext } from 'node:vm';

const source = readFileSync(new URL('./sw.js', import.meta.url), 'utf8');

function worker(origin = 'https://localhost', scope = '/preview/') {
  const listeners = {};
  const names = new Set(['localhost-passkey-preview-v1', 'localhost-passkey-preview-v5',
    'localhost-passkey-preview-v5-backup', 'other-app-v1']);
  let current;
  runInNewContext(source, {
    location: new URL(origin),
    self: {
      registration: { scope: origin + scope },
      addEventListener(type, listener) { listeners[type] = listener; },
    },
    caches: {
      async open(name) {
        current = name;
        names.add(name);
        return { async addAll() {} };
      },
      async keys() { return [...names]; },
      async delete(name) { return names.delete(name); },
    },
  });
  function dispatch(type) {
    const tasks = [];
    listeners[type]({ waitUntil(task) { tasks.push(task); } });
    return Promise.all(tasks);
  }
  return { dispatch, names, get current() { return current; } };
}

test('only activation removes obsolete preview versions', async () => {
  const sw = worker();
  const before = [...sw.names];
  await sw.dispatch('install');
  assert.deepEqual([...sw.names], [...before, sw.current]);
  await sw.dispatch('activate');
  assert.deepEqual([...sw.names], ['localhost-passkey-preview-v5-backup', 'other-app-v1', sw.current]);
});

test('installation requires localhost and the preview scope', async () => {
  await assert.rejects(worker('https://example.org').dispatch('install'), /Local preview only/);
  await assert.rejects(worker('https://localhost', '/').dispatch('install'), /Local preview only/);
});
