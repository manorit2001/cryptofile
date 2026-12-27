import { test } from 'node:test';
import assert from 'node:assert/strict';
import { recordDiagnostic, browserDiagnostics, clearBrowserDiagnostics } from './diagnostics.mjs';

test('only bounded fixed categories are retained, never exception or secret text', () => {
  clearBrowserDiagnostics();
  recordDiagnostic('secret token https://example.com');
  recordDiagnostic(new Error('private credential'));
  for (let i = 0; i < 110; i++) recordDiagnostic('recovery_failed');
  assert.equal(browserDiagnostics().length, 100);
  assert.ok(browserDiagnostics().every(event => event === 'recovery_failed'));
  browserDiagnostics().push('secret');
  assert.equal(browserDiagnostics().length, 100);
  clearBrowserDiagnostics();
  assert.deepEqual(browserDiagnostics(), []);
});
