// Launch the real Flutter -> Rust -> browser flow without touching a user profile.
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

const temp = await mkdtemp(join(tmpdir(), 'cf-browser-'));
const socket = join(temp, 'launcher.sock');
const chrome = spawn('google-chrome', [
  '--log-level=3', '--headless=new', '--disable-gpu', '--disable-background-networking',
  '--disable-extensions', '--no-first-run', '--no-default-browser-check',
  '--remote-debugging-pipe', `--user-data-dir=${temp}/profile`, 'about:blank',
], { stdio: ['ignore', 'ignore', 'inherit', 'pipe', 'pipe'] });

// Chrome DevTools Protocol on private pipes, with NUL-delimited JSON messages.
let sequence = 0, buffer = '';
const pending = new Map();
function command(method, params = {}, sessionId) {
  const id = ++sequence;
  return new Promise((resolve, reject) => {
    pending.set(id, { resolve, reject });
    chrome.stdio[3].write(JSON.stringify({ id, method, params, sessionId }) + '\0');
  });
}
chrome.stdio[4].setEncoding('utf8').on('data', chunk => {
  const messages = (buffer + chunk).split('\0');
  buffer = messages.pop();
  for (const text of messages) {
    const { id, error, result, method, sessionId } = JSON.parse(text);
    if (method === 'Page.loadEventFired') chrome.stdio[4].emit(`loaded:${sessionId}`);
    const task = pending.get(id);
    if (!task) continue;
    pending.delete(id);
    if (error) task.reject(new Error(error.message));
    else task.resolve(result);
  }
});
async function authenticator() {
  const { targetId } = await command('Target.createTarget', { url: 'about:blank' });
  const { sessionId } = await command('Target.attachToTarget', { targetId, flatten: true });
  await command('Page.enable', {}, sessionId);
  await command('WebAuthn.enable', {}, sessionId);
  await command('WebAuthn.addVirtualAuthenticator', { options: {
    protocol: 'ctap2', ctap2Version: 'ctap2_1', transport: 'internal',
    hasResidentKey: true, hasUserVerification: true, isUserVerified: true,
    hasPrf: true, hasHmacSecret: true,
  } }, sessionId);
  return sessionId;
}

const launcher = createServer();
let flutter;
try {
  await writeFile(join(temp, 'xdg-open'), `#!/bin/sh
printf '%s' "$1" | curl -fsS --unix-socket "$CF_TEST_SOCKET" --data-binary @- http://localhost/launch
`, { mode: 0o700 });
  const backup = await authenticator(), primary = await authenticator();
  // Register and verify twice per key, then reopen in the test's requested order.
  const prompts = [backup, backup, backup, primary, primary, primary, primary, backup, primary];
  launcher.on('request', async (request, response) => {
    try {
      let url = '';
      for await (const chunk of request) url += chunk;
      if (!/^http:\/\/localhost:\d+\/#[-\w]{43}$/.test(url)) throw new Error('Unexpected launch URL');
      const session = prompts.shift();
      assert.ok(session, 'Unexpected credential request');
      await command('Page.bringToFront', {}, session);
      // The fragment changes on each prompt. Force a fresh document even on a reused tab.
      for (const target of ['about:blank', url]) {
        const loaded = once(chrome.stdio[4], `loaded:${session}`);
        await command('Page.navigate', { url: target }, session);
        await loaded;
      }
      const result = await command('Runtime.evaluate', {
        expression: `document.querySelector('#continue').click()`, userGesture: true,
      }, session);
      assert.equal(result.exceptionDetails, undefined);
      response.end();
    } catch (error) {
      response.writeHead(500).end();
      console.error(error);
      flutter.kill();
    }
  });
  launcher.listen(socket);
  await once(launcher, 'listening');
  flutter = spawn('flutter', ['test', '--no-pub', '-r', 'expanded',
    '--dart-define=CRYPTOFILE_PASSKEY_RP=localhost',
    `--dart-define=VAULT_LIBRARY=${resolve('target/debug/libvault_bridge.so')}`,
    'test_driver/browser_vault_test.dart'], {
    cwd: 'client', stdio: 'inherit',
    env: { ...process.env, PATH: `${temp}:${process.env.PATH}`, CF_TEST_SOCKET: socket,
      HOME: temp, FLUTTER_SUPPRESS_ANALYTICS: 'true', PUB_CACHE: process.env.PUB_CACHE || join(process.env.HOME, '.pub-cache') },
  });
  const [code] = await once(flutter, 'exit');
  assert.equal(code, 0);
  assert.equal(prompts.length, 0);
} finally {
  launcher.close();
  if (chrome.exitCode === null && !chrome.signalCode) {
    chrome.kill();
    await once(chrome, 'exit');
  }
  await rm(temp, { recursive: true, force: true, maxRetries: 3 });
}
