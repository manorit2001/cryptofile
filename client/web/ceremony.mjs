import { createPasskeyAdapter } from './passkeys.mjs';

const token = location.hash.slice(1);
history.replaceState(null, '', location.pathname);
const adapter = createPasskeyAdapter({ rpId: 'localhost', origin: location.origin });
const headers = { Authorization: `Bearer ${token}` };
const status = document.querySelector('#status');
let finished = false;

async function result(value) {
  if (finished) return;
  finished = true;
  await fetch('/result', { method: 'POST', headers, body: value });
}

document.querySelector('#continue').addEventListener('click', async event => {
  event.currentTarget.disabled = true;
  try {
    const response = await fetch('/options', { method: 'POST', headers });
    if (!response.ok) throw new Error('Options unavailable');
    const { method, json } = await response.json();
    if (method !== 'create' && method !== 'get') throw new Error('Invalid method');
    await result(await adapter[method](json));
    status.textContent = 'Finished. You may close this page.';
  } catch {
    await result('');
    status.textContent = 'Passkey operation cancelled or failed.';
  }
});

document.querySelector('#cancel').addEventListener('click', async () => {
  adapter.cancel();
  await result('');
  status.textContent = 'Cancelled. You may close this page.';
});
