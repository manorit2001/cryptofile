const cacheName = 'localhost-passkey-preview-v15';
const files = ['/preview/', '/preview/index.html', '/preview/style.css', '/preview/locker.mjs', '/preview/diagnostics.mjs', '/preview/crypto.mjs',
  '/preview/manifest.webmanifest', '/preview/icon-192.png', '/preview/icon-512.png', '/passkeys.mjs'];

const vaultFiles = ['/vault/ui.mjs', '/vault/archive.mjs', '/vault/sync.mjs', '/vault/drive.mjs', '/vault/download.mjs', '/vault/pairing.mjs',
  '/vault/storage.mjs', '/vault/unlock.mjs', '/vault/pkg/vault_core.js', '/vault/pkg/vault_core_bg.wasm'];

self.addEventListener('install', event => {
  if (location.hostname !== 'localhost' || self.registration.scope !== location.origin + '/preview/') {
    event.waitUntil(Promise.reject(new Error('Local preview only')));
    return;
  }
  event.waitUntil(caches.open(cacheName).then(async cache => {
    await cache.addAll(files);
    // The legacy locker also installs on servers without the optional Rust build.
    try { await cache.addAll(vaultFiles); } catch { /* Keep the locker available. */ }
  }));
});

self.addEventListener('activate', event => {
  event.waitUntil(caches.keys().then(names => Promise.all(names
    .filter(name => /^localhost-passkey-preview-v\d+$/.test(name) && name !== cacheName)
    .map(name => caches.delete(name)))));
});

self.addEventListener('fetch', event => {
  const url = new URL(event.request.url);
  if (event.request.method !== 'GET' || url.origin !== location.origin ||
      url.search || (!files.includes(url.pathname) && !vaultFiles.includes(url.pathname))) return;
  event.respondWith(caches.match(event.request, { cacheName }).then(hit => hit || fetch(event.request)));
});
