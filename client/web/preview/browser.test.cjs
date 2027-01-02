const { chromium } = require('playwright');
const assert = require('node:assert/strict');
const fs = require('node:fs/promises');
(async () => {
  const browser = await chromium.launch({ args: ['--no-sandbox'] });
  try {
    const p = await browser.newPage({ viewport: { width: 360, height: 720 } });
    p.setDefaultTimeout(4000);
    p.on('pageerror', (e) => console.error(e.name));
    const cdp = await p.context().newCDPSession(p);
    await cdp.send('WebAuthn.enable');
    await cdp.send('WebAuthn.addVirtualAuthenticator', {
      options: {
        protocol: 'ctap2',
        ctap2Version: 'ctap2_1',
        transport: 'internal',
        hasResidentKey: true,
        hasUserVerification: true,
        isUserVerified: true,
        hasPrf: true,
      },
    });
    const origin = `http://localhost:${process.env.PREVIEW_PORT || 8787}`;
    const url = `${origin}/preview/`;
    const consent = 'https://accounts.google.invalid/o/oauth2/v2/auth?state=test';
    let connected = false;
    const uploads = [];
    let failUpload = false, holdUpload;
    await p.route(`${origin}/drive/**`, async (route) => {
      const request = route.request();
      const path = new URL(request.url()).pathname;
      if (path === '/drive/status') return route.fulfill({ json: { configured: true, connected } });
      if (request.method() !== 'POST' || request.headers().origin !== origin || request.headers()['x-cryptofile'] !== '1')
        return route.abort();
      if (path === '/drive/start') return route.fulfill({ json: { url: consent } });
      if (path === '/drive/upload' && connected) {
        if (failUpload) return route.fulfill({ status: 502, json: { error: 'Upload failed' } });
        if (holdUpload) await holdUpload;
        uploads.push(request.postDataBuffer());
        return route.fulfill({ json: { uploaded: true } });
      }
      if (path === '/drive/list' && connected && !request.postData()) {
        const files = uploads.map((data, index) => ({
          id: `backup_${index}`, modifiedTime: new Date(1700000000000 + index * 1000).toISOString(), size: data.length,
        })).reverse();
        return route.fulfill({ json: { files } });
      }
      if (path === '/drive/download' && connected) {
        const index = uploads.findIndex((_, i) => request.postData() === `backup_${i}`);
        if (index >= 0) return route.fulfill({ json: JSON.parse(uploads[index]) });
      }
      if (path === '/drive/disconnect') {
        connected = false;
        return route.fulfill({ json: { connected } });
      }
      return route.abort();
    });
    await p.context().route(/^https:/, (route) => {
      if (route.request().url() !== consent || !route.request().isNavigationRequest())
        return route.abort();
      connected = true;
      return route.fulfill({ contentType: 'text/html', body: `<script>location.replace('${url}')</script>` });
    });
    await p.goto(url);
    await p.click('#create');
    const key = await p.innerText('#key');
    await p.click('#saved');
    await p.fill('#check', 'wrong');
    await p.click('#confirm button');
    assert.match(await p.innerText('#status'), /match/);
    await p.fill('#check', key);
    await p.click('#confirm button');
    await p.click('#finish');
    await p.waitForSelector('#open');
    await p.setInputFiles('#files', {
      name: 'private.txt',
      mimeType: 'text/plain',
      buffer: Buffer.from('private contents'),
    });
    await p.waitForSelector('li');
    assert(await p.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
    const download = async (selector) => {
      const [d] = await Promise.all([p.waitForEvent('download'), p.click(selector)]);
      return fs.readFile(await d.path());
    };
    const backup = await download('#export');
    assert(!backup.includes('private'));
    await p.click('#drive-connect');
    await p.waitForSelector('#unlock');
    await p.click('#unlock');
    await p.waitForSelector('#drive-upload');
    assert.match(await p.innerText('#drive-status'), /Google Drive connected/);
    assert.equal(uploads.length, 0);
    await p.click('#drive-upload');
    await p.getByText('Encrypted backup uploaded to Google Drive.').waitFor();
    assert.equal(uploads.length, 1);
    assert(uploads[0].equals(backup), 'Drive must receive exactly the encrypted local export');
    assert(!uploads[0].includes(key));
    assert(!await p.isChecked('#drive-auto'));
    await p.check('#drive-auto');
    failUpload = true;
    const [picker] = await Promise.all([
      p.waitForEvent('filechooser'), p.click('button[aria-label="Replace private.txt"]'),
    ]);
    p.once('dialog', d => d.accept());
    await picker.setFiles({ name: 'updated.txt', mimeType: 'text/plain', buffer: Buffer.from('new') });
    await p.waitForSelector('button[aria-label="Download updated.txt"]');
    await p.waitForSelector('#drive-pending');
    assert.equal(uploads.length, 1);
    assert.equal((await download('button[aria-label="Download updated.txt"]')).toString(), 'new');
    failUpload = false;
    await p.click('#drive-upload');
    await p.waitForSelector('#drive-pending', { state: 'hidden' });
    assert.equal(uploads.length, 2);
    assert(uploads[1].equals(await download('#export')));
    await p.setInputFiles('#files', { name: 'extra.txt', mimeType: 'text/plain', buffer: Buffer.from('extra') });
    await p.waitForSelector('button[aria-label="Download extra.txt"]:enabled');
    assert.equal(uploads.length, 3);
    assert(uploads[2].equals(await download('#export')));
    let release;
    holdUpload = new Promise(resolve => { release = resolve; });
    const uploading = p.waitForRequest(`${origin}/drive/upload`);
    p.once('dialog', d => d.accept());
    await p.click('button[aria-label="Delete extra.txt"]');
    await uploading;
    await p.click('#lock');
    await p.click('#unlock');
    await p.waitForSelector('#drive-auto');
    assert(!await p.isChecked('#drive-auto'));
    const finished = p.waitForResponse(`${origin}/drive/upload`);
    release();
    await finished;
    assert.match(await p.innerText('#status'), /Unlocked with passkey/);
    const selectBackup = async () => {
      await p.click('#drive-import');
      await p.locator('#drive-backups button').last().click();
      await p.waitForSelector('#recover');
    };
    await p.click('#lock');
    await selectBackup();
    await p.fill('#secret', 'bad');
    await p.click('#restore');
    await p.waitForSelector('.error');
    await p.fill('#secret', key);
    p.once('dialog', d => d.dismiss());
    await p.click('#restore');
    await p.click('#unlock');
    assert.equal((await download('button[aria-label="Download updated.txt"]')).toString(), 'new');
    await p.click('#lock');
    await selectBackup();
    await p.fill('#secret', key);
    p.once('dialog', d => d.accept());
    await p.click('#restore');
    await p.waitForSelector('button[aria-label="Download private.txt"]');
    await p.check('#drive-auto');
    await p.click('#drive-disconnect');
    await p.waitForSelector('#drive-connect');
    assert(!connected);
    assert(!await p.isChecked('#drive-auto'));
    assert(await p.isHidden('#drive-option'));
    assert(await p.isHidden('#drive-upload'));
    assert(await p.isHidden('#drive-disconnect'));
    console.log('mock Google Drive OK');
    await p.click('#lock');
    await p.waitForFunction(() =>
      document.querySelector('#offline').textContent.includes('Available'),
    );
    await p.context().setOffline(true);
    await p.reload();
    await p.waitForSelector('#unlock');
    await p.click('#unlock');
    assert.equal((await download('button[aria-label="Download private.txt"]')).toString(), 'private contents');
    console.log('offline reopen and download OK');
    p.once('dialog', d => d.dismiss());
    await p.click('li button:last-child');
    assert.equal(await p.locator('li').count(), 1);
    p.once('dialog', (d) => d.accept());
    await p.click('li button:last-child');
    await p.waitForSelector('li', { state: 'detached' });
    const q = await browser.newPage();
    q.setDefaultTimeout(4000);
    await q.goto(url);
    await q.waitForSelector('#backup');
    const changed = JSON.parse(backup);
    changed.payload.data =
      (changed.payload.data.startsWith('A') ? 'B' : 'A') + changed.payload.data.slice(1);
    await q.setInputFiles('#backup', {
      name: 'changed.locker',
      mimeType: 'application/octet-stream',
      buffer: Buffer.from(JSON.stringify(changed)),
    });
    await q.waitForSelector('#secret');
    await q.fill('#secret', key);
    await q.click('#restore');
    await q.waitForSelector('.error');
    await q.click('#cancel');
    await q.setInputFiles('#backup', {
      name: 'backup.locker',
      mimeType: 'application/octet-stream',
      buffer: backup,
    });
    await q.waitForSelector('#secret');
    await q.fill('#secret', 'bad');
    await q.click('#restore');
    await q.waitForSelector('.error');
    await q.fill('#secret', key);
    await q.click('#restore');
    await q.waitForSelector('li');
    console.log('recovery OK');
    await q.clock.install();
    await q.keyboard.press('Tab');
    await q.clock.fastForward(300001);
    await q.waitForSelector('#locked');
    assert.equal(await q.locator('li').count(), 0);
    console.log('idle lock OK');
  } finally {
    await browser.close();
  }
})().catch((e) => {
  console.error(e.message);
  process.exitCode = 1;
});
