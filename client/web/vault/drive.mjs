const base = 'https://www.googleapis.com';
const files = '/drive/v3/files';
const folderType = 'application/vnd.google-apps.folder';
const folderQuery = `trashed = false and mimeType = '${folderType}'`;
const vaultPattern = /^[a-f0-9]{32}$/;
const uploadPath = `/upload${files}`;
const overhead = 14 + 24 + 16; // vault-chunk-v1, nonce and tag
const objectLimit = 4 * 1024 * 1024 + overhead;
const headerLimit = 24576;
const mailboxLimit = 96 * 1024;
const digest = /^[0-9a-f]{64}$/;
const head = /^cf-head-v1-[0-9a-f]{64}-$/;

function requireValid(condition) {
  if (!condition) throw new Error('Invalid Drive data');
}

function remoteId(value) {
  requireValid(typeof value === 'string' && /^[A-Za-z0-9_-]{1,2048}$/.test(value));
  return value;
}

function mailbox(label, vaultId) {
  requireValid(vaultId === undefined);
  requireValid(typeof label === 'string' && (label === 'offer' || digest.test(label)));
  return `cf-pair-v1-${label}`;
}

async function read(response, limit, signal) {
  const reader = response.body?.getReader();
  if (!reader) return new Uint8Array();
  const bytes = new Uint8Array(limit);
  let size = 0;
  try {
    while (true) {
      signal?.throwIfAborted();
      const { value, done } = await reader.read();
      signal?.throwIfAborted();
      if (done) return bytes.slice(0, size);
      requireValid(value.length <= limit - size);
      bytes.set(value, size);
      size += value.length;
    }
  } finally {
    await reader.cancel().catch(() => {});
  }
}

// One immutable token per connection. Rust must bind a new account explicitly
// and verify all downloaded objects and mailbox messages before using them.
export async function connectDrive({ accessToken, localProxy = false, permissionId, bindAccount, signal, vaultId }) {
  requireValid(vaultId === undefined || (typeof vaultId === 'string' && vaultPattern.test(vaultId)));
  if (localProxy) requireValid(accessToken === undefined && location.hostname === 'localhost');
  else requireValid(typeof accessToken === 'string' && /^[A-Za-z0-9._~+/-]+=*$/.test(accessToken));
  if (permissionId === undefined) requireValid(typeof bindAccount === 'function');
  else remoteId(permissionId);
  const owned = new Set();
  let account;

  async function request(path, { method = 'GET', body, headers = {}, statuses = [200] } = {}) {
    signal?.throwIfAborted();
    if (localProxy) {
      if (account) headers['X-Vault-Account'] = account;
      headers['X-Cryptofile'] = '1';
      headers['X-Vault-Method'] = method;
    } else {
      headers.Authorization = `Bearer ${accessToken}`;
    }
    const response = await fetch((localProxy ? '/drive/vault' : base) + path, {
      method: localProxy ? 'POST' : method, headers, body, signal, redirect: 'error',
      credentials: localProxy ? 'same-origin' : 'omit', cache: 'no-store',
    });
    if (!statuses.includes(response.status)) {
      await response.body?.cancel().catch(() => {});
      throw new Error(`Drive HTTP ${response.status}`);
    }
    return response;
  }

  async function json(path, options, limit = 65536) {
    return parse(await request(path, options), limit);
  }

  async function parse(response, limit = 65536) {
    const bytes = await read(response, limit, signal);
    const result = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
    requireValid(result && typeof result === 'object' && !('error' in result));
    return result;
  }

  const about = await json('/drive/v3/about?fields=user(permissionId)');
  account = remoteId(about.user?.permissionId);
  if (permissionId === undefined ? await bindAccount(account) !== true : permissionId !== account) {
    throw new Error('Drive account mismatch');
  }
  signal?.throwIfAborted();

  async function list(params, count, limit) {
    const query = new URLSearchParams({ spaces: 'drive', pageSize: count, ...params });
    const page = await json(`${files}?${query}`, undefined, limit);
    requireValid(Array.isArray(page.files) && page.files.length <= count &&
      (!('incompleteSearch' in page) || page.incompleteSearch === false));
    return page;
  }

  async function folders() {
    const page = await list({
      q: `${folderQuery} and appProperties has { key='cryptofileVault' and value='${vaultId}' }`,
      fields: 'nextPageToken,incompleteSearch,files(id)',
    }, 100);
    const ids = page.files.map(file => remoteId(file?.id));
    requireValid(!('nextPageToken' in page) && new Set(ids).size === ids.length);
    return ids.sort();
  }

  async function selectFolder() {
    const [first] = await folders();
    if (first) return first;
    const folder = await json(`${files}?fields=id`, {
      method: 'POST', statuses: [200, 201], headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: 'Cryptofile', mimeType: folderType, appProperties: { cryptofileVault: vaultId } }),
    });
    return remoteId(folder.id);
  }

  async function* pages(params, maxPages = 10000) {
    const seen = new Set();
    for (let i = 0; i < maxPages; i++) {
      const page = await list(params, 100);
      yield page.files;
      if (!('nextPageToken' in page)) return;
      const token = page.nextPageToken;
      requireValid(typeof token === 'string' && token.length && token.length <= 2048 &&
        !/\p{Cc}/u.test(token) && !seen.has(token));
      seen.add(token);
      params.pageToken = token;
    }
    throw new Error('Drive page limit exceeded');
  }

  async function vaults() {
    const ids = new Set();
    const params = { q: folderQuery, fields: 'nextPageToken,incompleteSearch,files(appProperties)' };
    for await (const files of pages(params, 100)) {
      for (const file of files) {
        requireValid(file && typeof file === 'object' && !Array.isArray(file));
        const props = file.appProperties;
        if (props === undefined) continue;
        requireValid(props && typeof props === 'object' && !Array.isArray(props));
        const id = props.cryptofileVault;
        if (typeof id === 'string' && vaultPattern.test(id)) ids.add(id);
      }
    }
    return [...ids].sort();
  }

  const headerPrefix = `cf-header-v1-${vaultId}-`;
  let folder;
  async function discover(wanted, prefix, scoped = vaultId !== undefined) {
    const found = new Map();
    if (wanted?.size === 0) return found;
    const params = { q: 'trashed = false', fields: 'nextPageToken,incompleteSearch,files(id,name)' };
    if (scoped) {
      const parents = ['root', ...await folders()].map(id => `'${id}' in parents`);
      params.q += ` and (${parents.join(' or ')})`;
    }
    if (prefix === headerPrefix) params.q += ` and name contains '${prefix}'`;
    for await (const files of pages(params)) {
      for (const file of files) {
        const id = remoteId(file?.id);
        requireValid(typeof file.name === 'string' && file.name.length <= 2048);
        if (wanted) {
          if (!wanted.has(file.name)) continue;
          requireValid(!found.has(file.name));
          found.set(file.name, id);
        } else if (file.name.startsWith(prefix)) {
          const hash = file.name.slice(prefix.length);
          if (digest.test(hash) && !found.has(hash)) found.set(hash, id);
        }
        requireValid(found.size <= 131072);
      }
    }
    return found;
  }

  async function generateId() {
    const { ids } = await json(`${files}/generateIds?count=1`);
    requireValid(Array.isArray(ids) && ids.length === 1);
    return remoteId(ids[0]);
  }

  async function upload(name, bytes) {
    requireValid(typeof name === 'string' && (digest.test(name) ||
      (head.test(name.slice(0, -64)) && digest.test(name.slice(-64)))));
    requireValid(bytes instanceof Uint8Array && bytes.length >= overhead && bytes.length <= objectLimit);
    if (localProxy) requireValid(vaultId !== undefined && new TextDecoder().decode(bytes.subarray(0, 14)) === 'vault-chunk-v1');
    return create(name, bytes, `/objects/${vaultId}/${name}`);
  }

  async function create(name, bytes, path) {
    const data = new Blob([bytes]);
    if (localProxy) {
      const result = await json(path, {
        method: 'POST', body: data, headers: {
          'Content-Type': 'application/octet-stream',
        },
      });
      return remoteId(result.id);
    }
    const id = await generateId();
    const metadata = { id, name };
    if (vaultId !== undefined) {
      folder ??= selectFolder().catch(error => { folder = undefined; throw error; });
      metadata.parents = [await folder];
    }
    const start = await request(`${uploadPath}?uploadType=resumable`, {
      method: 'POST', body: JSON.stringify(metadata), headers: {
        'Content-Type': 'application/json', 'X-Upload-Content-Type': 'application/octet-stream',
        'X-Upload-Content-Length': String(data.size),
      },
    });
    await start.body?.cancel();
    const url = new URL(start.headers.get('location'));
    requireValid(url.origin === base && !url.username && !url.password && url.pathname === uploadPath);
    let offset = 0;
    for (let attempt = 0; attempt < 8; attempt++) {
      const response = await request(uploadPath + url.search, {
        method: 'PUT', statuses: [200, 201, 308], body: data.slice(offset), headers: {
          'Content-Type': 'application/octet-stream',
          'Content-Range': `bytes ${offset}-${data.size - 1}/${data.size}`,
        },
      });
      if (response.status !== 308) {
        requireValid((await parse(response)).id === id);
        return id;
      }
      await response.body?.cancel();
      const range = /^bytes=0-(\d+)$/.exec(response.headers.get('range'));
      const next = range && Number(range[1]) + 1;
      requireValid(next > offset && next < data.size);
      offset = next;
    }
    throw new Error('Drive upload attempt limit exceeded');
  }

  async function pairingPut(label, bytes) {
    const name = mailbox(label, vaultId);
    requireValid(bytes instanceof Uint8Array && bytes.length <= mailboxLimit);
    const data = new Uint8Array(bytes);
    const id = await generateId();
    const random = crypto.getRandomValues(new Uint8Array(16));
    const boundary = 'cf-' + Array.from(random, n => n.toString(16).padStart(2, '0')).join('');
    requireValid(!new TextDecoder().decode(data).includes(boundary));
    const metadata = JSON.stringify({ id, name });
    const body = new Blob([
      `--${boundary}\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n${metadata}\r\n`,
      `--${boundary}\r\nContent-Type: application/octet-stream\r\n\r\n`, data,
      `\r\n--${boundary}--\r\n`,
    ]);
    const reply = await json(`${uploadPath}?uploadType=multipart&fields=id`, {
      method: 'POST', statuses: [200, 201], headers: { 'Content-Type': `multipart/related; boundary=${boundary}` }, body,
    });
    requireValid(reply.id === id);
    owned.add(id);
    return id;
  }

  async function media(id, limit) {
    return read(await request(`${files}/${remoteId(id)}?alt=media`), limit, signal);
  }

  async function headers() {
    requireValid(vaultId !== undefined);
    return discover(null, headerPrefix);
  }

  async function retrieveHeader(remote) {
    requireValid(vaultId !== undefined);
    const bytes = await media(remote, headerLimit);
    requireValid(bytes.length > 0);
    return bytes;
  }

  async function ensureHeader(headerBytes, digestHex) {
    requireValid(typeof digestHex === 'string' && digest.test(digestHex));
    requireValid(headerBytes instanceof Uint8Array && headerBytes.length > 0 && headerBytes.length <= headerLimit);
    const bytes = new Uint8Array(headerBytes);
    const remote = (await headers()).get(digestHex) ??
      await create(headerPrefix + digestHex, bytes, `/headers/${vaultId}/${digestHex}`);
    const stored = await retrieveHeader(remote);
    requireValid(stored.length === bytes.length && stored.every((byte, i) => byte === bytes[i]));
    return remote;
  }

  return Object.freeze({
    permissionId: account,
    vaultId,
    vaults,
    headers,
    retrieveHeader,
    ensureHeader,
    async discover(names) {
      const wanted = new Set();
      for (const name of names) {
        requireValid(typeof name === 'string' && digest.test(name));
        wanted.add(name);
        requireValid(wanted.size <= 131072);
      }
      const found = await discover(wanted);
      if (vaultId !== undefined && found.size < wanted.size) {
        for (const name of found.keys()) wanted.delete(name);
        for (const [name, id] of await discover(wanted, null, false)) found.set(name, id);
      }
      return found;
    },
    async announcements(prefix) {
      requireValid(typeof prefix === 'string' && head.test(prefix));
      return discover(null, prefix);
    },
    upload,
    async uploadObject(id, bytes) {
      requireValid(vaultId !== undefined && typeof id === 'string' && digest.test(id));
      return upload(id, bytes);
    },
    async uploadAnnouncement(prefix, id, bytes) {
      requireValid(typeof prefix === 'string' && head.test(prefix));
      requireValid(vaultId !== undefined && typeof id === 'string' && digest.test(id));
      return upload(prefix + id, bytes);
    },
    async download(id) {
      const bytes = await media(id, objectLimit);
      requireValid(bytes.length >= overhead);
      return bytes;
    },
    pairingPut,
    async pairingGet(label) {
      const page = await list({
        q: `name = '${mailbox(label, vaultId)}' and trashed = false`, orderBy: 'createdTime desc',
        fields: 'files(id),incompleteSearch',
      }, 1, 16384);
      return page.files.length ? [await media(page.files[0]?.id, mailboxLimit)] : [];
    },
    async pairingDelete(id) {
      requireValid(owned.delete(remoteId(id)));
      try {
        await request(`${files}/${id}`, { method: 'DELETE', statuses: [204] });
      } catch (error) {
        owned.add(id);
        throw error;
      }
    },
  });
}
