const base = 'https://www.googleapis.com';
const files = '/drive/v3/files';
const space = 'appDataFolder';
const objectLimit = 4 * 1024 * 1024 + 14 + 24 + 16; // MAX_CHUNK + prefix, nonce and tag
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

function mailbox(label) {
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
export async function connectDrive({ accessToken, permissionId, bindAccount, signal }) {
  requireValid(typeof accessToken === 'string' && /^[A-Za-z0-9._~+/-]+=*$/.test(accessToken));
  if (permissionId === undefined) requireValid(typeof bindAccount === 'function');
  else remoteId(permissionId);
  const owned = new Set();

  async function request(path, { method = 'GET', body, type } = {}) {
    signal?.throwIfAborted();
    const headers = { Authorization: `Bearer ${accessToken}` };
    if (type) headers['Content-Type'] = type;
    const response = await fetch(base + path, {
      method, headers, body, signal, redirect: 'error', credentials: 'omit', cache: 'no-store',
    });
    if (response.status !== (method === 'DELETE' ? 204 : 200) &&
        !(method === 'POST' && response.status === 201)) {
      await response.body?.cancel().catch(() => {});
      throw new Error(`Drive HTTP ${response.status}`);
    }
    return response;
  }

  async function json(path, options, limit = 65536) {
    const bytes = await read(await request(path, options), limit, signal);
    const result = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
    requireValid(result && typeof result === 'object' && !('error' in result));
    return result;
  }

  const about = await json('/drive/v3/about?fields=user(permissionId)');
  const account = remoteId(about.user?.permissionId);
  if (permissionId === undefined ? await bindAccount(account) !== true : permissionId !== account) {
    throw new Error('Drive account mismatch');
  }
  signal?.throwIfAborted();

  async function list(params, count, limit) {
    const query = new URLSearchParams({ spaces: space, pageSize: count, ...params });
    const page = await json(`${files}?${query}`, undefined, limit);
    requireValid(Array.isArray(page.files) && page.files.length <= count &&
      (!('incompleteSearch' in page) || page.incompleteSearch === false));
    return page;
  }

  async function discover(wanted, prefix) {
    const found = new Map();
    if (wanted?.size === 0) return found;
    const seen = new Set();
    const params = { q: 'trashed = false', fields: 'nextPageToken,incompleteSearch,files(id,name)' };
    for (let i = 0; i < 10000; i++) {
      const page = await list(params, 100);
      for (const file of page.files) {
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
      if (!('nextPageToken' in page)) return found;
      const token = page.nextPageToken;
      requireValid(typeof token === 'string' && token.length && token.length <= 2048 &&
        !/\p{Cc}/u.test(token) && !seen.has(token));
      seen.add(token);
      params.pageToken = token;
    }
    throw new Error('Drive page limit exceeded');
  }

  // A bounded object fits in one multipart create. Never update a remote ID.
  async function create(name, bytes, limit) {
    requireValid(bytes instanceof Uint8Array && bytes.length <= limit);
    const data = new Blob([bytes]);
    const { ids } = await json(`${files}/generateIds?count=1&space=${space}`);
    requireValid(Array.isArray(ids) && ids.length === 1);
    const id = remoteId(ids[0]);
    const boundary = `cf-${crypto.randomUUID()}`;
    const metadata = JSON.stringify({ id, name, parents: [space] });
    const body = new Blob([
      `--${boundary}\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n${metadata}\r\n`,
      `--${boundary}\r\nContent-Type: application/octet-stream\r\n\r\n`, data,
      `\r\n--${boundary}--\r\n`,
    ]);
    const reply = await json(`/upload${files}?uploadType=multipart&fields=id`, {
      method: 'POST', type: `multipart/related; boundary=${boundary}`, body,
    });
    requireValid(reply.id === id);
    return id;
  }

  async function media(id, limit) {
    return read(await request(`${files}/${remoteId(id)}?alt=media`), limit, signal);
  }

  return Object.freeze({
    permissionId: account,
    async discover(names) {
      const wanted = new Set();
      for (const name of names) {
        requireValid(typeof name === 'string' && digest.test(name));
        wanted.add(name);
        requireValid(wanted.size <= 131072);
      }
      return discover(wanted);
    },
    async announcements(prefix) {
      requireValid(typeof prefix === 'string' && head.test(prefix));
      return discover(null, prefix);
    },
    async upload(name, bytes) {
      requireValid(typeof name === 'string' && (digest.test(name) ||
        (head.test(name.slice(0, -64)) && digest.test(name.slice(-64)))));
      return create(name, bytes, objectLimit);
    },
    download: id => media(id, objectLimit),
    async pairingPut(label, bytes) {
      const id = await create(mailbox(label), bytes, mailboxLimit);
      owned.add(id);
      return id;
    },
    async pairingGet(label) {
      const page = await list({
        q: `name = '${mailbox(label)}' and trashed = false`, orderBy: 'createdTime desc',
        fields: 'files(id),incompleteSearch',
      }, 1, 16384);
      return page.files.length ? [await media(page.files[0]?.id, mailboxLimit)] : [];
    },
    async pairingDelete(id) {
      requireValid(owned.delete(remoteId(id)));
      try {
        await request(`${files}/${id}`, { method: 'DELETE' });
      } catch (error) {
        owned.add(id);
        throw error;
      }
    },
  });
}
