// Drive is an untrusted, append-only transport. Only the local checkpoint
// and authenticated ancestry determine which direction can advance.
export class SyncError extends Error {}

// Retain only the last fully checked inventory for this unlocked session.
const checkedHeads = new WeakMap();

function requireMatch(condition) {
  if (!condition) throw new SyncError('Drive verification failed. No unverified revision was accepted.');
}

function sameSet(a, b) {
  return a.size === b.size && [...a.keys()].every(id => b.has(id));
}

async function readAnnouncements(drive, session, header, signal) {
  const prefix = session.sync_prefix();
  const listing = await drive.announcements(prefix);
  requireMatch(listing.size > 0 && listing.size <= 4096);
  const announcements = new Map();
  let budget = 32 * 1024 * 1024;
  for (const [digest, file] of listing) {
    const bytes = await drive.download(file);
    signal.throwIfAborted();
    budget -= bytes.length;
    requireMatch(budget >= 0);
    const item = JSON.parse(session.inspect_announcement(bytes, digest, header));
    const inventory = new Set(item.inventory);
    requireMatch(inventory.has(item.head));
    if (announcements.has(item.head)) requireMatch(sameSet(inventory, announcements.get(item.head)));
    announcements.set(item.head, inventory);
  }
  return { prefix, listing, announcements };
}

async function readSnapshots(core, drive, session, announcements, signal, history = [], storage) {
  const vault = session.vault_id();
  const objects = new core.SnapshotObjects();
  const added = new Map();
  const parents = new Map(history.map(r => [r.snapshot, r.parents]));
  const locations = new Map();
  async function discover(ids) {
    for (const [id, remote] of await drive.discover(ids)) locations.set(id, remote);
  }
  async function remoteBytes(id) {
    requireMatch(locations.has(id));
    const bytes = await drive.download(locations.get(id));
    signal.throwIfAborted();
    requireMatch(core.object_id(bytes) === id);
    return bytes;
  }
  try {
    for (const id of parents.keys()) {
      const bytes = await storage.read(vault, id);
      signal.throwIfAborted();
      requireMatch(bytes && objects.add(bytes, true) === id);
    }
    // Walk all published tips; announcement listing order is not causal order.
    const pending = new Set(announcements.keys());
    for (const id of pending) {
      if (parents.has(id)) continue;
      if (!locations.has(id)) {
        const missing = new Set();
        for (const hash of pending) {
          if (parents.has(hash)) continue;
          for (const dependency of announcements.get(hash) ?? [hash]) missing.add(dependency);
        }
        await discover(missing);
      }
      const bytes = await remoteBytes(id);
      requireMatch(objects.add(bytes, true) === id);
      added.set(id, bytes);
      const previous = JSON.parse(session.snapshot_parents(bytes, id));
      parents.set(id, previous);
      for (const parent of previous) pending.add(parent);
      requireMatch(pending.size <= 4096);
    }
    const tips = new Set(announcements.keys());
    const visited = new Set(tips);
    for (const id of visited) {
      for (const parent of parents.get(id)) {
        tips.delete(parent);
        visited.add(parent);
      }
    }
    const [remote] = tips;
    const conflict = 'Conflicting revisions on Drive. Both histories were preserved. Resolve the conflict on a native device.';
    if (tips.size !== 1) throw new SyncError(conflict);
    return { objects, added, remote, conflict, locations, discover, remoteBytes };
  } catch (error) {
    objects.free();
    throw error;
  }
}

// Only a new checkpoint may rely on Drive for the complete set of signed heads.
export async function openDriveHistory(core, drive, session, header, signal) {
  requireMatch(session.vault_id() === drive.vaultId);
  const { prefix, listing, announcements } = await readAnnouncements(drive, session, header, signal);
  const { objects, added, remote, locations } = await readSnapshots(core, drive, session, announcements, signal);
  try {
    const inventory = announcements.get(remote);
    requireMatch([...inventory].every(id => locations.has(id)));
    requireMatch(sameSet(listing, await drive.announcements(prefix)));
    signal.throwIfAborted();
    return { head: remote, inventory, revisions: added.values() };
  } finally {
    objects.free();
  }
}

export async function syncVault(core, storage, drive, opened, checkpoint, signal, review) {
  const { session, head, header, history, permissionId } = opened;
  const vault = session.vault_id();
  requireMatch(opened.writable && drive.permissionId === permissionId && drive.vaultId === vault);
  const { remote: pinned } = await checkpoint('remote', opened, signal);
  const { prefix, listing, announcements } = await readAnnouncements(drive, session, header, signal);
  if (!announcements.has(pinned)) {
    throw new SyncError('Drive is missing the last synced revision. Check the account and Drive history before retrying.');
  }

  const { objects, added, remote, conflict, locations, discover, remoteBytes } =
    await readSnapshots(core, drive, session, announcements, signal, history, storage);
  async function unchanged() {
    await checkpoint('check', opened, signal);
    const latest = await drive.announcements(prefix);
    if (!sameSet(listing, latest)) throw new SyncError('Drive changed during sync. Sync again to check for conflicts.');
  }

  let inventory;
  try {
    const direction = session.sync_path(objects, head, remote);
    if (direction === 'conflict') throw new SyncError(conflict);
    requireMatch(['ahead', 'behind', 'equal'].includes(direction));
    const push = direction === 'ahead';
    const target = push ? head : remote;
    const verified = JSON.parse(session.verify_history(objects, target));
    const latest = verified[0];
    requireMatch(latest.snapshot === target && Number.isSafeInteger(latest.generation));
    if (push && !review(latest)) return 'Sync cancelled. Local changes remain in this browser.';

    const previous = checkedHeads.get(session);
    if (!previous) {
      await drive.ensureHeader(header, core.object_id(header));
      signal.throwIfAborted();
    }
    if (direction === 'equal' && pinned === head && previous?.head === head) {
      requireMatch(sameSet(previous.ids, announcements.get(head)));
      await discover(previous.ids);
      requireMatch(sameSet(previous.ids, locations));
      await unchanged();
      signal.throwIfAborted();
      return `Drive is up to date at revision ${latest.generation}. Checked the listing only; file contents are verified on download.`;
    }

    inventory = session.new_inventory(objects, target);
    const manifests = JSON.parse(inventory.manifests());
    await discover(manifests.filter(id => !locations.has(id)));
    async function transfer(id) {
      if (locations.has(id)) return remoteBytes(id);
      requireMatch(push);
      const bytes = await storage.read(vault, id);
      signal.throwIfAborted();
      requireMatch(bytes && core.object_id(bytes) === id);
      const file = await drive.uploadObject(id, bytes);
      locations.set(id, file);
      return remoteBytes(id);
    }
    for (const id of manifests) inventory.add_manifest(session, id, await transfer(id));
    const ids = new Set(JSON.parse(inventory.ids()));
    if (!push) requireMatch(sameSet(ids, announcements.get(remote)));
    const rest = [...ids].filter(id => !locations.has(id));
    await discover(rest);
    const checked = new Set([...manifests, ...added.keys()]);
    for (const id of ids) if (!checked.has(id)) await transfer(id);
    await unchanged();
    if (direction === 'behind') {
      await checkpoint('pull', opened, signal, target);
      await storage.commitRemote(vault, head, target, latest.generation, added, ids, signal);
      await checkpoint('finish', { session, head: target }, signal);
      signal.throwIfAborted();
      opened.objects.free();
      Object.assign(opened, { objects, history: verified, head: target, inventory: ids });
      checkedHeads.set(session, { head: target, ids: new Set(ids) });
      return `Received and verified revision ${latest.generation} from Drive.`;
    }
    if (push) {
      const bytes = inventory.seal(session, header);
      const digest = core.object_id(bytes);
      const file = await drive.uploadAnnouncement(prefix, digest, bytes);
      listing.set(digest, file);
      const saved = await drive.download(file);
      signal.throwIfAborted();
      requireMatch(core.object_id(saved) === digest);
      requireMatch(JSON.parse(session.inspect_announcement(saved, digest, header)).head === target);
      await unchanged();
    }
    await checkpoint('synced', opened, signal, pinned);
    checkedHeads.set(session, { head: target, ids });
    return `Drive is up to date at revision ${latest.generation}.`;
  } finally {
    inventory?.free();
    if (opened.objects !== objects) objects.free();
  }
}
