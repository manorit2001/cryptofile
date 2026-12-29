function objectId(id) {
  if (typeof id !== 'string' || !/^[0-9a-f]{64}$/.test(id)) throw new Error('Invalid object ID');
  return id;
}

// Drive names locate ciphertext only. Rust verifies each requested digest and
// the signed history against the invitation or the retained checkpoint.
export async function openDownloads(drive, invitation, vaultId) {
  if (typeof vaultId !== 'string' || !/^[0-9a-f]{32}$/.test(vaultId) || drive.vaultId !== vaultId) {
    throw new Error('Drive vault mismatch');
  }
  const head = objectId(invitation.head());
  let announcement, remote;
  if (invitation.announcement !== undefined) {
    announcement = objectId(invitation.announcement());
    if (announcement === head) throw new Error('Invalid announcement');
    const entries = await drive.announcements(invitation.announcement_prefix());
    remote = entries.get(announcement);
    if (entries.size > 4096 || !remote) throw new Error('Invalid announcement listing');
  }

  return async function fetchObject(hexId) {
    const id = objectId(hexId);
    const file = id === announcement ? remote : (await drive.discover([id])).get(id);
    if (!file) throw new Error('Missing Drive object');
    return drive.download(file);
  };
}
