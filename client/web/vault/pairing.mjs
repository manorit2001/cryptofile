// Each session owns just its outbound mailbox item. Drive access is scoped
// separately from the credential required to open a received vault.
async function session(drive, signal, initial, name, bytes, sender) {
  let state = initial;
  let remote;
  let busy = false;
  const timer = setTimeout(cancel, 600_000);
  signal.addEventListener('abort', cancel, { once: true });

  async function cancel() {
    clearTimeout(timer);
    signal.removeEventListener('abort', cancel);
    state?.free();
    state = null;
    // The token or network may already be unavailable. Offers expire in Rust.
    const id = remote;
    remote = null;
    if (id) await drive.pairingDelete(id).catch(() => {});
  }

  function active() {
    signal.throwIfAborted();
    if (!state) throw new Error('Pairing ended');
  }

  async function next() {
    active();
    if (busy) throw new Error('Pairing in progress');
    if (sender && state.code) return state.code();
    busy = true;
    try {
      const [message] = await drive.pairingGet(sender ? state.reply_label() : state.label());
      active();
      if (!message) return null;
      const current = state;
      state = null;
      if (sender) {
        state = current.accept(message, drive.permissionId);
        return state.code();
      }
      const invitation = current.receive(message);
      await cancel();
      if (signal.aborted) {
        invitation.free();
        signal.throwIfAborted();
      }
      return invitation;
    } catch (error) {
      await cancel();
      throw error;
    } finally {
      busy = false;
    }
  }

  async function approve(verifiedPackage) {
    active();
    if (!state.code) throw new Error('Compare the two codes first');
    const current = state;
    const label = current.label();
    state = null;
    try {
      await drive.pairingPut(label, current.approve(verifiedPackage));
      signal.throwIfAborted();
    } finally {
      await cancel();
    }
  }

  try {
    active();
    remote = await drive.pairingPut(name, bytes);
    active();
    return sender ? { compare: next, approve, cancel } : { code: state.code(), receive: next, cancel };
  } catch (error) {
    await cancel();
    throw error;
  }
}

export function offerVault(core, drive, signal) {
  signal.throwIfAborted();
  const offer = core.Offer.create();
  return session(drive, signal, offer, 'offer', offer.message(), true);
}

export async function joinVault(core, drive, signal) {
  signal.throwIfAborted();
  const [offer] = await drive.pairingGet('offer');
  signal.throwIfAborted();
  if (!offer) return null;
  const join = core.Join.create(offer, drive.permissionId);
  const label = join.reply_label();
  const reply = join.reply();
  return session(drive, signal, join.finish(), label, reply, false);
}
