import { createPasskeyAdapter } from '../passkeys.mjs';

// Only pass a header pinned by the pairing channel or a trusted local checkpoint.
export async function unlockVault(core, storage, header, signal, backup = false, writer = false) {
  signal.throwIfAborted();
  const { origin, hostname: rpId } = window.location;
  const adapter = createPasskeyAdapter({ origin, rpId });
  // The current counter can change during the prompt. Compare it atomically
  // after signature verification, before the caller can use the session.
  if (writer && backup) throw new Error('Primary passkey required');
  let request = writer ? core.PasskeyRequest.begin_writer(header, origin, 0)
    : core.PasskeyRequest.begin(header, backup, origin, 0);
  let session;
  signal.addEventListener('abort', adapter.cancel, { once: true });
  try {
    const options = request.options();
    const { allowCredentials: [{ id }] } = JSON.parse(options);
    const reply = await adapter.get(options);
    signal.throwIfAborted();
    const pending = request;
    request = null; // wasm-bindgen consumes self even on verification failure.
    session = pending.finish(reply);
    await storage.acceptCounter(rpId, id, session.counter());
    signal.throwIfAborted();
    const lock = () => session.lock();
    signal.addEventListener('abort', lock, { once: true });
    session.dispose = () => {
      signal.removeEventListener('abort', lock);
      session.lock();
      session.free();
    };
    return session;
  } catch (error) {
    session?.lock();
    session?.free();
    throw error;
  } finally {
    request?.free();
    signal.removeEventListener('abort', adapter.cancel);
  }
}
