// Install before navigation. Only the synthetic localhost credential is accepted.
export async function installPasskey(page, { credential, backupCredential }) {
  await page.addInitScript(credentials => {
    if (location.hostname !== 'localhost' || window !== window.top) return;
    const encode = bytes => btoa(String.fromCharCode(...new Uint8Array(bytes)))
      .replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '');
    const decode = value => Uint8Array.from(atob(value.replaceAll('-', '+').replaceAll('_', '/')), c => c.charCodeAt(0));
    const utf8 = text => new TextEncoder().encode(text);
    const hash = async bytes => new Uint8Array(await crypto.subtle.digest('SHA-256', bytes));
    // WebCrypto returns fixed-width r || s. WebAuthn uses ASN.1 DER integers.
    function integer(bytes) {
      while (bytes.length > 1 && !bytes[0]) bytes = bytes.subarray(1);
      const data = bytes[0] & 128 ? [0, ...bytes] : bytes;
      return [2, data.length, ...data];
    }
    Object.defineProperty(PublicKeyCredential, 'getClientCapabilities', {
      value: async () => ({ 'extension:prf': true }), configurable: true,
    });
    Object.defineProperty(navigator.credentials, 'get', { configurable: true, async value({ publicKey, signal }) {
      signal?.throwIfAborted();
      const requested = encode(publicKey.allowCredentials[0].id);
      const { id, pkcs8, prf, salt } = credentials.find(item => item.id === requested);
      const key = crypto.subtle.importKey('pkcs8', decode(pkcs8), { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
      if (publicKey.rpId !== 'localhost' || publicKey.userVerification !== 'required' ||
          publicKey.allowCredentials.length !== 1 || encode(publicKey.allowCredentials[0].id) !== id ||
          encode(publicKey.extensions.prf.eval.first) !== salt || publicKey.challenge.byteLength !== 32) {
        throw new Error('Unexpected synthetic passkey request');
      }
      const client = utf8(JSON.stringify({ type: 'webauthn.get', challenge: encode(publicKey.challenge),
        origin: location.origin, crossOrigin: false }));
      const auth = new Uint8Array(37);
      auth.set(await hash(utf8(publicKey.rpId)));
      auth[32] = 5;
      const counterKey = `fixture-counter:${id}`;
      const counter = Number(localStorage.getItem(counterKey)) + 1;
      localStorage.setItem(counterKey, String(counter));
      new DataView(auth.buffer).setUint32(33, counter);
      const raw = new Uint8Array(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, await key,
        new Uint8Array([...auth, ...await hash(client)])));
      const der = [...integer(raw.subarray(0, 32)), ...integer(raw.subarray(32))];
      signal?.throwIfAborted();
      return {
        getClientExtensionResults: () => ({ prf: { results: { first: decode(prf).buffer } } }),
        toJSON: () => ({ type: 'public-key', id, rawId: id, response: {
          clientDataJSON: encode(client), authenticatorData: encode(auth),
          signature: encode([48, der.length, ...der]),
        }, clientExtensionResults: { prf: { results: { first: prf } } } }),
      };
    } });
  }, [credential, backupCredential].filter(Boolean));
}
