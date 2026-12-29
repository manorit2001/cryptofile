export function createPasskeyAdapter({ rpId, origin }) {
  let controller;

  async function available() {
    try {
      const configured = new URL(origin);
      const local = rpId === 'localhost' && configured.protocol === 'http:';
      if (configured.origin !== origin || configured.hostname !== rpId ||
          (!local && configured.protocol !== 'https:') ||
          window.location.origin !== origin || window.top !== window ||
          !window.isSecureContext || !navigator.credentials ||
          typeof navigator.credentials.create !== 'function' ||
          typeof navigator.credentials.get !== 'function' ||
          typeof PublicKeyCredential !== 'function' ||
          typeof PublicKeyCredential.parseCreationOptionsFromJSON !== 'function' ||
          typeof PublicKeyCredential.parseRequestOptionsFromJSON !== 'function' ||
          typeof PublicKeyCredential.prototype.toJSON !== 'function') return false;
      if (typeof PublicKeyCredential.getClientCapabilities === 'function') {
        const capabilities = await PublicKeyCredential.getClientCapabilities();
        if (capabilities['extension:prf'] === false) return false;
      }
      return true;
    } catch {
      return false;
    }
  }

  async function run(json, create) {
    if (controller) throw new Error('Passkey operation already in progress');
    const current = new AbortController();
    controller = current;
    try {
      const supported = await available();
      if (current.signal.aborted) throw new DOMException('Operation cancelled', 'AbortError');
      if (!supported) throw new Error('Passkeys unavailable');
      const options = JSON.parse(json);
      if (!options || typeof options !== 'object' || Array.isArray(options) ||
          typeof options.challenge !== 'string' || !options.challenge ||
          (create ? options.rp?.id !== rpId : options.rpId !== rpId) ||
          (create ? options.authenticatorSelection?.userVerification : options.userVerification) !== 'required' ||
          (create && (!Array.isArray(options.pubKeyCredParams) ||
            !options.pubKeyCredParams.some(p => p.type === 'public-key' && p.alg === -7))) ||
          (!create && (typeof options.extensions?.prf?.eval?.first !== 'string' ||
            !options.extensions.prf.eval.first))) {
        throw new Error('Invalid passkey options');
      }
      const publicKey = create
        ? PublicKeyCredential.parseCreationOptionsFromJSON(options)
        : PublicKeyCredential.parseRequestOptionsFromJSON(options);
      const credential = await navigator.credentials[create ? 'create' : 'get']({
        publicKey, signal: current.signal,
      });
      if (!credential || typeof credential.toJSON !== 'function') throw new Error('Invalid passkey credential');
      const result = credential.toJSON();
      if (!create) {
        const first = credential.getClientExtensionResults?.()?.prf?.results?.first;
        if (!(first instanceof ArrayBuffer) || first.byteLength !== 32) {
          throw new Error('Invalid passkey PRF result');
        }
        const encoded = btoa(String.fromCharCode(...new Uint8Array(first)))
          .replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '');
        result.clientExtensionResults ??= {};
        result.clientExtensionResults.prf ??= {};
        result.clientExtensionResults.prf.results ??= {};
        result.clientExtensionResults.prf.results.first = encoded;
      }
      return JSON.stringify(result);
    } finally {
      if (controller === current) controller = undefined;
    }
  }

  return {
    available,
    create: json => run(json, true),
    get: json => run(json, false),
    cancel: () => controller?.abort(),
  };
}
