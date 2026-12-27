const format = 'localhost-file-locker/1';
const text = new TextEncoder();
export const limit = 16 * 1024 * 1024;
export const random = (length = 32) => crypto.getRandomValues(new Uint8Array(length));
export function encode(bytes) {
  let binary = '';
  for (let i = 0; i < bytes.length; i += 16384) {
    binary += String.fromCharCode(...bytes.subarray(i, i + 16384));
  }
  return btoa(binary).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '');
}
export function decode(value, length) {
  if (typeof value !== 'string' || /[^a-zA-Z0-9_-]/.test(value)) throw Error();
  const binary = atob(value.replaceAll('-', '+').replaceAll('_', '/'));
  if (length && binary.length !== length) throw Error();
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < bytes.length; i++) bytes[i] = binary.charCodeAt(i);
  if (length && encode(bytes) !== value) throw Error();
  return bytes;
}
const aes = bytes => crypto.subtle.importKey('raw', bytes, 'AES-GCM', false, ['encrypt', 'decrypt']);
function params(iv, purpose) {
  return { name: 'AES-GCM', iv, additionalData: text.encode(format + ':' + purpose) };
}
async function seal(key, bytes, purpose) {
  const iv = random(12);
  const data = await crypto.subtle.encrypt(params(iv, purpose), key, bytes);
  return { iv: encode(iv), data: encode(new Uint8Array(data)) };
}
async function read(key, box, purpose) {
  return new Uint8Array(await crypto.subtle.decrypt(params(decode(box.iv, 12), purpose), key, decode(box.data)));
}
export async function createLocker(id, salt, prf, recovery) {
  const raw = random();
  try {
    const passkey = await seal(await aes(decode(prf, 32)), raw, 'passkey');
    const rescue = await seal(await aes(recovery), raw, 'recovery');
    return { key: await aes(raw), header: { format, id, salt, passkey, rescue } };
  } finally { raw.fill(0); }
}
export function headerOf(record) {
  const { id, salt, passkey, rescue } = record;
  if (record.format !== format || !id || id.length > 2048) throw Error();
  decode(id);
  decode(salt, 32);
  for (const box of [passkey, rescue]) {
    decode(box.iv, 12);
    decode(box.data, 48);
  }
  return { format, id, salt, passkey: { iv: passkey.iv, data: passkey.data }, rescue: { iv: rescue.iv, data: rescue.data } };
}
export async function encryptFiles(key, header, files) {
  return { ...header, payload: await seal(key, text.encode(JSON.stringify(files)), JSON.stringify(header)) };
}
export async function openLocker(record, secret, recovery = false) {
  const header = headerOf(record);
  const wrapping = await aes(decode(secret, 32));
  const raw = await read(wrapping, recovery ? header.rescue : header.passkey, recovery ? 'recovery' : 'passkey');
  try {
    const key = await aes(raw);
    const plain = await read(key, record.payload, JSON.stringify(header));
    const files = JSON.parse(new TextDecoder().decode(plain));
    if (!Array.isArray(files) || files.length > 100) throw Error();
    let size = 0;
    for (const file of files) {
      if (typeof file.name !== 'string' || !file.name || file.name.length > 255 ||
          decode(file.data).length !== file.size || (size += file.size) > limit) throw Error();
    }
    return { key, files, header };
  } finally { raw.fill(0); }
}
