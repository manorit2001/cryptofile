const backupName = /^(?:[0-9a-f]{64}|refs\/[0-9a-f]{64}\.(?:ref|stripe)|header-v[12]|drill-v2)$/;
const crcTable = Uint32Array.from({ length: 256 }, (_, value) => {
  for (let i = 0; i < 8; i++) value = (value >>> 1) ^ (value & 1 ? 0xedb88320 : 0);
  return value;
});

export function backupArchive(entries) {
  const files = [];
  const directory = [];
  const names = new Set();
  const encoder = new TextEncoder();
  const end = new DataView(new ArrayBuffer(22));
  let offset = 0;
  let directorySize = 0;
  for (const [name, bytes] of entries) {
    if (typeof name !== 'string' || !backupName.test(name) || names.has(name) ||
        !(bytes instanceof Uint8Array)) throw Error('Invalid backup entry');
    names.add(name);
    const path = encoder.encode(name);
    directorySize += 46 + path.length;
    const next = offset + 30 + path.length + bytes.byteLength;
    if (names.size > 16386 || next + directorySize + end.byteLength > 110 * 1024 * 1024) {
      throw RangeError('Backup too large');
    }

    let crc = 0xffffffff;
    for (let i = 0; i < bytes.length; i++) crc = (crc >>> 8) ^ crcTable[(crc ^ bytes[i]) & 255];
    const local = new DataView(new ArrayBuffer(30));
    local.setUint32(0, 0x04034b50, true);
    local.setUint16(4, 10, true); // ZIP 1.0, stored
    local.setUint16(12, 0x21, true); // 1980-01-01
    local.setUint32(14, ~crc, true);
    local.setUint32(18, bytes.byteLength, true);
    local.setUint32(22, bytes.byteLength, true);
    local.setUint16(26, path.length, true);
    files.push(new Blob([local, path, bytes]));

    const central = new DataView(new ArrayBuffer(46));
    central.setUint32(0, 0x02014b50, true);
    central.setUint16(4, 10, true);
    // Version needed through extra field length are identical in both records.
    new Uint8Array(central.buffer, 6, 26).set(new Uint8Array(local.buffer, 4));
    central.setUint32(42, offset, true);
    directory.push(central, path);
    offset = next;
  }
  end.setUint32(0, 0x06054b50, true);
  end.setUint16(8, names.size, true);
  end.setUint16(10, names.size, true);
  end.setUint32(12, directorySize, true);
  end.setUint32(16, offset, true);
  return new Blob([...files, ...directory, end], { type: 'application/zip' });
}
