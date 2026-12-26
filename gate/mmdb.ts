import { closeSync, fstatSync, openSync, readSync } from 'node:fs';
import { isIPv4, isIPv6 } from 'node:net';

export type GeoLookupResult = {
  countryCode?: string;
  cityName?: string;
};

type MmdbMetadata = {
  nodeCount: number;
  recordSize: number;
  ipVersion: number;
  treeSize: number;
  dataSectionStart: number;
};

const METADATA_MARKER = Buffer.from([
  0xab, 0xcd, 0xef, 0x4d, 0x61, 0x78, 0x4d, 0x69, 0x6e, 0x64, 0x2e, 0x63, 0x6f, 0x6d,
]);
const DATA_SEPARATOR_SIZE = 16;
const MAX_CACHE_ENTRIES = 512;

function parseIpv4Bytes(ip: string): Uint8Array | null {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  const out = new Uint8Array(4);
  for (let i = 0; i < 4; i++) {
    const n = Number(parts[i]);
    if (!Number.isInteger(n) || n < 0 || n > 255) return null;
    out[i] = n;
  }
  return out;
}

function parseIpv6Bytes(ip: string): Uint8Array | null {
  const zoneIdx = ip.indexOf('%');
  const clean = zoneIdx >= 0 ? ip.slice(0, zoneIdx) : ip;

  // Handle IPv4-embedded suffix like ::ffff:1.2.3.4
  let working = clean;
  const lastColon = working.lastIndexOf(':');
  if (lastColon >= 0 && working.slice(lastColon + 1).includes('.')) {
    const v4 = parseIpv4Bytes(working.slice(lastColon + 1));
    if (!v4) return null;
    const hi = ((v4[0] << 8) | v4[1]).toString(16);
    const lo = ((v4[2] << 8) | v4[3]).toString(16);
    working = `${working.slice(0, lastColon + 1)}${hi}:${lo}`;
  }

  const halves = working.split('::');
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(':') : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
  const missing = 8 - (left.length + right.length);
  if (halves.length === 1 && missing !== 0) return null;
  if (halves.length === 2 && missing < 0) return null;

  const groups = [...left, ...Array<string>(Math.max(0, missing)).fill('0'), ...right];
  if (groups.length !== 8) return null;

  const out = new Uint8Array(16);
  for (let i = 0; i < 8; i++) {
    const val = Number.parseInt(groups[i], 16);
    if (!Number.isInteger(val) || val < 0 || val > 0xffff) return null;
    out[i * 2] = (val >> 8) & 0xff;
    out[i * 2 + 1] = val & 0xff;
  }
  return out;
}

/**
 * File-backed MaxMind DB v2 reader.
 * Uses pread (fs.readSync) instead of loading the entire 120MB+ .mmdb file into Node.js heap,
 * keeping anonymous memory usage under 1 MB.
 */
export class MmdbReader {
  readonly #fd: number;
  readonly #fileSize: number;
  readonly #meta: MmdbMetadata;
  readonly #ipv4StartNode: number;
  readonly #cache = new Map<string, GeoLookupResult>();
  #closed = false;

  private constructor(fd: number, fileSize: number, meta: MmdbMetadata) {
    this.#fd = fd;
    this.#fileSize = fileSize;
    this.#meta = meta;
    this.#ipv4StartNode = meta.ipVersion === 6 ? this.#findIpv4StartNode() : 0;
  }

  static open(filePath: string): MmdbReader | null {
    let fd: number | null = null;
    try {
      fd = openSync(filePath, 'r');
      const stat = fstatSync(fd);
      const fileSize = stat.size;
      const tailLen = Math.min(fileSize, 128 * 1024);
      const tailBuf = Buffer.allocUnsafe(tailLen);
      readSync(fd, tailBuf, 0, tailLen, fileSize - tailLen);

      const markerIdx = tailBuf.lastIndexOf(METADATA_MARKER);
      if (markerIdx < 0) {
        closeSync(fd);
        return null;
      }

      const metaStart = fileSize - tailLen + markerIdx + METADATA_MARKER.length;
      const metaBuf = tailBuf.subarray(markerIdx + METADATA_MARKER.length);
      const rawMeta = decodeFromBuffer(metaBuf, 0, 0).value as Record<string, unknown>;

      const nodeCount = Number(rawMeta.node_count);
      const recordSize = Number(rawMeta.record_size);
      const ipVersion = Number(rawMeta.ip_version ?? 6);
      if (!nodeCount || !recordSize || (recordSize !== 24 && recordSize !== 28 && recordSize !== 32)) {
        closeSync(fd);
        return null;
      }

      const treeSize = Math.floor((recordSize * 2) / 8) * nodeCount;
      const dataSectionStart = treeSize + DATA_SEPARATOR_SIZE;
      if (dataSectionStart >= metaStart) {
        closeSync(fd);
        return null;
      }

      return new MmdbReader(fd, fileSize, {
        nodeCount,
        recordSize,
        ipVersion,
        treeSize,
        dataSectionStart,
      });
    } catch {
      if (fd !== null) {
        try {
          closeSync(fd);
        } catch {
          // ignore
        }
      }
      return null;
    }
  }

  close(): void {
    if (!this.#closed) {
      this.#closed = true;
      try {
        closeSync(this.#fd);
      } catch {
        // ignore
      }
    }
  }

  lookup(ip: string): GeoLookupResult {
    if (this.#closed || !ip) return {};
    const cached = this.#cache.get(ip);
    if (cached) return cached;

    let result: GeoLookupResult = {};
    try {
      const pointer = this.#findAddressInTree(ip);
      if (pointer > 0) {
        const record = this.#resolveDataPointer(pointer) as Record<string, unknown> | null;
        if (record && typeof record === 'object') {
          const country = record.country as Record<string, unknown> | undefined;
          const registeredCountry = record.registered_country as Record<string, unknown> | undefined;
          const iso =
            (typeof country?.iso_code === 'string' ? country.iso_code : undefined) ??
            (typeof registeredCountry?.iso_code === 'string' ? registeredCountry.iso_code : undefined);
          const city = record.city as Record<string, unknown> | undefined;
          const cityNames = city?.names as Record<string, unknown> | undefined;
          const cityName = typeof cityNames?.en === 'string' ? cityNames.en : undefined;
          result = {
            countryCode: iso?.toUpperCase(),
            cityName,
          };
        }
      }
    } catch {
      result = {};
    }

    if (this.#cache.size >= MAX_CACHE_ENTRIES) {
      const firstKey = this.#cache.keys().next().value;
      if (firstKey !== undefined) {
        this.#cache.delete(firstKey);
      }
    }
    this.#cache.set(ip, result);
    return result;
  }

  #readBytes(offset: number, length: number): Buffer {
    const safeLen = Math.max(0, Math.min(length, this.#fileSize - offset));
    const buf = Buffer.allocUnsafe(safeLen);
    if (safeLen > 0) {
      readSync(this.#fd, buf, 0, safeLen, offset);
    }
    return buf;
  }

  #readNode(nodeNumber: number, bit: number): number {
    const { recordSize } = this.#meta;
    const nodeByteSize = (recordSize * 2) / 8;
    const baseOffset = nodeNumber * nodeByteSize;
    const buf = this.#readBytes(baseOffset, nodeByteSize);

    if (recordSize === 24) {
      const off = bit === 0 ? 0 : 3;
      return (buf[off] << 16) | (buf[off + 1] << 8) | buf[off + 2];
    }
    if (recordSize === 28) {
      const middle = buf[3];
      if (bit === 0) {
        return (((middle & 0xf0) << 20) | (buf[0] << 16) | (buf[1] << 8) | buf[2]) >>> 0;
      }
      return (((middle & 0x0f) << 24) | (buf[4] << 16) | (buf[5] << 8) | buf[6]) >>> 0;
    }
    // 32-bit
    const off = bit === 0 ? 0 : 4;
    return buf.readUInt32BE(off);
  }

  #findIpv4StartNode(): number {
    let node = 0;
    for (let i = 0; i < 96 && node < this.#meta.nodeCount; i++) {
      node = this.#readNode(node, 0);
    }
    return node;
  }

  #findAddressInTree(ip: string): number {
    let bytes: Uint8Array | null = null;
    let node = 0;

    if (isIPv4(ip)) {
      bytes = parseIpv4Bytes(ip);
      node = this.#meta.ipVersion === 6 ? this.#ipv4StartNode : 0;
    } else if (isIPv6(ip)) {
      if (this.#meta.ipVersion !== 6) return 0;
      bytes = parseIpv6Bytes(ip);
      node = 0;
    } else {
      return 0;
    }

    if (!bytes) return 0;

    const bitCount = bytes.length * 8;
    for (let i = 0; i < bitCount; i++) {
      if (node >= this.#meta.nodeCount) {
        break;
      }
      const bit = (bytes[i >> 3] >> (7 - (i & 7))) & 1;
      node = this.#readNode(node, bit);
    }

    if (node === this.#meta.nodeCount) {
      return 0; // Not found
    }
    if (node > this.#meta.nodeCount) {
      return node;
    }
    return 0;
  }

  #resolveDataPointer(pointer: number): unknown {
    const resolvedOffset = pointer - this.#meta.nodeCount - DATA_SEPARATOR_SIZE;
    if (resolvedOffset < 0) return null;
    return this.#decodeAtDataOffset(resolvedOffset).value;
  }

  #decodeAtDataOffset(dataOffset: number): { value: unknown; nextOffset: number } {
    const absOffset = this.#meta.dataSectionStart + dataOffset;
    const header = this.#readBytes(absOffset, 6);
    if (header.length === 0) return { value: null, nextOffset: dataOffset };

    const ctrl = header[0];
    let type = ctrl >> 5;
    let cursor = dataOffset + 1;

    if (type === 1) {
      // Pointer
      const ptrSize = ((ctrl >> 3) & 0x3) + 1;
      const ptrBytes = this.#readBytes(this.#meta.dataSectionStart + cursor, ptrSize);
      cursor += ptrSize;
      const ptrOffset = decodePointerOffset(ctrl, ptrSize, ptrBytes);
      const deref = this.#decodeAtDataOffset(ptrOffset);
      return { value: deref.value, nextOffset: cursor };
    }

    if (type === 0) {
      const extByte = this.#readBytes(this.#meta.dataSectionStart + cursor, 1)[0];
      type = extByte + 7;
      cursor += 1;
    }

    const sizeInfo = this.#readPayloadSize(ctrl, cursor);
    const size = sizeInfo.size;
    cursor = sizeInfo.nextOffset;

    if (type === 7) {
      // Map
      const obj: Record<string, unknown> = {};
      for (let i = 0; i < size; i++) {
        const keyRes = this.#decodeAtDataOffset(cursor);
        cursor = keyRes.nextOffset;
        const valRes = this.#decodeAtDataOffset(cursor);
        cursor = valRes.nextOffset;
        if (typeof keyRes.value === 'string') {
          obj[keyRes.value] = valRes.value;
        }
      }
      return { value: obj, nextOffset: cursor };
    }

    if (type === 11) {
      // Array
      const arr: unknown[] = [];
      for (let i = 0; i < size; i++) {
        const itemRes = this.#decodeAtDataOffset(cursor);
        cursor = itemRes.nextOffset;
        arr.push(itemRes.value);
      }
      return { value: arr, nextOffset: cursor };
    }

    if (type === 14) {
      return { value: size !== 0, nextOffset: cursor };
    }

    const payload = this.#readBytes(this.#meta.dataSectionStart + cursor, size);
    cursor += size;

    return {
      value: decodePrimitive(type, payload),
      nextOffset: cursor,
    };
  }

  #readPayloadSize(ctrl: number, offset: number): { size: number; nextOffset: number } {
    const low = ctrl & 0x1f;
    if (low < 29) return { size: low, nextOffset: offset };
    if (low === 29) {
      const b = this.#readBytes(this.#meta.dataSectionStart + offset, 1);
      return { size: 29 + b[0], nextOffset: offset + 1 };
    }
    if (low === 30) {
      const b = this.#readBytes(this.#meta.dataSectionStart + offset, 2);
      return { size: 285 + b.readUInt16BE(0), nextOffset: offset + 2 };
    }
    const b = this.#readBytes(this.#meta.dataSectionStart + offset, 3);
    return { size: 65821 + ((b[0] << 16) | (b[1] << 8) | b[2]), nextOffset: offset + 3 };
  }
}

function decodePointerOffset(ctrl: number, ptrSize: number, bytes: Buffer): number {
  const val3 = ctrl & 0x07;
  if (ptrSize === 1) {
    return (val3 << 8) | bytes[0];
  }
  if (ptrSize === 2) {
    return ((val3 << 16) | (bytes[0] << 8) | bytes[1]) + 2048;
  }
  if (ptrSize === 3) {
    return ((val3 << 24) | (bytes[0] << 16) | (bytes[1] << 8) | bytes[2]) + 526336;
  }
  return bytes.readUInt32BE(0);
}

function decodePrimitive(type: number, buf: Buffer): unknown {
  switch (type) {
    case 2: // UTF-8 string
      return buf.toString('utf8');
    case 3: // Double
      return buf.length === 8 ? buf.readDoubleBE(0) : 0;
    case 4: // Bytes
      return buf;
    case 5: // uint16
    case 6: // uint32
    case 9: // uint64 (safe int approximation)
    case 10: // uint128
      return readUIntBE(buf);
    case 8: // int32
      return buf.length === 0 ? 0 : buf.readIntBE(0, buf.length);
    case 15: // float
      return buf.length === 4 ? buf.readFloatBE(0) : 0;
    default:
      return null;
  }
}

function readUIntBE(buf: Buffer): number {
  let result = 0;
  for (let i = 0; i < buf.length; i++) {
    result = result * 256 + buf[i];
  }
  return result;
}

function decodeFromBuffer(buf: Buffer, offset: number, baseOffset: number): { value: unknown; nextOffset: number } {
  const ctrl = buf[offset];
  let type = ctrl >> 5;
  let cursor = offset + 1;

  if (type === 1) {
    const ptrSize = ((ctrl >> 3) & 0x3) + 1;
    const ptrBytes = buf.subarray(cursor, cursor + ptrSize);
    cursor += ptrSize;
    const ptrOffset = decodePointerOffset(ctrl, ptrSize, ptrBytes);
    const deref = decodeFromBuffer(buf, baseOffset + ptrOffset, baseOffset);
    return { value: deref.value, nextOffset: cursor };
  }

  if (type === 0) {
    type = buf[cursor] + 7;
    cursor += 1;
  }

  const low = ctrl & 0x1f;
  let size: number;
  if (low < 29) {
    size = low;
  } else if (low === 29) {
    size = 29 + buf[cursor];
    cursor += 1;
  } else if (low === 30) {
    size = 285 + buf.readUInt16BE(cursor);
    cursor += 2;
  } else {
    size = 65821 + ((buf[cursor] << 16) | (buf[cursor + 1] << 8) | buf[cursor + 2]);
    cursor += 3;
  }

  if (type === 7) {
    const obj: Record<string, unknown> = {};
    for (let i = 0; i < size; i++) {
      const k = decodeFromBuffer(buf, cursor, baseOffset);
      cursor = k.nextOffset;
      const v = decodeFromBuffer(buf, cursor, baseOffset);
      cursor = v.nextOffset;
      if (typeof k.value === 'string') {
        obj[k.value] = v.value;
      }
    }
    return { value: obj, nextOffset: cursor };
  }

  if (type === 11) {
    const arr: unknown[] = [];
    for (let i = 0; i < size; i++) {
      const item = decodeFromBuffer(buf, cursor, baseOffset);
      cursor = item.nextOffset;
      arr.push(item.value);
    }
    return { value: arr, nextOffset: cursor };
  }

  if (type === 14) {
    return { value: size !== 0, nextOffset: cursor };
  }

  const payload = buf.subarray(cursor, cursor + size);
  cursor += size;
  return { value: decodePrimitive(type, payload), nextOffset: cursor };
}
