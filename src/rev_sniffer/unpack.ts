/**
 * Omni-Reverser · rev_sniffer/unpack — recursive ("matryoshka") archive extraction.
 *
 * Pure-TypeScript, dependency-free unpacker for ZIP / TAR / GZIP containers.
 * Nested archives are discovered per child (isArchiveBuffer + sniffBuffer) and
 * re-extracted BFS-style up to configurable depth / byte / entry limits.
 * 7z and RAR are detected and reported as unsupported — nothing here ever
 * throws; every failure lands in the result's `errors` array instead.
 *
 * Only node:fs/promises, node:path and node:zlib are used; every read is
 * bounds-checked and Buffer.subarray is used for all slicing.
 */

import { sniffBuffer } from './magic.js';
import { mkdir, writeFile } from 'node:fs/promises';
import * as path from 'node:path';
import * as zlib from 'node:zlib';

export interface UnpackEntry {
  path: string;
  size: number;
  depth: number;
  container: string;
  buffer: Buffer;
}

export interface UnpackResult {
  rootName: string;
  entries: UnpackEntry[];
  errors: string[];
  depth: number;
  unpackedCount: number;
}

export interface UnpackOptions {
  maxDepth?: number;
  maxTotalBytes?: number;
  maxEntries?: number;
}

interface RawEntry {
  name: string;
  data: Buffer;
}

type ArcType = 'zip' | 'tar' | 'gzip' | '7z' | 'rar' | null;

const DEFAULT_MAX_DEPTH = 8;
const DEFAULT_MAX_TOTAL_BYTES = 256 * 1024 * 1024;
const DEFAULT_MAX_ENTRIES = 5000;

/* ------------------------------------------------------------------ *
 * small bounds-checked readers (never throw, never read past the end) *
 * ------------------------------------------------------------------ */

function le16(b: Buffer, o: number): number | null {
  if (o < 0 || o + 2 > b.length) return null;
  return b.readUInt16LE(o);
}

function le32(b: Buffer, o: number): number | null {
  if (o < 0 || o + 4 > b.length) return null;
  return b.readUInt32LE(o);
}

function le64(b: Buffer, o: number): number | null {
  if (o < 0 || o + 8 > b.length) return null;
  return Number(b.readBigUInt64LE(o));
}

function readCString(b: Buffer, off: number, max: number): string | null {
  if (off < 0 || max <= 0 || off + max > b.length) return null;
  let n = 0;
  while (n < max && b[off + n] !== 0) n++;
  return b.subarray(off, off + n).toString('utf8');
}

function parseOctal(b: Buffer, off: number, size: number): number | null {
  if (off < 0 || off + size > b.length) return null;
  let s = '';
  for (let i = 0; i < size; i++) {
    const c = b[off + i];
    if (c === 0 || c === 0x20) break;
    s += String.fromCharCode(c);
  }
  if (s.length === 0) return 0;
  if (!/^[0-7]+$/.test(s)) return null;
  return parseInt(s, 8);
}

/* ------------------------------------------------------------------ *
 * archive detection                                                   *
 * ------------------------------------------------------------------ */

export function isArchiveBuffer(buf: Buffer): boolean {
  if (!Buffer.isBuffer(buf) || buf.length < 4) return false;
  if (buf.length >= 4 && buf[0] === 0x50 && buf[1] === 0x4b) {
    if ((buf[2] === 0x03 && buf[3] === 0x04) || (buf[2] === 0x05 && buf[3] === 0x06) || (buf[2] === 0x07 && buf[3] === 0x08)) {
      return true;
    }
  }
  if (buf[0] === 0x1f && buf[1] === 0x8b) return true;
  if (
    buf.length >= 6 &&
    buf[0] === 0x37 && buf[1] === 0x7a && buf[2] === 0xbc && buf[3] === 0xaf && buf[4] === 0x27 && buf[5] === 0x1c
  ) {
    return true;
  }
  if (buf.length >= 7 && buf[0] === 0x52 && buf[1] === 0x61 && buf[2] === 0x72 && buf[3] === 0x21 && buf[4] === 0x1a && buf[5] === 0x07) {
    return true;
  }
  if (buf.length >= 262 && buf.subarray(257, 262).toString('latin1') === 'ustar') return true;
  return false;
}

function detectType(buf: Buffer): ArcType {
  if (!Buffer.isBuffer(buf) || buf.length < 4) return null;
  if (buf.length >= 4 && buf[0] === 0x50 && buf[1] === 0x4b) {
    if ((buf[2] === 0x03 && buf[3] === 0x04) || (buf[2] === 0x05 && buf[3] === 0x06) || (buf[2] === 0x07 && buf[3] === 0x08)) {
      return 'zip';
    }
  }
  if (buf[0] === 0x1f && buf[1] === 0x8b) return 'gzip';
  if (
    buf.length >= 6 &&
    buf[0] === 0x37 && buf[1] === 0x7a && buf[2] === 0xbc && buf[3] === 0xaf && buf[4] === 0x27 && buf[5] === 0x1c
  ) {
    return '7z';
  }
  if (buf.length >= 7 && buf[0] === 0x52 && buf[1] === 0x61 && buf[2] === 0x72 && buf[3] === 0x21 && buf[4] === 0x1a && buf[5] === 0x07) {
    return 'rar';
  }
  if (buf.length >= 262 && buf.subarray(257, 262).toString('latin1') === 'ustar') return 'tar';
  try {
    const r = sniffBuffer(buf) as { primary: { format: string } | null } | null;
    const f = r && r.primary ? r.primary.format : null;
    if (f === 'zip' || f === 'tar' || f === 'gzip' || f === '7z' || f === 'rar') return f;
  } catch {
    /* sniffer unavailable or disagreed — signature detection ruled */
  }
  return null;
}

/* ------------------------------------------------------------------ *
 * ZIP (hand-parsed central directory)                                 *
 * ------------------------------------------------------------------ */

function parseZip(buf: Buffer): { entries: RawEntry[]; errors: string[] } {
  const entries: RawEntry[] = [];
  const errors: string[] = [];
  const len = buf.length;
  if (len < 22) {
    errors.push('zip: buffer too small');
    return { entries, errors };
  }

  // End Of Central Directory: scan backwards inside the last
  // min(64KB, len-22)+22 bytes for the PK\x05\x06 signature.
  const win = Math.min(65536, len - 22) + 22;
  const start = Math.max(0, len - win);
  let eocd = -1;
  for (let i = len - 22; i >= start; i--) {
    if (buf[i] === 0x50 && buf[i + 1] === 0x4b && buf[i + 2] === 0x05 && buf[i + 3] === 0x06) {
      eocd = i;
      break;
    }
  }
  if (eocd < 0) {
    errors.push('zip: EOCD not found');
    return { entries, errors };
  }

  const count = le16(buf, eocd + 8);
  const cdSize = le32(buf, eocd + 12);
  const cdOffset = le32(buf, eocd + 16);
  if (count === null || cdSize === null || cdOffset === null) {
    errors.push('zip: truncated EOCD');
    return { entries, errors };
  }

  let off = cdOffset;
  for (let i = 0; i < count; i++) {
    if (off < 0 || off + 46 > len) {
      errors.push('zip: central directory truncated');
      break;
    }
    if (!(buf[off] === 0x50 && buf[off + 1] === 0x4b && buf[off + 2] === 0x01 && buf[off + 3] === 0x02)) {
      errors.push('zip: bad central record signature');
      break;
    }
    const flags = le16(buf, off + 8) ?? 0;
    const method = le16(buf, off + 10) ?? 0;
    let compSize = le32(buf, off + 20) ?? 0;
    let uncompSize = le32(buf, off + 24) ?? 0;
    const nameLen = le16(buf, off + 28) ?? 0;
    const extraLen = le16(buf, off + 30) ?? 0;
    const commentLen = le16(buf, off + 32) ?? 0;
    let lhOffset = le32(buf, off + 42) ?? 0;
    const nameStart = off + 46;
    if (nameStart + nameLen > len) {
      errors.push('zip: entry name out of bounds');
      break;
    }

    // Zip64: any 0xffffffff sentinel is replaced from extra field id 0x0001,
    // reading uncompSize / compSize / lhOffset in spec order.
    if (uncompSize === 0xffffffff || compSize === 0xffffffff || lhOffset === 0xffffffff) {
      let e = nameStart + nameLen;
      const eEnd = e + extraLen;
      if (eEnd > len) {
        errors.push('zip: zip64 extra field out of bounds');
        break;
      }
      let resolved = false;
      while (e + 4 <= eEnd) {
        const id = le16(buf, e) ?? 0;
        const sz = le16(buf, e + 2) ?? 0;
        if (e + 4 + sz > eEnd) break;
        if (id === 0x0001) {
          let p = e + 4;
          const pEnd = e + 4 + sz;
          if (uncompSize === 0xffffffff) {
            if (p + 8 > pEnd) break;
            const v = le64(buf, p);
            if (v === null) break;
            uncompSize = v;
            p += 8;
          }
          if (compSize === 0xffffffff) {
            if (p + 8 > pEnd) break;
            const v = le64(buf, p);
            if (v === null) break;
            compSize = v;
            p += 8;
          }
          if (lhOffset === 0xffffffff) {
            if (p + 8 > pEnd) break;
            const v = le64(buf, p);
            if (v === null) break;
            lhOffset = v;
          }
          resolved = true;
          break;
        }
        e += 4 + sz;
      }
      if (!resolved) errors.push('zip: zip64 extra field missing or incomplete');
    }

    const nameBuf = buf.subarray(nameStart, nameStart + nameLen);
    const name = flags & 0x800 ? nameBuf.toString('utf8') : nameBuf.toString('latin1');
    const advance = 46 + nameLen + extraLen + commentLen;

    if (flags & 0x1) {
      errors.push(`zip: encrypted entry '${name}' skipped`);
      off += advance;
      continue;
    }
    if (name.endsWith('/')) {
      entries.push({ name, data: Buffer.alloc(0) });
      off += advance;
      continue;
    }
    if (method === 9) {
      errors.push(`zip: deflate64 unsupported '${name}'`);
      off += advance;
      continue;
    }
    if (method === 99) {
      errors.push(`zip: AES/encrypted entry '${name}'`);
      off += advance;
      continue;
    }

    // Local header: trust LOCAL name/extra lengths for the data offset,
    // but CENTRAL compSize for the data length.
    if (lhOffset < 0 || lhOffset + 30 > len) {
      errors.push(`zip: local header out of bounds '${name}'`);
      off += advance;
      continue;
    }
    if (!(buf[lhOffset] === 0x50 && buf[lhOffset + 1] === 0x4b && buf[lhOffset + 2] === 0x03 && buf[lhOffset + 3] === 0x04)) {
      errors.push(`zip: bad local header signature '${name}'`);
      off += advance;
      continue;
    }
    const lNameLen = le16(buf, lhOffset + 26) ?? 0;
    const lExtraLen = le16(buf, lhOffset + 28) ?? 0;
    const dataStart = lhOffset + 30 + lNameLen + lExtraLen;
    let dataLen = compSize;

    if (dataLen === 0 && flags & 0x8) {
      // bit3: sizes live in a trailing data descriptor — scan forward for PK\x07\x08.
      let d = dataStart;
      let found = false;
      while (d + 16 <= len) {
        if (buf[d] === 0x50 && buf[d + 1] === 0x4b && buf[d + 2] === 0x07 && buf[d + 3] === 0x08) {
          const ds = le32(buf, d + 8);
          if (ds !== null) dataLen = ds;
          found = true;
          break;
        }
        d++;
      }
      if (!found) {
        errors.push(`zip: data descriptor not found '${name}'`);
        off += advance;
        continue;
      }
    }

    if (dataStart < 0 || dataStart + dataLen > len) {
      errors.push(`zip: entry data out of bounds '${name}'`);
      off += advance;
      continue;
    }
    const raw = buf.subarray(dataStart, dataStart + dataLen);

    let data: Buffer | null = null;
    if (method === 0) {
      data = raw;
    } else if (method === 8) {
      try {
        data = zlib.inflateRawSync(raw);
      } catch {
        errors.push(`zip: inflate failed '${name}'`);
      }
    } else {
      errors.push(`zip: unsupported method ${method} '${name}'`);
    }
    if (data !== null) entries.push({ name, data });
    off += advance;
  }
  return { entries, errors };
}

/* ------------------------------------------------------------------ *
 * TAR (hand-parsed 512-byte headers, ustar / v7 / GNU / pax)          *
 * ------------------------------------------------------------------ */

function tarChecksum(h: Buffer): number {
  let s = 0;
  for (let i = 0; i < 512; i++) {
    // bytes 148..156 are the checksum field itself — counted as spaces
    s += i >= 148 && i < 156 ? 0x20 : h[i];
  }
  return s;
}

function parseTarSize(b: Buffer, off: number): number | null {
  if (off < 0 || off + 12 > b.length) return null;
  if (b[off] & 0x80) {
    // GNU base-256
    let v = b[off] & 0x7f;
    for (let i = 1; i < 12; i++) v = v * 256 + b[off + i];
    return v;
  }
  return parseOctal(b, off, 12);
}

function parseTar(buf: Buffer): { entries: RawEntry[]; errors: string[] } {
  const entries: RawEntry[] = [];
  const errors: string[] = [];
  const len = buf.length;
  let off = 0;
  let pendingName: string | null = null;
  let paxPath: string | null = null;
  let paxSize: number | null = null;

  while (off + 512 <= len) {
    const h = buf.subarray(off, off + 512);

    let allZero = true;
    for (let i = 0; i < 512; i++) {
      if (h[i] !== 0) {
        allZero = false;
        break;
      }
    }
    if (allZero) break; // end-of-archive

    const stored = parseOctal(h, 148, 8);
    const computed = tarChecksum(h);
    // accept plain match, the classic off-by-256 encoders, and GNU signed
    if (stored === null || (computed !== stored && computed + 256 !== stored && computed !== stored + 256)) {
      errors.push('tar: invalid header checksum');
      break;
    }

    let name = readCString(h, 0, 100) ?? '';
    const size = parseTarSize(h, 124) ?? 0;
    const typeflag = String.fromCharCode(h[156] ?? 0);
    const isUstar = h.subarray(257, 263).toString('latin1').startsWith('ustar');
    if (isUstar) {
      const prefix = readCString(h, 345, 155) ?? '';
      if (prefix.length > 0) name = prefix + '/' + name;
    }

    const blocks = Math.ceil(size / 512);
    const dataStart = off + 512;
    const dataEnd = dataStart + size;
    const advance = 512 + 512 * blocks;
    if (dataEnd > len) {
      errors.push(`tar: entry '${name}' truncated`);
      break;
    }

    if (typeflag === 'L') {
      const d = buf.subarray(dataStart, dataEnd);
      pendingName = d.toString('utf8').replace(/\0+$/, '');
      off += advance;
      continue;
    }
    if (typeflag === 'K') {
      off += advance;
      continue;
    }
    if (typeflag === 'x' || typeflag === 'g') {
      const txt = buf.subarray(dataStart, dataEnd).toString('utf8');
      let i = 0;
      while (i < txt.length) {
        const sp = txt.indexOf(' ', i);
        if (sp < 0) break;
        const recLen = parseInt(txt.substring(i, sp), 10);
        if (Number.isNaN(recLen) || recLen <= 0 || i + recLen > txt.length) break;
        const rec = txt.substring(i + sp + 1, i + recLen);
        const eq = rec.indexOf('=');
        if (eq >= 0) {
          const key = rec.substring(0, eq);
          const val = rec.substring(eq + 1).replace(/\n$/, '');
          if (key === 'path') paxPath = val;
          if (key === 'size') paxSize = parseInt(val, 10);
        }
        i += recLen;
      }
      off += advance;
      continue;
    }

    let finalName = name;
    if (pendingName !== null) {
      finalName = pendingName;
      pendingName = null;
    }
    if (paxPath !== null) {
      finalName = paxPath;
      paxPath = null;
    }
    let finalSize = size;
    if (paxSize !== null && !Number.isNaN(paxSize)) {
      finalSize = paxSize;
      paxSize = null;
    }

    if (typeflag === '5') {
      entries.push({ name: finalName.endsWith('/') ? finalName : finalName + '/', data: Buffer.alloc(0) });
      off += advance;
      continue;
    }
    if (typeflag === '0' || typeflag === '\0') {
      if (dataStart + finalSize > len) {
        errors.push(`tar: entry '${finalName}' truncated (pax size)`);
        break;
      }
      entries.push({ name: finalName, data: buf.subarray(dataStart, dataStart + finalSize) });
      off += advance;
      continue;
    }
    if (typeflag >= '1' && typeflag <= '7') {
      // hard/soft links etc. — recorded with size 0
      entries.push({ name: finalName, data: Buffer.alloc(0) });
      off += advance;
      continue;
    }
    // unknown / vendor typeflag — skip this record silently
    off += advance;
  }
  return { entries, errors };
}

/* ------------------------------------------------------------------ *
 * GZIP                                                                *
 * ------------------------------------------------------------------ */

function parseGzip(buf: Buffer, outerName: string): { entries: RawEntry[]; errors: string[] } {
  const entries: RawEntry[] = [];
  const errors: string[] = [];
  const len = buf.length;
  if (len < 18) {
    errors.push('gzip: buffer too small');
    return { entries, errors };
  }
  if (buf[0] !== 0x1f || buf[1] !== 0x8b) {
    errors.push('gzip: bad magic');
    return { entries, errors };
  }
  if (buf[2] !== 8) {
    errors.push('gzip: unsupported compression method');
    return { entries, errors };
  }
  const flg = buf[3];
  let off = 10;

  if (flg & 0x04) {
    const xlen = le16(buf, off);
    if (xlen === null) {
      errors.push('gzip: truncated FEXTRA');
      return { entries, errors };
    }
    off += 2 + xlen;
  }
  let inner: string | null = null;
  if (flg & 0x08) {
    const s = readCString(buf, off, len - off);
    if (s === null) {
      errors.push('gzip: truncated FNAME');
      return { entries, errors };
    }
    inner = s;
    off += s.length + 1;
  }
  if (flg & 0x10) {
    const s = readCString(buf, off, len - off);
    if (s === null) {
      errors.push('gzip: truncated FCOMMENT');
      return { entries, errors };
    }
    off += s.length + 1;
  }
  if (flg & 0x02) off += 2; // FHCRC

  let data: Buffer;
  try {
    data = zlib.gunzipSync(buf);
  } catch {
    errors.push('gzip: gunzip failed');
    return { entries, errors };
  }

  let child = inner;
  if (child === null || child.length === 0) {
    if (outerName.toLowerCase().endsWith('.tgz')) {
      child = outerName.slice(0, -4) + '.tar';
    } else if (/\.gz$/i.test(outerName)) {
      child = outerName.replace(/\.gz$/i, '');
    } else {
      child = outerName + '.out';
    }
  }
  entries.push({ name: child, data });
  return { entries, errors };
}

/* ------------------------------------------------------------------ *
 * recursion driver                                                    *
 * ------------------------------------------------------------------ */

export function unpackBuffer(buf: Buffer, name: string, opts?: UnpackOptions): UnpackResult {
  const maxDepth = opts?.maxDepth ?? DEFAULT_MAX_DEPTH;
  const maxTotalBytes = opts?.maxTotalBytes ?? DEFAULT_MAX_TOTAL_BYTES;
  const maxEntries = opts?.maxEntries ?? DEFAULT_MAX_ENTRIES;

  const result: UnpackResult = {
    rootName: name,
    entries: [],
    errors: [],
    depth: 0,
    unpackedCount: 0,
  };
  if (!Buffer.isBuffer(buf)) {
    result.errors.push('unpack: input is not a Buffer');
    return result;
  }

  type Item = { buf: Buffer; name: string; depth: number; container: string };
  const queue: Item[] = [{ buf, name, depth: 0, container: '<root>' }];
  let totalBytes = 0;
  const limitSinks = new Set<string>();
  let entriesLimitHit = false;

  while (queue.length > 0) {
    const item = queue.shift() as Item;
    const type = detectType(item.buf);
    if (type === null) continue;

    if (!(item.depth + 1 < maxDepth) || !(totalBytes < maxTotalBytes)) {
      if (!limitSinks.has(item.name)) {
        limitSinks.add(item.name);
        result.errors.push(`max depth/bytes limit reached at ${item.name}`);
      }
      continue;
    }

    if (type === '7z') {
      result.errors.push('7z archive: pure-JS LZMA decode not implemented — skipped');
      continue;
    }
    if (type === 'rar') {
      result.errors.push('RAR archive: pure-JS LZMA decode not implemented — skipped');
      continue;
    }

    let parsed: { entries: RawEntry[]; errors: string[] };
    try {
      if (type === 'zip') parsed = parseZip(item.buf);
      else if (type === 'tar') parsed = parseTar(item.buf);
      else parsed = parseGzip(item.buf, item.name);
    } catch (e) {
      result.errors.push(`${type}: parse error — ${e instanceof Error ? e.message : String(e)}`);
      continue;
    }
    for (const msg of parsed.errors) result.errors.push(msg);

    for (const child of parsed.entries) {
      if (result.entries.length >= maxEntries) {
        if (!entriesLimitHit) {
          entriesLimitHit = true;
          result.errors.push(`max entries limit reached at ${item.name}`);
        }
        break;
      }
      const childPath = `${item.name}/${child.name}`;
      const entry: UnpackEntry = {
        path: childPath,
        size: child.data.length,
        depth: item.depth + 1,
        container: type,
        buffer: child.data,
      };
      result.entries.push(entry);
      totalBytes += child.data.length;
      if (result.depth < entry.depth) result.depth = entry.depth;

      if (isArchiveBuffer(child.data) || detectType(child.data) !== null) {
        queue.push({ buf: child.data, name: childPath, depth: item.depth + 1, container: type });
      }
    }
  }

  result.unpackedCount = result.entries.length;
  return result;
}

/* ------------------------------------------------------------------ *
 * disk extraction with path sanitization                              *
 * ------------------------------------------------------------------ */

function sanitizeEntryPath(p: string, errors: string[]): string | null {
  if (typeof p !== 'string' || p.length === 0) {
    errors.push('illegal entry path: empty');
    return null;
  }
  // absolute, UNC, or drive-letter paths are rejected outright
  if (p.startsWith('/') || p.startsWith('\\') || /^[a-zA-Z]:/.test(p) || p.startsWith('\\\\')) {
    errors.push(`illegal entry path '${p}'`);
    return null;
  }
  const parts = p.split('/');
  for (const part of parts) {
    if (part.length === 0 || part === '..' || /^[a-zA-Z]:/.test(part) || part.includes('\\')) {
      errors.push(`illegal entry path '${p}'`);
      return null;
    }
  }
  return parts.join('/');
}

export async function extractToDisk(
  result: UnpackResult,
  outDir: string,
): Promise<{ written: string[]; errors: string[] }> {
  const written: string[] = [];
  const errors: string[] = [];
  for (const entry of result.entries) {
    const rel = sanitizeEntryPath(entry.path, errors);
    if (rel === null) continue;
    const target = path.join(outDir, ...rel.split('/'));
    try {
      await mkdir(path.dirname(target), { recursive: true });
      await writeFile(target, entry.buffer);
      written.push(rel);
    } catch (e) {
      errors.push(`write failed '${rel}': ${e instanceof Error ? e.message : String(e)}`);
    }
  }
  return { written, errors };
}
