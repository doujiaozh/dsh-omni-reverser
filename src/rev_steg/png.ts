/**
 * Omni-Reverser — PNG 隐写检测 (src/rev_steg/png.ts)
 *
 * Parses a PNG file straight from a Buffer: full chunk walk with hand-rolled
 * CRC-32 verification, IHDR decoding, IDAT reassembly + zlib inflate + scanline
 * unfiltering (filters 0-4, bit-depths 8/16), LSB-plane extraction, and
 * trailing-data detection after IEND. Steganographic signals — appended data
 * after IEND, LSB payloads that decode to ASCII or to low-entropy binary,
 * CRC mismatches, multiple IDAT chunks — are projected onto `findings` with
 * sensible severities.
 *
 * Robustness contract: this module never throws on malformed input. Every read
 * is bounds-checked; an impossible file structure (bad signature, invalid
 * chunk type, chunk length overrunning the buffer, too many chunks) degrades
 * the whole result to `{ ok: false, error }`, while merely unsupported
 * features (interlacing, palette colour type, low bit-depth) only null out
 * `lsb` and add a note.
 *
 * Pure Node.js, zero dependencies — only `node:zlib` for the IDAT stream.
 */

import { inflateSync } from 'node:zlib';
import type { Finding } from '../types.js';

// ---------------------------------------------------------------------------
// Public report shape
// ---------------------------------------------------------------------------

/** One PNG chunk record; `offset` points at the 4-byte length field. */
export interface PngChunk {
  /** Chunk type, e.g. `IHDR`, `IDAT`, `IEND`, `tEXt`. */
  name: string;
  /** Offset of the chunk's length field within the file. */
  offset: number;
  /** Payload size in bytes (excludes length/type/CRC fields). */
  size: number;
  /** Whether the stored CRC-32 matches type + data. */
  crcOk: boolean;
}

/** Result of extracting the least-significant bit plane of the pixel data. */
export interface LsbResult {
  /** Packed bit stream (MSB-first); holds ceil(bitCount/8) bytes. */
  bits: Buffer;
  /** Whole extracted bytes: the first floor(bitCount/8) bytes of `bits`. */
  bytes: Buffer;
  /** `bytes` decoded as UTF-8 (invalid sequences become U+FFFD). */
  text: string;
  /** Share of `bytes` that is printable ASCII (0..1). */
  printableRatio: number;
  /** Colour channels actually sampled (alpha excluded when skipAlpha). */
  channelsUsed: number;
  /** Human-readable description of the extraction order. */
  order: string;
  /** Bit cap that was applied to the extraction. */
  maxBits: number;
}

/** Full steganography report for one PNG file. */
export interface PngReport {
  ok: boolean; error?: string; filePath?: string;
  width: number; height: number; bitDepth: number; colorType: number;
  channels: number; interlaced: boolean;
  chunks: PngChunk[]; multipleIdat: boolean;
  trailingData: { offset: number; size: number; preview: string; hexHead: string } | null;
  lsb: LsbResult | null; extractedText: string | null;
  findings: Finding[];
}

// ---------------------------------------------------------------------------
// Constants and small helpers
// ---------------------------------------------------------------------------

const PNG_SIGNATURE = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
const MAX_CHUNKS = 10000;
const DEFAULT_MAX_BITS = 262144;

/** Colour type -> channel count; -1 for invalid types. */
function channelsFor(colorType: number): number {
  switch (colorType) {
    case 0: return 1; // greyscale
    case 2: return 3; // RGB
    case 3: return 1; // palette
    case 4: return 2; // greyscale + alpha
    case 6: return 4; // RGBA
    default: return -1;
  }
}

/** Printable-escaped preview: one char per byte, `.` for non-printables. */
function printablePreview(buf: Buffer, offset: number, max: number): string {
  const n = Math.min(max, buf.length - offset);
  let s = '';
  for (let i = 0; i < n; i++) {
    const c = buf[offset + i];
    s += c >= 0x20 && c < 0x7f ? String.fromCharCode(c) : '.';
  }
  return s;
}

/** Hex dump of the first `max` bytes starting at `offset`. */
function hexPreview(buf: Buffer, offset: number, max: number): string {
  return buf.subarray(offset, Math.min(buf.length, offset + max)).toString('hex');
}

/** Paeth predictor, as defined by the PNG specification. */
function paeth(a: number, b: number, c: number): number {
  const p = a + b - c;
  const pa = Math.abs(p - a);
  const pb = Math.abs(p - b);
  const pc = Math.abs(p - c);
  if (pa <= pb && pa <= pc) return a;
  if (pb <= pc) return b;
  return c;
}

// ---------------------------------------------------------------------------
// CRC-32 (table-driven, IEEE 802.3 / PNG variant)
// ---------------------------------------------------------------------------

let crcTableCache: Uint32Array | null = null;

/** Lazily build the 256-entry CRC-32 lookup table (polynomial 0xEDB88320). */
function crcTable(): Uint32Array {
  if (crcTableCache !== null) return crcTableCache;
  const table = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) {
      c = (c & 1) !== 0 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
    table[n] = c >>> 0;
  }
  crcTableCache = table;
  return table;
}

/**
 * CRC-32 of `buf` (init 0xFFFFFFFF, reflected, final XOR) — the checksum PNG
 * stores per chunk, computed over the chunk type + data. zlib exposes no
 * crc32 in Node, hence the hand-rolled table implementation.
 */
export function crc32(buf: Buffer): number {
  const table = crcTable();
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    c = table[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  }
  return (c ^ 0xffffffff) >>> 0;
}

// ---------------------------------------------------------------------------
// Structure parsing
// ---------------------------------------------------------------------------

/** Decoded IHDR fields. */
interface IhdrInfo {
  width: number; height: number; bitDepth: number; colorType: number;
  compression: number; filterMethod: number; interlace: number; channels: number;
}

/** Everything `analyzePng` and `extractLsb` need from the chunk walk. */
interface PngCore {
  chunks: PngChunk[];
  ihdr: IhdrInfo;
  idat: Buffer;
  idatCount: number;
  /** End offset of the first IEND chunk (length field + 12), or null. */
  iendEnd: number | null;
}

type CoreResult = { ok: true; core: PngCore } | { ok: false; error: string };

/** True when all four bytes are ASCII letters (PNG chunk-type constraint). */
function isChunkName(b: Buffer): boolean {
  if (b.length !== 4) return false;
  for (let i = 0; i < 4; i++) {
    const c = b[i];
    if (!((c >= 0x41 && c <= 0x5a) || (c >= 0x61 && c <= 0x7a))) return false;
  }
  return true;
}

/**
 * Walk the PNG chunk stream from offset 8. Validates the signature, every
 * chunk type, every chunk length bound and, when the first chunk is a sane
 * IHDR, the header fields. Returns null-ish failure with an error message.
 */
function parsePngCore(buf: Buffer): CoreResult {
  if (buf.length < 8) {
    return { ok: false, error: `file too small for a PNG (${buf.length} bytes, header is 8 bytes)` };
  }
  if (buf[0] !== PNG_SIGNATURE[0] || buf[1] !== PNG_SIGNATURE[1] ||
      buf[2] !== PNG_SIGNATURE[2] || buf[3] !== PNG_SIGNATURE[3] ||
      buf[4] !== PNG_SIGNATURE[4] || buf[5] !== PNG_SIGNATURE[5] ||
      buf[6] !== PNG_SIGNATURE[6] || buf[7] !== PNG_SIGNATURE[7]) {
    return { ok: false, error: 'invalid PNG signature (expected 89 50 4E 47 0D 0A 1A 0A)' };
  }

  const chunks: PngChunk[] = [];
  const payloads: Buffer[] = [];
  let idatCount = 0;
  let iendEnd: number | null = null;
  let ihdr: IhdrInfo | null = null;
  let off = 8;

  while (off + 8 <= buf.length) {
    if (chunks.length >= MAX_CHUNKS) {
      return { ok: false, error: `too many PNG chunks (>${MAX_CHUNKS})` };
    }
    const len = buf.readUInt32BE(off);
    const typeBytes = buf.subarray(off + 4, off + 8);
    if (!isChunkName(typeBytes)) {
      return { ok: false, error: `invalid PNG chunk type at offset ${off + 4} (expected 4 ASCII letters)` };
    }
    const name = typeBytes.toString('latin1');
    const dataEnd = off + 8 + len;
    if (dataEnd + 4 > buf.length) {
      return { ok: false, error: `chunk ${name} at offset ${off} overruns the file (claims ${len} payload bytes, ${buf.length - off - 8} available)` };
    }
    const stored = buf.readUInt32BE(dataEnd);
    chunks.push({
      name,
      offset: off,
      size: len,
      crcOk: stored === crc32(buf.subarray(off + 4, dataEnd)),
    });

    if (chunks.length === 1) {
      if (name !== 'IHDR' || len !== 13) {
        return { ok: false, error: 'missing or invalid IHDR (the first chunk must be a 13-byte IHDR)' };
      }
      const width = buf.readUInt32BE(off + 8);
      const height = buf.readUInt32BE(off + 12);
      const bitDepth = buf[off + 16];
      const colorType = buf[off + 17];
      const compression = buf[off + 18];
      const filterMethod = buf[off + 19];
      const interlace = buf[off + 20];
      const channels = channelsFor(colorType);
      if (channels < 0) {
        return { ok: false, error: `invalid PNG colour type ${colorType} (expected 0, 2, 3, 4 or 6)` };
      }
      if (compression !== 0) {
        return { ok: false, error: `unsupported PNG compression method ${compression} (only 0/deflate is valid)` };
      }
      if (filterMethod !== 0) {
        return { ok: false, error: `unsupported PNG filter method ${filterMethod} (only 0/adaptive is valid)` };
      }
      ihdr = { width, height, bitDepth, colorType, compression, filterMethod, interlace, channels };
    }

    if (name === 'IDAT') {
      payloads.push(buf.subarray(off + 8, dataEnd));
      idatCount++;
    } else if (name === 'IEND' && iendEnd === null) {
      iendEnd = dataEnd + 4;
    }
    off = dataEnd + 4;
    // IEND terminates the PNG datastream: anything past it is appended data,
    // not a chunk. Stop walking so those bytes are reported as trailingData
    // instead of being parsed as a bogus chunk header (which failed the file).
    if (iendEnd !== null) break;
  }

  if (ihdr === null) {
    return { ok: false, error: 'missing IHDR chunk' };
  }
  return { ok: true, core: { chunks, ihdr, idat: Buffer.concat(payloads), idatCount, iendEnd } };
}

// ---------------------------------------------------------------------------
// Scanline unfiltering (bit-depths 8/16, non-interlaced)
// ---------------------------------------------------------------------------

/** Unfilter result: decoded pixel bytes plus how many of them are trustworthy. */
interface DecodedPixels {
  data: Buffer;
  /** Bytes covering complete scanlines (height * rowSize when fully decoded). */
  validBytes: number;
}

/**
 * Reverse the per-scanline adaptive filter of a non-interlaced PNG. Supports
 * bit-depths 8 and 16 (bytesPerPixel = channels * 2 for 16-bit) and filter
 * types 0 None, 1 Sub, 2 Up, 3 Average, 4 Paeth. Returns null on an unknown
 * filter byte; rows past the end of the (possibly truncated) stream are left
 * out and reflected in `validBytes`.
 */
function decodeScanlines(
  raw: Buffer,
  width: number,
  height: number,
  channels: number,
  bitDepth: number,
): DecodedPixels | null {
  const bytesPerPixel = channels * (bitDepth === 16 ? 2 : 1);
  const rowSize = width * bytesPerPixel;
  if (rowSize <= 0) return null;
  const rowsAvailable = Math.floor(raw.length / (rowSize + 1));
  if (rowsAvailable === 0) return null;
  const rows = Math.min(height, rowsAvailable);
  const out = Buffer.alloc(rows * rowSize);

  for (let y = 0; y < rows; y++) {
    const rowStart = y * (rowSize + 1);
    const filter = raw[rowStart];
    const src = rowStart + 1;
    const dst = y * rowSize;
    const prev = (y - 1) * rowSize;
    switch (filter) {
      case 0: // None
        raw.copy(out, dst, src, src + rowSize);
        break;
      case 1: // Sub
        for (let i = 0; i < rowSize; i++) {
          const left = i >= bytesPerPixel ? out[dst + i - bytesPerPixel] : 0;
          out[dst + i] = (raw[src + i] + left) & 0xff;
        }
        break;
      case 2: // Up
        for (let i = 0; i < rowSize; i++) {
          const up = y > 0 ? out[prev + i] : 0;
          out[dst + i] = (raw[src + i] + up) & 0xff;
        }
        break;
      case 3: // Average
        for (let i = 0; i < rowSize; i++) {
          const left = i >= bytesPerPixel ? out[dst + i - bytesPerPixel] : 0;
          const up = y > 0 ? out[prev + i] : 0;
          out[dst + i] = (raw[src + i] + ((left + up) >> 1)) & 0xff;
        }
        break;
      case 4: // Paeth
        for (let i = 0; i < rowSize; i++) {
          const left = i >= bytesPerPixel ? out[dst + i - bytesPerPixel] : 0;
          const up = y > 0 ? out[prev + i] : 0;
          const upLeft = y > 0 && i >= bytesPerPixel ? out[prev + i - bytesPerPixel] : 0;
          out[dst + i] = (raw[src + i] + paeth(left, up, upLeft)) & 0xff;
        }
        break;
      default:
        return null; // unknown filter type — cannot reconstruct the row
    }
  }
  return { data: out, validBytes: rows * rowSize };
}

// ---------------------------------------------------------------------------
// LSB extraction
// ---------------------------------------------------------------------------

/**
 * Extract the bit-0 plane of the decoded pixels, row-major, MSB-packed.
 *
 * Every pixel byte except the alpha channel (when `skipAlpha`) contributes its
 * least-significant bit. `channelsUsed` reports how many colour channels were
 * actually sampled. The stream is capped at `maxBits` bits; the returned
 * `bits` Buffer holds ceil(N/8) packed bytes and `bytes` the floor(N/8) whole
 * bytes, so `bytes` is what text/printable heuristics run over.
 */
function buildLsb(
  pixels: DecodedPixels,
  width: number,
  height: number,
  channels: number,
  colorType: number,
  bitDepth: number,
  skipAlpha: boolean,
  maxBits: number,
): LsbResult | null {
  if (width <= 0 || height <= 0 || maxBits <= 0) return null;
  const hasAlpha = colorType === 4 || colorType === 6;
  const bytesPerSample = bitDepth === 16 ? 2 : 1;
  const channelsUsed = hasAlpha && skipAlpha ? channels - 1 : channels;
  if (channelsUsed <= 0) return null;

  const rowSize = width * channels * bytesPerSample;
  const rows = Math.floor(pixels.validBytes / rowSize);
  const perRow = width * channelsUsed * bytesPerSample;
  const bitCount = Math.min(rows * perRow, maxBits);
  if (bitCount <= 0) return null;

  const bits = Buffer.alloc(Math.ceil(bitCount / 8));
  let acc = 0;
  let accBits = 0;
  let outBytes = 0;
  let collected = 0;
  rowLoop: for (let row = 0; row < rows; row++) {
    const base = row * rowSize;
    for (let i = 0; i < rowSize; i++) {
      const channel = bytesPerSample === 1
        ? i % channels
        : Math.floor(i / bytesPerSample) % channels;
      if (skipAlpha && hasAlpha && channel === channels - 1) continue;
      acc = ((acc << 1) | (pixels.data[base + i] & 1)) & 0xff;
      accBits++;
      collected++;
      if (accBits === 8) {
        bits[outBytes++] = acc;
        acc = 0;
        accBits = 0;
      }
      if (collected >= bitCount) break rowLoop;
    }
  }

  const bytes = bits.subarray(0, Math.floor(bitCount / 8));
  const text = bytes.toString('utf8');
  let printable = 0;
  for (const c of bytes) {
    // 0x00 counts as non-printable; 0x0A/0x0D (and 0x09) count as printable.
    if ((c >= 0x20 && c < 0x7f) || c === 0x0a || c === 0x0d || c === 0x09) printable++;
  }
  const printableRatio = bytes.length > 0 ? printable / bytes.length : 0;
  return {
    bits,
    bytes,
    text,
    printableRatio,
    channelsUsed,
    order: 'row-major, LSB-first, MSB-packed per channel',
    maxBits,
  };
}

// ---------------------------------------------------------------------------
// Entry points
// ---------------------------------------------------------------------------

/** Header-level failure: no structural data could be recovered. */
function failPng(filePath: string | undefined, error: string): PngReport {
  return {
    ok: false, error, filePath,
    width: 0, height: 0, bitDepth: 0, colorType: 0, channels: 0, interlaced: false,
    chunks: [], multipleIdat: false, trailingData: null, lsb: null, extractedText: null,
    findings: [],
  };
}

/**
 * Extract the LSB plane of a PNG. Returns null when the file is not a
 * structural PNG, when a feature makes the pixel stream unavailable
 * (interlacing, palette colour type, bit-depths below 8, no IDAT data, an
 * inflate failure, or an unsupported scanline filter), or when nothing could
 * be sampled.
 */
export function extractLsb(buf: Buffer, opts?: { maxBits?: number; skipAlpha?: boolean }): LsbResult | null {
  const r = parsePngCore(buf);
  if (!r.ok) return null;
  const { ihdr, idat } = r.core;
  if (ihdr.interlace !== 0) return null;
  if (ihdr.colorType === 3) return null;
  if (ihdr.bitDepth !== 8 && ihdr.bitDepth !== 16) return null;
  if (idat.length === 0) return null;
  let raw: Buffer;
  try {
    raw = inflateSync(idat);
  } catch {
    return null;
  }
  const decoded = decodeScanlines(raw, ihdr.width, ihdr.height, ihdr.channels, ihdr.bitDepth);
  if (decoded === null) return null;
  return buildLsb(
    decoded, ihdr.width, ihdr.height, ihdr.channels, ihdr.colorType, ihdr.bitDepth,
    opts?.skipAlpha ?? true, opts?.maxBits ?? DEFAULT_MAX_BITS,
  );
}

/**
 * Full PNG steganography analysis: chunk inventory with CRC verification,
 * IHDR decoding, IDAT reassembly + unfiltering, LSB extraction, trailing-data
 * detection after IEND, and a severity-ranked findings list.
 */
export function analyzePng(buf: Buffer, filePath?: string): PngReport {
  const notes = new Map<string, Finding['severity']>();
  const note = (msg: string, sev: Finding['severity'] = 'low'): void => {
    if (!notes.has(msg)) notes.set(msg, sev);
  };

  const r = parsePngCore(buf);
  if (!r.ok) return failPng(filePath, (r as { ok: false; error: string }).error);
  const { chunks, ihdr, idat, idatCount, iendEnd } = r.core;
  const multipleIdat = idatCount > 1;

  let trailingData: PngReport['trailingData'] = null;
  if (iendEnd !== null && iendEnd < buf.length) {
    trailingData = {
      offset: iendEnd,
      size: buf.length - iendEnd,
      preview: printablePreview(buf, iendEnd, 64),
      hexHead: hexPreview(buf, iendEnd, 16),
    };
  }

  // --- LSB pipeline: unsupported features degrade to a note + null lsb -----
  let lsb: LsbResult | null = null;
  if (ihdr.interlace !== 0) {
    note('interlaced PNG — LSB unsupported', 'low');
  } else if (ihdr.colorType === 3) {
    note('palette PNG (colour type 3) — pixel bytes are palette indices, LSB extraction unsupported', 'low');
  } else if (ihdr.bitDepth !== 8 && ihdr.bitDepth !== 16) {
    note(`low bit-depth PNG (bitDepth ${ihdr.bitDepth}) — LSB extraction unsupported`, 'low');
  } else if (idat.length === 0) {
    note('no IDAT data — pixel stream unavailable', 'low');
  } else {
    let raw: Buffer | null = null;
    try {
      raw = inflateSync(idat);
    } catch {
      note('failed to inflate the IDAT stream (corrupt zlib data)', 'low');
    }
    if (raw !== null) {
      const decoded = decodeScanlines(raw, ihdr.width, ihdr.height, ihdr.channels, ihdr.bitDepth);
      if (decoded === null) {
        note('unsupported or invalid scanline filter type in the pixel stream', 'low');
      } else {
        const fullSize = ihdr.height * ihdr.width * ihdr.channels * (ihdr.bitDepth === 16 ? 2 : 1);
        if (decoded.validBytes < fullSize) {
          note(`scanline data truncated (decoded ${decoded.validBytes} of ${fullSize} expected pixel bytes)`, 'low');
        }
        lsb = buildLsb(
          decoded, ihdr.width, ihdr.height, ihdr.channels, ihdr.colorType, ihdr.bitDepth,
          true, DEFAULT_MAX_BITS,
        );
      }
    }
  }

  const extractedText = lsb === null
    ? null
    : lsb.text.replace(/\u0000+$/, '');
  const stripped = extractedText !== null && extractedText.length > 0 ? extractedText : null;

  // --- findings -------------------------------------------------------------
  const findings: Finding[] = [];
  if (trailingData !== null) {
    findings.push({
      severity: 'high',
      message: `trailing data after IEND: ${trailingData.size} bytes at offset ${trailingData.offset}`,
    });
  }
  const crcBad = chunks.filter((c) => !c.crcOk).length;
  if (crcBad > 0) {
    findings.push({
      severity: 'medium',
      message: `${crcBad} chunk(s) failed CRC-32 verification (corrupt or tampered chunk data)`,
    });
  }
  if (lsb !== null) {
    if (lsb.printableRatio > 0.85 && lsb.bytes.length >= 8) {
      findings.push({
        severity: 'high',
        message: `LSB payload decodes to ASCII text (printable ratio ${lsb.printableRatio.toFixed(2)}, ${lsb.bytes.length} bytes) — likely hidden message`,
      });
    }
    if (lsb.printableRatio < 0.4 && lsb.bytes.length >= 64) {
      findings.push({
        severity: 'medium',
        message: `LSB payload is binary/high-entropy data (printable ratio ${lsb.printableRatio.toFixed(2)}, ${lsb.bytes.length} bytes) — possibly encrypted or packed`,
      });
    }
  }
  if (multipleIdat) {
    findings.push({
      severity: 'info',
      message: `multiple IDAT chunks (${idatCount}) — legal but unusual for encoder output`,
    });
  }
  findings.push({
    severity: 'info',
    message: `dimensions: ${ihdr.width}x${ihdr.height}, bitDepth ${ihdr.bitDepth}, colour type ${ihdr.colorType} (${ihdr.channels} channel${ihdr.channels === 1 ? '' : 's'})${ihdr.interlace !== 0 ? ', interlaced' : ''}`,
  });
  for (const [msg, sev] of notes) {
    findings.push({ severity: sev, message: msg });
  }

  return {
    ok: true,
    filePath,
    width: ihdr.width,
    height: ihdr.height,
    bitDepth: ihdr.bitDepth,
    colorType: ihdr.colorType,
    channels: ihdr.channels,
    interlaced: ihdr.interlace !== 0,
    chunks,
    multipleIdat,
    trailingData,
    lsb,
    extractedText: stripped,
    findings,
  };
}
