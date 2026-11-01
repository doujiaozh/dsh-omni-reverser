/**
 * Omni-Reverser — JPEG 隐写检测 (src/rev_steg/jpeg.ts)
 *
 * Walks the JPEG marker structure straight from a Buffer: segment inventory
 * with friendly marker names, entropy-data skipping after SOS (FF00 stuffing
 * and RSTn aware), JFIF / EXIF / XMP / IPTC-Photoshop detection, embedded
 * EXIF-thumbnail localisation, comment harvesting, and trailing-data
 * detection after EOI. Suspicious structures — data appended after EOI, an
 * EXIF thumbnail, comment segments, progressive scans — are projected onto
 * `findings` with sensible severities.
 *
 * Robustness contract: this module never throws on malformed input. Every
 * read is bounds-checked; a bad SOI signature degrades the whole result to
 * `{ ok: false, error }`, while localised corruption (truncated segment,
 * missing EOI) is recorded as a note and the scan stops where it stands.
 *
 * Pure Node.js, zero dependencies — Buffer arithmetic only.
 */

import type { Finding } from '../types.js';

// ---------------------------------------------------------------------------
// Public report shape
// ---------------------------------------------------------------------------

/** One JPEG marker record. `offset` points at the 0xFF byte, `length` is the
 *  segment length field for length-bearing markers (payload + 2, i.e. it
 *  covers [offset+2, offset+length)) and 0 for standalone markers. */
export interface JpegMarker {
  /** Marker byte as upper-case hex without the 0xFF prefix, e.g. `C0`, `DA`. */
  marker: string;
  /** Friendly name, e.g. `SOF0 (baseline)`, `APP1 (EXIF/XMP)`, `COM (comment)`. */
  name: string;
  /** Offset of the marker's 0xFF byte within the file. */
  offset: number;
  /** Segment length field (payload + 2), or 0 for standalone markers. */
  length: number;
}

/** Full steganography report for one JPEG file. */
export interface JpegReport {
  ok: boolean; error?: string; filePath?: string;
  markers: JpegMarker[]; progressive: boolean; jfif: boolean; exifPresent: boolean;
  exifThumbnail: { offset: number; size: number } | null;
  comments: string[]; xmp: string | null;
  trailingData: { offset: number; size: number; preview: string; hexHead: string } | null;
  findings: Finding[];
}

// ---------------------------------------------------------------------------
// Constants and small helpers
// ---------------------------------------------------------------------------

const MAX_MARKERS = 10000;
const XMP_HEADER = 'http://ns.adobe.com/xap/1.0/\0'; // 29 bytes incl. NUL
const MAX_COMMENT_CHARS = 2000;
const MAX_COMMENTS = 100;
const MAX_XMP_CHARS = 65536;

/** Friendly name for a marker byte (the byte after 0xFF). */
function markerName(m: number): string {
  switch (m) {
    case 0xC0: return 'SOF0 (baseline)';
    case 0xC2: return 'SOF2 (progressive)';
    case 0xC1: case 0xC3: case 0xC5: case 0xC6: case 0xC7:
    case 0xC9: case 0xCA: case 0xCB: case 0xCD:
      return 'SOFn';
    case 0xC4: return 'DHT';
    case 0xC8: case 0xCE: case 0xCF: return 'JPG';
    case 0xDA: return 'SOS (start of scan)';
    case 0xDB: return 'DQT';
    case 0xDC: return 'DNL';
    case 0xDD: return 'DRI';
    case 0xE0: return 'APP0 (JFIF)';
    case 0xE1: return 'APP1 (EXIF/XMP)';
    case 0xE2: return 'APP2';
    case 0xED: return 'APP13 (IPTC/Photoshop)';
    case 0xEE: return 'APP14 (Adobe)';
    case 0xFE: return 'COM (comment)';
    case 0xD8: return 'SOI';
    case 0xD9: return 'EOI';
    case 0x01: return 'TEM';
    default:
      if (m >= 0xD0 && m <= 0xD7) return `RST${m - 0xD0}`;
      if (m >= 0xE3 && m <= 0xEF) return `APP${m - 0xE0}`;
      return `MARKER 0x${m.toString(16).toUpperCase().padStart(2, '0')}`;
  }
}

/** Marker byte as upper-case hex without the 0xFF prefix. */
function hexMarker(m: number): string {
  return m.toString(16).toUpperCase().padStart(2, '0');
}

/** True when `payload` starts with the NUL-terminated ASCII string `sig`. */
function startsWithSig(payload: Buffer, sig: string): boolean {
  if (payload.length < sig.length) return false;
  const head = payload.subarray(0, sig.length);
  for (let i = 0; i < sig.length; i++) {
    if (head[i] !== sig.charCodeAt(i)) return false;
  }
  return true;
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

// ---------------------------------------------------------------------------
// EXIF thumbnail localisation
// ---------------------------------------------------------------------------

/**
 * Parse the TIFF header inside an `Exif\0\0` APP1 payload and locate the
 * embedded JPEG thumbnail via IFD0 tags 0x0201 (JPEGInterchangeFormat) and
 * 0x0202 (JPEGInterchangeFormatLength). The absolute offset is
 * chunkDataStart + 6 + tiffRelativeOffset. Falls back to scanning the APP1
 * payload for an `FF D8 FF` thumbnail signature. Returns null when no
 * thumbnail can be located.
 */
function parseExifThumbnail(
  buf: Buffer,
  segStart: number,
  segEnd: number,
): { offset: number; size: number } | null {
  const tiffBase = segStart + 6;
  if (tiffBase + 8 > buf.length || tiffBase + 8 > segEnd) return null;

  const littleEndian = buf[tiffBase] === 0x49 && buf[tiffBase + 1] === 0x49 &&
    buf[tiffBase + 2] === 0x2a && buf[tiffBase + 3] === 0x00; // "II*\0"
  const bigEndian = buf[tiffBase] === 0x4d && buf[tiffBase + 1] === 0x4d &&
    buf[tiffBase + 2] === 0x00 && buf[tiffBase + 3] === 0x2a; // "MM\0*"
  if (!littleEndian && !bigEndian) return null;

  const u16 = (o: number): number => littleEndian ? buf.readUInt16LE(o) : buf.readUInt16BE(o);
  const u32 = (o: number): number => littleEndian ? buf.readUInt32LE(o) : buf.readUInt32BE(o);

  const ifdOff = u32(tiffBase + 4);
  const ifd0 = tiffBase + ifdOff;
  if (ifdOff < 8 || ifd0 + 2 > buf.length || ifd0 + 2 > segEnd) return null;

  const count = u16(ifd0);
  let thumbRel: number | null = null;
  let thumbLen: number | null = null;
  for (let e = 0; e < count; e++) {
    const entry = ifd0 + 2 + e * 12;
    if (entry + 12 > buf.length || entry + 12 > segEnd) break;
    const tag = u16(entry);
    if (tag === 0x0201) {
      thumbRel = u32(entry + 8); // JPEGInterchangeFormat (LONG, stored inline)
    } else if (tag === 0x0202) {
      thumbLen = u32(entry + 8); // JPEGInterchangeFormatLength
    }
  }

  if (thumbRel !== null && thumbLen !== null && thumbLen > 0) {
    const abs = tiffBase + thumbRel; // == chunkDataStart + 6 + tiffRelativeOffset
    if (abs >= 0 && abs < buf.length) {
      return { offset: abs, size: Math.min(thumbLen, buf.length - abs) };
    }
  }

  // Fallback: hunt for the thumbnail's JPEG signature inside the APP1 payload.
  for (let i = segStart; i + 2 < segEnd; i++) {
    if (buf[i] === 0xff && buf[i + 1] === 0xd8 && buf[i + 2] === 0xff) {
      return { offset: i, size: segEnd - i };
    }
  }
  return null;
}

// ---------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------

/** Header-level failure: no structural data could be recovered. */
function failJpeg(filePath: string | undefined, error: string): JpegReport {
  return {
    ok: false, error, filePath,
    markers: [], progressive: false, jfif: false, exifPresent: false,
    exifThumbnail: null, comments: [], xmp: null, trailingData: null,
    findings: [],
  };
}

/**
 * Full JPEG steganography analysis: marker/segment inventory, progressive
 * scan detection, JFIF/EXIF/XMP/Photoshop metadata flags, embedded thumbnail
 * localisation, comment harvesting, entropy-data skipping and trailing-data
 * detection after EOI, plus a severity-ranked findings list.
 */
export function analyzeJpeg(buf: Buffer, filePath?: string): JpegReport {
  const notes = new Map<string, Finding['severity']>();
  const note = (msg: string, sev: Finding['severity'] = 'low'): void => {
    if (!notes.has(msg)) notes.set(msg, sev);
  };

  if (buf.length < 2 || buf[0] !== 0xff || buf[1] !== 0xd8) {
    return failJpeg(filePath, 'invalid JPEG signature (expected FF D8)');
  }

  const markers: JpegMarker[] = [];
  const comments: string[] = [];
  let progressive = false;
  let jfif = false;
  let exifPresent = false;
  let exifThumbnail: JpegReport['exifThumbnail'] = null;
  let xmp: string | null = null;
  let eoiOffset = -1;
  let pos = 2;

  scan: while (pos < buf.length) {
    if (markers.length >= MAX_MARKERS) {
      note(`too many JPEG markers (>${MAX_MARKERS}) — scan stopped`, 'medium');
      break;
    }
    if (buf[pos] !== 0xff) {
      note(`corrupt structure: expected a marker prefix 0xFF at offset ${pos}`, 'medium');
      break;
    }
    // Skip fill bytes: runs of 0xFF preceding the actual marker byte.
    let p = pos;
    while (p < buf.length && buf[p] === 0xff) p++;
    if (p >= buf.length) break; // trailing fill bytes, no further marker
    const m = buf[p];
    const markerOff = p - 1; // the 0xFF byte of this marker

    // --- standalone markers (no length field) ------------------------------
    if (m === 0x01 || m === 0xd8 || (m >= 0xd0 && m <= 0xd7)) {
      markers.push({ marker: hexMarker(m), name: markerName(m), offset: markerOff, length: 0 });
      pos = p + 1;
      continue;
    }
    if (m === 0xd9) { // EOI — end of image
      markers.push({ marker: 'D9', name: 'EOI', offset: markerOff, length: 0 });
      eoiOffset = markerOff;
      break;
    }
    if (m === 0x00) {
      note('stuffed byte (FF 00) found outside entropy-coded data', 'medium');
      break;
    }

    // --- length-bearing markers --------------------------------------------
    if (p + 3 > buf.length) {
      note(`truncated marker 0x${hexMarker(m)} at offset ${markerOff} (no length field)`, 'medium');
      break;
    }
    // p points at the marker byte; the 2-byte length field starts right after it.
    const len = buf.readUInt16BE(p + 1); // includes the two length bytes itself
    if (len < 2) {
      note(`invalid marker length ${len} at offset ${markerOff}`, 'medium');
      break;
    }
    const segStart = p + 3;
    const segEnd = p + 1 + len;
    if (segEnd > buf.length) {
      note(`segment 0x${hexMarker(m)} at offset ${markerOff} overruns the file (length ${len})`, 'medium');
      break;
    }
    markers.push({ marker: hexMarker(m), name: markerName(m), offset: markerOff, length: len });
    const payload = buf.subarray(segStart, segEnd);

    if (m === 0xC2) progressive = true;

    if (m === 0xE0) { // APP0 — JFIF identification
      if (startsWithSig(payload, 'JFIF\0')) jfif = true;
    } else if (m === 0xE1) { // APP1 — EXIF or XMP
      if (startsWithSig(payload, 'Exif\0\0')) {
        exifPresent = true;
        if (exifThumbnail === null) {
          exifThumbnail = parseExifThumbnail(buf, segStart, segEnd);
        }
      } else if (startsWithSig(payload, XMP_HEADER)) {
        xmp = payload.subarray(
          XMP_HEADER.length,
          Math.min(payload.length, XMP_HEADER.length + MAX_XMP_CHARS),
        ).toString('utf8');
      }
    } else if (m === 0xED) { // APP13 — Photoshop / IPTC IRB
      if (startsWithSig(payload, 'Photoshop 3.0\0')) {
        note('Photoshop/IRB metadata segment (APP13) — check for hidden resources', 'low');
      }
    } else if (m === 0xFE) { // COM — comment
      if (comments.length < MAX_COMMENTS) {
        const text = payload.subarray(0, Math.min(payload.length, MAX_COMMENT_CHARS))
          .toString('latin1')
          .replace(/\u0000+$/, '');
        comments.push(text);
      }
    }

    if (m === 0xDA) { // SOS — entropy-coded data follows; skip FF00 stuffing
      let next = -1;
      for (let i = segEnd; i < buf.length; i++) {
        if (buf[i] === 0xff && i + 1 < buf.length && buf[i + 1] !== 0x00 &&
          !(buf[i + 1] >= 0xd0 && buf[i + 1] <= 0xd7)) {
          next = i;
          break;
        }
      }
      if (next < 0) break scan; // no further marker — entropy data runs to EOF
      pos = next;
      continue;
    }
    pos = segEnd;
  }

  // --- trailing data --------------------------------------------------------
  let trailingData: JpegReport['trailingData'] = null;
  if (eoiOffset >= 0) {
    const trailOff = eoiOffset + 2;
    if (trailOff < buf.length) {
      trailingData = {
        offset: trailOff,
        size: buf.length - trailOff,
        preview: printablePreview(buf, trailOff, 64),
        hexHead: hexPreview(buf, trailOff, 16),
      };
    }
  } else {
    note('no EOI marker — file may be truncated', 'medium');
  }

  // --- findings -------------------------------------------------------------
  const findings: Finding[] = [];
  if (trailingData !== null) {
    findings.push({
      severity: 'high',
      message: `trailing data after EOI: ${trailingData.size} bytes at offset ${trailingData.offset}`,
    });
  }
  if (exifThumbnail !== null) {
    findings.push({
      severity: 'high',
      message: `EXIF thumbnail (${exifThumbnail.size} bytes at offset ${exifThumbnail.offset}) — often used to smuggle payloads`,
    });
  }
  if (comments.length > 0) {
    findings.push({
      severity: 'medium',
      message: `${comments.length} comment segment(s) — review for embedded payloads`,
    });
  }
  if (progressive) {
    findings.push({
      severity: 'low',
      message: 'progressive JPEG (SOF2) — multiple scans, payload can hide in later scans',
    });
  }
  findings.push({
    severity: 'info',
    message: `${markers.length} markers scanned (${comments.length} comment(s), ${exifPresent ? 'EXIF' : 'no EXIF'}, ${xmp !== null ? 'XMP' : 'no XMP'})`,
  });
  for (const [msg, sev] of notes) {
    findings.push({ severity: sev, message: msg });
  }

  return {
    ok: true,
    filePath,
    markers,
    progressive,
    jfif,
    exifPresent,
    exifThumbnail,
    comments,
    xmp,
    trailingData,
    findings,
  };
}
