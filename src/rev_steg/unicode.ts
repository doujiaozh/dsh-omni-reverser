/**
 * rev_steg/unicode.ts — invisible-Unicode detection for the Omni-Reverser toolkit.
 *
 * Scans plain text for three classes of hidden or spoofing content:
 *   1. Invisible / format characters (zero-width marks, soft hyphen, BOM,
 *      fillers, braille blank, NEL, NBSP) plus bidi control characters
 *      (U+202A–U+202E), which are tracked separately but still counted.
 *   2. Zero-width binary steganography: the ordered sequence of
 *      U+200B / U+200C / U+200D characters is treated as a bitstream under
 *      three binary mappings and one trinary mapping (U+200D as separator),
 *      packed MSB-first into bytes and best-effort UTF-8 decoded.
 *   3. Mixed-script homoglyph words (Latin vs Cyrillic / Greek) that are
 *      commonly used for phishing and identifier spoofing.
 *
 * Pure detection only: never throws, never logs, returns structured results.
 */

import { readFile } from 'node:fs/promises';
import type { Finding } from '../types.js';

/** A group of occurrences of one invisible character. */
export interface InvisibleCharGroup {
  /** The character itself (one code point). */
  char: string;
  /** Canonical code point notation, e.g. `U+200B`. */
  codePoint: string;
  /** Official Unicode name from the detection table. */
  name: string;
  /** Number of occurrences in the scanned text. */
  count: number;
  /** 1-based line number of the first occurrence. */
  firstLine: number;
}

/** A decoded zero-width steganography payload. */
export interface ZeroWidthPayload {
  /** The bit mapping that produced the best printable ratio. */
  mapping: string;
  /** The raw bit string (0/1, display-capped at 4096 chars). */
  bits: string;
  /** Best-effort UTF-8 decoding of the packed bytes (capped at 4096 chars). */
  decoded: string;
  /** 0..1 — fraction of decoded characters that are printable. */
  printableRatio: number;
}

/** Result of an invisible-Unicode scan. */
export interface UnicodeScanResult {
  ok: boolean;
  error?: string;
  filePath?: string;
  /** Total number of code points in the scanned text. */
  totalChars: number;
  /** Occurrences of invisible characters (incl. bidi controls). */
  invisibleCount: number;
  /** invisibleCount / max(totalChars, 1). */
  invisibleRatio: number;
  /** Non-bidi invisible character groups. */
  breakdown: InvisibleCharGroup[];
  /** Bidi control character groups (U+202A–U+202E). */
  bidiControls: InvisibleCharGroup[];
  /** Mixed-script homoglyph words (deduplicated, capped). */
  homoglyphWarnings: { word: string; detail: string; count: number }[];
  /** Best-qualifying zero-width payload, or null when none decodes. */
  payload: ZeroWidthPayload | null;
  findings: Finding[];
}

/** Invisible / format characters, as [code point, Unicode name]. */
const INVISIBLE_TABLE: ReadonlyArray<readonly [number, string]> = [
  [0x200b, 'ZERO WIDTH SPACE'],
  [0x200c, 'ZERO WIDTH NON-JOINER'],
  [0x200d, 'ZERO WIDTH JOINER'],
  [0x200e, 'LEFT-TO-RIGHT MARK'],
  [0x200f, 'RIGHT-TO-LEFT MARK'],
  [0x2060, 'WORD JOINER'],
  [0x2061, 'FUNCTION APPLICATION'],
  [0x2062, 'INVISIBLE TIMES'],
  [0x2063, 'INVISIBLE SEPARATOR'],
  [0x2064, 'INVISIBLE PLUS'],
  [0x2066, 'LEFT-TO-RIGHT ISOLATE'],
  [0x2067, 'RIGHT-TO-LEFT ISOLATE'],
  [0x2068, 'FIRST STRONG ISOLATE'],
  [0x2069, 'POP DIRECTIONAL ISOLATE'],
  [0x00ad, 'SOFT HYPHEN'],
  [0xfeff, 'ZERO WIDTH NO-BREAK SPACE (BOM)'],
  [0x180e, 'MONGOLIAN VOWEL SEPARATOR'],
  [0x3164, 'HANGUL FILLER'],
  [0x115f, 'HANGUL CHOSEONG FILLER'],
  [0x2800, 'BRAILLE PATTERN BLANK'],
  [0x0085, 'NEL'],
  [0x00a0, 'NO-BREAK SPACE'],
];

/** Bidi control characters, as [code point, Unicode name]. */
const BIDI_TABLE: ReadonlyArray<readonly [number, string]> = [
  [0x202a, 'LEFT-TO-RIGHT EMBEDDING'],
  [0x202b, 'RIGHT-TO-LEFT EMBEDDING'],
  [0x202c, 'POP DIRECTIONAL FORMATTING'],
  [0x202d, 'LEFT-TO-RIGHT OVERRIDE'],
  [0x202e, 'RIGHT-TO-LEFT OVERRIDE'],
];

const INVISIBLE_NAMES = new Map<number, string>(INVISIBLE_TABLE);
const BIDI_NAMES = new Map<number, string>(BIDI_TABLE);

/** Code points that participate in zero-width bitstream steganography. */
const ZW_CPS = new Set<number>([0x200b, 0x200c, 0x200d]);

/** Sentinel returned by a trinary classifier for the separator code point. */
const SEPARATOR = -1;

/** A candidate bit mapping over the zero-width sequence. */
interface Mapping {
  readonly label: string;
  /** Returns 0, 1, SEPARATOR, or null when the code point is not part of it. */
  readonly classify: (cp: number) => number | null;
}

const CANDIDATE_MAPPINGS: ReadonlyArray<Mapping> = [
  { label: 'U+200B→0, U+200C→1', classify: (cp) => (cp === 0x200b ? 0 : cp === 0x200c ? 1 : null) },
  { label: 'U+200B→0, U+200D→1', classify: (cp) => (cp === 0x200b ? 0 : cp === 0x200d ? 1 : null) },
  { label: 'U+200C→0, U+200D→1', classify: (cp) => (cp === 0x200c ? 0 : cp === 0x200d ? 1 : null) },
  {
    label: 'trinary {U+200B=0, U+200C=1, U+200D=separator}',
    classify: (cp) => (cp === 0x200b ? 0 : cp === 0x200c ? 1 : cp === 0x200d ? SEPARATOR : null),
  },
];

const CONTROL_CHAR_RE = /\p{C}/u;
const WORD_RE = /[\p{L}\w]+/gu;

function formatCodePoint(cp: number): string {
  return 'U+' + cp.toString(16).toUpperCase().padStart(4, '0');
}

/** Number of Unicode code points in a string (not UTF-16 units). */
function codePointLength(s: string): number {
  let n = 0;
  // eslint-disable-next-line @typescript-eslint/no-unused-vars
  for (const _ of s) n++;
  return n;
}

function recordGroup(groups: Map<number, InvisibleCharGroup>, cp: number, name: string, line: number): void {
  const existing = groups.get(cp);
  if (existing) {
    existing.count++;
  } else {
    groups.set(cp, {
      char: String.fromCodePoint(cp),
      codePoint: formatCodePoint(cp),
      name,
      count: 1,
      firstLine: line,
    });
  }
}

/**
 * Pack the zero-width sequence into bytes under one mapping, MSB-first.
 * Separators flush the current partial byte. Grows the byte buffer naturally.
 */
function packWithMapping(seq: number[], classify: (cp: number) => number | null): { bytes: number[]; bitStr: string } | null {
  const bytes: number[] = [];
  let byte = 0;
  let bitInByte = 0;
  let bitStr = '';
  let hasBits = false;

  const flush = (): void => {
    if (bitInByte > 0) {
      bytes.push(byte);
      byte = 0;
      bitInByte = 0;
    }
  };

  for (const cp of seq) {
    const v = classify(cp);
    if (v === null) continue;
    if (v === SEPARATOR) {
      flush();
      continue;
    }
    byte |= (v & 1) << (7 - bitInByte);
    bitInByte++;
    bitStr += v === 0 ? '0' : '1';
    hasBits = true;
    if (bitInByte === 8) {
      bytes.push(byte);
      byte = 0;
      bitInByte = 0;
    }
  }
  flush();

  if (!hasBits) return null;
  return { bytes, bitStr };
}

/** Best-effort UTF-8 decoder; invalid sequences become U+FFFD. */
function decodeUtf8BestEffort(bytes: number[]): string {
  let out = '';
  let i = 0;
  while (i < bytes.length) {
    const b0 = bytes[i++];
    if (b0 < 0x80) {
      out += String.fromCharCode(b0);
      continue;
    }
    let cp = 0;
    let n = 0;
    if ((b0 & 0xe0) === 0xc0) {
      cp = b0 & 0x1f;
      n = 1;
    } else if ((b0 & 0xf0) === 0xe0) {
      cp = b0 & 0x0f;
      n = 2;
    } else if ((b0 & 0xf8) === 0xf0) {
      cp = b0 & 0x07;
      n = 3;
    } else {
      out += '�';
      continue;
    }
    let valid = true;
    for (let j = 0; j < n; j++) {
      if (i >= bytes.length) {
        valid = false;
        break;
      }
      const b = bytes[i];
      if ((b & 0xc0) !== 0x80) {
        valid = false;
        break;
      }
      cp = (cp << 6) | (b & 0x3f);
      i++;
    }
    if (!valid || cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff)) {
      out += '�';
      continue;
    }
    out += String.fromCodePoint(cp);
  }
  return out;
}

/** Fraction of decoded code points that are printable (U+FFFD counts as junk). */
function printableRatioOf(s: string): number {
  let total = 0;
  let printable = 0;
  for (const ch of s) {
    total++;
    if (ch !== '�' && !CONTROL_CHAR_RE.test(ch)) printable++;
  }
  return total === 0 ? 0 : printable / total;
}

/** Detect mixed Latin/Cyrillic and Latin/Greek homoglyph words. */
function scanHomoglyphs(text: string): { word: string; detail: string; count: number }[] {
  const counts = new Map<string, number>();
  for (const match of text.matchAll(WORD_RE)) {
    const word = match[0];
    if (codePointLength(word) < 3) continue;
    const hasLatin = /[A-Za-z]/.test(word);
    if (!hasLatin) continue;
    const hasCyrillic = /[\u0400-\u04ff]/.test(word);
    const hasGreek = /[\u0370-\u03ff]/.test(word);
    if (hasCyrillic || hasGreek) {
      counts.set(word, (counts.get(word) ?? 0) + 1);
    }
  }
  const warnings: { word: string; detail: string; count: number }[] = [];
  for (const [word, count] of counts) {
    if (warnings.length >= 30 || warnings.length >= 50) break;
    const detail = /[\u0400-\u04ff]/.test(word) ? 'mixed Latin/Cyrillic' : 'mixed Latin/Greek';
    warnings.push({ word, detail, count });
  }
  return warnings;
}

/** Scan text for invisible Unicode, zero-width steganography, and homoglyphs. */
export function scanInvisibleUnicode(text: string, filePath?: string): UnicodeScanResult {
  const groups = new Map<number, InvisibleCharGroup>();
  const bidiGroups = new Map<number, InvisibleCharGroup>();
  const zwSeq: number[] = [];
  let totalChars = 0;
  let invisibleCount = 0;
  let line = 1;
  let prevCR = false;

  for (const ch of text) {
    const cp = ch.codePointAt(0)!;
    totalChars++;
    const invisibleName = INVISIBLE_NAMES.get(cp);
    if (invisibleName !== undefined) {
      recordGroup(groups, cp, invisibleName, line);
      invisibleCount++;
      if (ZW_CPS.has(cp)) zwSeq.push(cp);
    } else {
      const bidiName = BIDI_NAMES.get(cp);
      if (bidiName !== undefined) {
        recordGroup(bidiGroups, cp, bidiName, line);
        invisibleCount++;
      }
    }
    if (ch === '\n') {
      line++;
      prevCR = false;
    } else if (ch === '\r') {
      if (!prevCR) line++;
      prevCR = true;
    } else {
      prevCR = false;
    }
  }

  let payload: ZeroWidthPayload | null = null;
  let bestRatio = -1;
  let bestLabel = '';
  let bestBits = '';
  let bestDecoded = '';
  for (const mapping of CANDIDATE_MAPPINGS) {
    const packed = packWithMapping(zwSeq, mapping.classify);
    if (packed === null) continue;
    if (packed.bytes.length < 2) continue;
    const decoded = decodeUtf8BestEffort(packed.bytes);
    const ratio = printableRatioOf(decoded);
    if (ratio >= 0.6 && ratio > bestRatio) {
      bestRatio = ratio;
      bestLabel = mapping.label;
      bestBits = packed.bitStr;
      bestDecoded = decoded;
    }
  }
  if (bestRatio >= 0.6) {
    payload = {
      mapping: bestLabel,
      bits: bestBits.slice(0, 4096),
      decoded: bestDecoded.slice(0, 4096),
      printableRatio: Math.round(bestRatio * 10000) / 10000,
    };
  }

  const homoglyphWarnings = scanHomoglyphs(text);

  const findings: Finding[] = [];
  if (payload !== null) {
    const preview = payload.decoded.length > 60 ? payload.decoded.slice(0, 60) + '…' : payload.decoded;
    findings.push({
      severity: 'high',
      message: `zero-width steganography payload: "${preview}" (encoding ${payload.mapping}, ${zwSeq.length} chars)`,
    });
  } else if (zwSeq.length >= 32) {
    findings.push({
      severity: 'medium',
      message: `${zwSeq.length} zero-width characters form non-printable bitstream (binary steganography?)`,
    });
  }
  let bidiTotal = 0;
  for (const g of bidiGroups.values()) bidiTotal += g.count;
  if (bidiTotal > 0) {
    findings.push({
      severity: 'high',
      message: `${bidiTotal} bidi control characters (U+202A–E) — rendering spoofing risk`,
    });
  }
  if (invisibleCount >= 8) {
    findings.push({
      severity: 'medium',
      message: `${invisibleCount} invisible characters across ${groups.size + bidiGroups.size} categories`,
    });
  }
  if (homoglyphWarnings.length > 0) {
    findings.push({
      severity: 'medium',
      message: 'mixed-script homoglyph word(s) detected (phishing/spoofing)',
    });
  }

  return {
    ok: true,
    filePath,
    totalChars,
    invisibleCount,
    invisibleRatio: invisibleCount / Math.max(totalChars, 1),
    breakdown: Array.from(groups.values()),
    bidiControls: Array.from(bidiGroups.values()),
    homoglyphWarnings,
    payload,
    findings,
  };
}

/** Scan a file's text (UTF-8); a leading U+FEFF is stripped but still counted. */
export async function scanInvisibleFile(path: string): Promise<UnicodeScanResult> {
  let raw: string;
  try {
    raw = await readFile(path, 'utf8');
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    return {
      ok: false,
      error: `failed to read "${path}": ${msg}`,
      filePath: path,
      totalChars: 0,
      invisibleCount: 0,
      invisibleRatio: 0,
      breakdown: [],
      bidiControls: [],
      homoglyphWarnings: [],
      payload: null,
      findings: [],
    };
  }

  const hadBOM = raw.charCodeAt(0) === 0xfeff;
  const text = hadBOM ? raw.slice(1) : raw;
  const result = scanInvisibleUnicode(text, path);

  if (hadBOM) {
    const existing = result.breakdown.find((g) => g.codePoint === 'U+FEFF');
    if (existing) {
      existing.count++;
      existing.firstLine = 1;
    } else {
      result.breakdown.unshift({
        char: '﻿',
        codePoint: 'U+FEFF',
        name: 'ZERO WIDTH NO-BREAK SPACE (BOM)',
        count: 1,
        firstLine: 1,
      });
    }
    result.totalChars += 1;
    result.invisibleCount += 1;
    result.invisibleRatio = result.invisibleCount / Math.max(result.totalChars, 1);
  }

  return result;
}
