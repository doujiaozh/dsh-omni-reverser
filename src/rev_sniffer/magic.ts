/**
 * magic.ts — magic-byte (file signature) sniffer for the omni-reverser toolkit.
 *
 * Identifies a file's TRUE format from its leading bytes even when the file
 * extension lies. Drives a curated MAGIC_DATABASE of 79 signatures covering
 * executables, archives, documents, images, audio/video, system & forensics
 * structures, firmware images and certificates. Entries may carry a verify()
 * hook that parses nearby header fields (PE e_lfanew, ELF class, PNG IHDR,
 * ISO-BMFF ftyp brands, RIFF tags, ...) to enrich the description and raise
 * confidence. Matching is mask-aware and bounds-checked; nothing throws on
 * malformed input — sniffFile() reports read failures as a structured note.
 */

import { open } from 'node:fs/promises';
import type { FileHandle } from 'node:fs/promises';
import { basename, extname } from 'node:path';
import type { FormatCategory, MagicMatch, SniffResult } from '../types.js';

export interface MagicEntry {
  name: string;
  category: FormatCategory;
  ext: string;
  mime: string;
  description: string;
  offset: number;
  pattern: Buffer;
  mask?: Buffer;
  confidence: number;
  verify?: (head: Buffer, entry: MagicEntry) => MagicMatch | null;
}

const H = (hex: string): Buffer => Buffer.from(hex, 'hex');
const A = (s: string): Buffer => Buffer.from(s, 'latin1');

const VERIFY_BOOST = 0.1;
const MAX_MATCHES = 12;

function ok(entry: MagicEntry, description: string, confidence?: number): MagicMatch {
  return {
    // Uppercase: the format tag is a canonical display/deep-dispatch key that
    // the pipeline and CLI switch on (PE32+/ELF64/WASM/PNG/JPEG/...).
    format: entry.name.toUpperCase(),
    category: entry.category,
    description,
    offset: entry.offset,
    confidence: confidence ?? entry.confidence,
    ext: entry.ext,
    mime: entry.mime,
  };
}

function isHexByte(c: number): boolean {
  return (c >= 0x30 && c <= 0x39) || (c >= 0x41 && c <= 0x46) || (c >= 0x61 && c <= 0x66);
}

function signatureMatches(head: Buffer, entry: MagicEntry): boolean {
  const start = entry.offset;
  const len = entry.pattern.length;
  if (start + len > head.length) return false;
  if (!entry.mask) return head.subarray(start, start + len).equals(entry.pattern);
  for (let i = 0; i < len; i++) {
    const m = i < entry.mask.length ? entry.mask[i] : 0xff;
    if ((head[start + i] & m) !== entry.pattern[i]) return false;
  }
  return true;
}

export const MAGIC_DATABASE: MagicEntry[] = [
  // ── Executables ───────────────────────────────────────────────────────
  {
    name: 'pe', category: 'executable', ext: 'exe', mime: 'application/x-dosexec',
    description: 'PE executable (Windows)', offset: 0, pattern: H('4D5A'), confidence: 0.7,
    verify: (head, e) => {
      if (head.length < 0x40) return ok(e, 'MS-DOS executable (truncated header)');
      const lfanew = head.readUInt32LE(0x3c);
      if (lfanew <= 0 || lfanew + 4 > head.length) return ok(e, 'MS-DOS executable (MZ)');
      if (head.readUInt32LE(lfanew) !== 0x00004550) return ok(e, 'MS-DOS executable (MZ)');
      const opt = lfanew + 24;
      if (opt + 2 > head.length) return ok(e, 'PE executable (truncated optional header)');
      const magic = head.readUInt16LE(opt);
      if (magic === 0x10b) return ok(e, 'PE32 executable (Windows, 32-bit)');
      if (magic === 0x20b) return ok(e, 'PE32+ executable (Windows, 64-bit)');
      return ok(e, 'PE executable (unknown optional-header magic)');
    },
  },
  {
    name: 'elf', category: 'executable', ext: 'elf', mime: 'application/x-elf',
    description: 'ELF executable', offset: 0, pattern: H('7F454C46'), confidence: 0.9,
    verify: (head, e) => {
      if (head.length < 6) return ok(e, 'ELF executable (truncated header)');
      const bits = head[4] === 1 ? '32-bit' : head[4] === 2 ? '64-bit' : 'unknown class';
      const end = head[5] === 1 ? 'little-endian' : head[5] === 2 ? 'big-endian' : 'unknown endianness';
      return ok(e, `ELF executable (${bits}, ${end})`);
    },
  },
  { name: 'mach-o-64', category: 'executable', ext: 'mach-o', mime: 'application/x-mach-binary', description: 'Mach-O 64-bit executable (little-endian)', offset: 0, pattern: H('FEEDFACF'), confidence: 0.9 },
  { name: 'mach-o-32', category: 'executable', ext: 'mach-o', mime: 'application/x-mach-binary', description: 'Mach-O 32-bit executable (little-endian)', offset: 0, pattern: H('FEEDFACE'), confidence: 0.9 },
  { name: 'mach-o-64-be', category: 'executable', ext: 'mach-o', mime: 'application/x-mach-binary', description: 'Mach-O 64-bit object (big-endian)', offset: 0, pattern: H('CFFAEDFE'), confidence: 0.9 },
  { name: 'mach-o-32-be', category: 'executable', ext: 'mach-o', mime: 'application/x-mach-binary', description: 'Mach-O 32-bit object (big-endian)', offset: 0, pattern: H('CEFAEDFE'), confidence: 0.9 },
  {
    name: 'mach-o-universal', category: 'executable', ext: 'mach-o', mime: 'application/x-mach-binary',
    description: 'Mach-O universal binary', offset: 0, pattern: H('CAFEBABE'), confidence: 0.85,
    verify: (head, e) => {
      if (head.length < 8) return ok(e, 'Mach-O universal binary (truncated header)');
      const n = head.readUInt32BE(4);
      if (n >= 1 && n <= 64) return ok(e, `Mach-O universal binary (${n} architectures)`);
      return null;
    },
  },
  {
    name: 'java-class', category: 'executable', ext: 'class', mime: 'application/x-java-applet',
    description: 'Java class file', offset: 0, pattern: H('CAFEBABE'), confidence: 0.9,
    verify: (head, e) => {
      if (head.length < 8) return ok(e, 'Java class file (truncated header)');
      const minor = head.readUInt16BE(4);
      const major = head.readUInt16BE(6);
      if (major >= 45 && major <= 70) return ok(e, `Java class file (version ${major}.${minor})`);
      return null;
    },
  },
  { name: 'dex', category: 'executable', ext: 'dex', mime: 'application/vnd.android.dex', description: 'Android Dalvik executable (DEX)', offset: 0, pattern: H('6465780A303335'), confidence: 0.95 },
  { name: 'wasm', category: 'executable', ext: 'wasm', mime: 'application/wasm', description: 'WebAssembly module', offset: 0, pattern: H('0061736D01000000'), confidence: 0.95 },
  { name: 'swf', category: 'video', ext: 'swf', mime: 'application/x-shockwave-flash', description: 'Shockwave Flash movie (uncompressed)', offset: 0, pattern: H('465753'), confidence: 0.9 },
  { name: 'swf-zlib', category: 'video', ext: 'swf', mime: 'application/x-shockwave-flash', description: 'Shockwave Flash movie (zlib-compressed)', offset: 0, pattern: H('435753'), confidence: 0.9 },
  { name: 'swf-lzma', category: 'video', ext: 'swf', mime: 'application/x-shockwave-flash', description: 'Shockwave Flash movie (LZMA-compressed)', offset: 0, pattern: H('5A5753'), confidence: 0.9 },

  // ── Archives ──────────────────────────────────────────────────────────
  { name: 'zip', category: 'archive', ext: 'zip', mime: 'application/zip', description: 'ZIP archive (container for OOXML/EPUB/JAR/ODF)', offset: 0, pattern: H('504B0304'), confidence: 0.95 },
  { name: 'zip-empty', category: 'archive', ext: 'zip', mime: 'application/zip', description: 'empty ZIP archive (end-of-central-directory only)', offset: 0, pattern: H('504B0506'), confidence: 0.9 },
  { name: 'zip-spanned', category: 'archive', ext: 'zip', mime: 'application/zip', description: 'spanned/split ZIP archive', offset: 0, pattern: H('504B0708'), confidence: 0.85 },
  { name: 'gzip', category: 'archive', ext: 'gz', mime: 'application/gzip', description: 'GZIP compressed stream', offset: 0, pattern: H('1F8B'), confidence: 0.95 },
  { name: 'bzip2', category: 'archive', ext: 'bz2', mime: 'application/x-bzip2', description: 'BZIP2 compressed stream', offset: 0, pattern: H('425A68'), confidence: 0.95 },
  { name: 'xz', category: 'archive', ext: 'xz', mime: 'application/x-xz', description: 'XZ compressed stream', offset: 0, pattern: H('FD377A585A00'), confidence: 0.95 },
  { name: '7z', category: 'archive', ext: '7z', mime: 'application/x-7z-compressed', description: '7-Zip archive', offset: 0, pattern: H('377ABCAF271C'), confidence: 0.95 },
  { name: 'rar4', category: 'archive', ext: 'rar', mime: 'application/x-rar', description: 'RAR archive v4', offset: 0, pattern: H('526172211A0700'), confidence: 0.95 },
  { name: 'rar5', category: 'archive', ext: 'rar', mime: 'application/x-rar', description: 'RAR archive v5', offset: 0, pattern: H('526172211A070100'), confidence: 0.95 },
  { name: 'tar', category: 'archive', ext: 'tar', mime: 'application/x-tar', description: 'tar archive (POSIX ustar)', offset: 257, pattern: A('ustar\x00'), confidence: 0.9 },
  { name: 'tar-gnu', category: 'archive', ext: 'tar', mime: 'application/x-tar', description: 'tar archive (GNU magic)', offset: 257, pattern: A('ustar  \x00'), confidence: 0.9 },
  { name: 'cab', category: 'archive', ext: 'cab', mime: 'application/vnd.ms-cab-compressed', description: 'Microsoft Cabinet archive', offset: 0, pattern: H('4D534346'), confidence: 0.9 },
  { name: 'arj', category: 'archive', ext: 'arj', mime: 'application/x-arj', description: 'ARJ archive', offset: 0, pattern: H('60EA'), confidence: 0.8 },
  { name: 'iso9660', category: 'system', ext: 'iso', mime: 'application/x-iso9660-image', description: 'ISO 9660 filesystem', offset: 0x8001, pattern: A('CD001'), confidence: 0.9 },
  { name: 'dmg', category: 'archive', ext: 'dmg', mime: 'application/x-apple-diskimage', description: 'Apple disk image (DMG, koly header)', offset: 0, pattern: A('koly'), confidence: 0.9 },

  // ── Documents ─────────────────────────────────────────────────────────
  {
    name: 'pdf', category: 'document', ext: 'pdf', mime: 'application/pdf',
    description: 'PDF document', offset: 0, pattern: A('%PDF-'), confidence: 0.95,
    verify: (head, e) => {
      if (head.length >= 7 && head[5] >= 0x30 && head[5] <= 0x32) {
        return ok(e, `PDF document (version ${String.fromCharCode(head[5])}.${String.fromCharCode(head[6])})`);
      }
      return ok(e, 'PDF document');
    },
  },
  { name: 'postscript', category: 'document', ext: 'ps', mime: 'application/postscript', description: 'PostScript document', offset: 0, pattern: A('%!PS'), confidence: 0.9 },
  { name: 'rtf', category: 'document', ext: 'rtf', mime: 'text/rtf', description: 'Rich Text Format document', offset: 0, pattern: A('{\\rtf'), confidence: 0.95 },
  { name: 'ole2', category: 'document', ext: 'doc', mime: 'application/x-ole-storage', description: 'OLE2 compound document (doc/xls/ppt/msi)', offset: 0, pattern: H('D0CF11E0A1B11AE1'), confidence: 0.95 },
  { name: 'djvu', category: 'document', ext: 'djvu', mime: 'image/vnd.djvu', description: 'DjVu document', offset: 0, pattern: A('AT&T'), confidence: 0.85 },
  { name: 'chm', category: 'document', ext: 'chm', mime: 'application/vnd.ms-htmlhelp', description: 'compiled HTML help (CHM)', offset: 0, pattern: A('ITSF'), confidence: 0.9 },

  // ── Images ────────────────────────────────────────────────────────────
  {
    name: 'png', category: 'image', ext: 'png', mime: 'image/png',
    description: 'PNG image', offset: 0, pattern: H('89504E470D0A1A0A'), confidence: 0.95,
    verify: (head, e) => {
      if (head.length >= 24 && head.readUInt32BE(8) === 13 && head.subarray(12, 16).toString('ascii') === 'IHDR') {
        const w = head.readUInt32BE(16);
        const h = head.readUInt32BE(20);
        return ok(e, `PNG image, ${w}x${h}`);
      }
      return ok(e, 'PNG image (IHDR not within head)');
    },
  },
  {
    name: 'gif', category: 'image', ext: 'gif', mime: 'image/gif',
    description: 'GIF image', offset: 0, pattern: A('GIF8'), confidence: 0.9,
    verify: (head, e) => {
      if (head.length < 6) return ok(e, 'GIF image (truncated header)');
      const v = head.subarray(4, 6).toString('ascii');
      if (v === '89a' || v === '87a') return ok(e, `GIF image (GIF${v})`);
      return null;
    },
  },
  { name: 'jpeg', category: 'image', ext: 'jpg', mime: 'image/jpeg', description: 'JPEG image', offset: 0, pattern: H('FFD8FF'), confidence: 0.9 },
  {
    name: 'webp', category: 'image', ext: 'webp', mime: 'image/webp',
    description: 'WebP image', offset: 0, pattern: A('RIFF'), confidence: 0.9,
    verify: (head, e) => (head.length >= 12 && head.subarray(8, 12).toString('latin1') === 'WEBP')
      ? ok(e, 'WebP image (RIFF/WEBP)') : null,
  },
  { name: 'bmp', category: 'image', ext: 'bmp', mime: 'image/bmp', description: 'bitmap image (BMP)', offset: 0, pattern: A('BM'), confidence: 0.75 },
  { name: 'tiff-le', category: 'image', ext: 'tif', mime: 'image/tiff', description: 'TIFF image (little-endian)', offset: 0, pattern: H('49492A00'), confidence: 0.9 },
  { name: 'tiff-be', category: 'image', ext: 'tif', mime: 'image/tiff', description: 'TIFF image (big-endian)', offset: 0, pattern: H('4D4D002A'), confidence: 0.9 },
  { name: 'ico', category: 'image', ext: 'ico', mime: 'image/x-icon', description: 'Windows icon (ICO)', offset: 0, pattern: H('00000100'), confidence: 0.9 },
  { name: 'psd', category: 'image', ext: 'psd', mime: 'image/vnd.adobe.photoshop', description: 'Photoshop document (PSD)', offset: 0, pattern: A('8BPS'), confidence: 0.9 },
  {
    name: 'heic', category: 'image', ext: 'heic', mime: 'image/heic',
    description: 'HEIC/HEIF image', offset: 4, pattern: A('ftyp'), confidence: 0.95,
    verify: (head, e) => {
      if (head.length < 12) return null;
      const brand = head.subarray(8, 12).toString('latin1');
      if (brand === 'heic' || brand === 'heix' || brand === 'hevc' || brand === 'mif1' || brand === 'msf1') {
        return ok(e, `HEIC/HEIF image (brand ${brand})`);
      }
      return null;
    },
  },

  // ── Audio / video ─────────────────────────────────────────────────────
  { name: 'mp3-id3', category: 'audio', ext: 'mp3', mime: 'audio/mpeg', description: 'MP3 audio (ID3v2 tag)', offset: 0, pattern: A('ID3'), confidence: 0.9 },
  { name: 'mp3-frame-1', category: 'audio', ext: 'mp3', mime: 'audio/mpeg', description: 'MP3 audio (MPEG-1 Layer III frame)', offset: 0, pattern: H('FFFB'), confidence: 0.7 },
  { name: 'mp3-frame-2', category: 'audio', ext: 'mp3', mime: 'audio/mpeg', description: 'MP3 audio (MPEG-2 Layer III frame)', offset: 0, pattern: H('FFF3'), confidence: 0.7 },
  { name: 'mp3-frame-25', category: 'audio', ext: 'mp3', mime: 'audio/mpeg', description: 'MP3 audio (MPEG-2.5 Layer III frame)', offset: 0, pattern: H('FFF2'), confidence: 0.7 },
  { name: 'mp3-frame-crc', category: 'audio', ext: 'mp3', mime: 'audio/mpeg', description: 'MP3 audio (MPEG-1 Layer III frame, CRC protected)', offset: 0, pattern: H('FFFA'), confidence: 0.7 },
  { name: 'ogg', category: 'audio', ext: 'ogg', mime: 'audio/ogg', description: 'Ogg multimedia (Vorbis/Opus/Theora)', offset: 0, pattern: A('OggS'), confidence: 0.9 },
  { name: 'flac', category: 'audio', ext: 'flac', mime: 'audio/flac', description: 'FLAC lossless audio', offset: 0, pattern: A('fLaC'), confidence: 0.95 },
  {
    name: 'wav', category: 'audio', ext: 'wav', mime: 'audio/wav',
    description: 'Waveform audio (WAV)', offset: 0, pattern: A('RIFF'), confidence: 0.9,
    verify: (head, e) => (head.length >= 12 && head.subarray(8, 12).toString('latin1') === 'WAVE')
      ? ok(e, 'Waveform audio (RIFF/WAVE)') : null,
  },
  {
    name: 'avi', category: 'video', ext: 'avi', mime: 'video/x-msvideo',
    description: 'Audio Video Interleave (AVI)', offset: 0, pattern: A('RIFF'), confidence: 0.9,
    verify: (head, e) => (head.length >= 12 && head.subarray(8, 12).toString('latin1') === 'AVI ')
      ? ok(e, 'Audio Video Interleave (RIFF/AVI)') : null,
  },
  {
    name: 'mp4', category: 'video', ext: 'mp4', mime: 'video/mp4',
    description: 'MP4 video', offset: 4, pattern: A('ftyp'), confidence: 0.9,
    verify: (head, e) => {
      if (head.length < 12) return null;
      const brand = head.subarray(8, 12).toString('latin1');
      if (brand === 'qt  ') return ok(e, 'QuickTime movie (MOV)');
      return ok(e, `ISO Base Media video (brand ${brand})`);
    },
  },
  { name: 'mkv', category: 'video', ext: 'mkv', mime: 'video/x-matroska', description: 'Matroska video (MKV/WebM, EBML)', offset: 0, pattern: H('1A45DFA3'), confidence: 0.9 },

  // ── System / database / forensics ─────────────────────────────────────
  { name: 'sqlite', category: 'database', ext: 'sqlite', mime: 'application/x-sqlite3', description: 'SQLite database', offset: 0, pattern: A('SQLite\x00'), confidence: 0.95 },
  { name: 'reg-hive', category: 'system', ext: 'dat', mime: 'application/x-ms-registry-hive', description: 'Windows registry hive (regf)', offset: 0, pattern: A('regf'), confidence: 0.9 },
  { name: 'evtx', category: 'system', ext: 'evtx', mime: 'application/x-ms-evtx', description: 'Windows event log (EVTX, ElfFile)', offset: 0, pattern: A('ElfFile'), confidence: 0.9 },
  { name: 'pcap-le', category: 'system', ext: 'pcap', mime: 'application/vnd.tcpdump.pcap', description: 'libpcap capture (little-endian)', offset: 0, pattern: H('D4C3B2A1'), confidence: 0.9 },
  { name: 'pcap-be', category: 'system', ext: 'pcap', mime: 'application/vnd.tcpdump.pcap', description: 'libpcap capture (big-endian)', offset: 0, pattern: H('A1B2C3D4'), confidence: 0.9 },
  { name: 'pcapng', category: 'system', ext: 'pcapng', mime: 'application/octet-stream', description: 'PcapNG capture', offset: 0, pattern: H('0A0D0D0A'), confidence: 0.95 },
  { name: 'vmdk', category: 'system', ext: 'vmdk', mime: 'application/x-vmdk', description: 'VMware virtual disk (VMDK, stream-optimized)', offset: 0, pattern: A('KDMV'), confidence: 0.9 },
  { name: 'vhd', category: 'system', ext: 'vhd', mime: 'application/x-vhd', description: 'Microsoft Virtual Hard Disk (VHD)', offset: 0, pattern: A('conectix'), confidence: 0.95 },
  { name: 'luks', category: 'system', ext: 'luks', mime: 'application/octet-stream', description: 'LUKS encrypted volume', offset: 0, pattern: A('LUKS'), confidence: 0.9 },
  { name: 'truecrypt', category: 'system', ext: 'tc', mime: 'application/octet-stream', description: 'TrueCrypt encrypted volume', offset: 0, pattern: A('TrueCrypt'), confidence: 0.85 },
  { name: 'ext', category: 'system', ext: 'img', mime: 'application/octet-stream', description: 'ext2/ext3/ext4 filesystem superblock', offset: 1080, pattern: H('53EF'), confidence: 0.85 },
  {
    name: 'fat', category: 'system', ext: 'img', mime: 'application/octet-stream',
    description: 'FAT filesystem boot sector', offset: 510, pattern: H('55AA'), confidence: 0.85,
    verify: (head, e) => {
      if (head.length < 512) return null;
      const b0 = head[0];
      if (b0 === 0xEB || b0 === 0xE9) return ok(e, 'FAT filesystem boot sector (FAT12/16/32)');
      return null;
    },
  },
  { name: 'gpt', category: 'system', ext: 'gpt', mime: 'application/octet-stream', description: 'GPT partition table header', offset: 512, pattern: A('EFI PART'), confidence: 0.95 },
  { name: 'ntfs', category: 'system', ext: 'ntfs', mime: 'application/octet-stream', description: 'NTFS filesystem boot sector', offset: 3, pattern: A('NTFS'), confidence: 0.9 },
  {
    name: 'mbr', category: 'system', ext: 'mbr', mime: 'application/x-mbr',
    description: 'Master Boot Record (MBR)', offset: 510, pattern: H('55AA'), confidence: 0.8,
    verify: (head, e) => {
      if (head.length < 512) return null;
      const bootFlag = head[446];
      const ptype = head[450];
      if ((bootFlag === 0x00 || bootFlag === 0x80) && ptype !== 0x00) {
        return ok(e, `Master Boot Record (partition type 0x${ptype.toString(16).padStart(2, '0')})`);
      }
      return ok(e, 'Master Boot Record (MBR, no partition signature)');
    },
  },

  // ── Firmware / embedded ───────────────────────────────────────────────
  {
    name: 'intel-hex', category: 'firmware', ext: 'hex', mime: 'text/x-intel-hex',
    description: 'Intel HEX firmware image', offset: 0, pattern: A(':'), confidence: 0.6,
    verify: (head, e) => {
      let n = 0;
      for (let i = 1; i < head.length && n < 9; i++) {
        if (isHexByte(head[i])) n++; else break;
      }
      return n >= 8 ? ok(e, 'Intel HEX firmware image') : null;
    },
  },
  {
    name: 'srec', category: 'firmware', ext: 'srec', mime: 'text/x-srec',
    description: 'Motorola S-record firmware', offset: 0, pattern: A('S0'), mask: H('FF00'), confidence: 0.6,
    verify: (head, e) => {
      if (head.length < 4) return null;
      const d = head[1];
      if (d < 0x30 || d > 0x39) return null;
      if (!isHexByte(head[2]) || !isHexByte(head[3])) return null;
      return ok(e, `Motorola S-record (S${String.fromCharCode(d)})`);
    },
  },
  { name: 'uimage', category: 'firmware', ext: 'uimg', mime: 'application/octet-stream', description: 'U-Boot uImage firmware', offset: 0, pattern: H('27051956'), confidence: 0.9 },
  { name: 'android-boot', category: 'firmware', ext: 'img', mime: 'application/octet-stream', description: 'Android boot image (bootimg, ANDROID!)', offset: 0, pattern: A('ANDROID!'), confidence: 0.95 },
  { name: 'midi', category: 'audio', ext: 'mid', mime: 'audio/midi', description: 'MIDI audio', offset: 0, pattern: A('MThd'), confidence: 0.9 },

  // ── Certificates ──────────────────────────────────────────────────────
  {
    name: 'der', category: 'certificate', ext: 'der', mime: 'application/pkix-cert',
    description: 'DER certificate (ASN.1 SEQUENCE)', offset: 0, pattern: H('3082'), confidence: 0.85,
    verify: (head, e) => {
      if (head.length >= 4) {
        const len = head.readUInt16BE(2);
        if (len > 0) return ok(e, `DER certificate (ASN.1 SEQUENCE, ${len} bytes declared)`);
      }
      return ok(e, 'DER certificate (ASN.1 SEQUENCE)');
    },
  },
];

// ── Text heuristics (only when no binary magic matched) ──────────────────
const INTERP_EXT: Record<string, string> = {
  node: 'js', deno: 'ts', bun: 'js', python: 'py', python3: 'py',
  bash: 'sh', sh: 'sh', zsh: 'sh', fish: 'sh', ksh: 'sh', dash: 'sh',
  perl: 'pl', ruby: 'rb', php: 'php', lua: 'lua', tcl: 'tcl', awk: 'awk',
};

function printableRatio(buf: Buffer): number {
  if (buf.length === 0) return 0;
  let good = 0;
  for (let i = 0; i < buf.length; i++) {
    const c = buf[i];
    if ((c >= 0x20 && c <= 0x7e) || c === 0x09 || c === 0x0a || c === 0x0d || c >= 0x80) good++;
  }
  return good / buf.length;
}

function textHeuristicMatch(head: Buffer): MagicMatch | null {
  const slice = head.subarray(0, Math.min(head.length, 512));
  if (slice.length === 0 || printableRatio(slice) < 0.85) return null;
  const text = slice.toString('utf8');
  const trimmed = text.trimStart();
  if (trimmed.startsWith('#!/')) {
    const line = trimmed.split('\n', 1)[0];
    const tokens = line.replace(/^#!\s*/, '').trim().split(/\s+/).filter(Boolean);
    let interp = tokens.length > 0 ? basename(tokens[0]).toLowerCase() : 'script';
    if (interp === 'env' && tokens.length > 1) interp = basename(tokens[1]).toLowerCase();
    return { format: 'shebang-script', category: 'script', description: `script (${interp} interpreter)`, offset: 0, confidence: 0.9, ext: INTERP_EXT[interp] ?? 'txt', mime: 'text/plain' };
  }
  const lowered = trimmed.toLowerCase();
  if (trimmed.startsWith('<?xml')) {
    return { format: 'xml', category: 'document', description: 'XML document', offset: 0, confidence: 0.9, ext: 'xml', mime: 'application/xml' };
  }
  if (lowered.startsWith('<!doctype html') || lowered.startsWith('<html')) {
    return { format: 'html', category: 'document', description: 'HTML document', offset: 0, confidence: 0.9, ext: 'html', mime: 'text/html' };
  }
  if (trimmed.startsWith('-----BEGIN')) {
    return { format: 'pem', category: 'certificate', description: 'PEM certificate/key block', offset: 0, confidence: 0.9, ext: 'pem', mime: 'application/x-pem-file' };
  }
  const first = trimmed.charCodeAt(0);
  if (first === 0x7b || first === 0x5b) {
    return { format: 'json-ish', category: 'document', description: 'JSON-ish text (unverified)', offset: 0, confidence: 0.25, ext: 'json', mime: 'application/json' };
  }
  return { format: 'text', category: 'document', description: 'plain text', offset: 0, confidence: 0.3, ext: 'txt', mime: 'text/plain' };
}

// ── Public API ───────────────────────────────────────────────────────────
export function shannonEntropy(buf: Buffer): number {
  if (buf.length === 0) return 0;
  const counts = new Array<number>(256).fill(0);
  for (let i = 0; i < buf.length; i++) counts[buf[i]]++;
  let h = 0;
  const n = buf.length;
  for (let i = 0; i < 256; i++) {
    const c = counts[i];
    if (c === 0) continue;
    const p = c / n;
    h -= p * Math.log2(p);
  }
  return Math.round(h * 10000) / 10000;
}

export function hexDump(buf: Buffer, maxBytes = 32): string {
  const out: string[] = [];
  const n = Math.min(buf.length, maxBytes);
  for (let i = 0; i < n; i++) out.push(buf[i].toString(16).padStart(2, '0'));
  return out.join(' ');
}

export function sniffBuffer(buf: Buffer, filePath?: string): SniffResult {
  const head = buf;
  const extension = filePath ? extname(filePath).replace(/^\./, '').toLowerCase() : '';
  const scored: Array<{ match: MagicMatch; plen: number }> = [];

  for (const entry of MAGIC_DATABASE) {
    if (!signatureMatches(head, entry)) continue;
    let match: MagicMatch | null = null;
    if (entry.verify) {
      try {
        match = entry.verify(head, entry);
      } catch {
        match = null;
      }
      if (!match) continue;
      match.confidence = Math.min(1, Math.round((match.confidence + VERIFY_BOOST) * 1000) / 1000);
    } else {
      match = ok(entry, entry.description);
    }
    scored.push({ match, plen: entry.pattern.length });
  }

  if (scored.length === 0) {
    const tm = textHeuristicMatch(head);
    if (tm) scored.push({ match: tm, plen: 0 });
  }

  scored.sort((a, b) => b.match.confidence - a.match.confidence || b.plen - a.plen);
  const matches = scored.slice(0, MAX_MATCHES).map((s) => s.match);
  const primary = matches.length > 0 ? matches[0] : null;
  const mismatch = !!primary && extension.length > 0 && primary.ext !== extension;

  let longestWindow = 0;
  for (const entry of MAGIC_DATABASE) {
    if (entry.offset < head.length) longestWindow = Math.max(longestWindow, entry.offset + entry.pattern.length);
  }
  const notes: string[] = [];
  if (head.length < longestWindow) notes.push(`truncated header (${head.length} bytes)`);
  if (matches.length === 0) notes.push('unknown format — no magic match');

  return {
    file: filePath ?? '',
    size: head.length,
    extension,
    matches,
    primary,
    mismatch,
    entropy: shannonEntropy(head.subarray(0, Math.min(head.length, 512))),
    hexHead: hexDump(head, 32),
    note: notes.join(' — '),
  };
}

export async function sniffFile(path: string, headBytes = 512): Promise<SniffResult> {
  let fh: FileHandle | null = null;
  try {
    fh = await open(path, 'r');
    const size = (await fh.stat()).size;
    const len = Math.max(0, Math.min(headBytes, size));
    const buf = Buffer.alloc(len);
    let bytesRead = 0;
    if (len > 0) ({ bytesRead } = await fh.read(buf, 0, len, 0));
    const result = sniffBuffer(buf.subarray(0, bytesRead), path);
    result.size = size;
    return result;
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    return {
      file: path,
      size: 0,
      extension: extname(path).replace(/^\./, '').toLowerCase(),
      matches: [],
      primary: null,
      mismatch: false,
      entropy: 0,
      hexHead: '',
      note: `read error: ${msg}`,
    };
  } finally {
    if (fh) await fh.close().catch(() => {});
  }
}
