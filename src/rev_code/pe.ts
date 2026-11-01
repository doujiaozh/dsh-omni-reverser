/**
 * Omni-Reverser — PE/PE32+ 手写解析器（导入表/导出表/节区/敏感 API 猎杀）
 *
 * Hand-rolled Portable Executable parser with zero runtime dependencies:
 * everything is read straight off the Buffer with bounds-checked little-
 * endian helpers (`u16` / `u32` / `u64` / `readCString`). The import table,
 * delay-import table, export table, section headers, .NET CLR header, TLS
 * directory and the trailing overlay are each parsed in isolation, so a
 * truncated or deliberately weaponized image yields partial results plus
 * findings instead of aborting the whole parse. `parsePE()` never throws on
 * malformed input: it either returns a full report or `{ ok:false, error }`.
 */

import type { Finding } from '../types.js';

// ---------------------------------------------------------------------------
// Public types
// ---------------------------------------------------------------------------

/** A Win32/NT API on the watch list, grouped by behavioral category. */
export interface SuspiciousApi {
  name: string;
  category: string;
}

/** One imported DLL plus the symbols pulled in from it. */
export interface PeImport {
  dll: string;
  functions: string[];
  ordinals: number[];
  delayImport: boolean;
}

/** One PE section header enriched with computed entropy/risk hints. */
export interface PeSection {
  name: string;
  virtualSize: number;
  virtualAddress: number;
  rawSize: number;
  rawOffset: number;
  characteristics: number;
  entropy: number;
  flags: string[];
  suspicious: string[];
}

/** Full result of a PE parse; `ok:false` plus `error` for non-PE input. */
export interface PeReport {
  ok: boolean;
  error?: string;
  filePath?: string;
  machine: string;
  machineHex: number;
  is64: boolean;
  dll: boolean;
  timestamp: number;
  timestampIso: string;
  subsystem: string;
  entryPointRva: number;
  imageBase: number;
  sizeOfImage: number;
  numberOfSections: number;
  sections: PeSection[];
  imports: PeImport[];
  exports: string[];
  exportDllName?: string;
  suspiciousApis: { api: string; category: string; dll: string }[];
  overlay: { offset: number; size: number; preview: string } | null;
  dotnet: boolean;
  tls: boolean;
  findings: Finding[];
}

// ---------------------------------------------------------------------------
// Suspicious API watch list
// ---------------------------------------------------------------------------

export const SUSPICIOUS_WIN32_API: SuspiciousApi[] = [
  // process
  { name: 'CreateProcessA', category: 'process' },
  { name: 'CreateProcessW', category: 'process' },
  { name: 'CreateProcessAsUserA', category: 'process' },
  { name: 'CreateProcessAsUserW', category: 'process' },
  { name: 'CreateProcessInternalW', category: 'process' },
  { name: 'WinExec', category: 'process' },
  { name: 'OpenProcess', category: 'process' },
  { name: 'TerminateProcess', category: 'process' },
  { name: 'CreateRemoteThread', category: 'process' },
  { name: 'CreateRemoteThreadEx', category: 'process' },
  { name: 'NtCreateThreadEx', category: 'process' },
  { name: 'ZwCreateThreadEx', category: 'process' },
  { name: 'RtlCreateUserThread', category: 'process' },
  { name: 'NtUnmapViewOfSection', category: 'process' },
  { name: 'NtSetInformationProcess', category: 'process' },
  { name: 'Process32FirstW', category: 'process' },
  { name: 'Process32NextW', category: 'process' },
  { name: 'EnumProcesses', category: 'process' },
  { name: 'ReadProcessMemory', category: 'process' },
  { name: 'WriteProcessMemory', category: 'process' },
  { name: 'SetThreadContext', category: 'process' },
  { name: 'GetThreadContext', category: 'process' },
  { name: 'SuspendThread', category: 'process' },
  { name: 'ResumeThread', category: 'process' },
  { name: 'DebugActiveProcess', category: 'process' },
  { name: 'ShellExecuteA', category: 'process' },
  { name: 'ShellExecuteW', category: 'process' },
  { name: 'ShellExecuteExA', category: 'process' },
  { name: 'ShellExecuteExW', category: 'process' },
  // memory
  { name: 'VirtualAlloc', category: 'memory' },
  { name: 'VirtualAllocEx', category: 'memory' },
  { name: 'VirtualProtect', category: 'memory' },
  { name: 'VirtualProtectEx', category: 'memory' },
  { name: 'NtAllocateVirtualMemory', category: 'memory' },
  { name: 'NtProtectVirtualMemory', category: 'memory' },
  { name: 'NtWriteVirtualMemory', category: 'memory' },
  { name: 'HeapCreate', category: 'memory' },
  { name: 'RtlMoveMemory', category: 'memory' },
  // loader
  { name: 'LoadLibraryA', category: 'loader' },
  { name: 'LoadLibraryW', category: 'loader' },
  { name: 'LoadLibraryExA', category: 'loader' },
  { name: 'LoadLibraryExW', category: 'loader' },
  { name: 'GetProcAddress', category: 'loader' },
  { name: 'LdrLoadDll', category: 'loader' },
  { name: 'LdrGetProcedureAddress', category: 'loader' },
  // network
  { name: 'socket', category: 'network' },
  { name: 'connect', category: 'network' },
  { name: 'bind', category: 'network' },
  { name: 'listen', category: 'network' },
  { name: 'accept', category: 'network' },
  { name: 'send', category: 'network' },
  { name: 'recv', category: 'network' },
  { name: 'sendto', category: 'network' },
  { name: 'recvfrom', category: 'network' },
  { name: 'setsockopt', category: 'network' },
  { name: 'WSASocketA', category: 'network' },
  { name: 'WSASocketW', category: 'network' },
  { name: 'WSAStartup', category: 'network' },
  { name: 'gethostbyname', category: 'network' },
  { name: 'getaddrinfo', category: 'network' },
  { name: 'InternetOpenA', category: 'network' },
  { name: 'InternetOpenW', category: 'network' },
  { name: 'InternetOpenUrlA', category: 'network' },
  { name: 'InternetOpenUrlW', category: 'network' },
  { name: 'InternetConnectA', category: 'network' },
  { name: 'InternetConnectW', category: 'network' },
  { name: 'HttpOpenRequestA', category: 'network' },
  { name: 'HttpOpenRequestW', category: 'network' },
  { name: 'HttpSendRequestA', category: 'network' },
  { name: 'HttpSendRequestW', category: 'network' },
  { name: 'InternetReadFile', category: 'network' },
  { name: 'InternetWriteFile', category: 'network' },
  { name: 'UrlDownloadToFile', category: 'network' },
  { name: 'UrlDownloadToFileA', category: 'network' },
  { name: 'UrlDownloadToFileW', category: 'network' },
  // registry
  { name: 'RegCreateKeyA', category: 'registry' },
  { name: 'RegCreateKeyW', category: 'registry' },
  { name: 'RegCreateKeyExA', category: 'registry' },
  { name: 'RegCreateKeyExW', category: 'registry' },
  { name: 'RegOpenKeyExA', category: 'registry' },
  { name: 'RegOpenKeyExW', category: 'registry' },
  { name: 'RegSetValueExA', category: 'registry' },
  { name: 'RegSetValueExW', category: 'registry' },
  { name: 'RegQueryValueExA', category: 'registry' },
  { name: 'RegQueryValueExW', category: 'registry' },
  { name: 'RegDeleteKeyA', category: 'registry' },
  { name: 'RegDeleteKeyW', category: 'registry' },
  { name: 'RegDeleteValueA', category: 'registry' },
  { name: 'RegDeleteValueW', category: 'registry' },
  // file
  { name: 'CreateFileA', category: 'file' },
  { name: 'CreateFileW', category: 'file' },
  { name: 'ReadFile', category: 'file' },
  { name: 'WriteFile', category: 'file' },
  { name: 'DeleteFileA', category: 'file' },
  { name: 'DeleteFileW', category: 'file' },
  { name: 'MoveFileA', category: 'file' },
  { name: 'MoveFileW', category: 'file' },
  { name: 'CopyFileA', category: 'file' },
  { name: 'CopyFileW', category: 'file' },
  { name: 'SetFileAttributesA', category: 'file' },
  { name: 'SetFileAttributesW', category: 'file' },
  { name: 'CreateDirectoryA', category: 'file' },
  { name: 'CreateDirectoryW', category: 'file' },
  { name: 'GetTempPathA', category: 'file' },
  { name: 'GetTempPathW', category: 'file' },
  // crypto
  { name: 'CryptAcquireContextA', category: 'crypto' },
  { name: 'CryptAcquireContextW', category: 'crypto' },
  { name: 'CryptEncrypt', category: 'crypto' },
  { name: 'CryptDecrypt', category: 'crypto' },
  { name: 'CryptHashData', category: 'crypto' },
  { name: 'CryptDeriveKey', category: 'crypto' },
  // anti-debug / anti-vm / input hooking
  { name: 'IsDebuggerPresent', category: 'anti-debug' },
  { name: 'CheckRemoteDebuggerPresent', category: 'anti-debug' },
  { name: 'OutputDebugStringA', category: 'anti-debug' },
  { name: 'OutputDebugStringW', category: 'anti-debug' },
  { name: 'NtQueryInformationProcess', category: 'anti-debug' },
  { name: 'FindWindowA', category: 'anti-debug' },
  { name: 'FindWindowW', category: 'anti-debug' },
  { name: 'GetAsyncKeyState', category: 'anti-debug' },
  { name: 'GetKeyState', category: 'anti-debug' },
  { name: 'keybd_event', category: 'anti-debug' },
  { name: 'mouse_event', category: 'anti-debug' },
  { name: 'SetWindowsHookExA', category: 'anti-debug' },
  { name: 'SetWindowsHookExW', category: 'anti-debug' },
  // privilege / service
  { name: 'OpenSCManagerA', category: 'privilege' },
  { name: 'OpenSCManagerW', category: 'privilege' },
  { name: 'CreateServiceA', category: 'privilege' },
  { name: 'CreateServiceW', category: 'privilege' },
  { name: 'StartServiceA', category: 'privilege' },
  { name: 'StartServiceW', category: 'privilege' },
  { name: 'AdjustTokenPrivileges', category: 'privilege' },
  { name: 'OpenProcessToken', category: 'privilege' },
  { name: 'LookupPrivilegeValueA', category: 'privilege' },
  { name: 'LookupPrivilegeValueW', category: 'privilege' },
  { name: 'SetTokenInformation', category: 'privilege' },
  // other
  { name: 'DeviceIoControl', category: 'other' },
];

/** Lookup table keyed by the A/W-suffix-stripped uppercased API name. */
const API_LOOKUP = new Map<string, SuspiciousApi>();
for (const api of SUSPICIOUS_WIN32_API) {
  API_LOOKUP.set(normalizeApiName(api.name), api);
}

/** Uppercase and strip a trailing 'A'/'W' ANSI/Wide suffix for matching. */
function normalizeApiName(name: string): string {
  const upper = name.toUpperCase();
  if (upper.length > 1 && (upper.endsWith('A') || upper.endsWith('W'))) {
    return upper.slice(0, -1);
  }
  return upper;
}

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

const MACHINES: Record<number, string> = {
  0x014c: 'i386 (x86)',
  0x8664: 'AMD64 (x64)',
  0x01c0: 'ARM',
  0xaa64: 'ARM64',
  0x0166: 'MIPS',
  0x01f0: 'PowerPC',
  0x0200: 'IA64',
};

const SUBSYSTEMS: Record<number, string> = {
  1: 'Native',
  2: 'Windows GUI',
  3: 'Windows Console',
  5: 'OS/2 Character',
  7: 'Posix Character',
  8: 'Native Windows 9x driver',
  9: 'Windows CE GUI',
  10: 'EFI Application',
  11: 'EFI Boot Service Driver',
  12: 'EFI Runtime Driver',
  13: 'EFI ROM',
  14: 'XBOX',
  16: 'Windows Boot Application',
};

/** Section-name markers associated with known packers/protectors. */
const PACKER_MARKERS = [
  'upx0', 'upx1', 'upx2', 'upx3',
  '.aspack', '.adata', '.vmp', '.themida', '.nsp0', '.enigma', '.mpress',
];

const MAX_THUNKS = 100000;
const MAX_IMPORT_DESCRIPTORS = 1024;
const MAX_EXPORT_NAMES = 100000;
const MAX_RVA_AND_SIZES = 16;
const MAX_NAME_LEN = 512;
const MAX_DLL_LEN = 256;
const ENTROPY_PACKED_THRESHOLD = 7.2;

// ---------------------------------------------------------------------------
// Bounds-checked readers — these never throw, they return `null` instead.
// ---------------------------------------------------------------------------

function u16(buf: Buffer, off: number): number | null {
  if (off < 0 || off + 2 > buf.length) return null;
  return buf.readUInt16LE(off);
}

function u32(buf: Buffer, off: number): number | null {
  if (off < 0 || off + 4 > buf.length) return null;
  return buf.readUInt32LE(off);
}

/** 8-byte LE value as a Number (PE32+ image bases stay below 2^53). */
function u64(buf: Buffer, off: number): number | null {
  if (off < 0 || off + 8 > buf.length) return null;
  const lo = buf.readUInt32LE(off);
  const hi = buf.readUInt32LE(off + 4);
  return hi * 0x100000000 + lo;
}

/** NUL-terminated string at `off`, truncated at `max` or buffer end. */
function readCString(buf: Buffer, off: number, max: number): string {
  if (off < 0 || off >= buf.length || max <= 0) return '';
  const limit = Math.min(off + max, buf.length);
  let stop = limit;
  for (let i = off; i < limit; i++) {
    if (buf[i] === 0) {
      stop = i;
      break;
    }
  }
  return buf.subarray(off, stop).toString('latin1');
}

function round2(n: number): number {
  return Math.round(n * 100) / 100;
}

/** First 32 bytes as a dot-substituted printable preview. */
function printablePreview(buf: Buffer): string {
  let out = '';
  for (let i = 0; i < buf.length && out.length < 32; i++) {
    const c = buf[i];
    out += c >= 0x20 && c < 0x7f ? String.fromCharCode(c) : '.';
  }
  return out;
}

function isPackerSection(name: string): boolean {
  const lower = name.toLowerCase();
  return PACKER_MARKERS.some((m) => lower === m || lower.startsWith(m));
}

function isoTimestamp(ts: number): string {
  if (!Number.isFinite(ts) || ts <= 0) return '';
  try {
    return new Date(ts * 1000).toISOString();
  } catch {
    return '';
  }
}

// ---------------------------------------------------------------------------
// Entropy
// ---------------------------------------------------------------------------

/** Shannon entropy over the byte histogram, 0..8. Exported as a helper. */
export function shannonEntropy(buf: Buffer): number {
  if (!buf || buf.length === 0) return 0;
  const counts = new Array<number>(256).fill(0);
  for (let i = 0; i < buf.length; i++) {
    counts[buf[i]]++;
  }
  const n = buf.length;
  let h = 0;
  for (let i = 0; i < 256; i++) {
    const c = counts[i];
    if (c === 0) continue;
    const p = c / n;
    h -= p * Math.log2(p);
  }
  return h;
}

// ---------------------------------------------------------------------------
// Internal parse context
// ---------------------------------------------------------------------------

interface SecInfo {
  name: string;
  virtualSize: number;
  virtualAddress: number;
  rawSize: number;
  rawOffset: number;
}

interface DataDir {
  rva: number;
  size: number;
}

interface PeCtx {
  buf: Buffer;
  is64: boolean;
  sections: SecInfo[];
  sizeOfHeaders: number;
  dirs: DataDir[];
  findings: Finding[];
}

/** RVA → file offset via the section table, with headers-mapped fallback. */
function rvaToOffset(ctx: PeCtx, rva: number): number | null {
  if (!Number.isFinite(rva) || rva <= 0) return null;
  for (const s of ctx.sections) {
    const span = Math.max(s.virtualSize, s.rawSize);
    if (rva >= s.virtualAddress && rva < s.virtualAddress + span) {
      return s.rawOffset + (rva - s.virtualAddress);
    }
  }
  if (rva < ctx.sizeOfHeaders) return rva;
  return null;
}

/** Walk an ILT/IAT thunk array, splitting names and ordinals. */
function walkThunks(
  ctx: PeCtx,
  thunkRva: number,
): { functions: string[]; ordinals: number[] } {
  const functions: string[] = [];
  const ordinals: number[] = [];
  const buf = ctx.buf;
  const stride = ctx.is64 ? 8 : 4;
  let off = rvaToOffset(ctx, thunkRva);
  if (off === null) return { functions, ordinals };
  for (let i = 0; i < MAX_THUNKS; i++) {
    if (off + stride > buf.length) break;
    const lo = buf.readUInt32LE(off);
    const hi = ctx.is64 ? buf.readUInt32LE(off + 4) : 0;
    if (lo === 0 && hi === 0) break; // terminator
    // PE32+ carries the ordinal flag in the high dword, avoiding BigInt.
    const byOrdinal = ctx.is64 ? (hi & 0x80000000) !== 0 : (lo & 0x80000000) !== 0;
    if (byOrdinal) {
      ordinals.push(lo & 0xffff);
    } else {
      const nameRva = ctx.is64 ? hi * 0x100000000 + lo : lo;
      const nameOff = rvaToOffset(ctx, nameRva);
      if (nameOff !== null) {
        const name = readCString(buf, nameOff + 2, MAX_NAME_LEN); // skip hint u16
        if (name.length > 0) functions.push(name);
      }
    }
    off += stride;
  }
  return { functions, ordinals };
}

/** Standard import table (data directory index 1). */
function parseImports(ctx: PeCtx): PeImport[] {
  const imports: PeImport[] = [];
  const dir = ctx.dirs[1];
  if (!dir || dir.rva <= 0) return imports;
  let off = rvaToOffset(ctx, dir.rva);
  if (off === null) {
    ctx.findings.push({ severity: 'low', message: 'import table RVA not mapped to any section' });
    return imports;
  }
  const buf = ctx.buf;
  for (let i = 0; i < MAX_IMPORT_DESCRIPTORS; i++) {
    if (off + 20 > buf.length) break;
    const oft = u32(buf, off) ?? 0;
    const tds = u32(buf, off + 4) ?? 0;
    const fc = u32(buf, off + 8) ?? 0;
    const nameRva = u32(buf, off + 12) ?? 0;
    const ft = u32(buf, off + 16) ?? 0;
    if (oft === 0 && tds === 0 && fc === 0 && nameRva === 0 && ft === 0) break;
    try {
      let dll = 'unknown';
      if (nameRva > 0) {
        const nameOff = rvaToOffset(ctx, nameRva);
        if (nameOff !== null) {
          const name = readCString(buf, nameOff, MAX_DLL_LEN);
          if (name.length > 0) dll = name;
        }
      }
      const thunkRva = oft > 0 ? oft : ft;
      const walked = thunkRva > 0 ? walkThunks(ctx, thunkRva) : { functions: [], ordinals: [] };
      imports.push({ dll, functions: walked.functions, ordinals: walked.ordinals, delayImport: false });
    } catch {
      ctx.findings.push({ severity: 'low', message: `import descriptor #${i} failed mid-parse (partial results)` });
    }
    off += 20;
  }
  return imports;
}

/** Delay-load import table (data directory index 13), 32-byte descriptors. */
function parseDelayImports(ctx: PeCtx): PeImport[] {
  const imports: PeImport[] = [];
  const dir = ctx.dirs[13];
  if (!dir || dir.rva <= 0) return imports;
  let off = rvaToOffset(ctx, dir.rva);
  if (off === null) {
    ctx.findings.push({ severity: 'low', message: 'delay import table RVA not mapped to any section' });
    return imports;
  }
  const buf = ctx.buf;
  for (let i = 0; i < MAX_IMPORT_DESCRIPTORS; i++) {
    if (off + 32 > buf.length) break;
    const attrs = u32(buf, off) ?? 0;
    const nameRva = u32(buf, off + 4) ?? 0;
    const moduleHandleRva = u32(buf, off + 8) ?? 0;
    const delayIat = u32(buf, off + 12) ?? 0;
    if (attrs === 0 && nameRva === 0 && moduleHandleRva === 0 && delayIat === 0) break;
    try {
      let dll = 'unknown';
      if (nameRva > 0) {
        const nameOff = rvaToOffset(ctx, nameRva);
        if (nameOff !== null) {
          const name = readCString(buf, nameOff, MAX_DLL_LEN);
          if (name.length > 0) dll = name;
        }
      }
      const walked = delayIat > 0 ? walkThunks(ctx, delayIat) : { functions: [], ordinals: [] };
      imports.push({ dll, functions: walked.functions, ordinals: walked.ordinals, delayImport: true });
    } catch {
      ctx.findings.push({ severity: 'low', message: `delay import descriptor #${i} failed mid-parse (partial results)` });
    }
    off += 32;
  }
  return imports;
}

/** Export table (data directory index 0) — name array walk. */
function parseExports(ctx: PeCtx): { names: string[]; dllName?: string } {
  const result: { names: string[]; dllName?: string } = { names: [] };
  const dir = ctx.dirs[0];
  if (!dir || dir.rva <= 0) return result;
  try {
    const buf = ctx.buf;
    const off = rvaToOffset(ctx, dir.rva);
    if (off === null || off + 40 > buf.length) return result;
    const nameRva = u32(buf, off + 12) ?? 0;
    const numberOfNames = u32(buf, off + 24) ?? 0;
    const addressOfNames = u32(buf, off + 32) ?? 0;
    if (nameRva > 0) {
      const nameOff = rvaToOffset(ctx, nameRva);
      if (nameOff !== null) {
        const name = readCString(buf, nameOff, MAX_DLL_LEN);
        if (name.length > 0) result.dllName = name;
      }
    }
    if (numberOfNames > 0 && numberOfNames <= MAX_EXPORT_NAMES && addressOfNames > 0) {
      const namesOff = rvaToOffset(ctx, addressOfNames);
      if (namesOff === null) return result;
      for (let i = 0; i < numberOfNames; i++) {
        const slot = namesOff + i * 4;
        if (slot + 4 > buf.length) break;
        const rva = buf.readUInt32LE(slot);
        if (rva <= 0) continue;
        const nameOff = rvaToOffset(ctx, rva);
        if (nameOff === null) continue;
        const name = readCString(buf, nameOff, MAX_NAME_LEN);
        if (name.length > 0) result.names.push(name);
      }
    }
  } catch {
    ctx.findings.push({ severity: 'low', message: 'failed to parse export table (partial results)' });
  }
  return result;
}

// ---------------------------------------------------------------------------
// Main entry point
// ---------------------------------------------------------------------------

export function parsePE(buf: Buffer, filePath?: string): PeReport {
  const report: PeReport = {
    ok: false,
    machine: '',
    machineHex: 0,
    is64: false,
    dll: false,
    timestamp: 0,
    timestampIso: '',
    subsystem: '',
    entryPointRva: 0,
    imageBase: 0,
    sizeOfImage: 0,
    numberOfSections: 0,
    sections: [],
    imports: [],
    exports: [],
    suspiciousApis: [],
    overlay: null,
    dotnet: false,
    tls: false,
    findings: [],
  };
  if (filePath) report.filePath = filePath;

  if (!buf || buf.length < 64) {
    report.error = 'truncated DOS header';
    return report;
  }

  try {
    if (buf[0] !== 0x4d || buf[1] !== 0x5a) {
      report.error = 'not a valid PE signature (plain DOS executable?)';
      return report;
    }
    const e_lfanew = u32(buf, 0x3c) ?? -1;
    if (e_lfanew < 0 || e_lfanew + 24 > buf.length) {
      report.error = 'not a valid PE signature (plain DOS executable?)';
      return report;
    }
    if (
      buf[e_lfanew] !== 0x50 || buf[e_lfanew + 1] !== 0x45 ||
      buf[e_lfanew + 2] !== 0x00 || buf[e_lfanew + 3] !== 0x00
    ) {
      report.error = 'not a valid PE signature (plain DOS executable?)';
      return report;
    }

    // --- COFF header -------------------------------------------------------
    const coff = e_lfanew + 4;
    const machine = u16(buf, coff) ?? 0;
    const numberOfSections = u16(buf, coff + 2) ?? 0;
    const timestamp = u32(buf, coff + 4) ?? 0;
    const sizeOfOptionalHeader = u16(buf, coff + 16) ?? 0;
    const characteristics = u16(buf, coff + 18) ?? 0;
    if (sizeOfOptionalHeader < 2) {
      report.error = 'missing optional header (COFF object file?)';
      return report;
    }

    // --- Optional header ---------------------------------------------------
    const optStart = e_lfanew + 24;
    const magic = u16(buf, optStart) ?? 0;
    if (magic !== 0x10b && magic !== 0x20b) {
      report.error = `invalid optional header magic 0x${magic.toString(16).padStart(4, '0')}`;
      return report;
    }
    const is64 = magic === 0x20b;
    report.is64 = is64;
    report.machineHex = machine;
    report.machine = MACHINES[machine] ?? `unknown(0x${machine.toString(16).padStart(4, '0')})`;
    report.dll = (characteristics & 0x2000) !== 0;
    report.timestamp = timestamp;
    report.timestampIso = isoTimestamp(timestamp);
    report.entryPointRva = u32(buf, optStart + 16) ?? 0;
    report.imageBase = is64 ? (u64(buf, optStart + 24) ?? 0) : (u32(buf, optStart + 28) ?? 0);
    report.sizeOfImage = u32(buf, optStart + 56) ?? 0;
    const sizeOfHeaders = u32(buf, optStart + 60) ?? 0;
    const subsystem = u16(buf, optStart + 68) ?? 0;
    report.subsystem = SUBSYSTEMS[subsystem] ?? `subsystem 0x${subsystem.toString(16).padStart(4, '0')}`;

    // --- Data directories --------------------------------------------------
    const numRvaOff = is64 ? optStart + 108 : optStart + 92;
    let numRva = u32(buf, numRvaOff) ?? 0;
    if (numRva > MAX_RVA_AND_SIZES) {
      report.findings.push({
        severity: 'low',
        message: `numberOfRvaAndSizes=${numRva} out of range, clamped to 16`,
      });
      numRva = MAX_RVA_AND_SIZES;
    }
    const ddStart = is64 ? optStart + 112 : optStart + 96;
    const dirs: DataDir[] = [];
    for (let i = 0; i < numRva; i++) {
      const o = ddStart + i * 8;
      const rva = u32(buf, o);
      const size = u32(buf, o + 4);
      if (rva === null || size === null) break; // truncated directory array
      dirs.push({ rva, size });
    }

    // --- Section headers ---------------------------------------------------
    const secInfo: SecInfo[] = [];
    let sectOff = optStart + sizeOfOptionalHeader;
    for (let i = 0; i < numberOfSections; i++) {
      if (sectOff + 40 > buf.length) {
        report.findings.push({
          severity: 'low',
          message: `section table truncated after ${i} of ${numberOfSections} entries`,
        });
        break;
      }
      const nameBuf = buf.subarray(sectOff, sectOff + 8);
      let nul = -1;
      for (let j = 0; j < nameBuf.length; j++) {
        if (nameBuf[j] === 0) {
          nul = j;
          break;
        }
      }
      const nameRaw = nul === -1 ? nameBuf : nameBuf.subarray(0, nul);
      let printable = nameRaw.length > 0;
      for (let j = 0; j < nameRaw.length; j++) {
        const c = nameRaw[j];
        if (c < 0x20 || c > 0x7e) printable = false;
      }
      const name = nameRaw.toString('latin1');
      const displayName = name.length > 0 ? name : `<unnamed #${i}>`;

      const virtualSize = u32(buf, sectOff + 8) ?? 0;
      const virtualAddress = u32(buf, sectOff + 12) ?? 0;
      const rawSize = u32(buf, sectOff + 16) ?? 0;
      const rawOffset = u32(buf, sectOff + 20) ?? 0;
      const characteristics = u32(buf, sectOff + 36) ?? 0;

      const exec = (characteristics & 0x20000000) !== 0;
      const readable = (characteristics & 0x40000000) !== 0;
      const writable = (characteristics & 0x80000000) !== 0;

      const flags: string[] = [];
      if (characteristics & 0x00000020) flags.push('CODE');
      if (characteristics & 0x00000040) flags.push('INITIALIZED_DATA');
      if (characteristics & 0x00000080) flags.push('UNINITIALIZED_DATA');
      if (exec) flags.push('MEM_EXECUTE');
      if (readable) flags.push('MEM_READ');
      if (writable) flags.push('MEM_WRITE');

      let entropy = 0;
      if (rawSize > 0 && rawOffset >= 0) {
        const end = Math.min(rawOffset + rawSize, buf.length);
        if (end > rawOffset) {
          entropy = round2(shannonEntropy(buf.subarray(rawOffset, end)));
        }
      }

      const suspicious: string[] = [];
      if (exec && writable) {
        suspicious.push(readable ? 'RWX (self-modifying code risk)' : 'W+X without MEM_READ');
      }
      if (exec && isPackerSection(name)) {
        suspicious.push('packer-style section name');
      }
      if (exec && entropy > ENTROPY_PACKED_THRESHOLD) {
        suspicious.push('executable section with high entropy (packed code?)');
      }
      if (rawSize > 0 && virtualSize > rawSize * 100) {
        suspicious.push('expanded in memory (possible packer)');
      }
      if (name.length === 0 || !printable) {
        suspicious.push('unnamed or non-ASCII section name');
      }
      if (rawSize > 0 && rawOffset + rawSize > buf.length) {
        suspicious.push('raw data extends beyond EOF');
      }

      secInfo.push({ name, virtualSize, virtualAddress, rawSize, rawOffset });
      report.sections.push({
        name,
        virtualSize,
        virtualAddress,
        rawSize,
        rawOffset,
        characteristics,
        entropy,
        flags,
        suspicious,
      });

      if (exec && writable) {
        report.findings.push({
          severity: 'high',
          message: readable
            ? `section ${displayName} is RWX`
            : `section ${displayName} is W+X (no MEM_READ)`,
        });
      }
      if (exec && entropy > ENTROPY_PACKED_THRESHOLD) {
        report.findings.push({
          severity: 'high',
          message: `section ${displayName} entropy ${entropy.toFixed(2)} > 7.2 (packed code?)`,
        });
      }
      sectOff += 40;
    }
    report.numberOfSections = numberOfSections;

    // --- Tables (each isolated; a broken one must not kill the rest) -------
    const ctx: PeCtx = { buf, is64, sections: secInfo, sizeOfHeaders, dirs, findings: report.findings };
    report.imports.push(...parseImports(ctx));
    report.imports.push(...parseDelayImports(ctx));
    const exp = parseExports(ctx);
    report.exports = exp.names;
    if (exp.dllName) report.exportDllName = exp.dllName;

    // --- .NET / TLS --------------------------------------------------------
    const clr = dirs[14];
    report.dotnet = !!(clr && clr.size > 0);
    const tlsDir = dirs[9];
    report.tls = !!(tlsDir && tlsDir.size > 0);

    // --- Suspicious API cross-reference ------------------------------------
    const apiNames = new Set<string>();
    const seenHits = new Set<string>();
    for (const imp of report.imports) {
      for (const fn of imp.functions) {
        const hit = API_LOOKUP.get(normalizeApiName(fn));
        if (!hit) continue;
        const key = `${hit.name}|${imp.dll}`;
        if (seenHits.has(key)) continue;
        seenHits.add(key);
        report.suspiciousApis.push({ api: hit.name, category: hit.category, dll: imp.dll });
        apiNames.add(hit.name);
      }
    }
    if (report.suspiciousApis.length > 0) {
      const byCat = new Map<string, number>();
      for (const h of report.suspiciousApis) {
        byCat.set(h.category, (byCat.get(h.category) ?? 0) + 1);
      }
      const summary = [...byCat.entries()]
        .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
        .map(([c, n]) => `${c}: ${n}`)
        .join(', ');
      report.findings.push({
        severity: 'high',
        message: `import table references ${report.suspiciousApis.length} suspicious APIs (${summary})`,
      });
    }

    // --- Known API combos --------------------------------------------------
    const has = (n: string) => apiNames.has(n);
    const createProcess =
      has('CreateProcessA') || has('CreateProcessW') || has('CreateProcessAsUserA') ||
      has('CreateProcessAsUserW') || has('CreateProcessInternalW');
    const remoteThread =
      has('CreateRemoteThread') || has('CreateRemoteThreadEx') ||
      has('NtCreateThreadEx') || has('ZwCreateThreadEx') || has('RtlCreateUserThread');
    if (has('VirtualAllocEx') && has('WriteProcessMemory') && remoteThread) {
      report.findings.push({
        severity: 'critical',
        message: 'remote code injection combo: VirtualAllocEx + WriteProcessMemory + remote-thread',
      });
    }
    if ((has('VirtualProtect') || has('VirtualProtectEx')) && has('WriteProcessMemory') && remoteThread) {
      report.findings.push({
        severity: 'critical',
        message: 'memory protection flip + remote-thread combo: VirtualProtect(VirtualProtectEx) + WriteProcessMemory + CreateRemoteThread',
      });
    }
    if (createProcess && has('WriteProcessMemory') && has('NtUnmapViewOfSection')) {
      report.findings.push({
        severity: 'critical',
        message: 'process hollowing combo: CreateProcess + NtUnmapViewOfSection + WriteProcessMemory',
      });
    }
    if (remoteThread && (has('LoadLibraryA') || has('LoadLibraryW')) && has('GetProcAddress')) {
      report.findings.push({
        severity: 'high',
        message: 'classic LoadLibrary shellcode injection: remote-thread + LoadLibrary + GetProcAddress',
      });
    }

    // --- Overlay -----------------------------------------------------------
    let maxEnd = 0;
    for (const s of secInfo) {
      maxEnd = Math.max(maxEnd, s.rawOffset + s.rawSize);
    }
    if (secInfo.length > 0 && maxEnd > 0 && buf.length > maxEnd) {
      const size = buf.length - maxEnd;
      const preview = printablePreview(buf.subarray(maxEnd, Math.min(maxEnd + 32, buf.length)));
      report.overlay = { offset: maxEnd, size, preview };
      report.findings.push({
        severity: 'medium',
        message: `overlay of ${size} bytes appended after last section`,
      });
    }

    // --- Residual findings -------------------------------------------------
    if (timestamp === 0) {
      report.findings.push({ severity: 'low', message: 'timestamp is 0 (reproducible/forged build)' });
    }
    if (report.imports.length === 0) {
      report.findings.push({ severity: 'low', message: 'no imports at all' });
    }
    if (!report.dll && report.exports.length === 0) {
      report.findings.push({ severity: 'medium', message: 'executable with 0 exports' });
    }
    if (report.dll && report.exports.length > 0) {
      report.findings.push({ severity: 'info', message: `DLL with exports: ${report.exports.length}` });
    }
    if (report.dotnet) {
      report.findings.push({
        severity: 'medium',
        message: '.NET assembly (IL, needs dnLib-style decompile for deeper analysis)',
      });
    }
    if (report.tls) {
      report.findings.push({ severity: 'medium', message: 'TLS callbacks present' });
    }

    report.ok = true;
    return report;
  } catch (e) {
    report.ok = false;
    report.error = e instanceof Error ? e.message : String(e);
    return report;
  }
}
