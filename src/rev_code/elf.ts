/**
 * ELF32/ELF64 binary parser for the Omni-Reverser toolkit.
 *
 * Hand-rolled, zero-dependency reader for the Executable & Linkable Format:
 * identification block, ELF/program headers, the section table with shstrtab
 * names, PT_DYNAMIC (needed / soname / rpath / runpath), both symbol tables
 * (SHT_SYMTAB and DT_SYMTAB), PLT relocations and a sensitive-libc API sweep.
 * Every sub-parser is individually try/catch guarded so a single corrupt table
 * degrades into a finding instead of aborting the whole report. All multi-byte
 * reads go through bounds-checked helpers that return null instead of throwing
 * and every byte range is validated before use; Buffer.subarray is used for
 * all slices so no copy is ever made.
 */

import type { Finding } from '../types.js';

// ===========================================================================
// public surface
// ===========================================================================

export interface SuspiciousApi {
  name: string;
  category: string;
}

const byCategory = (category: string, names: string): SuspiciousApi[] =>
  names.split(' ').map((name) => ({ name, category }));

/** libc / kernel APIs worth flagging in a reversed binary, grouped by risk. */
export const SUSPICIOUS_LIBC_API: SuspiciousApi[] = [
  ...byCategory('exec', 'system execve execv execl execle execlp execvp fexecve popen posix_spawn fork vfork clone'),
  ...byCategory('injection', 'ptrace process_vm_writev process_vm_readv memfd_create personality uselib prctl'),
  ...byCategory('memory', 'mmap mprotect mremap'),
  ...byCategory('dynamic', 'dlopen dlsym dlclose dlmopen'),
  ...byCategory('network', 'socket connect send sendto recv recvfrom bind listen accept accept4 setsockopt gethostbyname getaddrinfo socketpair'),
  ...byCategory('file', 'open openat fopen write writev pwrite unlink unlinkat chmod fchmod chown fchown rename truncate'),
  ...byCategory('privilege', 'setuid setgid seteuid setegid setreuid setregid setresuid setresgid'),
  ...byCategory('misc', 'syscall keyctl request_key add_key init_module finit_module'),
];

export interface ElfSection {
  name: string;
  type: number;
  typeName: string;
  flags: number;
  flagNames: string[];
  addr: number;
  offset: number;
  size: number;
  link: number;
  info: number;
  align: number;
  entSize: number;
  entropy: number;
  suspicious: string[];
}

export interface ElfSegment {
  type: number;
  typeName: string;
  offset: number;
  vaddr: number;
  paddr: number;
  filesz: number;
  memsz: number;
  flags: number;
  flagNames: string[];
  align: number;
}

export interface ElfSymbol {
  name: string;
  value: number;
  size: number;
  bind: string;
  type: string;
  sectionIdx: number;
  sectionName: string;
  visibility: string;
}

export interface ElfReport {
  ok: boolean;
  error?: string;
  filePath?: string;
  class: 'ELF32' | 'ELF64';
  data: 'LE' | 'BE';
  type: string;
  machine: string;
  entry: number;
  interpreter: string | null;
  abi: string;
  sections: ElfSection[];
  segments: ElfSegment[];
  needed: string[];
  soname: string | null;
  rpath: string | null;
  runpath: string | null;
  symbols: ElfSymbol[];
  dynamicSymbols: ElfSymbol[];
  pltImports: string[];
  suspiciousApis: { api: string; category: string }[];
  findings: Finding[];
}

// ===========================================================================
// name tables
// ===========================================================================

const ET_NAMES: Record<number, string> = {
  0: 'NONE', 1: 'REL', 2: 'EXEC', 3: 'DYN', 4: 'CORE',
};

const EM_NAMES: Record<number, string> = {
  0x02: 'SPARC', 0x03: 'i386', 0x08: 'MIPS', 0x12: 'SPARC32PLUS',
  0x14: 'PowerPC', 0x15: 'PowerPC64', 0x16: 'S390', 0x28: 'ARM',
  0x2a: 'MIPS', 0x32: 'IA-64', 0x3e: 'x86-64', 0xb7: 'AArch64',
  0xf3: 'RISC-V',
};

const EI_OSABI_NAMES: Record<number, string> = {
  0: 'SYSV', 1: 'HP-UX', 2: 'NETBSD', 3: 'LINUX/GNU', 6: 'SOLARIS',
  7: 'AIX', 8: 'IRIX', 9: 'FREEBSD', 12: 'OPENBSD', 64: 'ARM-AEABI',
  97: 'ARM', 255: 'STANDALONE',
};

const SHT_NAMES: Record<number, string> = {
  0: 'NULL', 1: 'PROGBITS', 2: 'SYMTAB', 3: 'STRTAB', 4: 'RELA',
  5: 'HASH', 6: 'DYNAMIC', 7: 'NOTE', 8: 'NOBITS', 9: 'REL',
  10: 'SHLIB', 11: 'DYNSYM', 14: 'INIT_ARRAY', 15: 'FINI_ARRAY',
  16: 'PREINIT_ARRAY', 17: 'GROUP', 18: 'SYMTAB_SHNDX',
  0x6ffffff5: 'GNU_ATTRIBUTES', 0x6ffffff6: 'GNU_HASH',
  0x6ffffffd: 'VERDEF', 0x6ffffffe: 'VERNEED', 0x6fffffff: 'VERSYM',
};

const PT_NAMES: Record<number, string> = {
  0: 'NULL', 1: 'LOAD', 2: 'DYNAMIC', 3: 'INTERP', 4: 'NOTE',
  5: 'SHLIB', 6: 'PHDR', 7: 'TLS',
  0x6474e550: 'GNU_EH_FRAME', 0x6474e551: 'GNU_STACK',
  0x6474e552: 'GNU_RELRO', 0x6474e553: 'GNU_PROPERTY',
};

const STB_NAMES: Record<number, string> = { 0: 'LOCAL', 1: 'GLOBAL', 2: 'WEAK' };
const STT_NAMES: Record<number, string> = {
  0: 'NOTYPE', 1: 'OBJECT', 2: 'FUNC', 3: 'SECTION', 4: 'FILE',
  5: 'COMMON', 6: 'TLS', 10: 'GNU_IFUNC',
};
const STV_NAMES: Record<number, string> = { 0: 'DEFAULT', 1: 'INTERNAL', 2: 'HIDDEN', 3: 'PROTECTED' };

const SHF_FLAGS: [string, number][] = [
  ['W', 0x1], ['A', 0x2], ['X', 0x4], ['M', 0x10], ['S', 0x20], ['T', 0x400],
];
const PF_FLAGS: [string, number][] = [['R', 0x4], ['W', 0x2], ['X', 0x1]];

const CATEGORY_SEVERITY: Record<string, Finding['severity']> = {
  exec: 'high', injection: 'high', privilege: 'high',
  memory: 'medium', dynamic: 'medium', network: 'medium', file: 'medium', misc: 'medium',
};
const SEV_RANK: Record<string, number> = { low: 1, medium: 2, high: 3, critical: 4 };

const MAX_SYMBOLS = 200000;

// ===========================================================================
// bounds-checked readers (null instead of throwing)
// ===========================================================================

function u16(buf: Buffer, off: number, be: boolean): number | null {
  if (off < 0 || off + 2 > buf.length) return null;
  return be ? buf.readUInt16BE(off) : buf.readUInt16LE(off);
}

function u32(buf: Buffer, off: number, be: boolean): number | null {
  if (off < 0 || off + 4 > buf.length) return null;
  return be ? buf.readUInt32BE(off) : buf.readUInt32LE(off);
}

function u64(buf: Buffer, off: number, be: boolean): number | null {
  if (off < 0 || off + 8 > buf.length) return null;
  return Number(be ? buf.readBigUInt64BE(off) : buf.readBigUInt64LE(off));
}

function readCString(buf: Buffer, off: number): string | null {
  if (off < 0 || off >= buf.length) return null;
  const end = buf.indexOf(0, off);
  return buf.subarray(off, end === -1 ? buf.length : end).toString('latin1');
}

function errMsg(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

const hex4 = (v: number): string => '0x' + v.toString(16).padStart(4, '0');
const hex8 = (v: number): string => '0x' + v.toString(16).padStart(8, '0');

/** Shannon entropy over the byte histogram, in bits (0 for empty input). */
export function shannonEntropy(buf: Buffer): number {
  if (buf.length === 0) return 0;
  const counts = new Array<number>(256).fill(0);
  for (let i = 0; i < buf.length; i++) {
    const b = buf[i];
    if (b !== undefined) counts[b]++;
  }
  let h = 0;
  const n = buf.length;
  for (const c of counts) {
    if (c === 0) continue;
    const p = c / n;
    h -= p * Math.log2(p);
  }
  return h;
}

// ===========================================================================
// parser
// ===========================================================================

export function parseELF(buf: Buffer, filePath?: string): ElfReport {
  const fail = (error: string): ElfReport => ({
    ok: false, error, filePath,
    class: 'ELF32', data: 'LE', type: 'NONE', machine: 'unknown(0x0000)',
    entry: 0, interpreter: null, abi: 'SYSV',
    sections: [], segments: [], needed: [], soname: null, rpath: null, runpath: null,
    symbols: [], dynamicSymbols: [], pltImports: [], suspiciousApis: [], findings: [],
  });

  if (!Buffer.isBuffer(buf)) return fail('input is not a Buffer');
  if (buf.length < 52) return fail('file too small for an ELF header');
  if (buf[0] !== 0x7f || buf[1] !== 0x45 || buf[2] !== 0x4c || buf[3] !== 0x46) {
    return fail('invalid ELF magic (7F 45 4C 46)');
  }
  if (buf[4] !== 1 && buf[4] !== 2) return fail('invalid EI_CLASS');
  if (buf[5] !== 1 && buf[5] !== 2) return fail('invalid EI_DATA');

  const is64 = buf[4] === 2;
  const be = buf[5] === 2;
  const osabiByte = buf[7] ?? 0;
  const abi = EI_OSABI_NAMES[osabiByte] ?? `unknown(${osabiByte})`;

  // ---- ELF header ---------------------------------------------------------
  const eType = u16(buf, 16, be);
  const eMachine = u16(buf, 18, be);
  const eEntry = is64 ? u64(buf, 24, be) : u32(buf, 24, be);
  const ePhoff = is64 ? u64(buf, 32, be) : u32(buf, 28, be);
  const eShoff = is64 ? u64(buf, 40, be) : u32(buf, 32, be);
  const eEhsize = u16(buf, is64 ? 52 : 40, be);
  const ePhentsize = u16(buf, is64 ? 54 : 42, be);
  const ePhnum = u16(buf, is64 ? 56 : 44, be);
  const eShentsize = u16(buf, is64 ? 58 : 46, be);
  const eShnum = u16(buf, is64 ? 60 : 48, be);
  const eShstrndx = u16(buf, is64 ? 62 : 50, be);
  if (eType === null || eMachine === null || eEntry === null || ePhoff === null || eShoff === null ||
      eEhsize === null || ePhentsize === null || ePhnum === null || eShentsize === null ||
      eShnum === null || eShstrndx === null) {
    return fail('truncated ELF header');
  }

  const minPhent = is64 ? 56 : 32;
  const minShent = is64 ? 64 : 40;
  if (eEhsize < (is64 ? 64 : 52) || eEhsize > buf.length) return fail('impossible e_ehsize');
  if (ePhnum > 0 && (ePhoff <= 0 || ePhentsize < minPhent || ePhoff + ePhnum * ePhentsize > buf.length)) {
    return fail('impossible program header table layout');
  }
  if (eShnum > 0 && (eShoff <= 0 || eShentsize < minShent || eShoff + eShnum * eShentsize > buf.length)) {
    return fail('impossible section header table layout');
  }
  // extended numbering: real counts live in section header 0 when the field is saturated
  let phnum = ePhnum;
  if (phnum === 0xffff && eShoff > 0) {
    const ext = u32(buf, eShoff + (is64 ? 44 : 28), be); // sh_info of section 0
    if (ext !== null && ext > 0 && ext < 0x100000) phnum = ext;
  }
  let shnum = eShnum;
  if (shnum === 0 && eShoff > 0) {
    const ext = is64 ? u64(buf, eShoff + 32, be) : u32(buf, eShoff + 20, be); // sh_size of section 0
    if (ext !== null && ext > 0 && ext < 0x100000) shnum = ext;
  }

  const report: ElfReport = {
    ok: true,
    filePath,
    class: is64 ? 'ELF64' : 'ELF32',
    data: be ? 'BE' : 'LE',
    type: ET_NAMES[eType] ?? `unknown(${hex4(eType)})`,
    machine: EM_NAMES[eMachine] ?? `unknown(${hex4(eMachine)})`,
    entry: eEntry,
    interpreter: null,
    abi,
    sections: [],
    segments: [],
    needed: [],
    soname: null,
    rpath: null,
    runpath: null,
    symbols: [],
    dynamicSymbols: [],
    pltImports: [],
    suspiciousApis: [],
    findings: [],
  };
  const note = (severity: Finding['severity'], message: string): void => {
    report.findings.push({ severity, message });
  };
  const r16 = (o: number): number | null => u16(buf, o, be);
  const r32 = (o: number): number | null => u32(buf, o, be);
  const r64 = (o: number): number | null => u64(buf, o, be);
  const rW = (o: number): number | null => (is64 ? u64(buf, o, be) : u32(buf, o, be));
  const sub = (off: number, size: number): Buffer | null =>
    off >= 0 && size >= 0 && off + size <= buf.length ? buf.subarray(off, off + size) : null;

  // field offsets differ between ELF32 and ELF64 for both header flavours
  const SH = is64
    ? { flags: 8, addr: 16, offset: 24, size: 32, link: 40, info: 44, align: 48, ent: 56, total: 64 }
    : { flags: 8, addr: 12, offset: 16, size: 20, link: 24, info: 28, align: 32, ent: 36, total: 40 };
  const PH = is64
    ? { flags: 4, offset: 8, vaddr: 16, paddr: 24, filesz: 32, memsz: 40, align: 48, total: 56 }
    : { flags: 24, offset: 4, vaddr: 8, paddr: 12, filesz: 16, memsz: 20, align: 28, total: 32 };

  // ---- section headers + shstrtab -----------------------------------------
  const shstr: Buffer | null = (() => {
    if (eShstrndx === 0 || eShstrndx === 0xffff || eShstrndx >= shnum) return null;
    const ho = eShoff + eShstrndx * eShentsize;
    const off = rW(ho + SH.offset);
    const size = rW(ho + SH.size);
    return off !== null && size !== null ? sub(off, size) : null;
  })();

  const parseSections = (): void => {
    try {
      for (let i = 0; i < shnum; i++) {
        const ho = eShoff + i * eShentsize;
        if (ho < 0 || ho + SH.total > buf.length) break;
        const nameOff = r32(ho);
        const type = r32(ho + 4);
        const flags = rW(ho + SH.flags);
        const addr = rW(ho + SH.addr);
        const offset = rW(ho + SH.offset);
        const size = rW(ho + SH.size);
        const link = r32(ho + SH.link);
        const info = r32(ho + SH.info);
        const align = rW(ho + SH.align);
        const entSize = rW(ho + SH.ent);
        if (nameOff === null || type === null || flags === null || addr === null || offset === null ||
            size === null || link === null || info === null || align === null || entSize === null) break;
        const name = shstr !== null && nameOff < shstr.length ? (readCString(shstr, nameOff) ?? '') : '';
        const flagNames: string[] = [];
        for (const [n, f] of SHF_FLAGS) if ((flags & f) !== 0) flagNames.push(n);
        const suspicious: string[] = [];
        if ((flags & 0x1) !== 0 && (flags & 0x4) !== 0) suspicious.push('W+X section (writable and executable)');
        if (name === '') suspicious.push('empty section name');
        let entropy = 0;
        if (type !== 8 && size > 0) { // skip SHT_NOBITS, it occupies no file space
          const data = sub(offset, size);
          if (data !== null) entropy = shannonEntropy(data);
        }
        report.sections.push({
          name, type, typeName: SHT_NAMES[type] ?? hex8(type), flags, flagNames,
          addr, offset, size, link, info, align, entSize, entropy, suspicious,
        });
      }
    } catch (e) {
      note('medium', `section table parse failed: ${errMsg(e)}`);
    }
  };

  // ---- program headers -----------------------------------------------------
  const parseSegments = (): void => {
    try {
      for (let i = 0; i < phnum; i++) {
        const po = ePhoff + i * ePhentsize;
        if (po < 0 || po + PH.total > buf.length) break;
        const type = r32(po);
        const flags = r32(po + PH.flags);
        const offset = rW(po + PH.offset);
        const vaddr = rW(po + PH.vaddr);
        const paddr = rW(po + PH.paddr);
        const filesz = rW(po + PH.filesz);
        const memsz = rW(po + PH.memsz);
        const align = rW(po + PH.align);
        if (type === null || flags === null || offset === null || vaddr === null || paddr === null ||
            filesz === null || memsz === null || align === null) break;
        const flagNames: string[] = [];
        for (const [n, f] of PF_FLAGS) if ((flags & f) !== 0) flagNames.push(n);
        report.segments.push({
          type, typeName: PT_NAMES[type] ?? hex8(type), offset, vaddr, paddr,
          filesz, memsz, flags, flagNames, align,
        });
        if (type === 3 && report.interpreter === null) { // PT_INTERP
          report.interpreter = readCString(buf, offset);
        }
      }
    } catch (e) {
      note('medium', `program header parse failed: ${errMsg(e)}`);
    }
  };

  // ---- dynamic table -------------------------------------------------------
  const dyn: { tag: number; val: number }[] = [];
  const dynTag = (tag: number): number | undefined => {
    const entry = dyn.find((d) => d.tag === tag);
    return entry === undefined ? undefined : entry.val;
  };
  const vaddrToOff = (vaddr: number): number => {
    for (const s of report.segments) {
      const span = Math.max(s.filesz, s.memsz);
      if (s.vaddr <= vaddr && vaddr < s.vaddr + span) {
        const off = s.offset + (vaddr - s.vaddr);
        if (off >= 0 && off < buf.length) return off;
      }
    }
    for (const s of report.sections) { // section-address fallback
      if (s.addr !== 0 && s.type !== 8 && s.addr <= vaddr && vaddr < s.addr + s.size && s.offset >= 0 && s.offset < buf.length) {
        return s.offset + (vaddr - s.addr);
      }
    }
    return -1;
  };

  const parseDynamic = (): void => {
    try {
      const ptDyn = report.segments.find((s) => s.type === 2);
      if (ptDyn === undefined) return;
      if (ptDyn.offset < 0 || ptDyn.filesz <= 0 || ptDyn.offset + ptDyn.filesz > buf.length) return;
      const ent = is64 ? 16 : 8;
      const end = ptDyn.offset + ptDyn.filesz;
      for (let o = ptDyn.offset; o + ent <= end; o += ent) {
        const tag = rW(o);
        const val = rW(o + (is64 ? 8 : 4));
        if (tag === null || val === null || tag === 0) break; // DT_NULL terminates
        dyn.push({ tag, val });
        if (dyn.length > 4096) break;
      }
      const dynStr = (vaddr: number): string | null => {
        const o = vaddrToOff(vaddr);
        return o < 0 ? null : readCString(buf, o);
      };
      // DT_NEEDED / SONAME / RPATH store an *offset into the dynamic string
      // table*, not an absolute address — the table itself lives at DT_STRTAB.
      const strtabBase = dynTag(5);
      const dynStrRel = (rel: number): string | null => {
        if (strtabBase !== undefined) {
          const s = dynStr(strtabBase + rel);
          if (s !== null) return s;
        }
        return dynStr(rel); // some (rare) binaries do store absolutes
      };
      // DT_NEEDED=1, DT_SONAME=14, DT_RPATH=15, DT_RUNPATH=29
      for (const d of dyn) {
        if (d.tag === 1) {
          const s = dynStrRel(d.val);
          if (s !== null && s !== '') report.needed.push(s);
        } else if (d.tag === 14) {
          const s = dynStrRel(d.val);
          if (s !== null) report.soname = s;
        } else if (d.tag === 15) {
          const s = dynStrRel(d.val);
          if (s !== null) report.rpath = s;
        } else if (d.tag === 29) {
          const s = dynStrRel(d.val);
          if (s !== null) report.runpath = s;
        }
      }
    } catch (e) {
      note('medium', `dynamic table parse failed: ${errMsg(e)}`);
    }
  };

  // ---- symbol tables -------------------------------------------------------
  const parseSymbols = (tableOff: number, count: number, str: Buffer | null): ElfSymbol[] => {
    const out: ElfSymbol[] = [];
    const ent = is64 ? 24 : 16;
    const sectionNameOf = (idx: number): string => {
      if (idx === 0) return 'UNDEF';
      if (idx === 0xfff1) return 'ABS';
      if (idx === 0xfff2) return 'COMMON';
      return idx > 0 && idx < report.sections.length ? report.sections[idx].name : '';
    };
    for (let i = 0; i < count; i++) {
      const o = tableOff + i * ent;
      if (o < 0 || o + ent > buf.length) break;
      const nameOff = r32(o);
      const info = o + 4 < buf.length ? buf[o + 4] : undefined;
      const other = o + 5 < buf.length ? buf[o + 5] : undefined;
      const shndx = r16(o + 6);
      const value = is64 ? r64(o + 8) : r32(o + 8);
      const size = is64 ? r64(o + 16) : r32(o + 12);
      if (nameOff === null || info === undefined || other === undefined || shndx === null ||
          value === null || size === null) break;
      const name = str !== null && nameOff < str.length ? (readCString(str, nameOff) ?? '') : '';
      out.push({
        name, value, size,
        bind: STB_NAMES[info >> 4] ?? `BIND_${info >> 4}`,
        type: STT_NAMES[info & 0xf] ?? `TYPE_${info & 0xf}`,
        sectionIdx: shndx,
        sectionName: sectionNameOf(shndx),
        visibility: STV_NAMES[other & 3] ?? `VIS_${other & 3}`,
      });
    }
    return out;
  };

  const parseSymtab = (): void => {
    try {
      const symtab = report.sections.find((s) => s.type === 2); // SHT_SYMTAB
      if (symtab === undefined) {
        note('info', 'stripped (no .symtab)');
        return;
      }
      const strSec = symtab.link < report.sections.length ? report.sections[symtab.link] : undefined;
      const str = strSec !== undefined ? sub(strSec.offset, strSec.size) : null;
      const ent = symtab.entSize > 0 ? symtab.entSize : (is64 ? 24 : 16);
      const count = Math.floor(symtab.size / ent);
      report.symbols = parseSymbols(symtab.offset, count, str);
    } catch (e) {
      note('low', `.symtab parse failed: ${errMsg(e)}`);
    }
  };

  // conservative GNU_HASH symbol count: follow the busiest bucket's chain
  // forward to its terminating entry (high bit set) and infer the count,
  // capped to MAX_SYMBOLS and never read past the buffer.
  const gnuHashCount = (vaddr: number): number => {
    try {
      const ho = vaddrToOff(vaddr);
      if (ho < 0 || ho + 16 > buf.length) return 0;
      const nbuckets = r32(ho);
      const symOffset = r32(ho + 4);
      const bloomSize = r32(ho + 8);
      if (nbuckets === null || symOffset === null || bloomSize === null) return 0;
      if (nbuckets <= 0 || nbuckets > 0x10000 || bloomSize <= 0 || bloomSize > 0x1000) return 0;
      const bucketsOff = ho + 16 + bloomSize * (is64 ? 8 : 4);
      if (bucketsOff + nbuckets * 4 > buf.length) return 0;
      let maxBucket = 0;
      for (let i = 0; i < nbuckets; i++) {
        const b = r32(bucketsOff + i * 4);
        if (b !== null && b > maxBucket) maxBucket = b;
      }
      if (maxBucket < symOffset) return 0;
      const chainOff = bucketsOff + nbuckets * 4;
      let i = maxBucket - symOffset;
      for (; i < MAX_SYMBOLS; i++) {
        const co = chainOff + i * 4;
        if (co + 4 > buf.length) break;
        const c = r32(co);
        if (c === null) break;
        if ((c & 0x80000000) !== 0) return symOffset + i + 1;
      }
      return 0;
    } catch {
      return 0;
    }
  };

  const parseDynsymAndPlt = (): void => {
    try {
      const symtabVaddr = dynTag(6); // DT_SYMTAB
      const strtabVaddr = dynTag(5); // DT_STRTAB
      if (symtabVaddr === undefined || strtabVaddr === undefined) return;
      const symOff = vaddrToOff(symtabVaddr);
      const strOff = vaddrToOff(strtabVaddr);
      if (symOff < 0 || strOff < 0) return;
      const strsz = dynTag(10); // DT_STRSZ
      const str = strsz !== undefined ? sub(strOff, strsz) : buf.subarray(strOff);
      const symentRaw = dynTag(11); // DT_SYMENT
      const syment = symentRaw !== undefined && symentRaw > 0 ? symentRaw : (is64 ? 24 : 16);

      let count = 0;
      const hashVaddr = dynTag(4); // DT_HASH
      if (hashVaddr !== undefined) {
        const ho = vaddrToOff(hashVaddr);
        if (ho >= 0 && ho + 8 <= buf.length) {
          const nchain = r32(ho + 4); // nchain == number of symbols
          if (nchain !== null && nchain > 0) count = nchain;
        }
      }
      if (count === 0) {
        const gnuHashVaddr = dynTag(0x6ffffef5); // DT_GNU_HASH
        if (gnuHashVaddr !== undefined) count = gnuHashCount(gnuHashVaddr);
      }
      if (count === 0 && syment > 0) {
        // No hash table to tell us nchain: bound the symbol table by whichever
        // dynamic structure starts right after it. DT_JMPREL is preferred over
        // DT_STRTAB because .dynsym may sit either side of .dynstr.
        const nextVaddr = dynTag(23) ?? dynTag(5); // DT_JMPREL, then DT_STRTAB
        if (nextVaddr !== undefined) {
          const nextOff = vaddrToOff(nextVaddr);
          if (nextOff > symOff) count = Math.floor((nextOff - symOff) / syment);
        }
      }
      count = Math.max(0, Math.min(count, MAX_SYMBOLS));
      const avail = Math.floor((buf.length - symOff) / syment);
      if (count > avail) count = Math.max(0, avail);
      report.dynamicSymbols = parseSymbols(symOff, count, str);

      // ---- PLT relocations (DT_JMPREL=23, DT_PLTRELSZ=2, DT_PLTREL=20) ----
      const jmprelVaddr = dynTag(23);
      const pltrelsz = dynTag(2);
      const pltrel = dynTag(20);
      if (jmprelVaddr !== undefined && pltrelsz !== undefined && pltrelsz > 0) {
        const ro = vaddrToOff(jmprelVaddr);
        if (ro >= 0 && ro + pltrelsz <= buf.length) {
          const isRela = pltrel === 7 || (pltrel === undefined && is64);
          const entSize = is64 ? (isRela ? 24 : 16) : (isRela ? 12 : 8);
          const n = Math.floor(pltrelsz / entSize);
          for (let i = 0; i < n; i++) {
            const o = ro + i * entSize;
            if (o + entSize > buf.length) break;
            const info = is64 ? r64(o + 8) : r32(o + 4);
            if (info === null) break;
            const symIdx = is64 ? Math.floor(info / 4294967296) : info >>> 8;
            if (symIdx === 0 || symIdx >= report.dynamicSymbols.length) continue;
            const name = report.dynamicSymbols[symIdx].name;
            if (name !== '') report.pltImports.push(name);
          }
        }
      }
    } catch (e) {
      note('medium', `dynamic symbol / PLT parse failed: ${errMsg(e)}`);
    }
  };

  // ---- findings ------------------------------------------------------------
  const collectFindings = (): void => {
    try {
      for (const s of report.segments) {
        if (s.type === 1 && (s.flags & 0x2) !== 0 && (s.flags & 0x1) !== 0) {
          note('high', 'RWX PT_LOAD segment (writable and executable memory)');
        }
      }
      const apiCategory = new Map<string, string>();
      for (const a of SUSPICIOUS_LIBC_API) apiCategory.set(a.name, a.category);
      const names = new Set<string>(report.pltImports);
      for (const s of report.dynamicSymbols) if (s.type === 'FUNC' && s.name !== '') names.add(s.name);
      const hits = new Map<string, string>();
      for (const n of names) {
        const cat = apiCategory.get(n);
        if (cat !== undefined) hits.set(n, cat);
      }
      report.suspiciousApis = [...hits].map(([api, category]) => ({ api, category }));
      if (hits.size > 0) {
        const counts = new Map<string, number>();
        for (const cat of hits.values()) counts.set(cat, (counts.get(cat) ?? 0) + 1);
        const parts = [...counts].map(([c, n]) => `${c}=${n}`).sort();
        let sev: Finding['severity'] = 'medium';
        for (const cat of counts.keys()) {
          const s: Finding['severity'] = CATEGORY_SEVERITY[cat] ?? 'medium';
          if (SEV_RANK[s] > SEV_RANK[sev]) sev = s;
        }
        note(sev, `imports ${hits.size} sensitive libc APIs (${parts.join(', ')})`);
      }
      if (names.has('ptrace') || names.has('process_vm_writev') || names.has('process_vm_readv')) {
        note('high', 'imports ptrace/process_vm_writev/process_vm_readv (process inspection / injection indicator)');
      }
      if (dyn.some((d) => d.tag === 22)) note('high', 'DT_TEXTREL set (text relocations, legacy or packed binary)');
      const initArr = report.sections.find((s) => s.name === '.init_array');
      if (initArr !== undefined && initArr.entSize > 0) {
        const n = Math.floor(initArr.size / initArr.entSize);
        if (n > 8) note('medium', `.init_array holds ${n} entries (>8, unusual constructor activity)`);
      }
      if (report.rpath !== null) note('medium', `DT_RPATH set: ${report.rpath}`);
      if (report.runpath !== null) note('medium', `DT_RUNPATH set: ${report.runpath}`);
      if (eType === 2 && (report.interpreter === null || report.interpreter === '')) {
        note('medium', 'ET_EXEC without PT_INTERP (likely statically linked)');
      }
      const buildIdSec = report.sections.find((s) => s.name === '.note.gnu.build-id' && s.type === 7);
      if (buildIdSec !== undefined) {
        const o = buildIdSec.offset;
        if (o >= 0 && o + 12 <= buf.length) {
          const namesz = r32(o);
          const descsz = r32(o + 4);
          const ntype = r32(o + 8);
          if (namesz !== null && descsz !== null && ntype !== null && namesz > 0 && namesz < 64 && descsz > 0 && descsz <= 256) {
            const descOff = o + 12 + Math.ceil(namesz / 4) * 4;
            if (descOff + descsz <= buf.length) {
              const nm = buf.subarray(o + 12, o + 12 + namesz).toString('latin1').replace(/\0$/, '');
              const id = buf.subarray(descOff, descOff + descsz).toString('hex');
              note('info', `GNU build-id ${id} (note "${nm}", type ${ntype})`);
            }
          }
        }
      }
    } catch (e) {
      note('low', `finding collection failed: ${errMsg(e)}`);
    }
  };

  try {
    parseSections();
    parseSegments();
    parseDynamic();
    parseSymtab();
    parseDynsymAndPlt();
    collectFindings();
  } catch (e) {
    report.ok = false;
    report.error = `parse aborted: ${errMsg(e)}`;
  }
  return report;
}
