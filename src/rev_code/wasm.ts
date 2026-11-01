/**
 * Omni-Reverser — WASM 二进制拆解器 (src/rev_code/wasm.ts)
 *
 * Disassembles a WebAssembly core module (binary format, version 1) straight
 * from a Buffer: sections, type signatures, imports/exports, memories, tables,
 * globals, code bodies, data/element segments and the custom 'name' section.
 * Harness fingerprints and structural oddities (WASI bridging, emscripten /
 * wasm-bindgen glue, oversized segments, dynamic-link sections, ...) land in
 * `suspicious` and are projected onto `Finding` entries with severities.
 *
 * Robustness contract: never throws on malformed input. Every read is
 * bounds-checked against its enclosing section payload; localised corruption
 * is recorded as a note and parsing continues. Only an impossible structure
 * (bad header magic/version, or a section whose claimed payload overruns the
 * buffer) degrades the whole result to `{ ok: false, error }`.
 *
 * Pure Node.js, zero dependencies — Buffer arithmetic only.
 */
import { Finding, Severity } from '../types.js';

// --- public report shape ------------------------------------------------------

export interface WasmSection { id: number; name: string; size: number; offset: number; }
export interface WasmTypeSig { index: number; params: string[]; results: string[]; formatted: string; }
export interface WasmImport { module: string; field: string; kind: 'function' | 'table' | 'memory' | 'global' | 'unknown'; typeIndex?: number; detail?: string; }
export interface WasmExport { name: string; kind: 'function' | 'table' | 'memory' | 'global' | 'unknown'; index: number; }
export interface WasmMemory { min: number; max?: number; shared: boolean; }
export interface WasmTable { elementType: string; min: number; max?: number; }
export interface WasmGlobal { valueType: string; mutable: boolean; initExpr: string; }
export interface WasmFunction { index: number; typeIndex: number; locals: number; bodySize: number; bodyOffset: number; signature?: string; name?: string; }
export interface WasmDataSegment { kind: 'active' | 'passive'; memoryIndex?: number; offsetExpr?: string; offsetValue?: number; size: number; preview: string; }
export interface WasmElementSegment { tableIndex?: number; offsetExpr?: string; functionIndices: number[]; }

/** Full structural report for one wasm binary. */
export interface WasmReport {
  ok: boolean; error?: string; filePath?: string; version: number;
  sections: WasmSection[];
  types: WasmTypeSig[]; imports: WasmImport[]; exports: WasmExport[];
  functions: WasmFunction[]; memories: WasmMemory[]; tables: WasmTable[];
  globals: WasmGlobal[]; dataSegments: WasmDataSegment[]; elementSegments: WasmElementSegment[];
  startFunction: number | null;
  functionCount: number; importedFunctionCount: number;
  nameSection: { moduleName?: string; functionNames: { index: number; name: string }[] } | null;
  customSections: { name: string; size: number; offset: number }[];
  suspicious: string[]; findings: Finding[];
}

// --- low-level readers (throw-free; null means "malformed or out of bounds") --

const SECTION_NAMES: readonly string[] = [
  'CUSTOM', 'TYPE', 'IMPORT', 'FUNCTION', 'TABLE', 'MEMORY',
  'GLOBAL', 'EXPORT', 'START', 'ELEMENT', 'CODE', 'DATA', 'DATACOUNT',
];
const EXPORT_KINDS: ('function' | 'table' | 'memory' | 'global')[] = ['function', 'table', 'memory', 'global'];
const VAL_TYPES: Map<number, string> = new Map<number, string>([
  [0x7f, 'i32'], [0x7e, 'i64'], [0x7d, 'f32'], [0x7c, 'f64'], [0x7b, 'v128'],
  [0x70, 'funcref'], [0x6f, 'externref'], [0x6e, 'nullfuncref'], [0x6d, 'nullexternref'],
]);

export function valTypeToString(t: number): string {
  const name = VAL_TYPES.get(t & 0xff);
  return name !== undefined ? name : 'valtype(0x' + (t & 0xff).toString(16).padStart(2, '0') + ')';
}

/** Unsigned LEB128 (5 bytes max); null on truncation or >32-bit overflow. */
function lebU32(buf: Buffer, off: number): { value: number; next: number } | null {
  let result = 0;
  let shift = 0;
  for (let i = 0; i < 5; i++) {
    const p = off + i;
    if (p >= buf.length) return null;
    const byte = buf[p];
    if (i === 4) {
      if ((byte & 0xf0) !== 0) return null;
      result |= (byte & 0x0f) << 28;
      return { value: result >>> 0, next: p + 1 };
    }
    result |= (byte & 0x7f) << shift;
    shift += 7;
    if ((byte & 0x80) === 0) return { value: result >>> 0, next: p + 1 };
  }
  return null;
}

/** Signed LEB128 (5 bytes max), sign-extended from the last continuation byte. */
function lebS32(buf: Buffer, off: number): { value: number; next: number } | null {
  let result = 0;
  let shift = 0;
  for (let i = 0; i < 5; i++) {
    const p = off + i;
    if (p >= buf.length) return null;
    const byte = buf[p];
    if (i === 4) {
      if ((byte & 0x80) !== 0) return null; // encoding longer than 5 bytes
      const high = byte & 0x78; // bits 3..6 must all agree with the sign bit
      if (high !== 0 && high !== 0x78) return null;
      result |= (byte & 0x0f) << 28;
      if ((byte & 0x08) !== 0) result |= 0x80000000;
      return { value: result | 0, next: p + 1 };
    }
    result |= (byte & 0x7f) << shift;
    shift += 7;
    if ((byte & 0x80) === 0) {
      if ((byte & 0x40) !== 0) result |= -(1 << shift); // sign-extend upward
      return { value: result | 0, next: p + 1 };
    }
  }
  return null;
}

/** WASM name string: LEB128 byte-length prefix followed by UTF-8 bytes. */
function readWasmString(buf: Buffer, off: number, end: number): { value: string; next: number } | null {
  if (off < 0 || end > buf.length || off >= end) return null;
  const len = lebU32(buf, off);
  if (len === null) return null;
  const start = len.next;
  const stop = start + len.value;
  if (stop > end) return null;
  return { value: buf.subarray(start, stop).toString('utf8'), next: stop };
}

/** Bounds-checked cursor over exactly one section (or subsection) payload. */
class SectionReader {
  constructor(public readonly buf: Buffer, public pos: number, public readonly end: number) {}

  readU8(): number | null { return this.pos < this.end ? this.buf[this.pos++] : null; }

  readU32Leb(): number | null {
    const r = lebU32(this.buf, this.pos);
    if (r === null || r.next > this.end) return null;
    this.pos = r.next;
    return r.value;
  }

  readS32Leb(): number | null {
    const r = lebS32(this.buf, this.pos);
    if (r === null || r.next > this.end) return null;
    this.pos = r.next;
    return r.value;
  }

  readCString(): string | null {
    const r = readWasmString(this.buf, this.pos, this.end);
    if (r === null) return null;
    this.pos = r.next;
    return r.value;
  }

  readBytes(n: number): Buffer | null {
    if (n < 0 || this.pos + n > this.end) return null;
    const b = this.buf.subarray(this.pos, this.pos + n);
    this.pos += n;
    return b;
  }
}

/** limits ::= flags:u8 min:u32 (max:u32)? — bit0 = has-max, bit1 = shared (shared also carries min,max). */
function readLimits(r: SectionReader): { min: number; max?: number; shared: boolean } | null {
  const flags = r.readU8();
  if (flags === null || (flags & ~0x03) !== 0) return null;
  const min = r.readU32Leb();
  if (min === null) return null;
  const shared = (flags & 0x02) !== 0;
  if ((flags & 0x03) !== 0) {
    const max = r.readU32Leb();
    if (max === null) return null;
    return { min, max, shared };
  }
  return { min, shared };
}

function formatLimits(l: { min: number; max?: number; shared: boolean }): string {
  const base = `min=${l.min} max=${l.max !== undefined ? l.max : '∞'}`;
  return l.shared ? `${base} shared` : base;
}

/**
 * Best-effort constant-expression walker (globals, table/elem/data offsets).
 * Returns opcode text plus the plain i32.const value when the whole expression
 * is a single i32 constant. Bounded to 16 instructions.
 */
function parseInitExpr(r: SectionReader): { text: string; value: number | null } | null {
  const parts: string[] = [];
  let constValue: number | null = null;
  for (let step = 0; step < 16; step++) {
    const op = r.readU8();
    if (op === null) return null;
    if (op === 0x0b) return { text: parts.length === 0 ? 'end' : parts.join(', '), value: constValue };
    if (op === 0x41 || op === 0x42) {
      const v = r.readS32Leb();
      if (v === null) return null;
      if (op === 0x41 && parts.length === 0) constValue = v;
      parts.push(`${op === 0x41 ? 'i32' : 'i64'}.const ${v}`);
    } else if (op === 0x43 || op === 0x44) {
      const b = r.readBytes(op === 0x43 ? 4 : 8);
      if (b === null) return null;
      parts.push(`${op === 0x43 ? 'f32' : 'f64'}.const ${op === 0x43 ? b.readFloatLE(0) : b.readDoubleLE(0)}`);
    } else if (op === 0x23 || op === 0xd2) {
      const v = r.readU32Leb();
      if (v === null) return null;
      parts.push(`${op === 0x23 ? 'global.get' : 'ref.func'} ${v}`);
    } else if (op === 0xd0) {
      const t = r.readU8();
      if (t === null) return null;
      parts.push(`ref.null ${valTypeToString(t)}`);
    } else if (op === 0xd1) {
      parts.push('ref.is_null');
    } else {
      return null; // unknown opcode inside a constant expression
    }
  }
  return null; // expression did not terminate within the instruction bound
}

/** Hex of the first 32 bytes, falling back to a quoted printable-ASCII string (<= 64 chars). */
function dataPreview(b: Buffer): string {
  const head = b.subarray(0, Math.min(b.length, 32));
  const printable = head.length > 0 && head.every((c) => c >= 0x20 && c < 0x7f);
  const text = printable ? JSON.stringify(head.toString('latin1')) : head.toString('hex');
  return text.length > 64 ? text.slice(0, 64) : text;
}

/** vec<u32> of function indices. */
function readFuncIdxVec(r: SectionReader): number[] | null {
  const n = r.readU32Leb();
  if (n === null) return null;
  const out: number[] = [];
  for (let i = 0; i < n; i++) {
    const v = r.readU32Leb();
    if (v === null) return null;
    out.push(v);
  }
  return out;
}

/** vec<valtype> mapped to readable names. */
function readValTypeVec(r: SectionReader, note: NoteFn, label: string): string[] | null {
  const n = r.readU32Leb();
  if (n === null) { note(`${label}: truncated vector`, 'medium'); return null; }
  const out: string[] = [];
  for (let i = 0; i < n; i++) {
    const t = r.readU8();
    if (t === null) { note(`${label}: truncated list`, 'medium'); return null; }
    out.push(valTypeToString(t));
  }
  return out;
}

/** Deduplicated suspicious-message callback. */
type NoteFn = (msg: string, sev?: Severity) => void;

/** Mutable accumulator shared by the per-section parsers. */
interface ParseState {
  sections: WasmSection[];
  types: WasmTypeSig[];
  imports: WasmImport[];
  exports: WasmExport[];
  memories: WasmMemory[];
  tables: WasmTable[];
  globals: WasmGlobal[];
  dataSegments: WasmDataSegment[];
  elementSegments: WasmElementSegment[];
  funcTypeIndices: number[];
  codeBodies: { locals: number; bodySize: number; bodyOffset: number }[];
  startFunction: number | null;
  nameSection: { moduleName?: string; functionNames: { index: number; name: string }[] } | null;
  customSections: { name: string; size: number; offset: number }[];
}

// --- section parsers (each bounded to its own payload; degrade to a note) -----

function parseTypeSection(r: SectionReader, st: ParseState, note: NoteFn): void {
  const count = r.readU32Leb();
  if (count === null) { note('type section: malformed vector count', 'medium'); return; }
  for (let i = 0; i < count; i++) {
    const form = r.readU8();
    if (form !== 0x60) {
      note(`type ${i}: expected functype 0x60, got ${form === null ? 'end of section' : '0x' + form.toString(16)}`, 'medium');
      return;
    }
    const params = readValTypeVec(r, note, `type ${i} params`);
    const results = readValTypeVec(r, note, `type ${i} results`);
    if (params === null || results === null) return;
    st.types.push({ index: i, params, results, formatted: `(${params.join(',')}) -> (${results.join(',')})` });
  }
}

function parseImportSection(r: SectionReader, st: ParseState, note: NoteFn): void {
  const count = r.readU32Leb();
  if (count === null) { note('import section: malformed vector count', 'medium'); return; }
  for (let i = 0; i < count; i++) {
    const mod = r.readCString();
    const field = mod !== null ? r.readCString() : null;
    const kind = field !== null ? r.readU8() : null;
    if (mod === null || field === null || kind === null) {
      note(`import ${i}: truncated module/field/kind`, 'medium');
      return;
    }
    if (kind === 0) {
      const ti = r.readU32Leb();
      if (ti === null) { note(`import ${i} (${mod}.${field}): truncated type index`, 'medium'); return; }
      st.imports.push({ module: mod, field, kind: 'function', typeIndex: ti });
    } else if (kind === 1) {
      const et = r.readU8();
      const lim = et !== null ? readLimits(r) : null;
      if (lim === null) { note(`import ${i} (${mod}.${field}): malformed table type`, 'medium'); return; }
      st.imports.push({ module: mod, field, kind: 'table', detail: `${valTypeToString(et === null ? 0 : et)} ${formatLimits(lim)}` });
    } else if (kind === 2) {
      const lim = readLimits(r);
      if (lim === null) { note(`import ${i} (${mod}.${field}): malformed memory limits`, 'medium'); return; }
      st.imports.push({ module: mod, field, kind: 'memory', detail: `${formatLimits(lim)} pages` });
    } else if (kind === 3) {
      const vt = r.readU8();
      const mut = vt !== null ? r.readU8() : null;
      if (vt === null || mut === null) { note(`import ${i} (${mod}.${field}): malformed global type`, 'medium'); return; }
      st.imports.push({ module: mod, field, kind: 'global', detail: `${valTypeToString(vt)} ${mut !== 0 ? 'mutable' : 'const'}` });
    } else {
      st.imports.push({ module: mod, field, kind: 'unknown' });
      note(`import ${i} (${mod}.${field}): unknown import kind 0x${kind.toString(16)} — rest of import section skipped`, 'medium');
      return; // layout of the remaining imports cannot be determined
    }
  }
}

function parseFunctionSection(r: SectionReader, st: ParseState, note: NoteFn): void {
  const count = r.readU32Leb();
  if (count === null) { note('function section: malformed vector count', 'medium'); return; }
  for (let i = 0; i < count; i++) {
    const ti = r.readU32Leb();
    if (ti === null) { note(`function ${i}: truncated type index`, 'medium'); return; }
    st.funcTypeIndices.push(ti);
  }
}

function parseTableSection(r: SectionReader, st: ParseState, note: NoteFn): void {
  const count = r.readU32Leb();
  if (count === null) { note('table section: malformed vector count', 'medium'); return; }
  for (let i = 0; i < count; i++) {
    const et = r.readU8();
    const lim = et !== null ? readLimits(r) : null;
    if (lim === null) { note(`table ${i}: malformed element type or limits`, 'medium'); return; }
    const t: WasmTable = { elementType: valTypeToString(et === null ? 0 : et), min: lim.min };
    if (lim.max !== undefined) t.max = lim.max;
    st.tables.push(t);
  }
}

function parseMemorySection(r: SectionReader, st: ParseState, note: NoteFn): void {
  const count = r.readU32Leb();
  if (count === null) { note('memory section: malformed vector count', 'medium'); return; }
  for (let i = 0; i < count; i++) {
    const lim = readLimits(r);
    if (lim === null) { note(`memory ${i}: malformed limits`, 'medium'); return; }
    const m: WasmMemory = { min: lim.min, shared: lim.shared };
    if (lim.max !== undefined) m.max = lim.max;
    st.memories.push(m);
  }
}

function parseGlobalSection(r: SectionReader, st: ParseState, note: NoteFn): void {
  const count = r.readU32Leb();
  if (count === null) { note('global section: malformed vector count', 'medium'); return; }
  for (let i = 0; i < count; i++) {
    const vt = r.readU8();
    const mut = vt !== null ? r.readU8() : null;
    if (vt === null || mut === null) { note(`global ${i}: truncated value type or mutability`, 'medium'); return; }
    if (mut !== 0 && mut !== 1) { note(`global ${i}: invalid mutability byte 0x${mut.toString(16)}`, 'medium'); return; }
    const init = parseInitExpr(r);
    if (init === null) { note(`global ${i}: malformed init expression`, 'medium'); return; }
    st.globals.push({ valueType: valTypeToString(vt), mutable: mut === 1, initExpr: init.text });
  }
}

function parseExportSection(r: SectionReader, st: ParseState, note: NoteFn): void {
  const count = r.readU32Leb();
  if (count === null) { note('export section: malformed vector count', 'medium'); return; }
  for (let i = 0; i < count; i++) {
    const name = r.readCString();
    const kind = name !== null ? r.readU8() : null;
    const idx = kind !== null ? r.readU32Leb() : null;
    if (name === null || kind === null || idx === null) { note(`export ${i}: truncated entry`, 'medium'); return; }
    const kindName: WasmExport['kind'] = kind < EXPORT_KINDS.length ? EXPORT_KINDS[kind] : 'unknown';
    st.exports.push({ name, kind: kindName, index: idx });
  }
}

function parseStartSection(r: SectionReader, st: ParseState, note: NoteFn): void {
  const idx = r.readU32Leb();
  if (idx === null) { note('start section: malformed function index', 'medium'); return; }
  st.startFunction = idx;
}

function parseElementSection(r: SectionReader, st: ParseState, note: NoteFn): void {
  const count = r.readU32Leb();
  if (count === null) { note('element section: malformed vector count', 'medium'); return; }
  for (let i = 0; i < count; i++) {
    const flags = r.readU8();
    if (flags === null) { note(`element segment ${i}: truncated flags`, 'medium'); return; }
    let seg: WasmElementSegment | null = null;
    if (flags === 0) {
      const off = parseInitExpr(r);
      const idxs = off !== null ? readFuncIdxVec(r) : null;
      if (off === null || idxs === null) { note(`element segment ${i}: malformed active segment`, 'medium'); return; }
      seg = { tableIndex: 0, offsetExpr: off.text, functionIndices: idxs };
    } else if (flags === 1 || flags === 3) {
      const ek = r.readU8();
      const idxs = ek !== null ? readFuncIdxVec(r) : null;
      if (ek === null || idxs === null) { note(`element segment ${i}: malformed passive segment`, 'medium'); return; }
      if (ek !== 0x00) { note(`element segment ${i}: unsupported elemkind 0x${ek.toString(16)}`, 'medium'); return; }
      seg = { functionIndices: idxs };
    } else if (flags === 2) {
      const ti = r.readU32Leb();
      const off = ti !== null ? parseInitExpr(r) : null;
      const ek = off !== null ? r.readU8() : null;
      const idxs = ek !== null ? readFuncIdxVec(r) : null;
      if (ti === null || off === null || ek === null || idxs === null) { note(`element segment ${i}: malformed active segment`, 'medium'); return; }
      if (ek !== 0x00) { note(`element segment ${i}: unsupported elemkind 0x${ek.toString(16)}`, 'medium'); return; }
      seg = { tableIndex: ti, offsetExpr: off.text, functionIndices: idxs };
    } else {
      // flags 4..7 introduce bulk-memory/declared/expression shapes whose layout
      // varies by proposal; they carry no length, so the rest of the section
      // cannot be skipped safely — stop rather than misparse it.
      note(`element segment ${i}: unsupported flags 0x${flags.toString(16)} — element section parsing stopped`, 'medium');
      return;
    }
    st.elementSegments.push(seg);
  }
}

function parseCodeSection(r: SectionReader, st: ParseState, note: NoteFn): void {
  const count = r.readU32Leb();
  if (count === null) { note('code section: malformed vector count', 'medium'); return; }
  for (let i = 0; i < count; i++) {
    const bodySize = r.readU32Leb();
    if (bodySize === null) { note(`code body ${i}: truncated body size`, 'medium'); return; }
    const bodyStart = r.pos; // start of the locals vector == end of the body-size field
    const bodyEnd = bodyStart + bodySize;
    if (bodyEnd > r.end) { note(`code body ${i}: declared body size ${bodySize} overruns the code section`, 'medium'); return; }
    const bodyR = new SectionReader(r.buf, bodyStart, bodyEnd);
    const localCount = bodyR.readU32Leb();
    if (localCount === null) { note(`code body ${i}: truncated locals vector count`, 'medium'); return; }
    let locals = 0;
    for (let j = 0; j < localCount; j++) {
      const cnt = bodyR.readU32Leb();
      const vt = cnt !== null ? bodyR.readU8() : null;
      if (cnt === null || vt === null) { note(`code body ${i}: truncated local declaration`, 'medium'); return; }
      locals += cnt;
    }
    st.codeBodies.push({ locals, bodySize, bodyOffset: bodyStart });
    r.pos = bodyEnd; // jump via the declared body size — do not walk the opcodes
  }
}

function parseDataSection(r: SectionReader, st: ParseState, note: NoteFn): void {
  const count = r.readU32Leb();
  if (count === null) { note('data section: malformed vector count', 'medium'); return; }
  for (let i = 0; i < count; i++) {
    const flag = r.readU8();
    if (flag === null) { note(`data segment ${i}: truncated flag`, 'medium'); return; }
    let memoryIndex: number | undefined;
    let offsetExpr: string | undefined;
    let offsetValue: number | undefined;
    if (flag === 0 || flag === 2) {
      if (flag === 2) {
        const mi = r.readU32Leb();
        if (mi === null) { note(`data segment ${i}: truncated memory index`, 'medium'); return; }
        memoryIndex = mi;
      }
      const off = parseInitExpr(r);
      if (off === null) { note(`data segment ${i}: malformed offset expression`, 'medium'); return; }
      offsetExpr = off.text;
      if (off.value !== null) offsetValue = off.value;
    } else if (flag !== 1) {
      note(`data segment ${i}: unsupported data flag 0x${flag.toString(16)} — data section parsing stopped`, 'medium');
      return;
    }
    const n = r.readU32Leb();
    const payload = n !== null ? r.readBytes(n) : null;
    if (n === null || payload === null) { note(`data segment ${i}: byte vector overruns the data section`, 'medium'); return; }
    const seg: WasmDataSegment = { kind: flag === 1 ? 'passive' : 'active', size: n, preview: dataPreview(payload) };
    if (memoryIndex !== undefined) seg.memoryIndex = memoryIndex;
    if (offsetExpr !== undefined) seg.offsetExpr = offsetExpr;
    if (offsetValue !== undefined) seg.offsetValue = offsetValue;
    st.dataSegments.push(seg);
  }
}

/** Custom 'name' section: module name (0), function names (1), local names (2, parsed to skip). */
function parseNameSection(
  buf: Buffer,
  start: number,
  end: number,
  note: NoteFn,
): { moduleName?: string; functionNames: { index: number; name: string }[] } {
  const functionNames: { index: number; name: string }[] = [];
  let moduleName: string | undefined;
  let pos = start;
  while (pos < end) {
    const subId = buf[pos];
    pos++;
    const sz = lebU32(buf, pos);
    if (sz === null) { note('name section: malformed subsection size', 'medium'); break; }
    pos = sz.next;
    const subEnd = pos + sz.value;
    if (subEnd > end) { note('name section: subsection size overruns the section', 'medium'); break; }
    const r = new SectionReader(buf, pos, subEnd);
    if (subId === 0) {
      const s = r.readCString();
      if (s !== null) moduleName = s;
    } else if (subId === 1) {
      const n = r.readU32Leb();
      if (n !== null) {
        for (let i = 0; i < n; i++) {
          const idx = r.readU32Leb();
          const nm = idx !== null ? r.readCString() : null;
          if (idx === null || nm === null) { note('name section: truncated function-name entry', 'medium'); break; }
          functionNames.push({ index: idx, name: nm });
        }
      }
    } else if (subId === 2) {
      const n = r.readU32Leb();
      if (n !== null) {
        for (let i = 0; i < n; i++) {
          const fidx = r.readU32Leb();
          const m = fidx !== null ? r.readU32Leb() : null;
          if (fidx === null || m === null) break;
          for (let j = 0; j < m; j++) {
            if (r.readU32Leb() === null || r.readCString() === null) break;
          }
        }
      }
    }
    pos = subEnd; // skip to the next subsection even on partial consumption
  }
  const result: { moduleName?: string; functionNames: { index: number; name: string }[] } = { functionNames };
  if (moduleName !== undefined) result.moduleName = moduleName;
  return result;
}

// --- report assembly -----------------------------------------------------------

/** Header-level failure: no structural data could be recovered. */
function failReport(filePath: string | undefined, error: string, version: number): WasmReport {
  return {
    ok: false, error, filePath, version,
    sections: [], types: [], imports: [], exports: [], functions: [],
    memories: [], tables: [], globals: [], dataSegments: [], elementSegments: [],
    startFunction: null, functionCount: 0, importedFunctionCount: 0,
    nameSection: null, customSections: [], suspicious: [], findings: [],
  };
}

/** Merge the accumulated state into a final report and run the heuristics. */
function finalize(st: ParseState, notes: Map<string, Severity>, filePath?: string, error?: string): WasmReport {
  const note: NoteFn = (msg, sev = 'low') => { if (!notes.has(msg)) notes.set(msg, sev); };
  if (error !== undefined) note(`truncated module: ${error}`, 'high');

  // harness fingerprints
  if (st.imports.some((i) => i.module === 'env')) note('imports module "env" (system ABI bridge)', 'low');
  if (st.imports.some((i) => i.module === 'wasi_snapshot_preview1' || i.module === 'wasi_unstable')) note('uses WASI (filesystem/network via host)', 'info');
  if (st.imports.some((i) => i.module.startsWith('emscripten') || i.field.startsWith('emscripten_'))) note('emscripten harness', 'low');
  const bindgenMarker =
    (st.nameSection !== null && st.nameSection.moduleName !== undefined && /wasm-bindgen/.test(st.nameSection.moduleName)) ||
    st.imports.some((i) => i.module.includes('wbindgen') || i.field.includes('__wbindgen') || i.field.startsWith('wbindgen'));
  if (bindgenMarker) note('wasm-bindgen (Rust↔JS glue)', 'info');
  if (st.startFunction !== null) note(`start function present (index ${st.startFunction})`, 'info');

  // resource outliers
  for (const d of st.dataSegments) if (d.size > 1024 * 1024) note(`huge data segment (${d.size} bytes, > 1MB)`, 'medium');
  if (st.dataSegments.length > 64) note(`many data segments (${st.dataSegments.length})`, 'low');
  for (const t of st.tables) if (t.min > 100000) note(`very large function table (min ${t.min})`, 'low');
  for (const m of st.memories) if (m.max !== undefined && m.max > 65536) note(`memory max > 4GB (${m.max} pages)`, 'medium');
  if (st.funcTypeIndices.length > 50000) note(`very large function count (${st.funcTypeIndices.length})`, 'medium');

  // structural consistency
  if (st.funcTypeIndices.length > 0 && st.codeBodies.length === 0) note('function section present without a code section (declarations only)', 'low');
  if (st.codeBodies.length > 0 && st.codeBodies.length !== st.funcTypeIndices.length) note(`code body count (${st.codeBodies.length}) does not match function count (${st.funcTypeIndices.length})`, 'medium');

  const suspicious: string[] = [];
  const findings: Finding[] = [];
  for (const [msg, sev] of notes) {
    suspicious.push(msg);
    findings.push({ severity: sev, message: msg });
  }

  const importedFunctionCount = st.imports.filter((i) => i.kind === 'function').length;
  const nameIdx = new Map<number, string>();
  if (st.nameSection !== null) for (const fn of st.nameSection.functionNames) nameIdx.set(fn.index, fn.name);

  const functions: WasmFunction[] = st.funcTypeIndices.map((ti, i) => {
    const body = i < st.codeBodies.length ? st.codeBodies[i] : undefined;
    const f: WasmFunction = {
      index: importedFunctionCount + i,
      typeIndex: ti,
      locals: body === undefined ? 0 : body.locals,
      bodySize: body === undefined ? 0 : body.bodySize,
      bodyOffset: body === undefined ? 0 : body.bodyOffset,
    };
    if (ti >= 0 && ti < st.types.length) f.signature = st.types[ti].formatted;
    const nm = nameIdx.get(f.index);
    if (nm !== undefined) f.name = nm;
    return f;
  });

  // resolve function-import signatures now that the type table is known (any section order)
  for (const imp of st.imports) {
    if (imp.kind === 'function' && imp.typeIndex !== undefined) {
      const sig = imp.typeIndex >= 0 && imp.typeIndex < st.types.length ? st.types[imp.typeIndex] : undefined;
      imp.detail = sig !== undefined ? `${sig.formatted} (type ${imp.typeIndex})` : `type ${imp.typeIndex}`;
    }
  }

  findings.push({
    severity: 'info',
    message: `module: ${st.types.length} types / ${functions.length} functions (${importedFunctionCount} imported) / ${st.exports.length} exports / ${st.memories.length} memories / ${st.dataSegments.length} data segments`,
  });

  const report: WasmReport = {
    ok: error === undefined,
    version: 1,
    sections: st.sections, types: st.types, imports: st.imports, exports: st.exports,
    functions, memories: st.memories, tables: st.tables, globals: st.globals,
    dataSegments: st.dataSegments, elementSegments: st.elementSegments,
    startFunction: st.startFunction,
    functionCount: functions.length,
    importedFunctionCount,
    nameSection: st.nameSection,
    customSections: st.customSections,
    suspicious,
    findings,
  };
  if (error !== undefined) report.error = error;
  if (filePath !== undefined) report.filePath = filePath;
  return report;
}

// --- entry point ----------------------------------------------------------------

export function parseWasm(buf: Buffer, filePath?: string): WasmReport {
  const notes = new Map<string, Severity>();
  const note: NoteFn = (msg, sev = 'low') => { if (!notes.has(msg)) notes.set(msg, sev); };
  const st: ParseState = {
    sections: [], types: [], imports: [], exports: [], memories: [], tables: [],
    globals: [], dataSegments: [], elementSegments: [],
    funcTypeIndices: [], codeBodies: [], startFunction: null,
    nameSection: null, customSections: [],
  };

  if (buf.length < 8) {
    return failReport(filePath, `file too small for a wasm module (${buf.length} bytes, header is 8 bytes)`, 0);
  }
  if (buf[0] !== 0x00 || buf[1] !== 0x61 || buf[2] !== 0x73 || buf[3] !== 0x6d) {
    return failReport(filePath, 'invalid wasm magic (expected 00 61 73 6d, "\\0asm")', 0);
  }
  const version = buf.readUInt32LE(4);
  if (version !== 1) {
    return failReport(filePath, `unsupported wasm version ${version} (expected 1)`, version);
  }

  let off = 8;
  let error: string | undefined;
  let n = 0;
  while (error === undefined && off < buf.length) {
    n++;
    const id = buf[off];
    off++;
    if (off >= buf.length) {
      error = `section ${n} truncated: unexpected end of file after section id 0x${id.toString(16)}`;
      break;
    }
    const sizeRes = lebU32(buf, off);
    if (sizeRes === null) {
      error = `section ${n} truncated: malformed section size (invalid LEB128)`;
      break;
    }
    off = sizeRes.next;
    const payloadEnd = off + sizeRes.value;

    let recName: string;
    if (id === 0) {
      const cname = readWasmString(buf, off, Math.min(payloadEnd, buf.length));
      recName = cname !== null && cname.value.length > 0 ? `CUSTOM:${cname.value}` : 'CUSTOM';
    } else {
      recName = id < SECTION_NAMES.length ? SECTION_NAMES[id] : `custom/unknown(0x${id.toString(16).toUpperCase().padStart(2, '0')})`;
    }
    st.sections.push({ id, name: recName, size: sizeRes.value, offset: off });

    if (payloadEnd > buf.length) {
      error = `section ${n} (${recName}) truncated: claims ${sizeRes.value} payload bytes, only ${buf.length - off} available`;
      break;
    }

    const r = new SectionReader(buf, off, payloadEnd);
    switch (id) {
      case 0: {
        const cname = readWasmString(buf, off, payloadEnd);
        const name = cname === null ? '' : cname.value;
        if (name === 'name') {
          st.nameSection = parseNameSection(buf, cname === null ? off : cname.next, payloadEnd, note);
        } else {
          st.customSections.push({ name, size: sizeRes.value, offset: off });
          if (name.startsWith('dylink')) note('dynamic linking section present (AOT/shared wasm)', 'info');
        }
        break;
      }
      case 1: parseTypeSection(r, st, note); break;
      case 2: parseImportSection(r, st, note); break;
      case 3: parseFunctionSection(r, st, note); break;
      case 4: parseTableSection(r, st, note); break;
      case 5: parseMemorySection(r, st, note); break;
      case 6: parseGlobalSection(r, st, note); break;
      case 7: parseExportSection(r, st, note); break;
      case 8: parseStartSection(r, st, note); break;
      case 9: parseElementSection(r, st, note); break;
      case 10: parseCodeSection(r, st, note); break;
      case 11: parseDataSection(r, st, note); break;
      case 12:
        if (r.readU32Leb() === null) note('datacount section: malformed count', 'medium');
        break;
      default:
        break; // unknown section id: payload is skipped via payloadEnd
    }
    off = payloadEnd;
  }

  return finalize(st, notes, filePath, error);
}
