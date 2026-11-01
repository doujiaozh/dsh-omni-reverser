/**
 * Omni-Reverser — 全格式逆向流水线 (pipeline.ts)
 *
 * 把 rev_sniffer / rev_code / rev_steg / rev_ai 串成一条「魔数嗅探 -> 自动解包 ->
 * 针对格式深挖 -> 汇总风险结论」的完整链路。给一个文件，还你一个世界。
 */

import { readFile } from 'node:fs/promises';
import { basename, extname, resolve } from 'node:path';
import { sniffFile, sniffBuffer } from './rev_sniffer/magic.js';
import {
  unpackBuffer,
  extractToDisk,
  isArchiveBuffer,
} from './rev_sniffer/unpack.js';
import { parsePE } from './rev_code/pe.js';
import { parseELF } from './rev_code/elf.js';
import { parseWasm } from './rev_code/wasm.js';
import { deobfuscateJs } from './rev_code/js_deobfuscate.js';
import { analyzePng } from './rev_steg/png.js';
import { analyzeJpeg } from './rev_steg/jpeg.js';
import { scanInvisibleUnicode } from './rev_steg/unicode.js';
import {
  analyzeSemantic,
  analyzeBinaryReport,
  localHeuristic,
} from './rev_ai/ai.js';
import type { Finding, Severity, SniffResult } from './types.js';
import type { UnpackResult } from './rev_sniffer/unpack.js';
import type { PeReport } from './rev_code/pe.js';
import type { ElfReport } from './rev_code/elf.js';
import type { WasmReport } from './rev_code/wasm.js';
import type { JsDeobfResult } from './rev_code/js_deobfuscate.js';
import type { PngReport } from './rev_steg/png.js';
import type { JpegReport } from './rev_steg/jpeg.js';
import type { UnicodeScanResult } from './rev_steg/unicode.js';
import type { AiOptions, AiVerdict } from './rev_ai/ai.js';

const SEVERITY_WEIGHT: Record<Severity, number> = {
  critical: 10,
  high: 5,
  medium: 2,
  low: 1,
  info: 0,
};

export type RiskLevel = 'benign' | 'suspicious' | 'malicious' | 'unknown';

export interface PipelineOptions {
  /** 自动深度解包（默认 true）。 */
  unpack?: boolean;
  /** 解包产物落地目录；不给则只做内存分析。 */
  extractDir?: string;
  /** 递归分析子条目的最大深度（默认 3）。 */
  maxDepth?: number;
  /** 附加 AI 语义推断；传 true 用默认配置，传对象可覆盖 api/model 等。 */
  ai?: boolean | AiOptions;
  /** 单文件最大读取字节（防御，默认 512MB）。 */
  maxBytes?: number;
}

export interface PipelineResult {
  file: string;
  sniff: SniffResult;
  unpack: UnpackResult | null;
  /** 解包后的每个子条目对应一条子结果。 */
  children: PipelineResult[];
  pe?: PeReport;
  elf?: ElfReport;
  wasm?: WasmReport;
  js?: JsDeobfResult;
  png?: PngReport;
  jpeg?: JpegReport;
  unicode?: UnicodeScanResult;
  ai?: AiVerdict;
  /** 本文件自身的发现（不含子条目）。 */
  findings: Finding[];
  /** 全部发现（含子条目，按严重度排序）。 */
  allFindings: Finding[];
  risk: { level: RiskLevel; score: number; summary: string };
  error?: string;
}

function riskFromFindings(findings: Finding[]): PipelineResult['risk'] {
  let score = 0;
  for (const f of findings) score += SEVERITY_WEIGHT[f.severity] ?? 0;
  const level: RiskLevel =
    score >= 30 ? 'malicious' : score >= 10 ? 'suspicious' : score > 0 ? 'benign' : 'unknown';
  const ranking: Severity[] = ['critical', 'high', 'medium', 'low', 'info'];
  const sorted = [...findings].sort(
    (a, b) => ranking.indexOf(a.severity) - ranking.indexOf(b.severity),
  );
  const top = sorted.slice(0, 3).map((f) => `[${f.severity}] ${f.message}`);
  return {
    level,
    score,
    summary: top.length ? top.join(' | ') : 'no findings',
  };
}

const TEXTY_EXT = new Set([
  'js', 'mjs', 'cjs', 'ts', 'jsx', 'tsx', 'json', 'txt', 'md', 'htm', 'html',
  'css', 'xml', 'svg', 'csv', 'log', 'py', 'sh', 'bat', 'ps1', 'vbs', 'lua',
  'go', 'rs', 'c', 'h', 'cpp', 'php', 'rb', 'java', 'yml', 'yaml', 'ini', 'toml',
]);

/** 快速判断 buffer 是否大体是可读文本（UTF-8 / ASCII）。 */
function looksLikeText(buf: Buffer): boolean {
  const sample = buf.subarray(0, Math.min(buf.length, 4096));
  if (sample.length === 0) return false;
  let printable = 0;
  for (const b of sample) {
    if (b === 0x09 || b === 0x0a || b === 0x0d) { printable++; continue; }
    if (b >= 0x20 && b !== 0x7f) { printable++; continue; }
  }
  return printable / sample.length > 0.9;
}

/** 对内存里的一个 buffer 做全格式深挖。 */
async function analyzeBuffer(
  buf: Buffer,
  name: string,
  depth: number,
  opts: PipelineOptions,
): Promise<PipelineResult> {
  const sniff = sniffBuffer(buf, name);
  const result: PipelineResult = {
    file: name,
    sniff,
    unpack: null,
    children: [],
    findings: [],
    allFindings: [],
    risk: { level: 'unknown', score: 0, summary: 'not analyzed' },
  };

  const fmt = sniff.primary?.format ?? '';
  const ext = sniff.primary?.ext ?? extname(name).slice(1).toLowerCase();

  try {
    if (/PE32|PE\(DOS\)|^PE/.test(fmt)) {
      result.pe = parsePE(buf, name);
      if (!result.pe.ok) result.error = result.pe.error;
    } else if (fmt.startsWith('ELF')) {
      result.elf = parseELF(buf, name);
      if (!result.elf.ok) result.error = result.elf.error;
    } else if (fmt === 'WASM') {
      result.wasm = parseWasm(buf, name);
      if (!result.wasm.ok) result.error = result.wasm.error;
    } else if (fmt === 'PNG') {
      result.png = analyzePng(buf, name);
      if (!result.png.ok) result.error = result.png.error;
    } else if (fmt === 'JPEG') {
      result.jpeg = analyzeJpeg(buf, name);
      if (!result.jpeg.ok) result.error = result.jpeg.error;
    }
  } catch (e) {
    result.error = `deep parser crashed: ${String(e)}`;
  }

  // 文本类：JS 反混淆 + 不可见字符扫描
  const isText =
    sniff.primary?.category === 'script' ||
    sniff.primary?.category === 'document' ||
    TEXTY_EXT.has(ext) ||
    looksLikeText(buf);
  if (isText) {
    try {
      const code = buf.toString('utf-8');
      result.js = deobfuscateJs(code);
      result.unicode = scanInvisibleUnicode(code, name);
    } catch (e) {
      result.error = result.error
        ? `${result.error}; text analysis failed: ${String(e)}`
        : `text analysis failed: ${String(e)}`;
    }
  }

  // 汇总本文件的发现
  const own: Finding[] = [];
  const reports: object[] = [];
  for (const r of [result.pe, result.elf, result.wasm, result.js?.findings && result, result.png, result.jpeg]) {
    if (r && (r as { findings?: Finding[] }).findings) {
      own.push(...((r as { findings: Finding[] }).findings));
      reports.push(r);
    }
  }
  if (result.unicode?.findings) own.push(...result.unicode.findings);
  result.findings = own;

  // 自动解包（俄罗斯套娃）
  if (opts.unpack !== false && depth < (opts.maxDepth ?? 3) && isArchiveBuffer(buf)) {
    try {
      const unpacked = unpackBuffer(buf, basename(name), {
        maxDepth: 6,
        maxTotalBytes: 128 * 1024 * 1024,
        maxEntries: 2000,
      });
      result.unpack = unpacked;
      if (opts.extractDir) {
        extractToDisk(unpacked, opts.extractDir).catch(() => undefined);
      }
      for (const entry of unpacked.entries) {
        if (entry.path.endsWith('/') || entry.buffer.length === 0) continue;
        try {
          const child = await analyzeBuffer(
            entry.buffer,
            entry.path,
            depth + 1,
            { ...opts, unpack: depth + 1 < (opts.maxDepth ?? 3) - 1 },
          );
          result.children.push(child);
        } catch {
          /* 单条目失败不阻断流水线 */
        }
      }
    } catch (e) {
      result.error = `unpack failed: ${String(e)}`;
    }
  }

  // AI 语义推断（可选）
  if (opts.ai) {
    const aiOpts: AiOptions = typeof opts.ai === 'object' ? opts.ai : {};
    try {
      if (result.js) {
        result.ai = await analyzeSemantic(result.js.decoded, aiOpts);
      } else if (reports.length > 0) {
        const merged: Record<string, unknown> = {
          file: name,
          detected: fmt,
          reports: reports.map((r) => {
            const copy: Record<string, unknown> = { ...r };
            // 去掉大 buffer 引用，避免把巨无霸字节塞给模型
            for (const key of Object.keys(copy)) {
              const v = copy[key];
              if (v instanceof Uint8Array || (v && v.constructor && v.constructor.name === 'Buffer')) {
                delete copy[key];
              }
            }
            return copy;
          }),
        };
        result.ai = await analyzeBinaryReport(merged, aiOpts);
      } else {
        result.ai = localHeuristic(buf.toString('utf-8'));
      }
    } catch (e) {
      result.ai = {
        ok: false,
        offline: true,
        model: 'omni-local-heuristic-1.0',
        provider: 'local',
        intent: 'AI 分析失败',
        risk: 'unknown',
        confidence: 'low',
        indicators: [],
        recommendation: String(e),
        raw: String(e),
      };
    }
  }

  // 全量发现（含子条目）
  const all = [...own];
  for (const c of result.children) all.push(...c.allFindings.slice(0, 200));
  result.allFindings = all;
  result.risk = riskFromFindings(all);
  return result;
}

/**
 * 对磁盘上的一个文件执行完整 Omni-Reverser 流水线。
 *
 * ```ts
 * const report = await analyzeFile('suspect.exe');
 * console.log(report.risk.level); // 'malicious' | 'suspicious' | ...
 * ```
 */
export async function analyzeFile(
  filePath: string,
  opts: PipelineOptions = {},
): Promise<PipelineResult> {
  const abs = resolve(filePath);
  let buf: Buffer;
  try {
    buf = await readFile(abs);
  } catch (e) {
    const sniff: SniffResult = {
      file: abs,
      size: 0,
      extension: extname(abs).slice(1).toLowerCase(),
      matches: [],
      primary: null,
      mismatch: false,
      entropy: 0,
      hexHead: '',
      note: `unreadable: ${String(e)}`,
    };
    return {
      file: abs,
      sniff,
      unpack: null,
      children: [],
      findings: [],
      allFindings: [{ severity: 'high', message: `cannot read file: ${String(e)}` }],
      risk: { level: 'unknown', score: 5, summary: 'unreadable file' },
      error: String(e),
    };
  }
  const maxBytes = opts.maxBytes ?? 512 * 1024 * 1024;
  if (buf.length > maxBytes) buf = buf.subarray(0, maxBytes);

  const result = await analyzeBuffer(buf, basename(abs), 0, opts);
  result.file = abs;
  return result;
}

/** 仅做魔数嗅探的快捷入口（兼容 SniffResult 的 promise 版本）。 */
export async function quickSniff(filePath: string): Promise<SniffResult> {
  return sniffFile(filePath);
}
