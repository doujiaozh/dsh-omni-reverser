#!/usr/bin/env node
/**
 * Omni-Reverser — CLI (dist/cli.js / `npx omni`)
 *
 * 在代码的世界里，没有隐私，没有黑盒。
 * 用法见 `omni help`。
 */

import { readFile, writeFile, mkdir, stat } from 'node:fs/promises';
import { existsSync } from 'node:fs';
import { join, dirname, basename, extname, resolve } from 'node:path';
import { sniffFile, sniffBuffer } from './rev_sniffer/magic.js';
import { unpackBuffer, extractToDisk } from './rev_sniffer/unpack.js';
import { parsePE } from './rev_code/pe.js';
import { parseELF } from './rev_code/elf.js';
import { parseWasm } from './rev_code/wasm.js';
import { deobfuscateJs, extractIocs } from './rev_code/js_deobfuscate.js';
import { analyzePng } from './rev_steg/png.js';
import { analyzeJpeg } from './rev_steg/jpeg.js';
import { scanInvisibleUnicode, scanInvisibleFile } from './rev_steg/unicode.js';
import { analyzeSemantic, analyzeDisassembly } from './rev_ai/ai.js';
import { analyzeFile } from './pipeline.js';
import { runSmoke } from './smoke.js';

interface ParsedArgs {
  cmd: string;
  positional: string[];
  flags: Record<string, string | boolean>;
}

function parseArgs(argv: string[]): ParsedArgs {
  const flags: Record<string, string | boolean> = {};
  const positional: string[] = [];
  let i = 0;
  while (i < argv.length) {
    const a = argv[i];
    if (a.startsWith('--')) {
      const raw = a.slice(2);
      const eq = raw.indexOf('=');
      if (eq >= 0) {
        flags[raw.slice(0, eq)] = raw.slice(eq + 1);
        i++;
        continue;
      }
      // 支持下一个值：仅当下一段不以 - 开头时
      if (i + 1 < argv.length && !argv[i + 1].startsWith('-')) {
        flags[raw] = argv[i + 1];
        i += 2;
      } else {
        flags[raw] = true;
        i++;
      }
    } else if (a.startsWith('-') && a.length > 1) {
      const raw = a.slice(1);
      if (i + 1 < argv.length && !argv[i + 1].startsWith('-')) {
        flags[raw] = argv[i + 1];
        i += 2;
      } else {
        flags[raw] = true;
        i++;
      }
    } else {
      positional.push(a);
      i++;
    }
  }
  // 子命令本身会作为第一个位置参数被推入，这里剥掉，避免 readTargetFile('pe') 这类误用
  const cmd = argv[0] ?? '';
  if (positional.length && positional[0] === cmd) positional.shift();
  return { cmd, positional, flags };
}

const COLORS = !process.env.NO_COLOR;
function c(code: string, s: string): string {
  return COLORS ? `\x1b[${code}m${s}\x1b[0m` : s;
}
const bold = (s: string) => c('1', s);
const dim = (s: string) => c('2', s);
const red = (s: string) => c('31', s);
const green = (s: string) => c('32', s);
const yellow = (s: string) => c('33', s);
const cyan = (s: string) => c('36', s);
const magenta = (s: string) => c('35', s);

const SEV_STYLE: Record<string, (s: string) => string> = {
  critical: red,
  high: red,
  medium: yellow,
  low: dim,
  info: cyan,
};

function header(title: string): void {
  if (jsonMode) return;
  console.log(`\n${bold(magenta('◆ ' + title))}\n${dim('─'.repeat(Math.max(8, title.length + 4)))}`);
}

let jsonMode = false;
function emit(label: string, body: unknown): void {
  if (jsonMode) return;
  console.log(`${dim(label.padEnd(16))} ${String(body)}`);
}

async function readTargetFile(p: string): Promise<Buffer> {
  if (!existsSync(p)) throw new Error(`file not found: ${p}`);
  return readFile(p);
}

function printFindings(findings: { severity: string; message: string }[]): void {
  if (jsonMode) return;
  if (!findings.length) {
    console.log(`  ${dim('(no findings)')}`);
    return;
  }
  for (const f of findings) {
    const style = SEV_STYLE[f.severity] ?? dim;
    console.log(`  ${style(f.severity.toUpperCase().padEnd(9))} ${f.message}`);
  }
}

const HELP = `${bold('Omni-Reverser')} ${dim('— 万物逆向拆解引擎 v1.0.0')}
${magenta('在代码的世界里，没有隐私，没有黑盒。')}

${bold('命令：')}
  ${cyan('sniff')}  <file>                 魔数嗅探：识别真实类型（即使后缀被改）
  ${cyan('unpack')} <file> [-o dir] [-d N]  自动深度解包（ZIP/TAR/GZIP 俄罗斯套娃）
  ${cyan('pe')}     <file>                 PE/PE32+ 解析：导入表/导出表/节区/敏感 API
  ${cyan('elf')}    <file>                 ELF32/ELF64 解析：节区/段/动态符号/敏感 libc
  ${cyan('wasm')}   <file>                 WASM 拆解：类型表/函数签名/导入导出/数据段
  ${cyan('js')}     <file>                 JS 反混淆：字符串还原/数组旋转/IOC 提取
  ${cyan('steg')}   <image>                隐写检测：附加数据/LSB/EXIF 缩略图
  ${cyan('uni')}    <text>                 不可见 Unicode / 零宽字符 / 同形字扫描
  ${cyan('ai')}     <file> [--asm]         AI 语义还原（接入 deepseek 等云端大模型）
  ${cyan('all')}    <file> [--ai]          完整流水线：嗅探 → 解包 → 深挖 → 结论
  ${cyan('smoke')}  [dir]                  自测：生成样本并验证全链路
  ${cyan('version')}                       版本号

${bold('通用参数：')}
  --json                 只输出 JSON（便于程序化处理）
  -o <dir>               解包/导出目录
  -d / --depth <N>       递归深度
  --api-key <key>        AI 模型密钥（或环境变量 DEEPSEEK_API_KEY）
  --model <name>         模型名（默认 deepseek-chat，可改 deepseek-v4.1 等）
  --base-url <url>       OpenAI 兼容 API 地址
  --no-unpack            all 命令跳过自动解包
  --asm                  ai 命令按汇编语义分析
  --max-bits <N>         PNG LSB 最大提取比特数
  ${dim('NO_COLOR=1 可关闭颜色')}

${bold('示例：')}
  omni sniff suspicious.jpg.txt      # 后缀伪装？一秒识破
  omni unpack malware.zip -o outdir  # 套娃解包
  omni all sample.bin --ai           # 全自动 + AI 意图推断
  DEEPSEEK_API_KEY=sk-*** omni ai obf.js
`;

async function cmdSniff(args: ParsedArgs): Promise<number> {
  const file = args.positional[0];
  if (!file) { console.error(red('error: sniff 需要一个文件参数')); return 1; }
  const head = args.flags['head'] ? Number(args.flags['head']) : undefined;
  const result = await sniffFile(file, head);
  if (jsonMode) { console.log(JSON.stringify(result, null, 2)); return result.primary ? 0 : 2; }
  header(`魔数嗅探 ${file}`);
  if (result.note) emit('备注', dim(result.note));
  emit('真实类型', result.primary ? bold(result.primary.format) : dim('未知'));
  if (result.primary) {
    emit('描述', result.primary.description);
    emit('分类', result.primary.category);
    emit('建议扩展名', result.primary.ext);
    emit('MIME', result.primary.mime);
    emit('匹配置信度', `${(result.primary.confidence * 100).toFixed(0)}% @offset ${result.primary.offset}`);
  }
  emit('磁盘后缀', result.extension || '(无)');
  emit('体积', `${result.size} bytes`);
  emit('熵（前512B）', result.entropy.toFixed(3) + (result.entropy > 7.2 ? ' ' + red('（高熵，疑似压缩/加密）') : ''));
  emit('Hex 头', result.hexHead);
  if (result.mismatch) emit('⚠', red(`后缀 .${result.extension} 与真实类型 ${result.primary?.ext} 不一致（伪装文件！）`));
  if (result.matches.length > 1) {
    emit('其它匹配', result.matches.slice(1).map((m) => m.format).join(', '));
  }
  return result.primary ? 0 : 2;
}

async function cmdUnpack(args: ParsedArgs): Promise<number> {
  const file = args.positional[0];
  if (!file) { console.error(red('error: unpack 需要一个文件参数')); return 1; }
  const buf = await readTargetFile(file);
  const depth = args.flags['d'] || args.flags['depth'];
  const result = unpackBuffer(buf, basename(file), {
    maxDepth: depth ? Number(depth) : 8,
  });
  if (jsonMode) { console.log(JSON.stringify(result, (k, v) => (k === 'buffer' ? `<Buffer ${v?.length ?? 0}B>` : v), 2)); return result.errors.length ? 1 : 0; }
  header(`深度解包 ${file}`);
  emit('条目数', result.entries.length);
  emit('最大深度', result.depth);
  for (const e of result.entries) {
    const tree = e.path.split('/').slice(0, -1).join('/');
    const indent = '  '.repeat(Math.min(e.depth, 6));
    console.log(`${indent}${cyan(basename(e.path))} ${dim(`(${e.size.toLocaleString()}B` + (tree ? ` in ${tree}` : '') + ')')}`);
  }
  for (const err of result.errors) console.log(`  ${yellow('⚠')} ${err}`);
  const outDir = args.flags['o'];
  if (outDir) {
    const r = await extractToDisk(result, resolve(String(outDir)));
    header('落地');
    emit('写入', `${r.written.length} 个文件 → ${resolve(String(outDir))}`);
    for (const err of r.errors) console.log(`  ${red('✗')} ${err}`);
  }
  return result.errors.length ? 1 : 0;
}

async function cmdPe(args: ParsedArgs): Promise<number> {
  const file = args.positional[0];
  if (!file) { console.error(red('error: pe 需要一个文件参数')); return 1; }
  const r = parsePE(await readTargetFile(file), file);
  if (jsonMode) { console.log(JSON.stringify(r, (k, v) => (k === 'buffer' ? undefined : v), 2)); return r.ok ? 0 : 1; }
  header(`PE 解析 ${file}`);
  if (!r.ok) { console.log(`  ${red('✗')} ${r.error}`); return 1; }
  emit('机器类型', r.machine);
  emit('架构', r.is64 ? '64-bit (PE32+)' : '32-bit (PE32)');
  emit('类型', r.dll ? 'DLL' : 'EXE');
  emit('子系统', r.subsystem);
  emit('入口 RVA', r.entryPointRva ? '0x' + r.entryPointRva.toString(16) : '(无)');
  emit('镜像基址', '0x' + r.imageBase.toString(16));
  emit('时间戳', `${r.timestamp ? r.timestampIso : '(伪造/归零)'}`);
  emit('.NET', r.dotnet ? green('是') : '否');
  emit('TLS 回调', r.tls ? yellow('是') : '否');
  emit('节区', r.sections.length);
  for (const s of r.sections) {
    console.log(`    ${s.name.padEnd(9)} VA=0x${s.virtualAddress.toString(16).padStart(6, '0')} VSize=${s.virtualSize} Raw=${s.rawSize}B 熵=${s.entropy.toFixed(2)} ${s.flags.join(' ')}`);
    for (const sus of s.suspicious) console.log(`      ${yellow('⚠')} ${sus}`);
  }
  emit('导入表', `${r.imports.length} 个 DLL`);
  for (const imp of r.imports) {
    console.log(`    ${bold(imp.dll)}${imp.delayImport ? dim(' (delay-load)') : ''} → ${imp.functions.slice(0, 30).join(', ')}${imp.functions.length > 30 ? dim(` …+${imp.functions.length - 30}`) : ''}`);
    if (imp.ordinals.length) console.log(`      ${dim('ordinals: ' + imp.ordinals.join(','))}`);
  }
  if (r.exports.length) {
    emit('导出表', `${r.exports.length} 个（${r.exportDllName ?? ''}）`);
    console.log(`    ${r.exports.slice(0, 20).join(', ')}${r.exports.length > 20 ? dim(' …') : ''}`);
  }
  if (r.suspiciousApis.length) {
    emit('⚠ 敏感 API', `${r.suspiciousApis.length} 处`);
    for (const a of r.suspiciousApis.slice(0, 40)) console.log(`    ${red(a.api.padEnd(28))} [${a.category}] ${dim('from ' + a.dll)}`);
  }
  if (r.overlay) emit('附加数据', yellow(`文件尾部 ${r.overlay.size} bytes overlay @0x${r.overlay.offset.toString(16)}`));
  header('发现');
  printFindings(r.findings);
  return 0;
}

async function cmdElf(args: ParsedArgs): Promise<number> {
  const file = args.positional[0];
  if (!file) { console.error(red('error: elf 需要一个文件参数')); return 1; }
  const r = parseELF(await readTargetFile(file), file);
  if (jsonMode) { console.log(JSON.stringify(r, null, 2)); return r.ok ? 0 : 1; }
  header(`ELF 解析 ${file}`);
  if (!r.ok) { console.log(`  ${red('✗')} ${r.error}`); return 1; }
  emit('类型', `${r.class} ${r.data} · ${r.type}`);
  emit('机器', r.machine);
  emit('入口', r.entry ? '0x' + r.entry.toString(16) : '(无)');
  emit('解释器', r.interpreter ?? dim('(无 — 静态/ stripped)'));
  emit('ABI', r.abi);
  emit('NEEDED', r.needed.length ? r.needed.join(', ') : dim('(无)'));
  if (r.soname) emit('SONAME', r.soname);
  if (r.rpath ?? r.runpath) emit('RPATH/RUNPATH', yellow(`${r.rpath ?? ''} ${r.runpath ?? ''}`));
  emit('节区', String(r.sections.length));
  for (const s of r.sections) {
    console.log(`    ${s.name.padEnd(18)} ${s.typeName.padEnd(10)} addr=0x${s.addr.toString(16)} size=${s.size} ${s.flagNames.join('')}${s.entropy > 7.2 ? ' ' + yellow('熵=' + s.entropy.toFixed(2)) : ''}`);
  }
  emit('段', String(r.segments.length));
  for (const p of r.segments) {
    console.log(`    ${p.typeName.padEnd(12)} vaddr=0x${p.vaddr.toString(16)} filesz=${p.filesz} memsz=${p.memsz} ${p.flagNames.join('')}`);
  }
  if (r.pltImports.length) {
    emit('PLT 导入', `${r.pltImports.length} 个符号`);
    console.log(`    ${r.pltImports.slice(0, 30).join(', ')}${r.pltImports.length > 30 ? dim(' …') : ''}`);
  }
  const showSyms = r.dynamicSymbols.length ? r.dynamicSymbols : r.symbols;
  emit('符号', `${r.dynamicSymbols.length} 动态 / ${r.symbols.length} 静态${r.symbols.length === 0 ? ' ' + dim('(stripped)') : ''}`);
  for (const s of showSyms.slice(0, 25)) {
    console.log(`    ${s.name.padEnd(24)} ${s.bind} ${s.type} val=0x${s.value.toString(16)} size=${s.size}${s.sectionName ? ' ' + dim('<' + s.sectionName + '>') : ''}`);
  }
  if (r.suspiciousApis.length) {
    emit('⚠ 敏感 libc', `${r.suspiciousApis.length} 处`);
    for (const a of r.suspiciousApis.slice(0, 30)) console.log(`    ${red(a.api.padEnd(22))} [${a.category}]`);
  }
  header('发现');
  printFindings(r.findings);
  return 0;
}

async function cmdWasm(args: ParsedArgs): Promise<number> {
  const file = args.positional[0];
  if (!file) { console.error(red('error: wasm 需要一个文件参数')); return 1; }
  const r = parseWasm(await readTargetFile(file), file);
  if (jsonMode) { console.log(JSON.stringify(r, null, 2)); return r.ok ? 0 : 1; }
  header(`WASM 拆解 ${file}`);
  if (!r.ok) { console.log(`  ${red('✗')} ${r.error}`); return 1; }
  emit('版本', 'v' + r.version);
  emit('函数', `${r.functionCount} 定义 / ${r.importedFunctionCount} 导入`);
  if (r.startFunction != null) emit('start 函数', String(r.startFunction));
  if (r.types.length) {
    emit('类型表', `${r.types.length} 个签名`);
    for (const t of r.types.slice(0, 20)) console.log(`    ${dim('f' + t.index)} ${t.formatted}`);
  }
  if (r.imports.length) {
    emit('导入', `${r.imports.length} 个`);
    for (const i of r.imports.slice(0, 30)) console.log(`    ${bold(i.module)}.${cyan(i.field)} ${dim(i.kind + (i.typeIndex != null ? ` (type ${i.typeIndex})` : ''))}`);
  }
  if (r.exports.length) {
    emit('导出', `${r.exports.length} 个`);
    console.log(`    ${r.exports.map((e) => `${e.name}:${e.kind}`).slice(0, 20).join('  ')}`);
  }
  if (r.memories.length) emit('内存', r.memories.map((m) => `min=${m.min}${m.max != null ? `,max=${m.max}` : ''}${m.shared ? ',shared' : ''}`).join(' '));
  if (r.tables.length) emit('表', r.tables.map((t) => `${t.elementType}[${t.min}${t.max != null ? '..' + t.max : ''}]`).join(' '));
  if (r.dataSegments.length) {
    emit('数据段', `${r.dataSegments.length} 个`);
    for (const d of r.dataSegments.slice(0, 10)) console.log(`    ${d.kind}${d.offsetExpr ? ` @${d.offsetExpr}` : ''} ${d.size}B ${dim(JSON.stringify(d.preview.slice(0, 40)))}`);
  }
  if (r.nameSection?.functionNames.length) {
    emit('符号名', r.nameSection.functionNames.slice(0, 15).map((n) => n.name).join(', '));
  }
  if (r.suspicious.length) {
    emit('⚠ 特征', '');
    for (const s of r.suspicious) console.log(`    ${yellow('⚠')} ${s}`);
  }
  header('发现');
  printFindings(r.findings);
  return 0;
}

async function cmdJs(args: ParsedArgs): Promise<number> {
  const file = args.positional[0];
  if (!file) { console.error(red('error: js 需要一个文件参数')); return 1; }
  const code = (await readTargetFile(file)).toString('utf-8');
  const r = deobfuscateJs(code);
  if (jsonMode) { console.log(JSON.stringify(r, null, 2)); return 0; }
  header(`JS 反混淆 ${file}`);
  emit('混淆分数', `${r.stats.obfuscationScore}/100`);
  emit('混淆器指纹', r.obfuscators.length ? r.obfuscators.map((o) => yellow(o)).join(', ') : dim('无明显特征'));
  for (const arr of r.stringArrays) {
    emit('字符串数组', `${arr.name} × ${arr.count}${arr.rotated ? ' ' + yellow('(已旋转还原)') : ''}`);
    console.log(`    ${dim(arr.sample.slice(0, 4).map((s) => JSON.stringify(s)).join(' '))}`);
  }
  if (r.decodedStrings.length) {
    emit('还原字符串', `${r.decodedStrings.length} 条`);
    for (const s of r.decodedStrings.slice(0, 40)) console.log(`    ${dim(String(s.line).padStart(5))} ${s.technique.padEnd(16)} ${JSON.stringify(s.value.slice(0, 90))} ${dim('原: ' + s.original.slice(0, 50))}`);
  }
  const i = r.iocs;
  if (i.urls.length) { emit('URL', ''); for (const u of i.urls.slice(0, 15)) console.log(`    ${red(u)}`); }
  if (i.ips.length) { emit('IP', ''); for (const u of i.ips.slice(0, 15)) console.log(`    ${red(u)}`); }
  if (i.domains.length) emit('域名', i.domains.slice(0, 20).join(', '));
  if (i.emails.length) emit('邮箱', i.emails.slice(0, 10).join(', '));
  if (i.registryKeys.length) { emit('注册表', ''); for (const u of i.registryKeys.slice(0, 10)) console.log(`    ${red(u)}`); }
  if (i.filePaths.length) emit('文件路径', i.filePaths.slice(0, 10).join(' | '));
  if (i.btcAddresses.length) emit('BTC 钱包', i.btcAddresses.slice(0, 5).join(', '));
  if (i.base64Blobs.length) {
    emit('Base64 团块', `${i.base64Blobs.length} 个`);
    for (const b of i.base64Blobs.slice(0, 6)) console.log(`    ${dim(b.encoded.slice(0, 48) + '…')} → ${JSON.stringify(b.decoded.slice(0, 60))}`);
  }
  if (r.evalCalls.length) {
    emit('⚠ 动态执行', `${r.evalCalls.length} 处`);
    for (const e of r.evalCalls.slice(0, 10)) console.log(`    ${dim(String(e.line).padStart(5))} [${e.kind}] ${e.snippet.slice(0, 100)}`);
  }
  if (r.hiddenCode.length) {
    emit('隐藏代码', `${r.hiddenCode.length} 段被还原`);
    for (const h of r.hiddenCode.slice(0, 3)) console.log(`    ${cyan('--- ' + h.kind + ' ---')}\n${h.code.slice(0, 400)}`);
  }
  header('发现');
  printFindings(r.findings);
  if (process.env.OMNI_DUMP_DECODED) void writeFile(file + '.decoded.js', r.decoded).catch(() => undefined);
  return 0;
}

async function cmdSteg(args: ParsedArgs): Promise<number> {
  const file = args.positional[0];
  if (!file) { console.error(red('error: steg 需要一个文件参数')); return 1; }
  const buf = await readTargetFile(file);
  const sniff = sniffBuffer(buf, file);
  const isJpeg = sniff.primary?.format === 'JPEG';
  const r = isJpeg ? analyzeJpeg(buf, file) : analyzePng(buf, file);
  if (jsonMode) { console.log(JSON.stringify(r, null, 2)); return r.ok ? 0 : 1; }
  header(`隐写检测 ${file}`);
  if (!r.ok) { console.log(`  ${red('✗')} ${r.error}`); return 1; }
  if (isJpeg) {
    const j = r as import('./rev_steg/jpeg.js').JpegReport;
    emit('格式', `JPEG${j.progressive ? ' (渐进)' : ''}${j.jfif ? ' JFIF' : ''}${j.exifPresent ? ' EXIF' : ''}`);
    emit('标记', `${j.markers.length} 个`);
    if (j.exifThumbnail) emit('EXIF 缩略图', yellow(`${j.exifThumbnail.size}B @0x${j.exifThumbnail.offset.toString(16)}`));
    if (j.comments.length) { emit('注释', ''); for (const cm of j.comments.slice(0, 8)) console.log(`    ${dim(JSON.stringify(cm.slice(0, 90)))}`); }
    if (j.xmp) emit('XMP', `${j.xmp.length} bytes`);
    if (j.trailingData) {
      emit('⚠ 尾部附加数据', red(`${j.trailingData.size}B @0x${j.trailingData.offset.toString(16)}`));
      console.log(`    ${dim('hex: ' + j.trailingData.hexHead)}`);
      console.log(`    ${dim('preview: ' + j.trailingData.preview.slice(0, 80))}`);
    } else emit('尾部附加数据', green('无'));
    header('发现');
    printFindings(j.findings);
  } else {
    const p = r as import('./rev_steg/png.js').PngReport;
    emit('尺寸', `${p.width}x${p.height} bitDepth=${p.bitDepth} colorType=${p.colorType}${p.interlaced ? ' interlaced' : ''}`);
    emit('块结构', `${p.chunks.length} 个${p.multipleIdat ? dim('（多 IDAT）') : ''}`);
    if (p.trailingData) {
      emit('⚠ 尾部附加数据', red(`${p.trailingData.size}B @0x${p.trailingData.offset.toString(16)}`));
      console.log(`    ${dim('hex: ' + p.trailingData.hexHead)}`);
      console.log(`    ${dim('preview: ' + p.trailingData.preview.slice(0, 80))}`);
    } else emit('尾部附加数据', green('无'));
    if (p.lsb) {
      emit('LSB 通道', `${p.lsb.bytes.length} bytes 提取，可打印率 ${(p.lsb.printableRatio * 100).toFixed(1)}%`);
      if (p.extractedText) emit('LSB 文本', green(JSON.stringify(p.extractedText.slice(0, 120))));
      else emit('LSB 文本', dim('（非文本负载——二进制/加密数据）'));
    } else {
      emit('LSB 通道', dim('不适用（调色板/位深/隔行扫描限制）'));
    }
    const bad = p.chunks.filter((x) => !x.crcOk);
    if (bad.length) emit('⚠ CRC', red(`${bad.length} 个块校验失败`));
    header('发现');
    printFindings(p.findings);
  }
  return 0;
}

async function cmdUni(args: ParsedArgs): Promise<number> {
  const file = args.positional[0];
  if (!file) { console.error(red('error: uni 需要一个文本文件参数')); return 1; }
  const r = await scanInvisibleFile(file);
  if (jsonMode) { console.log(JSON.stringify(r, null, 2)); return r.ok ? 0 : 1; }
  header(`不可见字符扫描 ${file}`);
  if (!r.ok) { console.log(`  ${red('✗')} ${r.error}`); return 1; }
  emit('总字符', r.totalChars.toLocaleString());
  emit('不可见字符', `${r.invisibleCount}（占比 ${(r.invisibleRatio * 100).toFixed(2)}%）`);
  for (const g of r.breakdown) {
    if (g.count) console.log(`    ${dim(g.codePoint)} ${g.name.padEnd(34)} × ${g.count}  首现于第 ${g.firstLine} 行`);
  }
  if (r.bidiControls.length) {
    emit('⚠ 双向控制符', red(`${r.bidiControls.reduce((a, g) => a + g.count, 0)} 个（U+202A-E 系列，渲染伪装风险）`));
    for (const g of r.bidiControls) if (g.count) console.log(`    ${dim(g.codePoint)} ${g.name} × ${g.count}`);
  }
  if (r.payload) {
    emit('⚠ 零宽隐写', red('命中！'));
    console.log(`    ${dim('映射: ' + r.payload.mapping)}`);
    console.log(`    ${dim('比特: ' + r.payload.bits.slice(0, 96) + (r.payload.bits.length > 96 ? '…' : ''))}`);
    console.log(`    ${green('解码: ' + JSON.stringify(r.payload.decoded.slice(0, 120)))}`);
  }
  if (r.homoglyphWarnings.length) {
    emit('⚠ 同形字', yellow(`${r.homoglyphWarnings.length} 个混合脚本词（钓鱼/伪装）`));
    for (const w of r.homoglyphWarnings.slice(0, 10)) console.log(`    ${w.word} ${dim(w.detail)}`);
  }
  header('发现');
  printFindings(r.findings);
  return 0;
}

async function cmdAi(args: ParsedArgs): Promise<number> {
  const file = args.positional[0];
  if (!file) { console.error(red('error: ai 需要文件参数')); return 1; }
  const text = (await readTargetFile(file)).toString('utf-8');
  const opts = {
    apiKey: args.flags['api-key'] ? String(args.flags['api-key']) : undefined,
    model: args.flags['model'] ? String(args.flags['model']) : undefined,
    baseUrl: args.flags['base-url'] ? String(args.flags['base-url']) : undefined,
  };
  const r = args.flags['asm']
    ? await analyzeDisassembly(text, opts)
    : await analyzeSemantic(text, opts);
  if (jsonMode) { console.log(JSON.stringify(r, null, 2)); return r.ok ? 0 : 1; }
  header(`AI 语义还原 ${file}`);
  emit('模型', `${r.model}${r.offline ? dim(' (本地启发式)') : ''}`);
  emit('提供方', r.provider);
  if (r.error) emit('备注', yellow(r.error));
  emit('意图', r.intent);
  emit('风险', r.risk === 'malicious' ? red(r.risk) : r.risk === 'suspicious' ? yellow(r.risk) : r.risk === 'benign' ? green(r.risk) : r.risk);
  emit('置信度', r.confidence);
  if (r.indicators.length) {
    emit('指标', '');
    for (const ind of r.indicators.slice(0, 20)) console.log(`    ${yellow('•')} ${ind}`);
  }
  emit('建议', r.recommendation);
  return r.ok ? 0 : 1;
}

function dumpResultTree(r: import('./pipeline.js').PipelineResult, indent = ''): void {
  if (jsonMode) return;
  const riskColor = r.risk.level === 'malicious' ? red : r.risk.level === 'suspicious' ? yellow : green;
  console.log(`${indent}${bold(basename(r.file))} ${dim('(' + r.sniff.primary?.format ?? 'unknown)' + ' · ' + r.sniff.size + 'B')} → ${riskColor(r.risk.level.toUpperCase())}${r.risk.score ? dim(' score=' + r.risk.score) : ''}`);
  if (r.unpack?.entries.length) {
    for (const e of r.unpack.entries) {
      console.log(`${indent}  ${cyan(e.path)} ${dim(`(${e.size}B d${e.depth})`)}`);
    }
  }
  if (r.children.length) {
    for (const c of r.children) dumpResultTree(c, indent + '  ');
  }
}

async function cmdAll(args: ParsedArgs): Promise<number> {
  const file = args.positional[0];
  if (!file) { console.error(red('error: all 需要一个文件参数')); return 1; }
  const useAi = args.flags['ai'] === true || args.flags['ai'] != null;
  const aiOpts: { apiKey?: string; model?: string; baseUrl?: string } =
    typeof args.flags['ai'] === 'string' ? { apiKey: String(args.flags['ai']) } : {};
  if (args.flags['api-key']) aiOpts.apiKey = String(args.flags['api-key']);
  if (args.flags['model']) aiOpts.model = String(args.flags['model']);
  if (args.flags['base-url']) aiOpts.baseUrl = String(args.flags['base-url']);
  const outDir = args.flags['o'];
  const r = await analyzeFile(file, {
    unpack: args.flags['no-unpack'] !== true,
    extractDir: outDir ? resolve(String(outDir)) : undefined,
    ai: useAi ? (Object.keys(aiOpts).length ? aiOpts : true) : undefined,
  });
  if (jsonMode) {
    console.log(JSON.stringify(r, (k, v) => (v instanceof Uint8Array || (v && v.type === 'Buffer') ? undefined : v), 2));
  } else {
    header(`全管线分析 ${file}`);
    emit('真实类型', r.sniff.primary?.format ?? dim('未知'));
    emit('体积', `${r.sniff.size} bytes`);
    if (r.sniff.mismatch) emit('⚠', red(`后缀 .${r.sniff.extension} 与真实类型不符`));
    header('文件树 / 解包');
    dumpResultTree(r);
    if (r.pe) printModuleFindings('PE', r.pe);
    if (r.elf) printModuleFindings('ELF', r.elf);
    if (r.wasm) printModuleFindings('WASM', r.wasm);
    if (r.js) printModuleFindings('JS 反混淆', r.js);
    if (r.png) printModuleFindings('PNG 隐写', r.png);
    if (r.jpeg) printModuleFindings('JPEG 隐写', r.jpeg);
    if (r.unicode) printModuleFindings('Unicode', r.unicode);
    if (r.ai) {
      header('AI 语义还原');
      emit('模型', `${r.ai.model}${r.ai.offline ? dim(' (本地)') : ''}`);
      emit('意图', r.ai.intent);
      emit('风险', r.ai.risk);
      emit('建议', r.ai.recommendation);
      if (r.ai.error) emit('备注', r.ai.error);
    }
    const riskColor = r.risk.level === 'malicious' ? red : r.risk.level === 'suspicious' ? yellow : green;
    header('最终结论');
    console.log(`  ${bold(riskColor(r.risk.level.toUpperCase()))} ${dim(`score=${r.risk.score}`)}`);
    console.log(`  ${dim(r.risk.summary.slice(0, 400))}`);
    const all = r.allFindings.slice(0, 12);
    if (all.length) {
      console.log(`\n  ${bold('Top 发现:')}`);
      printFindings(all);
    }
    if (outDir) emit('解包落地', resolve(String(outDir)));
  }
  return r.risk.level === 'malicious' ? 3 : r.risk.level === 'suspicious' ? 2 : 0;
}

function printModuleFindings(label: string, mod: { ok?: boolean; error?: string; findings?: { severity: string; message: string }[] }): void {
  if (jsonMode) return;
  header(`${label} 详情`);
  if (!mod.ok) { console.log(`  ${red('✗')} ${mod.error}`); return; }
  printFindings(mod.findings ?? []);
}

async function main(): Promise<void> {
  const argv = process.argv.slice(2);
  if (argv.length === 0) {
    console.log(HELP);
    process.exit(0);
  }
  const args = parseArgs(argv);
  if (args.flags['json'] === true) jsonMode = true;
  try {
    let code = 0;
    switch (args.cmd) {
      case 'help': case '--help': case '-h':
        console.log(HELP); break;
      case 'version': case '-v': case '--version': {
        console.log('Omni-Reverser v1.0.0');
        break;
      }
      case 'sniff': code = await cmdSniff(args); break;
      case 'unpack': code = await cmdUnpack(args); break;
      case 'zip': code = await cmdUnpack(args); break;
      case 'pe': code = await cmdPe(args); break;
      case 'elf': code = await cmdElf(args); break;
      case 'wasm': code = await cmdWasm(args); break;
      case 'js': case 'deobf': code = await cmdJs(args); break;
      case 'steg': case 'image': code = await cmdSteg(args); break;
      case 'uni': case 'unicode': case 'zwsp': code = await cmdUni(args); break;
      case 'ai': case 'why': code = await cmdAi(args); break;
      case 'all': case 'full': case 'x': code = await cmdAll(args); break;
      case 'smoke': code = await runSmoke(args.positional[0] ?? join(dirname(process.argv[1] ?? ''), '..', 'examples')); break;
      case 'ioc': {
        const f = args.positional[0];
        if (!f) { console.error(red('error: ioc 需要文件参数')); code = 1; break; }
        const iocs = extractIocs((await readTargetFile(f)).toString('utf-8'));
        console.log(JSON.stringify(iocs, null, 2));
        break;
      }
      default:
        console.error(red(`未知命令: ${args.cmd}\n运行 omni help 查看用法`));
        code = 1;
    }
    process.exitCode = code;
  } catch (e) {
    if (jsonMode) console.log(JSON.stringify({ ok: false, error: String(e) }));
    else console.error(red(`✗ ${String(e)}`));
    process.exitCode = 1;
  }
}

await main();
