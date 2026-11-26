# Omni-Reverser

<div align="center">

**在代码的世界里，没有隐私，没有黑盒。**

_万物逆向拆解引擎 · 纯 Node.js / TypeScript · 零原生依赖 · Win7 也能跑_

</div>

---

Omni-Reverser 是一套「赛博法医」级逆向工程流水线：**魔数嗅探 → 格式拆解 → 隐写检测 → 反混淆/反编译 → AI 辅助语义分析**。
不装 Ghidra，不装 IDA，不编译任何 C++ 引擎。给它任意一个文件，它告诉你这玩意儿到底是什么、藏着什么、想干什么。

## 特性矩阵

| 模块 | 能力 |
|---|---|
| `rev_sniffer` | 40+ 魔数签名的精准类型识别（可执行/压缩包/文档/图片/音视频/固件/取证格式）；后缀伪装一秒识破；ZIP/TAR/GZIP 俄罗斯套娃自动深度解包 |
| `rev_code` | 手写 PE/PE32+ 解析器（导入表/导出表/节区/敏感 API 猎杀）；ELF32/ELF64 解析（节区/段/动态符号/PLT/敏感 libc）；WASM 结构拆解（类型/导入导出/内存/数据段）；JS 反混淆（转义还原/字符串数组旋转破解/IOC 提取/eval 检出） |
| `rev_steg` | PNG 尾部附加数据 + LSB 像素隐写提取；JPEG 结构扫描（EXIF 缩略图/注释/尾部载荷）；零宽字符隐写解码、双向控制符与同形字钓鱼检测 |
| `rev_ai` | 把反混淆产物/结构化报告喂给云端大模型（DeepSeek/OpenAI 兼容），推断「真实意图」；无网/无 key 时自动回退 12 组信号的本地启发式研判，永不报错 |

## 快速开始

```bash
# 环境要求：Node.js >= 18（纯 JS，无原生模块，Win7/8G 内存无压力）
git clone <你的仓库地址> dsh-omni-reverser
cd dsh-omni-reverser
npm install            # 仅安装 typescript（dev）
npm run build          # tsc → dist/
npm run smoke          # 自检：生成 13 类样本并断言全链路
node dist/cli.js help  # 用法
```

## CLI 速览

```bash
omni sniff  suspicious.jpg.txt    # 魔数嗅探：后缀改了也没用
omni unpack malware.zip -o out/   # 套娃解包（ZIP 里套 ZIP 里套 TAR）
omni pe     sample.exe            # 导入表 + 敏感 API（VirtualAlloc/socket…）
omni elf    sample.elf            # 节区/段/动态链接/PLT 符号
omni wasm   sample.wasm           # 函数签名/导入导出/数据段
omni js     obfuscated.js         # 反混淆：字符串还原 + IOC 提取
omni steg   image.png             # 尾部载荷 / LSB 隐写
omni uni    notes.txt             # 零宽字符 / 同形字 / RTL 伪装
omni ai     obfuscated.js         # AI 语义还原（在线）
omni all    sample.bin --ai       # 全自动流水线 + 最终风险结论
```

关键参数：`--json`（结构化输出）、`-o`（解包落地）、`--api-key`/`--model`/`--base-url`（AI 配置）、`--no-unpack`、`--asm`。
Exit code 即风险等级：`0` 良性 · `2` 可疑 · `3` 恶意。

```bash
# AI 语义分析（默认 deepseek-chat，可换 deepseek-v4.1 等模型）
DEEPSEEK_API_KEY=sk-*** omni ai worm.js
omni ai worm.js --base-url https://api.deepai.org/v1 --model deepseek-v4.1
```

## 库式调用

```ts
import { analyzeFile } from 'dsh-omni-reverser';

const report = await analyzeFile('suspect.exe', { unpack: true, ai: true });
console.log(report.risk.level);        // 'malicious' | 'suspicious' | 'benign'
console.log(report.risk.summary);      // Top-3 发现
for (const f of report.allFindings) { /* severity, message */ }
```

每个解析器也可单独使用：`parsePE(buf)`、`parseELF(buf)`、`parseWasm(buf)`、`deobfuscateJs(code)`、`analyzePng(buf)`、`analyzeJpeg(buf)`、`scanInvisibleUnicode(text)`、`sniffBuffer(buf)`、`unpackBuffer(buf, name)`、`analyzeSemantic(code, {apiKey})` ……

## 设计哲学

1. **零原生依赖**——一切二进制解析手写 Buffer 读取，Win7 / 无 compiler 环境的红线绝不越界。
2. **永不 throw**——文件再畸形也返回结构化报告 `{ok:false,error}`；局部损坏只降级对应子解析器。
3. **不执行目标代码**——反混淆全部基于静态 Tokenizer + 自己模拟字符串数组旋转，绝不用 `eval`/`Function` 跑样本。
4. **离线优先**——所有静态分析不联网；AI 层是可选增强，无 key/断网时回退本地启发式。
5. **结论可消费**——统一 findings / risk 评级，CLI exit code 直接表达威胁等级，`--json` 对接自动化流水线。

## 适用场景

- 应急响应 / 取证 triage：快速回答「这文件是啥、有多危险」
- 混淆 JS 恶意脚本分析（窃密器/钓鱼页/挂马代码）
-可疑压缩包「套娃」载荷提取
- 图片隐写与文本零宽字符下毒检测
- 开发与学习：PE/ELF/WASM 文件格式的可读参考实现

## 仓库结构

```
src/
  cli.ts                       命令行入口（npx omni）
  pipeline.ts                  全格式调度 + 风险汇总
  smoke.ts                     自检样本生成与断言
  types.ts                     共享类型
  rev_sniffer/{magic,unpack}.ts
  rev_code/{pe,elf,wasm,js_deobfuscate}.ts
  rev_steg/{png,jpeg,unicode}.ts
  rev_ai/ai.ts
```

## Run

```bash
npm run start
```

## 许可证

MIT — 在代码的世界里，没有隐私，没有黑盒。
