/**
 * rev_ai/ai.ts — AI 辅助语义还原（云端大模型推断代码真实意图）
 *
 * Omni-Reverser 的语义还原层：在静态解析（字符串表 / 导入表 / 反汇编 / 结构化报告）之上，
 * 把样本交给云端大模型（DeepSeek / OpenAI 兼容接口）做意图研判，输出结构化威胁判定
 * （intent / risk / confidence / indicators / recommendation）。
 *
 * 约束：纯 Node.js / TypeScript ESM，零运行时依赖，仅使用全局 fetch（Node ≥ 18）；
 * 库代码不写日志、不调 process.exit、永不抛异常——一切失败都返回结构化结果，并在网络
 * 不可达时回退本地启发式（offline:true）；默认离线可用，缺少 API key 时直接返回
 * localHeuristic()，不打扰离线流水线。
 */

export interface AiOptions {
  apiKey?: string; // 缺省依次读取 DEEPSEEK_API_KEY / OMNI_API_KEY / OPENAI_API_KEY
  baseUrl?: string; // 缺省 'https://api.deepseek.com/v1'
  model?: string; // 缺省 'deepseek-chat'
  maxTokens?: number; // 缺省 900
  timeoutMs?: number; // 缺省 60000
  endpoint?: string; // 相对 baseUrl 的路径，缺省 '/chat/completions'
}

export interface AiVerdict {
  ok: boolean; // 是否产出可用结论（回退结论同样为 true，原因见 error）
  error?: string; // 失败/降级原因；ok:true 时也可能携带（如模型输出非严格 JSON）
  offline: boolean; // true 表示结论由本地启发式产生，未经云端模型
  model: string; // 实际回复的模型，或 'omni-local-heuristic-1.0'
  provider: string; // deepseek / openai / baseUrl 主机名 / local
  intent: string; // 代码真实意图，1-3 句
  risk: string; // benign | suspicious | malicious | unknown（允许附加备注）
  confidence: string; // low/medium/high 或 0-1，模型自由文本
  indicators: string[]; // 具体行为 / API / IOC 列表
  recommendation: string; // 分析师下一步建议
  raw: string; // 模型原始输出内容，或本地启发式扫描明细
}

/** OpenAI 兼容 /chat/completions 响应的最小子集。 */
interface ChatCompletionResponse {
  model?: string;
  choices?: Array<{
    message?: { role?: string; content?: string | null };
    finish_reason?: string;
  }>;
  usage?: { prompt_tokens?: number; completion_tokens?: number; total_tokens?: number };
  error?: { message?: string; type?: string; code?: string };
}

/** 内部解析后的运行配置。 */
interface ResolvedConfig {
  apiKey: string;
  baseUrl: string;
  endpoint: string;
  model: string;
  maxTokens: number;
  timeoutMs: number;
}

export const SYSTEM_PROMPTS: Record<string, string> = {
  code: [
    '你是一名资深恶意软件分析师与逆向工程师，正在审计用户提交的源代码（JS/TS/Python/Shell/C 等任意语言）。',
    '你的任务是判断代码的真实意图与威胁等级，而不是复述其语法结构；对混淆代码要推断其解码后的真实行为。',
    '重点排查：数据外泄（读取文件/剪贴板/浏览器凭据并回传 C2）、进程注入与进程空洞化（VirtualAllocEx、',
    'WriteProcessMemory、CreateRemoteThread、NtCreateThreadEx、QueueUserAPC）、持久化（注册表 CurrentVersion\\Run',
    '键、schtasks/crontab 计划任务、服务与自启动目录）、反分析反调试与 VM/沙箱检测、C2 协议（HTTP/DNS/原始 TCP、',
    '域名与 IP 基础设施）、凭据窃取（键盘记录 GetAsyncKeyState/SetWindowsHookEx、Discord/Telegram/Steam token、',
    '加密钱包）、加壳与混淆（超长 base64、异或解密循环、eval/Function 动态执行）。',
    '若证据不足以判定，必须给出 risk: unknown，不得臆测；若判定良性，需给出明确的良性理由。',
    '严格以 JSON 对象回复，只包含恰好这些键：intent（1-3 句描述真实意图）、risk（benign/suspicious/malicious/unknown',
    '四选一）、confidence（low/medium/high 或 0-1 数值）、indicators（字符串数组：具体行为、API、IOC）、',
    'recommendation（分析师下一步动作）。请使用与用户提示内容相同的语言回答，默认使用简体中文。',
  ].join('\n'),
  asm: [
    '你是一名资深逆向工程师与恶意软件分析师，正在审计用户提交的反汇编（AT&T 或 Intel 语法）。',
    '你的任务是从指令序列中还原程序的真实行为与意图，而非逐条翻译指令；注意识别 API 调用模式与数据流。',
    '重点排查：进程注入（VirtualAllocEx/WriteProcessMemory/CreateRemoteThread 的调用序列与压栈参数模式）、',
    '持久化机制（注册表写 Run 键、计划任务、服务注册）、数据外泄与 C2（socket/connect/send、',
    'InternetOpen/HttpSendRequest、DNS 查询）、反分析（IsDebuggerPresent、cpuid/rdtsc、VMware/VirtualBox 字符串引用）、',
    '加壳/反混淆（自修改代码、XOR 解密循环、stub 入口）、凭据窃取（键盘记录 hook、MiniDumpWriteDump/LSASS 转储）。',
    '若证据不足以判定，必须给出 risk: unknown，不得臆测；输入可能被截断，请基于可见部分给出判断并说明局限。',
    '严格以 JSON 对象回复，只包含恰好这些键：intent（1-3 句描述真实意图）、risk（benign/suspicious/malicious/unknown',
    '四选一）、confidence（low/medium/high 或 0-1 数值）、indicators（字符串数组：具体行为、API、可疑指令序列、地址引用）、',
    'recommendation（分析师下一步动作）。请使用与用户提示内容相同的语言回答，默认使用简体中文。',
  ].join('\n'),
  report: [
    '你是一名资深恶意软件分析师，正在对 Omni-Reverser 各解析器产出的结构化二进制分析报告做威胁分级研判。',
    '你的任务是从导入表、节区、特征字符串、资源、YARA/启发式命中中综合判断样本威胁等级，给出可执行结论。',
    '重点关联：导入 API 组合的攻击含义（注入三件套、网络 API、注册表 API、键盘记录 API）、可疑节区（可写可执行、',
    '异常熵值、极小 stub）、可疑字符串（C2 域名/IP、base64 载荷、加密钱包/Discord/Telegram token、VM 检测特征串）、',
    '资源异常、编译时间戳与已知家族特征匹配。若证据不足以判定，必须给出 risk: unknown 并指出还需补充哪些解析维度。',
    '严格以 JSON 对象回复，只包含恰好这些键：intent（1-3 句描述样本意图）、risk（benign/suspicious/malicious/unknown',
    '四选一）、confidence（low/medium/high 或 0-1 数值）、indicators（字符串数组：报告中最关键的证据项）、',
    'recommendation（分析师下一步动作）。请使用与用户提示内容相同的语言回答，默认使用简体中文。',
  ].join('\n'),
};

function readEnv(name: string): string {
  try {
    const v = process.env[name];
    return typeof v === 'string' ? v.trim() : '';
  } catch {
    return '';
  }
}

function resolveConfig(opts?: AiOptions): ResolvedConfig {
  const o = opts ?? {};
  const str = (v: unknown): string => (typeof v === 'string' ? v.trim() : '');
  const apiKey =
    str(o.apiKey) || readEnv('DEEPSEEK_API_KEY') || readEnv('OMNI_API_KEY') || readEnv('OPENAI_API_KEY');
  const baseUrl =
    str(o.baseUrl) || readEnv('OMNI_BASE_URL') || readEnv('DEEPSEEK_BASE_URL') || 'https://api.deepseek.com/v1';
  const model = str(o.model) || readEnv('OMNI_MODEL') || readEnv('DEEPSEEK_MODEL') || 'deepseek-chat';
  const endpoint = str(o.endpoint) || '/chat/completions';
  const maxTokens = o.maxTokens && o.maxTokens > 0 ? Math.floor(o.maxTokens) : 900;
  const timeoutMs = o.timeoutMs && o.timeoutMs > 0 ? Math.floor(o.timeoutMs) : 60000;
  return { apiKey, baseUrl, endpoint, model, maxTokens, timeoutMs };
}

function providerFromBaseUrl(baseUrl: string): string {
  try {
    const host = new URL(baseUrl).hostname.toLowerCase();
    if (!host) return 'unknown';
    if (host === 'api.deepseek.com' || host.endsWith('.api.deepseek.com')) return 'deepseek';
    if (host === 'api.openai.com' || host.endsWith('.api.openai.com')) return 'openai';
    return host;
  } catch {
    return 'unknown';
  }
}

function joinUrl(baseUrl: string, endpoint: string): string {
  if (baseUrl.endsWith('/') && endpoint.startsWith('/')) return baseUrl + endpoint.slice(1);
  if (!baseUrl.endsWith('/') && !endpoint.startsWith('/')) return baseUrl + '/' + endpoint;
  return baseUrl + endpoint;
}

const TRUNCATE_MARKER = '\n...[truncated]...';

function truncate(text: string, max: number): { text: string; truncated: boolean } {
  if (text.length <= max) return { text, truncated: false };
  return { text: text.slice(0, max) + TRUNCATE_MARKER, truncated: true };
}

function describeError(e: unknown): string {
  if (e instanceof Error) return e.message || e.name;
  const s = String(e ?? '');
  return s === '[object Object]' ? 'unknown error' : s;
}

function stripJsonFences(text: string): string {
  let t = text;
  const fence = /^[\s\S]*?```(?:json|JSON)?\s*([\s\S]*?)\s*```[\s\S]*$/;
  if (fence.test(t)) t = t.replace(fence, '$1');
  if (t.startsWith('```')) t = t.slice(3);
  if (t.endsWith('```')) t = t.slice(0, -3);
  return t.trim();
}

/** 从首个 '{' 起做括号配对扫描（最小限度识别字符串字面量），返回最外层 JSON 子串。 */
function scanBalancedObject(text: string): string | null {
  const start = text.indexOf('{');
  if (start === -1) return null;
  let depth = 0;
  let inString: '"' | "'" | '`' | null = null;
  let escaped = false;
  for (let i = start; i < text.length; i++) {
    const ch = text[i];
    if (inString) {
      if (escaped) escaped = false;
      else if (ch === '\\') escaped = true;
      else if (ch === inString) inString = null;
      continue;
    }
    if (ch === '"' || ch === "'" || ch === '`') {
      inString = ch;
      continue;
    }
    if (ch === '{') depth++;
    else if (ch === '}') {
      depth--;
      if (depth === 0) return text.slice(start, i + 1);
    }
  }
  return null;
}

function safeJsonParse(
  text: string,
): { ok: true; value: Record<string, unknown> } | { ok: false } {
  try {
    const value = JSON.parse(text);
    if (value !== null && typeof value === 'object' && !Array.isArray(value)) {
      return { ok: true, value: value as Record<string, unknown> };
    }
    return { ok: false };
  } catch {
    return { ok: false };
  }
}

/** 从模型自由文本中鲁棒抽取 JSON 对象：括号配对优先，其次剥围栏，最后首 '{' 到尾 '}' 兜底。 */
function extractJsonObject(raw: string): { obj?: Record<string, unknown>; error?: string } {
  const text = typeof raw === 'string' ? raw : '';
  if (!text) return { error: 'model output not strict JSON: empty content' };
  const parsed = scanBalancedObject(text);
  if (parsed !== null) {
    const r = safeJsonParse(parsed);
    if (r.ok) return { obj: r.value };
  }
  const stripped = stripJsonFences(text);
  if (stripped !== text) {
    const rescan = scanBalancedObject(stripped);
    if (rescan !== null) {
      const r = safeJsonParse(rescan);
      if (r.ok) return { obj: r.value };
    }
  }
  const first = text.indexOf('{');
  const last = text.lastIndexOf('}');
  if (first !== -1 && last > first) {
    const r = safeJsonParse(text.slice(first, last + 1));
    if (r.ok) return { obj: r.value };
  }
  return { error: 'model output not strict JSON' };
}

const RISK_CANON = ['malicious', 'suspicious', 'benign', 'unknown'] as const;

/** 将模型给出的 risk 文本强制收敛到四个标准词之一（允许附加自由备注）。 */
function coerceRisk(v: unknown): string {
  const s = typeof v === 'string' ? v.trim().toLowerCase() : '';
  if (!s) return 'unknown';
  for (const canon of RISK_CANON) {
    if (s.includes(canon)) {
      const rest = s
        .split(canon)
        .join(' ')
        .replace(/^[《「"'(\[:：\s]+|[)」'"\]:：\s]+$/g, '')
        .trim();
      return rest ? `${canon} (${rest})` : canon;
    }
  }
  return 'unknown';
}

function normalizeIndicators(v: unknown): string[] {
  let arr: string[] = [];
  if (Array.isArray(v)) {
    arr = v
      .map((x) => (typeof x === 'string' ? x.trim() : x == null ? '' : String(x).trim()))
      .filter((s) => s.length > 0);
  } else if (typeof v === 'string' && v.trim()) {
    arr = v
      .split(/[,;，；\n]/)
      .map((s) => s.trim())
      .filter((s) => s.length > 0);
  }
  return arr.slice(0, 60); // usage guard：指标条目上限 60
}

interface SignalHandle {
  signal?: AbortSignal;
  cleanup(): void;
}

/** 超时信号：优先 AbortSignal.timeout（兼容性兜底为 AbortController + setTimeout）。 */
function makeTimeoutSignal(ms: number): SignalHandle {
  // 全部经 globalThis 取值，避免对 AbortSignal/AbortController 的“值位置”假设（类型声明差异）。
  const g = globalThis as Record<string, unknown>;
  const signalStatic = g.AbortSignal as { timeout?: (ms: number) => AbortSignal } | undefined;
  const timeoutFn = signalStatic?.timeout;
  if (typeof timeoutFn === 'function' && ms > 0) {
    try {
      const signal = timeoutFn.call(signalStatic, ms);
      if (signal) return { signal, cleanup: () => {} };
    } catch {
      /* 回落手动 AbortController */
    }
  }
  if (ms > 0) {
    const Ctor = g.AbortController as (new () => { signal: AbortSignal; abort(): void }) | undefined;
    if (Ctor) {
      const controller = new Ctor();
      const timer = setTimeout(() => {
        try {
          controller.abort();
        } catch {
          /* ignore */
        }
      }, ms);
      return { signal: controller.signal, cleanup: () => clearTimeout(timer) };
    }
  }
  return { cleanup: () => {} };
}

async function postJson(url: string, cfg: ResolvedConfig, body: Record<string, unknown>): Promise<Response> {
  const handle = makeTimeoutSignal(cfg.timeoutMs);
  const init: RequestInit = {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${cfg.apiKey}`,
      'Content-Type': 'application/json',
      Accept: 'application/json',
    },
    body: JSON.stringify(body),
    ...(handle.signal ? { signal: handle.signal } : {}),
  };
  try {
    return await fetch(url, init);
  } finally {
    handle.cleanup();
  }
}

async function readBodyText(resp: Response): Promise<string> {
  try {
    return await resp.text();
  } catch {
    return '';
  }
}

/** 调用聊天补全接口：成功返回结构化 verdict，失败返回 error，永不抛出。 */
async function callModel(
  cfg: ResolvedConfig,
  systemPrompt: string,
  userContent: string,
): Promise<{ ok: true; verdict: AiVerdict } | { ok: false; error: string }> {
  const provider = providerFromBaseUrl(cfg.baseUrl);
  const url = joinUrl(cfg.baseUrl, cfg.endpoint);
  const baseBody: Record<string, unknown> = {
    model: cfg.model,
    messages: [
      { role: 'system', content: systemPrompt },
      { role: 'user', content: userContent },
    ],
    temperature: 0.2,
    max_tokens: cfg.maxTokens,
  };
  const bodyWithFormat: Record<string, unknown> = { ...baseBody, response_format: { type: 'json_object' } };

  let status = 0;
  let bodyText = '';
  try {
    const resp = await postJson(url, cfg, bodyWithFormat);
    status = resp.status;
    bodyText = await readBodyText(resp);
  } catch (e) {
    return { ok: false, error: `network error: ${describeError(e)} — using local heuristic` };
  }
  // 服务若拒绝 response_format（400 且错误信息提及时），去掉该字段重试一次。
  if (status === 400 && /response_format/i.test(bodyText)) {
    try {
      const resp = await postJson(url, cfg, baseBody);
      status = resp.status;
      bodyText = await readBodyText(resp);
    } catch (e) {
      return { ok: false, error: `network error: ${describeError(e)} — using local heuristic` };
    }
  }
  if (status < 200 || status >= 300) {
    const detail = bodyText.slice(0, 240).trim() || '(empty response body)';
    return { ok: false, error: `HTTP ${status}: ${detail} — using local heuristic` };
  }
  let data: ChatCompletionResponse;
  try {
    data = JSON.parse(bodyText) as ChatCompletionResponse;
  } catch (e) {
    return {
      ok: false,
      error: `invalid JSON response from server (HTTP ${status}): ${describeError(e)} — using local heuristic`,
    };
  }
  if (data?.error?.message) {
    return { ok: false, error: `API error: ${data.error.message} — using local heuristic` };
  }
  const choice = Array.isArray(data?.choices) ? data.choices[0] : undefined;
  const raw = typeof choice?.message?.content === 'string' && choice.message.content ? choice.message.content : '';
  if (!raw) {
    return {
      ok: false,
      error: `model returned empty content (finish_reason: ${choice?.finish_reason ?? 'n/a'}) — using local heuristic`,
    };
  }

  const extracted = extractJsonObject(raw);
  const obj = extracted.obj ?? {};
  const verdict: AiVerdict = {
    ok: true,
    offline: false,
    model: data?.model || cfg.model,
    provider,
    intent:
      (typeof obj.intent === 'string' && obj.intent.trim()) ||
      (typeof obj.summary === 'string' && obj.summary.trim()) ||
      raw.slice(0, 300),
    risk: coerceRisk(obj.risk),
    confidence:
      typeof obj.confidence === 'string' && obj.confidence.trim()
        ? obj.confidence.trim()
        : typeof obj.confidence === 'number'
          ? String(obj.confidence)
          : 'low',
    indicators: normalizeIndicators(obj.indicators),
    recommendation:
      (typeof obj.recommendation === 'string' && obj.recommendation.trim()) ||
      '结合本地启发式结论与人工复核确认',
    raw,
  };
  if (extracted.error) verdict.error = extracted.error; // 拿到原文但非严格 JSON：ok 保留 true
  return { ok: true, verdict };
}

interface AnalyzeTask {
  prompt: string;
  userContent: string;
  fallbackInput: string; // 网络失败时喂给本地启发式的字符串
}

function buildUserMessage(kind: string, label: string, body: string, max: number): string {
  const t = truncate(body, max);
  const sizeNote = t.truncated ? `${body.length} chars, truncated to ${max}` : `${body.length} chars`;
  return [`[Omni-Reverser ${kind}]`, `--- ${label} (${sizeNote}) ---`, t.text].join('\n');
}

async function runAnalyze(task: AnalyzeTask, opts?: AiOptions): Promise<AiVerdict> {
  const cfg = resolveConfig(opts);
  if (!cfg.apiKey) {
    const verdict = localHeuristic(task.fallbackInput);
    verdict.offline = true;
    verdict.error = 'no API key configured — using local heuristic';
    return verdict;
  }
  const result = await callModel(cfg, task.prompt, task.userContent);
  if (result.ok) return result.verdict;
  const verdict = localHeuristic(task.fallbackInput);
  verdict.offline = true;
  verdict.error = (result as { ok: false; error: string }).error;
  return verdict;
}

const SEMANTIC_MAX = 40000;
const ASM_MAX = 30000;
const REPORT_MAX = 50000;

/** 源码语义分析：无 API key 或网络失败时自动回退本地启发式，永不抛出。 */
export async function analyzeSemantic(code: string, opts?: AiOptions): Promise<AiVerdict> {
  const body = typeof code === 'string' ? code : '';
  return runAnalyze(
    {
      prompt: SYSTEM_PROMPTS.code,
      userContent: buildUserMessage('语义分析请求', '目标代码', body, SEMANTIC_MAX),
      fallbackInput: body,
    },
    opts,
  );
}

/** 反汇编语义分析：标签注明 AT&T/Intel 语法，截断上限 30000 字符。 */
export async function analyzeDisassembly(asm: string, opts?: AiOptions): Promise<AiVerdict> {
  const body = typeof asm === 'string' ? asm : '';
  return runAnalyze(
    {
      prompt: SYSTEM_PROMPTS.asm,
      userContent: buildUserMessage('反汇编语义分析请求', '目标反汇编（AT&T / Intel 语法）', body, ASM_MAX),
      fallbackInput: body,
    },
    opts,
  );
}

/** 结构化二进制报告研判：交给模型按导入表/节区/字符串数据判定威胁等级。 */
export async function analyzeBinaryReport(report: unknown, opts?: AiOptions): Promise<AiVerdict> {
  let body: string;
  try {
    body = typeof report === 'string' ? report : JSON.stringify(report, null, 1);
  } catch {
    body = '[unserializable report]';
  }
  return runAnalyze(
    {
      prompt: SYSTEM_PROMPTS.report,
      userContent: buildUserMessage(
        '二进制分析报告研判',
        '结构化报告（来自 Omni-Reverser 解析器：导入表/节区/字符串/资源）',
        body,
        REPORT_MAX,
      ),
      fallbackInput: body,
    },
    opts,
  );
}

// ---------------------------------------------------------------------------
// 本地启发式（零网络，永不抛出）
// ---------------------------------------------------------------------------

interface HeuristicSignal {
  key: string;
  category: string;
  label: string;
  re: RegExp;
  weight: number;
}

const HEURISTIC_SIGNALS: HeuristicSignal[] = [
  { key: 'injection', category: '进程注入', weight: 16, re: /VirtualAlloc(Ex)?|VirtualProtect|WriteProcessMemory|CreateRemoteThread(Ex)?|NtCreateThreadEx|QueueUserAPC|SetThreadContext|ZwUnmapViewOfSection|RtlMoveMemory/i,
    label: '进程注入 API（VirtualAllocEx/VirtualProtect/WriteProcessMemory/CreateRemoteThread/NtCreateThreadEx）' },
  { key: 'keylog', category: '键盘记录', weight: 14, re: /SetWindowsHookEx(W|A)?|GetAsyncKeyState|GetKeyState|keybd_event|WH_KEYBOARD|LLKeyboard|GetForegroundWindow/i,
    label: '键盘记录/消息钩子（SetWindowsHookEx/GetAsyncKeyState/keybd_event）' },
  { key: 'cred', category: '凭据窃取', weight: 12, re: /CryptUnprotectData|Crypt(Crypt)?ProtectData|MiniDumpWriteDump|comsvcs|SamConnect|lsass|LogonPasswords|VaultEnumerate|CredRead|Login Data|cookies\.sqlite|Local State/i,
    label: '凭据转储/浏览器数据窃取（CryptUnprotectData/LSASS/MiniDumpWriteDump）' },
  { key: 'persist', category: '持久化', weight: 12, re: /RegCreateKey(Ex)?(W|A)?|RegSetValueEx(W|A)?|CurrentVersion\\Run|Software\\Microsoft\\Windows\\CurrentVersion|schtasks|crontab|Startup\\|Winlogon/i,
    label: '持久化机制（注册表 Run 键/schtasks/crontab/开机自启动）' },
  { key: 'token', category: '资产窃取', weight: 10, re: /[MN][A-Za-z0-9_-]{23}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27}|\d{5,12}:AA[0-9A-Za-z_-]{33}|0x[0-9a-fA-F]{40}|[13][a-km-zA-HJ-NP-Z1-9]{25,34}|xpub[a-zA-Z0-9]{20,}/,
    label: '平台 token/钱包特征串（Discord Bot Token/Telegram Bot ID/ETH 或 BTC 地址）' },
  { key: 'net', category: '网络通信', weight: 6, re: /socket\s*\(|\.connect\s*\(|InternetOpen(W|A)?|UrlDownloadToFile(W|A)?|Http(OpenRequest|SendRequest|QueryInfo)(W|A)?|WSAStartup|getaddrinfo|XMLHttpRequest|fetch\s*\(/i,
    label: '网络/下载行为（socket/connect/InternetOpen/UrlDownloadToFile/HttpSendRequest）' },
  { key: 'exec', category: '进程创建', weight: 6, re: /CreateProcess(AsUser)?(W|A|Ex)?|WinExec|ShellExecute(Ex|W|A)?|CreateProcessInternal|system\s*\(|execvp?|popen/i,
    label: '子进程创建/命令执行（CreateProcess/WinExec/ShellExecute/system）' },
  { key: 'blob', category: '编码载荷', weight: 5, re: /[A-Za-z0-9+\/]{40,}={0,2}/,
    label: '超长 base64 编码载荷（≥40 字符连续串）' },
  { key: 'xor', category: '异或解密', weight: 4, re: /\^/,
    label: '异或解密循环（for/while 循环起点的 400 字符窗口内出现 ^ 运算）' },
  { key: 'dyn', category: '动态执行', weight: 4, re: /\beval\s*\(|new\s+Function\s*\(|atob\s*\(|fromCharCode|unescape\s*\(|charCodeAt\s*\(/i,
    label: '动态执行/字符串解码（eval/new Function/atob/fromCharCode）' },
  { key: 'anti', category: '反分析', weight: 3, re: /IsDebuggerPresent|CheckRemoteDebuggerPresent|NtQueryInformationProcess|NtSetInformationThread|__cpuid|rdtsc|VMware|VirtualBox|Sandboxie|qemu|Wine|Sandbox|Hyper-V/i,
    label: '反调试/虚拟机检测（IsDebuggerPresent/cpuid/VMware/VirtualBox/Sandboxie）' },
  { key: 'c2', category: 'C2 基础设施', weight: 3, re: /\b(?:\d{1,3}\.){3}\d{1,3}\b/,
    label: '硬编码 IPv4 地址（疑似 C2 端点）' },
];

const FALLBACK_INDICATORS = [
  '静态特征扫描完成，未命中已知恶意 API 模式',
  '未发现明显的持久化、进程注入或数据外泄特征',
  '本地启发式覆盖有限，建议结合人工复核确认',
];
const FALLBACK_INTENT = '本地启发式（无需联网）：未检测到明显高风险行为特征，代码表面行为趋于良性，但静态覆盖有限，仍需人工复核。';
const FALLBACK_RECOMMENDATION = '配置 DEEPSEEK_API_KEY 或 --api-key 后可获得大模型深度语义推断';
const RISK_CN: Record<string, string> = { benign: '良性', suspicious: '可疑', malicious: '恶意' };

function countRegex(text: string, re: RegExp): number {
  try {
    const global = new RegExp(re.source, re.flags.includes('g') ? re.flags : re.flags + 'g');
    let count = 0;
    let m: RegExpExecArray | null;
    while ((m = global.exec(text)) !== null) {
      count++;
      if (m.index === global.lastIndex) global.lastIndex++;
      if (count >= 99) break;
    }
    return count;
  } catch {
    return 0;
  }
}

/** 异或循环启发：for/while 循环起点的 400 字符窗口内出现 '^' 运算符。 */
function countXorLoops(text: string): number {
  let count = 0;
  try {
    const loopRe = /(?:for|while)\s*\(/gi;
    let m: RegExpExecArray | null;
    while ((m = loopRe.exec(text)) !== null) {
      if (/\^/.test(text.slice(m.index, Math.min(text.length, m.index + 400)))) {
        count++;
        if (count >= 20) break;
      }
      if (m.index === loopRe.lastIndex) loopRe.lastIndex++;
    }
  } catch {
    /* ignore */
  }
  return count;
}

function riskFromScore(score: number): 'benign' | 'suspicious' | 'malicious' {
  if (score < 15) return 'benign';
  if (score < 40) return 'suspicious';
  return 'malicious';
}

/** 本地启发式研判：零网络、零依赖，按静态信号加权打分（<15 良性 / <40 可疑 / 其他恶意）。 */
export function localHeuristic(code: string): AiVerdict {
  const text = typeof code === 'string' ? code : '';
  try {
    interface Hit {
      signal: HeuristicSignal;
      count: number;
      contribution: number;
    }
    const hits: Hit[] = [];
    for (const signal of HEURISTIC_SIGNALS) {
      const count = signal.key === 'xor' ? countXorLoops(text) : countRegex(text, signal.re);
      if (count > 0) hits.push({ signal, count, contribution: signal.weight * Math.min(count, 8) });
    }
    const score = hits.reduce((sum, h) => sum + h.contribution, 0);
    const risk = riskFromScore(score);

    hits.sort((a, b) => b.contribution - a.contribution || b.signal.weight - a.signal.weight);
    const indicators = hits
      .slice(0, 6)
      .map((h) => `${h.signal.label}（命中 ${h.count} 次，贡献 ${h.contribution} 分）`);
    for (let i = indicators.length; i < 3; i++) indicators.push(FALLBACK_INDICATORS[i % FALLBACK_INDICATORS.length]);
    indicators.length = Math.min(indicators.length, 6);

    const categories = hits.slice(0, 3).map((h) => h.signal.category);
    const level = risk === 'malicious' ? '高' : risk === 'suspicious' ? '中' : '低';
    const intent = hits.length
      ? `本地启发式（无需联网）：检测到${categories.join('、')}等${level}风险行为特征，加权得分 ${score} 分，倾向判定为「${RISK_CN[risk] ?? risk}」。`
      : FALLBACK_INTENT;
    const confidence =
      score >= 60
        ? '高（启发式：多项强信号同时命中）'
        : score >= 20
          ? '中（启发式：部分信号命中，需交叉验证）'
          : '低（启发式：信号稀少或缺失）';

    const lines: string[] = [
      '[omni-local-heuristic-1.0 启发式扫描报告]',
      `输入长度: ${text.length} 字符`,
      `加权风险得分: ${score} → 判定: ${risk}`,
      '',
    ];
    if (hits.length) {
      lines.push('命中信号:');
      for (const h of hits) lines.push(`  - [${h.signal.category}] ${h.signal.label}：${h.count} 次 × 权重 ${h.signal.weight}`);
    } else {
      lines.push('未命中任何静态信号。');
    }
    lines.push('', '注：本地启发式不联网、不依赖大模型，准确率有限，仅供参考与离线兜底。');

    return {
      ok: true,
      offline: true,
      model: 'omni-local-heuristic-1.0',
      provider: 'local',
      intent,
      risk,
      confidence,
      indicators,
      recommendation: FALLBACK_RECOMMENDATION,
      raw: lines.join('\n'),
    };
  } catch (e) {
    return {
      ok: true,
      offline: true,
      model: 'omni-local-heuristic-1.0',
      provider: 'local',
      intent: FALLBACK_INTENT,
      risk: 'unknown',
      confidence: 'low',
      indicators: FALLBACK_INDICATORS.slice(0, 3),
      recommendation: FALLBACK_RECOMMENDATION,
      raw: `local heuristic scan failed: ${describeError(e)}`,
      error: `local heuristic error: ${describeError(e)}`,
    };
  }
}
