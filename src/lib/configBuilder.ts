import type {
  Hy2BbrProfile,
  NodeTransportConfig,
  ProxyNode,
  RoutingMode,
} from "../types/proxy";
import { ensureUniqueTags, omitUnsupportedCertPinNodes } from "./uriParser";
import { VPN365, vpn365Routes, type Vpn365Endpoint } from "./vpn365";
import {
  CLAUDE_ASSET_HOSTS, CLAUDE_DOMAINS, CLAUDE_INGRESS, CLAUDE_PROCESSES, EASYCONNECT_HOST, PROTECTED_DOMAINS,
  parsePrivacyExceptions, privacyAppPatterns, type PrivacySettings,
} from "./strictPrivacy";

export interface ParsedCustomRuleGroup {
  domains: string[];
  domainSuffixes: string[];
  domainKeywords: string[];
  ipCidrs: string[];
  processNames: string[];
}

export function countCustomRules(group: ParsedCustomRuleGroup): number {
  return (
    group.domains.length +
    group.domainSuffixes.length +
    group.domainKeywords.length +
    group.ipCidrs.length +
    group.processNames.length
  );
}

/**
 * 本地 / 局域网私有域名后缀：优先经本机 hosts 与系统本地 DNS 解析，避免被发往公网 DNS 或代理节点。
 */
export const PRIVATE_LOCAL_SUFFIXES = [
  "localhost",
  "local",
  "lan",
  "home.arpa",
  "internal",
  "intranet",
  "localdomain",
];

/**
 * 内置五大 AI 套件（Antigravity / Cursor / Grok / ChatGPT & Codex / Claude）加速清单：
 * - 已剔除 `agent.exe` / `inno_updater.exe` / `elevate.exe` / `language_server.exe` 等易与第三方软件碰撞的泛用进程名；
 * - 域名规则位于 `geosite-cn` 之上（防止带 `@cn` 标记的登录/更新/风控 CDN 被误判直连掉登录或触发风控）；
 * - 纯海外独立客户端进程（`AI_SUITE_STRICT_PROXY_PROCESSES`：Claude / ChatGPT Desktop / Grok）置於 `adBlock` 与 `geosite-cn` / `geoip-cn` 之上强制走代理（仅次于直连模式、用户强制直连与局域网私网）；
 * - IDE 与编码代理进程（`AI_SUITE_IDE_PROXY_PROCESSES`：Antigravity / Cursor / Codex CLI）采用不区分大小写的 `process_path_regex` 并置于 `geosite-cn` / `geoip-cn` 之后，确保 IDE 内调用国内大模型 API、国内镜像源与国内公网机 0ms 直连，同时未知海外接口自动走代理。
 */
export const AI_SUITE_STRICT_PROXY_PROCESSES = [
  // Claude / Anthropic / Claude Code
  ...CLAUDE_PROCESSES,
  // ChatGPT / OpenAI Desktop & Computer Use
  "ChatGPT.exe",
  "openai.exe",
  "codex-computer-use.exe",
  "codex-computer-use-swift.exe",
  "codex-windows-sandbox-service.exe",
  // Grok (xAI)
  "Grok.exe",
  "grok-windows-x86_64.exe",
  "Grok Bot.exe",
  "GrokBot.exe",
];

export const AI_SUITE_IDE_PROXY_PROCESSES = [
  // Antigravity (Google)
  "Antigravity.exe",
  "AntigravitySetup.exe",
  // Cursor
  "Cursor.exe",
  "cursor-agent.exe",
  "CursorSetup.exe",
  "cursor-cua-sidecar.exe",
  // Codex CLI / Host
  "codex.exe",
  "codex-code-mode-host.exe",
];

export const AI_SUITE_FORCE_PROXY_PROCESSES = [
  ...AI_SUITE_STRICT_PROXY_PROCESSES,
  ...AI_SUITE_IDE_PROXY_PROCESSES,
];

export const AI_SUITE_FORCE_PROXY_DOMAINS = [
  // Antigravity & Google AI / OAuth2 登录 / 自动更新 CDN（防止被 geosite-cn 误判直连导致更新掉登录）
  "antigravity.google",
  "ai.google",
  "labs.google",
  "notebooklm.google",
  "deepmind.google",
  "deepmind.com",
  "googleapis.com",
  "google.com",
  "googleusercontent.com",
  "gstatic.com",
  "ggpht.com",
  "gvt1.com",
  "gvt2.com",
  "gvt3.com",
  "withgoogle.com",
  "google.dev",
  "g.co",
  "pki.goog",
  "1e100.net",
  "accounts.youtube.com",
  "firebaseio.com",
  "firebaseapp.com",
  "web.app",
  "codeium.com",
  "codeiumdata.com",
  // Cursor (IDE / API / 插件市场 / 认证 / 更新)
  "cursor.sh",
  "cursor.com",
  "cursor.so",
  "cursor-cdn.com",
  "cursorapi.com",
  "cursor-aisearch.com",
  "anysphere.co",
  "anysphere.dev",
  "workos.com",
  "stytch.com",
  // Grok & xAI / X OAuth 登录
  "grok.com",
  "grok-sandbox.com",
  "grokusercontent.com",
  "x.ai",
  "xai.com",
  "x.com",
  "twitter.com",
  "twimg.com",
  "t.co",
  // ChatGPT / OpenAI / Codex / Sora / 实时语音 WebRTC & 登录认证
  "openai.com",
  "chatgpt.com",
  "chat.com",
  "oaistatic.com",
  "oaiusercontent.com",
  "sora.com",
  "livekit.cloud",
  "openaicom.imgix.net",
  "auth0.com",
  "arkoselabs.com",
  "funcaptcha.com",
  "statsigapi.net",
  "statsig.com",
  "featuregates.org",
  "prodregistryv2.org",
  "beyondwickedmapping.org",
  "sentry.io",
  "stripe.com",
  "stripe.network",
  "stripecdn.com",
  "sift.com",
  "siftscience.com",
  "intercom.io",
  "intercomcdn.com",
  "intercomassets.com",
  "segment.io",
  "segment.com",
  // Claude / Anthropic / Claude Code
  ...CLAUDE_DOMAINS,
  // Microsoft Copilot（防止被 geosite-cn 中的 bing.com @cn 误判直连锁区）
  "copilot.microsoft.com",
  "sydney.bing.com",
  "edgeservices.bing.com",
  // 登录人机校验、GitHub / Copilot 与 IDE 插件市场（精准限定扩展市场子域，不误伤企业 Azure DevOps）
  "recaptcha.net",
  "hcaptcha.com",
  "challenges.cloudflare.com",
  "github.com",
  "githubcopilot.com",
  "githubusercontent.com",
  "githubassets.com",
  "github.io",
  "ghcr.io",
  "github.dev",
  "open-vsx.org",
  "marketplace.visualstudio.com",
  "gallerycdn.vsassets.io",
];

/**
 * 去广告双规则并集：秋风极低误杀名单 + DustinWin anti-AD（ads.srs）。
 * 路由里 `rule_set` 写成数组，命中任一规则集即视为广告/追踪域名。
 * DustinWin 使用 sing-box v1.14+ 的 binary 规则集（version 5）。
 */
export const ADBLOCK_RULE_SETS = [
  {
    tag: "awavenue-ads",
    format: "source" as const,
    url: "https://raw.githubusercontent.com/TG-Twilight/AWAvenue-Ads-Rule/main/Filters/AWAvenue-Ads-Rule-Singbox.json",
  },
  {
    tag: "dustinwin-ads",
    format: "binary" as const,
    url: "https://github.com/DustinWin/ruleset_geodata/releases/download/sing-box-ruleset/ads.srs",
  },
];
export const ADBLOCK_SAFE_ALLOWLIST_DOMAINS = [
  "alipay.com",
  "alipayobjects.com",
  "tenpay.com",
  "pay.weixin.qq.com",
  "wx.qq.com",
  "weixin.qq.com",
  "unionpay.com",
  "95516.com",
  "login.microsoftonline.com",
  "login.live.com",
  "account.microsoft.com",
  "windowsupdate.com",
  "update.microsoft.com",
  "appleid.apple.com",
  "idmsa.apple.com",
  "push.apple.com",
  "accounts.google.com",
  "recaptcha.net",
  "hcaptcha.com",
  "challenges.cloudflare.com",
  "auth0.com",
  "arkoselabs.com",
  "funcaptcha.com",
  "statsigapi.net",
  "statsig.com",
  "featuregates.org",
  "prodregistryv2.org",
  "beyondwickedmapping.org",
  "stripe.com",
  "stripe.network",
  "stripecdn.com",
  "sift.com",
  "siftscience.com",
  "github.com",
  "githubusercontent.com",
  "npmjs.org",
  "pypi.org",
];

export interface BuildSingBoxConfigInput {
  nodes: ProxyNode[];
  selectedOutbound: string;
  vpn365?: Vpn365Endpoint;
  routingMode: RoutingMode;
  tunMode: boolean;
  forceProxyText: string;
  forceDirectText: string;
  aiSuiteProxyEnabled?: boolean;
  dnsLeakProtection?: boolean;
  adBlockEnabled?: boolean;
  brutalDownMbps?: number;
  brutalUpMbps?: number;
  hy2BbrProfile?: Hy2BbrProfile;
  /** 仅 TUN 打开时生效。立刻返回占位地址，由节点解析真实 IP。 */
  fakeIpEnabled?: boolean;
  mixedPort?: number;
  clashApiPort?: number;
  /** 稳定的 Clash API secret。空字符串表示不写入，仅供不含真实接口的样例配置使用。 */
  clashApiSecret?: string;
  /** 只放行这些来源。回环上的控制器还要允许私网预检，否则 WebView 访问 127.0.0.1 会被浏览器拦住。 */
  clashApiAllowedOrigins?: string[];
  /** 锁定出口开关：true 且当前选中具体节点时，移除 auto/direct 候选并关闭直连模式规则。 */
  exitLock?: boolean;
  privacy?: PrivacySettings;
}

function isValidIpv4(ip: string): boolean {
  const parts = ip.split(".");
  if (parts.length !== 4) return false;
  for (const part of parts) {
    if (!/^(0|[1-9]\d{0,2})$/.test(part)) return false;
    const n = Number(part);
    if (n < 0 || n > 255) return false;
  }
  return true;
}

function isValidIpv6(ip: string): boolean {
  if (!ip.includes(":")) return false;
  const doubleColons = ip.split("::");
  if (doubleColons.length > 2) return false;

  const isHexGroup = (g: string) => /^[0-9a-fA-F]{1,4}$/.test(g);

  if (doubleColons.length === 2) {
    const left = doubleColons[0] ? doubleColons[0].split(":") : [];
    const right = doubleColons[1] ? doubleColons[1].split(":") : [];
    const lastRight = right[right.length - 1];
    let ipv4Mapped = false;
    if (lastRight && lastRight.includes(".")) {
      if (!isValidIpv4(lastRight)) return false;
      right.pop();
      ipv4Mapped = true;
    }
    if (!left.every(isHexGroup) || !right.every(isHexGroup)) return false;
    const totalGroups = left.length + right.length + (ipv4Mapped ? 2 : 0);
    return totalGroups < 8;
  }

  const groups = ip.split(":");
  const last = groups[groups.length - 1];
  let ipv4Mapped = false;
  if (last && last.includes(".")) {
    if (!isValidIpv4(last)) return false;
    groups.pop();
    ipv4Mapped = true;
  }
  if (!groups.every(isHexGroup)) return false;
  return groups.length + (ipv4Mapped ? 2 : 0) === 8;
}

/**
 * 尝试将单行规则解析为合法 IPv4/IPv6 CIDR；单 IP 自动补齐 `/32` 或 `/128`。
 * 返回 `null` 表示非 IP 格式；返回 `"invalid"` 表示明显是损坏的 IP/CIDR（应丢弃而非误当域名）。
 */
function parseIpOrCidr(raw: string): string | "invalid" | null {
  const trimmed = raw.trim().replace(/^\[(.+)\]$/, "$1");
  if (!trimmed || trimmed.includes(" ")) return null;

  const slashIdx = trimmed.indexOf("/");
  const addrPart = slashIdx === -1 ? trimmed : trimmed.slice(0, slashIdx);
  const prefixPart = slashIdx === -1 ? null : trimmed.slice(slashIdx + 1);

  if (/^\d+(?:\.\d+){3}$/.test(addrPart)) {
    if (!isValidIpv4(addrPart)) return "invalid";
    if (prefixPart === null) return `${addrPart}/32`;
    if (!/^\d{1,2}$/.test(prefixPart)) return "invalid";
    const prefix = Number(prefixPart);
    if (prefix < 0 || prefix > 32) return "invalid";
    return `${addrPart}/${prefix}`;
  }

  // IPv6：包含至少两个冒号，或者带前缀长度且只含 IPv6 字符
  if (addrPart.includes(":")) {
    const colonCount = (addrPart.match(/:/g) ?? []).length;
    if (colonCount >= 2 || (prefixPart !== null && /^[0-9a-fA-F:.]+$/.test(addrPart))) {
      if (!isValidIpv6(addrPart)) return "invalid";
      if (prefixPart === null) return `${addrPart.toLowerCase()}/128`;
      if (!/^\d{1,3}$/.test(prefixPart)) return "invalid";
      const prefix = Number(prefixPart);
      if (prefix < 0 || prefix > 128) return "invalid";
      return `${addrPart.toLowerCase()}/${prefix}`;
    }
  }

  return null;
}

function normalizeDomainToken(raw: string): string {
  let cleaned = raw.trim().replace(/^[a-zA-Z]+:\/\//, "");
  cleaned = cleaned.split(/[/?#]/)[0] ?? "";
  cleaned = cleaned.replace(/^[^@]+@/, "");
  if (cleaned.startsWith("[")) {
    const endBracket = cleaned.indexOf("]");
    if (endBracket !== -1) {
      cleaned = cleaned.slice(1, endBracket);
    }
  } else {
    cleaned = cleaned.split(":")[0] ?? "";
  }
  cleaned = cleaned
    .replace(/^\*\./, "")
    .replace(/^\./, "")
    .replace(/\.+$/, "")
    .trim()
    .toLowerCase();
  return toAsciiHostname(cleaned);
}

/** 中文等国际化域名转成 punycode（`例子.中国` → `xn--fsqu00a.xn--fiqs8s`），与实际流量里的域名一致。 */
function toAsciiHostname(host: string): string {
  if (!/[^\x00-\x7f]/.test(host)) return host;
  try {
    return new URL(`http://${host}/`).hostname;
  } catch {
    return host;
  }
}

function isValidDomainToken(token: string): boolean {
  return (
    token.length > 0 &&
    /^[a-z0-9._-]+$/i.test(token) &&
    /[a-z0-9]/i.test(token) &&
    !token.startsWith("-") &&
    !token.endsWith("-") &&
    !token.includes("..")
  );
}

/**
 * 将 Windows 进程文件名列表转换为 sing-box v1.14+ 不区分大小写的 `process_path_regex`，
 * 解决原生 `process_name` 大小写敏感导致用户输入 `wechat.exe` 无法匹配 `WeChat.exe` 的痛点。
 */
export function buildProcessPathRegexes(processNames: string[]): string[] {
  const seen = new Set<string>();
  const regexes: string[] = [];
  for (const raw of processNames) {
    const trimmed = raw.trim();
    if (!trimmed) continue;
    const key = trimmed.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    const escaped = trimmed.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    regexes.push(`(?i)(^|[\\\\/])${escaped}$`);
  }
  return regexes;
}

export type CustomRuleKind =
  | "domain"
  | "domain_suffix"
  | "domain_keyword"
  | "ip_cidr"
  | "process";

export interface ParsedCustomRuleEntry {
  kind: CustomRuleKind;
  value: string;
  lineNumber: number;
  rawLine: string;
}

function extractProcessBasename(rawProc: string): string {
  const parts = rawProc.split(/[\\/]/);
  return parts[parts.length - 1]?.trim() ?? "";
}

/**
 * 按行解析自定义规则并保留过滤空行与注释前的 1-based 原始行号与原文。
 * 纯函数供配置生成（parseCustomRuleLines）与保存前冲突分析共用。
 */
export function parseCustomRuleEntries(text: string): ParsedCustomRuleEntry[] {
  const entries: ParsedCustomRuleEntry[] = [];
  const rawLines = text.split(/\r?\n/);

  for (let idx = 0; idx < rawLines.length; idx++) {
    const lineNumber = idx + 1;
    const rawLine = rawLines[idx] ?? "";
    const raw = rawLine.trim().replace(/^-\s+/, "").trim();
    if (!raw || raw.startsWith("#") || raw.startsWith("//")) {
      continue;
    }

    // 兼容 Clash 风格逗号规则，如 DOMAIN-SUFFIX,openai.com,Proxy 或 IP-CIDR,1.1.1.1/32,no-resolve
    const clashMatch = raw.match(
      /^(DOMAIN-SUFFIX|DOMAIN-KEYWORD|DOMAIN|IP-CIDR6|IP-CIDR|PROCESS-NAME|DST-PORT|SRC-PORT|GEOIP|GEOSITE|MATCH)\s*,\s*([^,]*)(?:,.*)?$/i,
    );
    if (clashMatch) {
      const cKind = clashMatch[1]!.toUpperCase();
      const cBody = clashMatch[2]!.trim();
      if (!cBody) continue;
      if (cKind === "PROCESS-NAME") {
        const procName = extractProcessBasename(cBody);
        if (procName) {
          entries.push({ kind: "process", value: procName, lineNumber, rawLine: raw });
        }
      } else if (cKind === "IP-CIDR" || cKind === "IP-CIDR6") {
        const cidr = parseIpOrCidr(cBody);
        if (cidr && cidr !== "invalid") {
          entries.push({ kind: "ip_cidr", value: cidr, lineNumber, rawLine: raw });
        }
      } else if (cKind === "DOMAIN-KEYWORD") {
        const kw = cBody.toLowerCase();
        if (kw && !kw.includes(" ") && !kw.includes(",")) {
          entries.push({ kind: "domain_keyword", value: kw, lineNumber, rawLine: raw });
        }
      } else if (cKind === "DOMAIN") {
        const dom = normalizeDomainToken(cBody);
        if (isValidDomainToken(dom)) {
          entries.push({ kind: "domain", value: dom, lineNumber, rawLine: raw });
        }
      } else if (cKind === "DOMAIN-SUFFIX") {
        const dom = normalizeDomainToken(cBody);
        if (isValidDomainToken(dom)) {
          entries.push({ kind: "domain_suffix", value: dom, lineNumber, rawLine: raw });
        }
      }
      // 其余不支持的 Clash 规则类型（如 DST-PORT/MATCH）安全忽略，绝不误当作域名后缀
      continue;
    }

    const prefixMatch = raw.match(
      /^(full|domain|suffix|domain_suffix|keyword|domain_keyword|ip|cidr|ip-cidr|ip_cidr|process):(.+)$/i,
    );
    if (prefixMatch) {
      const kind = prefixMatch[1]!.toLowerCase();
      const body = prefixMatch[2]!.trim();
      if (!body) continue;

      if (kind === "process") {
        const procName = extractProcessBasename(body);
        if (procName) {
          entries.push({ kind: "process", value: procName, lineNumber, rawLine: raw });
        }
        continue;
      }
      if (kind === "ip" || kind === "cidr" || kind === "ip-cidr" || kind === "ip_cidr") {
        const cidr = parseIpOrCidr(body);
        if (cidr && cidr !== "invalid") {
          entries.push({ kind: "ip_cidr", value: cidr, lineNumber, rawLine: raw });
        }
        continue;
      }
      if (kind === "keyword" || kind === "domain_keyword") {
        const kw = body.toLowerCase();
        if (kw && !kw.includes(" ") && !kw.includes(",")) {
          entries.push({ kind: "domain_keyword", value: kw, lineNumber, rawLine: raw });
        }
        continue;
      }
      const dom = normalizeDomainToken(body);
      if (!isValidDomainToken(dom)) continue;
      if (kind === "full" || kind === "domain") {
        entries.push({ kind: "domain", value: dom, lineNumber, rawLine: raw });
      } else {
        entries.push({ kind: "domain_suffix", value: dom, lineNumber, rawLine: raw });
      }
      continue;
    }

    if (/\.exe$/i.test(raw)) {
      const procName = extractProcessBasename(raw);
      if (procName) {
        entries.push({ kind: "process", value: procName, lineNumber, rawLine: raw });
      }
      continue;
    }

    const directCidr = parseIpOrCidr(raw);
    if (directCidr === "invalid") {
      continue;
    }
    if (directCidr) {
      entries.push({ kind: "ip_cidr", value: directCidr, lineNumber, rawLine: raw });
      continue;
    }

    const cleaned = normalizeDomainToken(raw);
    if (!cleaned) continue;

    // 处理类似 http://192.168.1.10:8080/api 或 http://[2606:4700::1]/ 的 IP URL
    const hostCidr = parseIpOrCidr(cleaned);
    if (hostCidr === "invalid") continue;
    if (hostCidr) {
      entries.push({ kind: "ip_cidr", value: hostCidr, lineNumber, rawLine: raw });
      continue;
    }

    if (isValidDomainToken(cleaned)) {
      entries.push({ kind: "domain_suffix", value: cleaned, lineNumber, rawLine: raw });
    }
  }

  return entries;
}

/**
 * 解析多行自定义规则文本：
 * - 兼容 Clash 逗号规则（`DOMAIN-SUFFIX,xxx`、`DOMAIN,xxx`、`DOMAIN-KEYWORD,xxx`、`IP-CIDR,xxx`、`PROCESS-NAME,xxx`）
 * - 以 `.exe` 结尾（支持完整路径提取文件名）或 `process:` 前缀 -> `processNames`（按大小写不敏感去重）
 * - IPv4 / IPv6 单 IP 或 CIDR（或 `ip:` / `cidr:` 前缀）-> `ip_cidr`（自动补全 `/32` 或 `/128`）
 * - `full:` / `domain:` 前缀 -> `domain`（精确匹配）
 * - `keyword:` / `domain_keyword:` 前缀 -> `domain_keyword`（关键字匹配）
 * - 其余（含 `suffix:` 前缀或 URL/通配符域名）-> `domain_suffix`（若 URL 主机为 IP 则自动归入 `ip_cidr`）
 */
export function parseCustomRuleLines(text: string): ParsedCustomRuleGroup {
  const exactDomainSet = new Set<string>();
  const domainSuffixSet = new Set<string>();
  const domainKeywordSet = new Set<string>();
  const ipCidrSet = new Set<string>();
  const processList: string[] = [];
  const seenProcessLower = new Set<string>();

  for (const entry of parseCustomRuleEntries(text)) {
    if (entry.kind === "process") {
      const lower = entry.value.toLowerCase();
      if (!seenProcessLower.has(lower)) {
        seenProcessLower.add(lower);
        processList.push(entry.value);
      }
    } else if (entry.kind === "ip_cidr") {
      ipCidrSet.add(entry.value);
    } else if (entry.kind === "domain_keyword") {
      domainKeywordSet.add(entry.value);
    } else if (entry.kind === "domain") {
      exactDomainSet.add(entry.value);
    } else if (entry.kind === "domain_suffix") {
      domainSuffixSet.add(entry.value);
    }
  }

  return {
    domains: Array.from(exactDomainSet),
    domainSuffixes: Array.from(domainSuffixSet),
    domainKeywords: Array.from(domainKeywordSet),
    ipCidrs: Array.from(ipCidrSet),
    processNames: processList,
  };
}

function buildDomainMatcherFields(
  group: ParsedCustomRuleGroup,
): Record<string, unknown> | null {
  const fields: Record<string, unknown> = {};
  if (group.domains.length > 0) fields.domain = group.domains;
  if (group.domainSuffixes.length > 0) fields.domain_suffix = group.domainSuffixes;
  if (group.domainKeywords.length > 0) fields.domain_keyword = group.domainKeywords;
  return Object.keys(fields).length > 0 ? fields : null;
}

function buildSingBoxTransport(
  transport?: NodeTransportConfig,
): Record<string, unknown> | undefined {
  if (!transport) return undefined;

  if (transport.type === "ws") {
    const out: Record<string, unknown> = {
      type: "ws",
      path: transport.path || "/",
    };
    if (transport.host) {
      out.headers = { Host: transport.host };
    }
    if (transport.maxEarlyData) {
      out.max_early_data = transport.maxEarlyData;
      out.early_data_header_name =
        transport.earlyDataHeaderName || "Sec-WebSocket-Protocol";
    }
    return out;
  }

  if (transport.type === "httpupgrade") {
    const out: Record<string, unknown> = {
      type: "httpupgrade",
      path: transport.path || "/",
    };
    if (transport.host) {
      out.host = transport.host;
    }
    return out;
  }

  if (transport.type === "grpc") {
    return {
      type: "grpc",
      service_name: transport.serviceName || "",
    };
  }

  if (transport.type === "http") {
    const out: Record<string, unknown> = {
      type: "http",
      path: transport.path || "/",
    };
    if (transport.host) {
      out.host = transport.host
        .split(",")
        .map((h) => h.trim())
        .filter(Boolean);
    }
    return out;
  }

  return undefined;
}

export type Hy2CongestionControl =
  | {
      mode: "brutal";
      downMbps: number;
      upMbps: number;
      /** node: 节点链接自带 upmbps/downmbps；global: 设置页的默认带宽 */
      source: "node" | "global";
    }
  | { mode: "bbr" };

/**
 * 解析 Hysteria2 节点最终生效的拥塞控制（配置生成与 UI 展示共用同一份逻辑）。
 * 节点链接自带的带宽优先；缺失的方向用全局默认值补齐；上下行任一 <= 0 时走 BBR。
 */
export function resolveHy2CongestionControl(
  node: ProxyNode,
  globalDownMbps: number,
  globalUpMbps: number,
): Hy2CongestionControl {
  const h = node.hysteria2;
  if (!h) return { mode: "bbr" };
  const fromNode = h.downMbps !== undefined || h.upMbps !== undefined;
  const downMbps = h.downMbps ?? globalDownMbps;
  const upMbps = h.upMbps ?? globalUpMbps;
  if (downMbps > 0 && upMbps > 0) {
    return {
      mode: "brutal",
      downMbps,
      upMbps,
      source: fromNode ? "node" : "global",
    };
  }
  return { mode: "bbr" };
}

export function nodeToSingBoxOutbound(
  node: ProxyNode,
  defaultBrutalDownMbps = 0,
  defaultBrutalUpMbps = 0,
  defaultHy2BbrProfile: Hy2BbrProfile = "standard",
): Record<string, unknown> {
  if (node.protocol === "vless" && node.vless) {
    const v = node.vless;
    const out: Record<string, unknown> = {
      type: "vless",
      tag: node.tag,
      server: node.server,
      server_port: node.serverPort,
      uuid: v.uuid,
      connect_timeout: "10s",
      udp_fragment: true,
    };

    if (v.flow && !v.transport) {
      out.flow = v.flow;
    }
    if (v.packetEncoding) {
      out.packet_encoding = v.packetEncoding;
    }

    if (v.tlsEnabled) {
      const tls: Record<string, unknown> = {
        enabled: true,
        server_name: v.serverName || node.server,
      };
      if (v.certificateSha256 && !v.reality) {
        tls.certificate_sha256 = [v.certificateSha256];
      } else if (v.insecure) {
        tls.insecure = true;
      }
      if (v.alpn && v.alpn.length > 0) {
        tls.alpn = v.alpn;
      }
      if (v.fingerprint || v.reality) {
        tls.utls = {
          enabled: true,
          fingerprint: v.fingerprint || "chrome",
        };
      }
      if (v.reality) {
        tls.reality = {
          enabled: true,
          public_key: v.reality.publicKey,
          short_id: v.reality.shortId,
        };
      }
      out.tls = tls;
    }

    const transport = buildSingBoxTransport(v.transport);
    if (transport) {
      out.transport = transport;
    }
    return out;
  }

  if (node.protocol === "hysteria2" && node.hysteria2) {
    const h = node.hysteria2;
    const out: Record<string, unknown> = {
      type: "hysteria2",
      tag: node.tag,
      server: node.server,
      password: h.password,
      connect_timeout: "10s",
      udp_fragment: true,
    };

    if (h.serverPorts && h.serverPorts.length > 0) {
      out.server_ports = h.serverPorts;
      if (h.hopInterval) {
        out.hop_interval = h.hopInterval;
        if (h.hopIntervalMax) {
          out.hop_interval_max = h.hopIntervalMax;
        }
      } else {
        out.hop_interval = "20s";
        out.hop_interval_max = "45s";
      }
    } else {
      out.server_port = node.serverPort;
    }

    // Hysteria2 拥塞控制：节点链接自带带宽优先，否则用全局默认带宽；两者都无效时走 BBR
    const cc = resolveHy2CongestionControl(
      node,
      defaultBrutalDownMbps,
      defaultBrutalUpMbps,
    );
    if (cc.mode === "brutal") {
      out.down_mbps = cc.downMbps;
      out.up_mbps = cc.upMbps;
    } else {
      const bbrProfile = h.bbrProfile ?? defaultHy2BbrProfile;
      if (bbrProfile && bbrProfile !== "standard") {
        out.bbr_profile = bbrProfile;
      }
    }

    if (h.obfsPassword !== undefined && h.obfsPassword !== "") {
      out.obfs = {
        type: "salamander",
        password: h.obfsPassword,
      };
    }

    const tls: Record<string, unknown> = {
      enabled: true,
      server_name: h.sni || node.server,
    };
    if (h.certificateSha256) {
      tls.certificate_sha256 = [h.certificateSha256];
    } else if (h.insecure) {
      tls.insecure = true;
    }
    if (h.alpn && h.alpn.length > 0) {
      tls.alpn = h.alpn;
    }
    out.tls = tls;
    return out;
  }

  if (node.protocol === "shadowsocks" && node.shadowsocks) {
    const s = node.shadowsocks;
    const out: Record<string, unknown> = {
      type: "shadowsocks",
      tag: node.tag,
      server: node.server,
      server_port: node.serverPort,
      method: s.method,
      password: s.password,
      connect_timeout: "10s",
      udp_fragment: true,
    };
    if (s.plugin) {
      out.plugin = s.plugin;
      if (s.pluginOpts) {
        out.plugin_opts = s.pluginOpts;
      }
    }
    return out;
  }

  if (node.protocol === "vmess" && node.vmess) {
    const v = node.vmess;
    const out: Record<string, unknown> = {
      type: "vmess",
      tag: node.tag,
      server: node.server,
      server_port: node.serverPort,
      uuid: v.uuid,
      security: v.security,
      alter_id: v.alterId,
      connect_timeout: "10s",
      udp_fragment: true,
    };
    if (v.alterId === 0) {
      out.packet_encoding = "xudp";
    }
    if (v.tlsEnabled) {
      const tls: Record<string, unknown> = {
        enabled: true,
        server_name: v.serverName || node.server,
      };
      if (v.certificateSha256) {
        tls.certificate_sha256 = [v.certificateSha256];
      } else if (v.insecure) {
        tls.insecure = true;
      }
      if (v.alpn && v.alpn.length > 0) tls.alpn = v.alpn;
      if (v.fingerprint) {
        tls.utls = { enabled: true, fingerprint: v.fingerprint };
      }
      out.tls = tls;
    }
    const transport = buildSingBoxTransport(v.transport);
    if (transport) out.transport = transport;
    return out;
  }

  if (node.protocol === "trojan" && node.trojan) {
    const t = node.trojan;
    const out: Record<string, unknown> = {
      type: "trojan",
      tag: node.tag,
      server: node.server,
      server_port: node.serverPort,
      password: t.password,
      connect_timeout: "10s",
      udp_fragment: true,
    };

    const tls: Record<string, unknown> = {
      enabled: true,
      server_name: t.sni || node.server,
    };
    if (t.certificateSha256) {
      tls.certificate_sha256 = [t.certificateSha256];
    } else if (t.insecure) {
      tls.insecure = true;
    }
    if (t.alpn && t.alpn.length > 0) {
      tls.alpn = t.alpn;
    }
    if (t.fingerprint) {
      tls.utls = {
        enabled: true,
        fingerprint: t.fingerprint,
      };
    }
    out.tls = tls;

    const transport = buildSingBoxTransport(t.transport);
    if (transport) {
      out.transport = transport;
    }
    return out;
  }

  return {
    type: "direct",
    tag: node.tag,
  };
}

/**
 * 节点实际生成的出站怎样校验服务器证书。直接读 `nodeToSingBoxOutbound` 的结果，与运行配置用同一份判断：
 * - `none`：不走 TLS（Shadowsocks、未开 TLS 的 VLESS / VMess）
 * - `reality`：Reality 用公钥认证，不依赖证书链，`insecure` 对它不构成风险
 * - `pinned`：按整张证书 SHA-256 指纹校验（此时链接里的 `insecure` 不会写进配置）
 * - `skipped`：`insecure` 生效，完全不校验证书，可被中间人冒充
 * - `verified`：按系统证书链正常校验
 */
export type NodeCertVerification = "none" | "reality" | "pinned" | "skipped" | "verified";

export function getNodeCertVerification(node: ProxyNode): NodeCertVerification {
  let out: Record<string, unknown>;
  try {
    out = nodeToSingBoxOutbound(node);
  } catch {
    return "none";
  }
  const tls = out.tls as Record<string, unknown> | undefined;
  if (!tls || tls.enabled !== true) return "none";
  const reality = tls.reality as { enabled?: unknown } | undefined;
  if (reality?.enabled === true) return "reality";
  if (Array.isArray(tls.certificate_sha256) && tls.certificate_sha256.length > 0) {
    return "pinned";
  }
  if (tls.insecure === true) return "skipped";
  return "verified";
}

export function hasValidProtocolConfig(node: ProxyNode): boolean {
  if (!node || typeof node.server !== "string" || !node.server.trim()) return false;
  if (
    !Number.isInteger(node.serverPort) ||
    node.serverPort < 1 ||
    node.serverPort > 65535
  ) {
    return false;
  }
  if (node.protocol === "vless") {
    return Boolean(node.vless && typeof node.vless.uuid === "string" && node.vless.uuid.trim());
  }
  if (node.protocol === "hysteria2") {
    return Boolean(node.hysteria2 && typeof node.hysteria2.password === "string");
  }
  if (node.protocol === "shadowsocks") {
    return Boolean(
      node.shadowsocks &&
        typeof node.shadowsocks.method === "string" &&
        node.shadowsocks.method.trim() &&
        typeof node.shadowsocks.password === "string",
    );
  }
  if (node.protocol === "vmess") {
    return Boolean(node.vmess && typeof node.vmess.uuid === "string" && node.vmess.uuid.trim());
  }
  if (node.protocol === "trojan") {
    return Boolean(node.trojan && typeof node.trojan.password === "string");
  }
  return false;
}

/**
 * 将持久化选中的稳定节点 ID（或内置 "auto"/"direct"）解析为 sing-box / Clash selector 的内部 outbound tag
 */
export function resolveSelectedOutboundTag(
  nodes: ProxyNode[],
  selectedOutbound: string,
): string {
  if (selectedOutbound === VPN365) return VPN365;
  const normalizedNodes = ensureUniqueTags(omitUnsupportedCertPinNodes(nodes));
  if (normalizedNodes.length === 0) return "direct";
  if (selectedOutbound === "auto" || selectedOutbound === "direct") {
    return selectedOutbound;
  }
  const matched = normalizedNodes.find(
    (n) => n.id === selectedOutbound || n.tag === selectedOutbound,
  );
  return matched ? matched.tag : "auto";
}

function parseCidrBounds(
  cidr: string,
): { family: 4 | 6; start: bigint; end: bigint } | null {
  const slash = cidr.indexOf("/");
  if (slash === -1) return null;
  const addr = cidr.slice(0, slash).trim();
  const prefix = Number(cidr.slice(slash + 1).trim());
  if (!Number.isInteger(prefix) || prefix < 0) return null;
  if (addr.includes(".")) {
    if (prefix > 32 || !isValidIpv4(addr)) return null;
    const val = addr
      .split(".")
      .reduce((acc, part) => (acc << 8n) + BigInt(Number(part)), 0n);
    const hostBits = BigInt(32 - prefix);
    const mask = hostBits === 32n ? 0n : ((1n << 32n) - 1n) ^ ((1n << hostBits) - 1n);
    const start = val & mask;
    return { family: 4, start, end: start + (1n << hostBits) - 1n };
  }
  if (addr.includes(":") && prefix <= 128 && isValidIpv6(addr)) {
    const halves = addr.toLowerCase().split("::");
    const parseSide = (side: string): number[] => {
      if (!side) return [];
      const tokens = side.split(":");
      const out: number[] = [];
      for (let i = 0; i < tokens.length; i++) {
        const tok = tokens[i]!;
        if (tok.includes(".")) {
          const v4 = tok
            .split(".")
            .reduce((acc, part) => (acc << 8n) + BigInt(Number(part)), 0n);
          out.push(Number((v4 >> 16n) & 0xffffn), Number(v4 & 0xffffn));
        } else {
          out.push(parseInt(tok, 16));
        }
      }
      return out;
    };
    let groups: number[];
    if (halves.length === 2) {
      const left = parseSide(halves[0]!);
      const right = parseSide(halves[1]!);
      groups = [
        ...left,
        ...Array<number>(Math.max(0, 8 - left.length - right.length)).fill(0),
        ...right,
      ];
    } else {
      groups = parseSide(addr.toLowerCase());
    }
    const val = groups.reduce((acc, g) => (acc << 16n) + BigInt(g), 0n);
    const hostBits = BigInt(128 - prefix);
    const mask = hostBits === 128n ? 0n : ((1n << 128n) - 1n) ^ ((1n << hostBits) - 1n);
    const start = val & mask;
    return { family: 6, start, end: start + (1n << hostBits) - 1n };
  }
  return null;
}

function formatCidrFromBounds(family: 4 | 6, start: bigint, prefix: number): string {
  if (family === 4) {
    const a = Number((start >> 24n) & 0xffn);
    const b = Number((start >> 16n) & 0xffn);
    const c = Number((start >> 8n) & 0xffn);
    const d = Number(start & 0xffn);
    return `${a}.${b}.${c}.${d}/${prefix}`;
  }
  const groups: string[] = [];
  for (let i = 7; i >= 0; i--) {
    groups.push(((start >> BigInt(i * 16)) & 0xffffn).toString(16));
  }
  return `${groups.join(":")}/${prefix}`;
}

function subtractCidrRanges(
  baseCidrs: string[],
  excludedCidrs: string[],
): string[] {
  const exclusions = excludedCidrs
    .map(parseCidrBounds)
    .filter((item): item is NonNullable<typeof item> => item !== null);
  if (exclusions.length === 0) return baseCidrs;

  const result: string[] = [];
  for (const base of baseCidrs) {
    const parsed = parseCidrBounds(base);
    if (!parsed) {
      result.push(base);
      continue;
    }
    let segments: Array<{ start: bigint; end: bigint }> = [
      { start: parsed.start, end: parsed.end },
    ];
    for (const ex of exclusions) {
      if (ex.family !== parsed.family) continue;
      const nextSegments: Array<{ start: bigint; end: bigint }> = [];
      for (const seg of segments) {
        if (ex.end < seg.start || ex.start > seg.end) {
          nextSegments.push(seg);
        } else {
          if (seg.start < ex.start) {
            nextSegments.push({ start: seg.start, end: ex.start - 1n });
          }
          if (ex.end < seg.end) {
            nextSegments.push({ start: ex.end + 1n, end: seg.end });
          }
        }
      }
      segments = nextSegments;
      if (segments.length === 0) break;
    }
    if (
      segments.length === 1 &&
      segments[0]!.start === parsed.start &&
      segments[0]!.end === parsed.end
    ) {
      result.push(base);
      continue;
    }
    const maxBits = parsed.family === 4 ? 32 : 128;
    for (const seg of segments) {
      let cur = seg.start;
      while (cur <= seg.end) {
        let hostBits = 0;
        while (hostBits < maxBits) {
          const nextSize = 1n << BigInt(hostBits + 1);
          if ((cur & (nextSize - 1n)) !== 0n) break;
          if (cur + nextSize - 1n > seg.end) break;
          hostBits += 1;
        }
        result.push(formatCidrFromBounds(parsed.family, cur, maxBits - hostBits));
        cur += 1n << BigInt(hostBits);
      }
    }
  }
  return result;
}

function isRoutableAutoCandidate(server: string): boolean {
  const h = server.trim().toLowerCase().replace(/^\[(.+)\]$/, "$1");
  if (!h || h === "localhost" || h === "::1" || h === "0.0.0.0" || h === "::") {
    return false;
  }
  if (/^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(h)) {
    return false;
  }
  return true;
}

/** 独立生成严格模式的规则，不继承普通模式的直连、地区、BT 或 clash_mode 分支。 */
function buildPrivacyRules(
  privacy: PrivacySettings,
  forceProxy: ParsedCustomRuleGroup,
  adBlockRule: Record<string, unknown> | null,
) {
  const list = parsePrivacyExceptions(privacy.exceptions);
  if (list.errors.length) throw new Error(list.errors[0]);
  const apps = [...privacyAppPatterns(privacy), ...buildProcessPathRegexes(list.processes)];
  const protectedProcesses = buildProcessPathRegexes([...CLAUDE_PROCESSES, ...forceProxy.processNames]);
  const protectedHosts = {
    ...buildDomainMatcherFields(forceProxy),
    domain: [...new Set([...CLAUDE_ASSET_HOSTS, ...forceProxy.domains])],
    domain_suffix: [...PROTECTED_DOMAINS, ...forceProxy.domainSuffixes],
    domain_regex: [String.raw`(?i)^aws-external-anthropic\.[a-z0-9-]+\.api\.aws\.?$`],
  };
  const protectedIPs = { ip_cidr: [...CLAUDE_INGRESS, ...forceProxy.ipCidrs] };
  const protectedMatchers = [protectedHosts, { process_path_regex: protectedProcesses }];
  const exceptions: Record<string, unknown>[] = [];
  if (apps.length) exceptions.push({ process_path_regex: apps });
  if (list.domains.length) exceptions.push({ domain: list.domains });
  if (list.suffixes.length) exceptions.push({ domain_suffix: list.suffixes });
  if (list.cidrs.length) exceptions.push({ ip_cidr: list.cidrs });

  // 公网 A 默认分配 FakeIP；公网 AAAA 与 HTTPS/SVCB 返回空 NOERROR，阻断双栈泄露、ipv4hint/ipv6hint 绕过 FakeIP 以及 TLS ECH 加密隐藏真实 SNI。
  // Windows DNS 客户端可能代查，不能根据它的进程决定真实解析出口。保留域名到连接阶段，只有命中例外才交给国内 DNS。
  const dns: Record<string, unknown>[] = [
    { domain_suffix: PRIVATE_LOCAL_SUFFIXES, server: "dns-local" },
    { query_type: ["AAAA"], action: "predefined", rcode: "NOERROR" },
    { query_type: ["HTTPS", "SVCB"], action: "predefined", rcode: "NOERROR" },
  ];
  for (const matcher of protectedMatchers) {
    dns.push({ ...matcher, query_type: ["A"], server: "dns-fakeip" });
    dns.push({ ...matcher, server: "dns-remote" });
  }
  if (adBlockRule) dns.push(adBlockRule);
  // NAT 的 DNS 请求可能由宿主代发。只改变 A 记录，不把该主机或其 IP 加入直连路由。
  if (privacy.apps.includes("vmware")) {
    dns.push({ domain: [EASYCONNECT_HOST], query_type: ["A"], server: "dns-direct" });
  }
  dns.push({ query_type: ["A"], server: "dns-fakeip" });

  const route: Record<string, unknown>[] = [
    { action: "sniff", timeout: "300ms" },
    { protocol: "dns", action: "hijack-dns" },
    { ip_cidr: ["127.0.0.0/8", "::1/128"], outbound: "direct" },
    { ...protectedIPs, outbound: "proxy" },
    { ip_is_private: true, outbound: "direct" },
    { domain_suffix: PRIVATE_LOCAL_SUFFIXES, action: "resolve", server: "dns-local" },
    { ip_is_private: true, outbound: "direct" },
    { domain_suffix: PRIVATE_LOCAL_SUFFIXES, action: "reject" },
  ];
  for (const matcher of protectedMatchers) {
    route.push({ ...matcher, protocol: "quic", port: 443, action: "reject" });
    route.push({ ...matcher, outbound: "proxy" });
  }
  if (adBlockRule) route.push(adBlockRule);
  if (exceptions.length) {
    const allow = { type: "logical", mode: "or", rules: exceptions };
    route.push(
      { ...allow, action: "resolve", server: "dns-direct", strategy: "ipv4_only" },
      // 即便例外域名解析到了 Anthropic 的入口段也不直连。
      { ...protectedIPs, outbound: "proxy" },
      { ...allow, outbound: "direct" },
    );
  }
  route.push({ protocol: "quic", port: 443, action: "reject" });
  return { dns, route };
}

/** 严格遵循 sing-box v1.15+ 规范合成完整极速版 `running-config.json` */
export function buildSingBoxConfig(input: BuildSingBoxConfigInput): Record<string, unknown> {
  const mixedPort = input.mixedPort ?? 7890;
  const clashApiPort = input.clashApiPort ?? 9090;
  const brutalDown = input.brutalDownMbps ?? 0;
  const brutalUp = input.brutalUpMbps ?? 0;
  const hy2BbrProfile = input.hy2BbrProfile ?? "standard";
  const vpn = input.selectedOutbound === VPN365
    ? vpn365Routes(input.vpn365, mixedPort, clashApiPort)
    : null;
  if (vpn && (!input.privacy?.enabled || !input.tunMode || !input.exitLock || input.routingMode !== "global")) {
    throw new Error("365VPN 仅支持 TUN 严格隐私模式，不能降级到普通分流或直连");
  }

  // 365VPN 模式不把其他订阅出站写进内核，测速或缓存也不能改走其他节点。
  const normalizedNodes = vpn ? [] : ensureUniqueTags(
    omitUnsupportedCertPinNodes(input.nodes).filter(hasValidProtocolConfig),
  );
  const nodeTags = normalizedNodes.map((n) => n.tag);
  const routableAutoTags = normalizedNodes
    .filter((n) => isRoutableAutoCandidate(n.server))
    .map((n) => n.tag);
  const autoCandidateTags =
    routableAutoTags.length > 0 ? routableAutoTags : nodeTags;
  const nodeOutbounds = normalizedNodes.map((n) =>
    nodeToSingBoxOutbound(n, brutalDown, brutalUp, hy2BbrProfile),
  );

  const resolvedTag = resolveSelectedOutboundTag(
    normalizedNodes,
    input.selectedOutbound,
  );
  const exitLockConcrete =
    Boolean(input.exitLock) &&
    resolvedTag !== "auto" &&
    resolvedTag !== "direct" &&
    (vpn !== null || nodeTags.includes(resolvedTag));
  const privacy = input.privacy?.enabled ? input.privacy : null;
  if (privacy && (!input.tunMode || !exitLockConcrete || input.routingMode === "direct")) {
    throw new Error("严格隐私模式需要 TUN 和锁定的代理节点");
  }
  // 独立候选集合防止 sing-box 从 cache.db 恢复之前的 auto 或 direct。
  const selectorCandidates = exitLockConcrete
    ? [resolvedTag]
    : nodeTags.length > 0
      ? ["auto", ...nodeTags, "direct"]
      : ["direct"];
  const effectiveDefault = selectorCandidates.includes(resolvedTag)
    ? resolvedTag
    : selectorCandidates[0]!;

  const outbounds: Record<string, unknown>[] = [
    {
      type: "selector",
      tag: "proxy",
      outbounds: selectorCandidates,
      default: effectiveDefault,
      interrupt_exist_connections: true,
    },
  ];

  if (vpn) outbounds.push(vpn.outbound);
  if (!exitLockConcrete && autoCandidateTags.length > 0) {
    // 3m 低扰动自动择优，剔除机场顶部 127.0.0.1/0.0.0.0 等流量提示假节点，避免周期性高并发探测制造跳 Ping
    outbounds.push({
      type: "urltest",
      tag: "auto",
      outbounds: autoCandidateTags,
      url: "https://www.gstatic.com/generate_204",
      interval: "3m",
      tolerance: 50,
      idle_timeout: "30m",
    });
  }

  outbounds.push(...nodeOutbounds);
  outbounds.push({
    type: "direct",
    tag: "direct",
    udp_fragment: true,
  });
  outbounds.push({
    type: "direct",
    tag: "direct-local",
    domain_resolver: "dns-local",
    udp_fragment: true,
  });

  // 解析用户自定义黑白名单（支持 Clash 规则、域名后缀、精确域名、关键词、IPv4/IPv6 CIDR 与大小写不敏感 .exe 进程）
  const forceProxy = parseCustomRuleLines(input.forceProxyText);
  const forceDirect = parseCustomRuleLines(input.forceDirectText);

  // 入站：固定本地 Mixed 端口 + 按需动态注入 LayTun 虚拟网卡（MTU 1480 适配国内 PPPoE 1492 防分片/黑洞）
  const inbounds: Record<string, unknown>[] = [
    {
      type: "mixed",
      tag: "mixed-in",
      listen: "127.0.0.1",
      listen_port: mixedPort,
    },
  ];

  if (input.tunMode) {
    // IPv6 拦截是隐式的：依赖 strict_route=true 且 address 不包含 IPv6。
    // 改其中任何一项时，必须同时改 P0-1 的 WFP 过滤器（按本地 IPv4 网段放行）
    // 和 egressGuard 回归测试，否则 TUN 下的 IPv6 会在内核不在时漏出。
    // 从私网保留段中剔除用户显式 forceProxy.ipCidrs（如 10.8.0.0/16），同时始终保留回环与链路本地排除。
    const subtractablePrivateExcludes = [
      "10.0.0.0/8",
      "100.64.0.0/10",
      "172.16.0.0/12",
      "192.168.0.0/16",
      "fc00::/7",
    ];
    const alwaysPrivateExcludes = [
      "127.0.0.0/8",
      "169.254.0.0/16",
      "fe80::/10",
      "::1/128",
    ];
    const routeExcludeAddress = [
      ...subtractCidrRanges(subtractablePrivateExcludes, forceProxy.ipCidrs),
      ...alwaysPrivateExcludes,
    ];
    inbounds.push({
      type: "tun",
      tag: "tun-in",
      interface_name: "LayTun",
      address: ["198.18.0.1/30"],
      mtu: 1480,
      auto_route: true,
      strict_route: true,
      route_exclude_address: routeExcludeAddress,
    });
  }
  const aiSuiteProxyEnabled = input.aiSuiteProxyEnabled ?? true;
  const dnsLeakProtection = input.dnsLeakProtection ?? true;
  const fakeIp = Boolean(input.tunMode && (privacy || input.fakeIpEnabled));
  const adBlockEnabled = input.adBlockEnabled ?? true;

  const createAdBlockRejectRule = (): Record<string, unknown> => ({
    type: "logical",
    mode: "and",
    rules: [
      { rule_set: ADBLOCK_RULE_SETS.map((ruleSet) => ruleSet.tag) },
      {
        domain_suffix: ADBLOCK_SAFE_ALLOWLIST_DOMAINS,
        invert: true,
      },
    ],
    action: "reject",
  });

  const forceDirectDomainMatcher = buildDomainMatcherFields(forceDirect);
  const privacyRules = privacy
    ? buildPrivacyRules(privacy, forceProxy, adBlockEnabled ? createAdBlockRejectRule() : null)
    : null;
  if (vpn && privacyRules) {
    privacyRules.route.unshift(vpn.transport);
    // HTTP CONNECT 只承载 TCP。保留 DNS 劫持和明确的直连例外，其余 UDP 不得转直连。
    privacyRules.route.push({ network: "udp", action: "reject" });
  }
  const forceProxyDomainMatcher = buildDomainMatcherFields(forceProxy);
  const forceDirectProcessRegexes = buildProcessPathRegexes(forceDirect.processNames);
  const forceProxyProcessRegexes = buildProcessPathRegexes(forceProxy.processNames);
  const aiSuiteStrictProcessRegexes = buildProcessPathRegexes(AI_SUITE_STRICT_PROXY_PROCESSES);
  const aiSuiteIdeProcessRegexes = buildProcessPathRegexes(AI_SUITE_IDE_PROXY_PROCESSES);

  // 多层防污染 DNS 规则（sing-box v1.14+ 标准格式）：
  // 1) 本机 hosts 内存 0ms 优先命中
  // 2) 私有/局域网域名走系统本地 DNS，不泄露到公网；TUN 模式下随后对公网 AAAA 返回空 NOERROR，防止无 IPv6 代理节点黑洞或双栈泄露
  // 3) 全局直连 / 用户「强制直连」始终优先走国内 DNS（即使切到全局代理模式也尊重强制直连白名单）
  // 4) 用户「强制代理」与 AI 核心域名直达远程防污染 DoH，置于去广告规则之上防误杀
  // 5) 去广告拦截（启用时，秋风与 DustinWin ads 命中任一即拒绝；位于用户白名单与 AI 套件之后、全局代理与常规分流之前）
  // 6) 国内主流域名走 dns-direct，海外主流域名与 AI 进程兜底走 dns-remote
  // 7) DNS 防泄露开启时（默认）：未知尾部域名不向国内 DNS 探测，直接走 dns-remote（方案 A）；关闭时启用 500ms cn-probe 国内探测
  const dnsRules: Record<string, unknown>[] = [];
  const pushProxiedDns = (matcher: Record<string, unknown>) => {
    if (fakeIp) {
      dnsRules.push({
        ...matcher,
        query_type: ["A", "AAAA"],
        server: "dns-fakeip",
      });
    }
    dnsRules.push({ ...matcher, server: "dns-remote" });
  };
  dnsRules.push(
    {
      action: "evaluate",
      server: "dns-hosts",
      tag: "hosts-check",
    },
    {
      match_response: "hosts-check",
      response_rcode: "NOERROR",
      action: "respond",
    },
    {
      domain_suffix: PRIVATE_LOCAL_SUFFIXES,
      server: "dns-local",
    },
    {
      rule_set: "geosite-private",
      server: "dns-local",
    },
  );
  if (input.tunMode) {
    dnsRules.push(
      {
        query_type: ["AAAA"],
        action: "predefined",
        rcode: "NOERROR",
      },
      {
        query_type: ["HTTPS", "SVCB"],
        action: "predefined",
        rcode: "NOERROR",
      },
    );
  }
  if (!exitLockConcrete) {
    dnsRules.push({
      clash_mode: "direct",
      server: "dns-direct",
    });
  }

  if (forceDirectProcessRegexes.length > 0) {
    dnsRules.push({
      process_path_regex: forceDirectProcessRegexes,
      server: "dns-direct",
    });
  }
  if (forceDirectDomainMatcher) {
    dnsRules.push({
      ...forceDirectDomainMatcher,
      server: "dns-direct",
    });
  }

  if (forceProxyProcessRegexes.length > 0) {
    pushProxiedDns({ process_path_regex: forceProxyProcessRegexes });
  }
  if (forceProxyDomainMatcher) {
    pushProxiedDns(forceProxyDomainMatcher);
  }
  if (aiSuiteProxyEnabled) {
    pushProxiedDns({ domain_suffix: AI_SUITE_FORCE_PROXY_DOMAINS });
    if (aiSuiteStrictProcessRegexes.length > 0) {
      pushProxiedDns({ process_path_regex: aiSuiteStrictProcessRegexes });
    }
  }
  if (adBlockEnabled) {
    dnsRules.push(createAdBlockRejectRule());
  }

  pushProxiedDns({ clash_mode: "global" });

  dnsRules.push({
    rule_set: "geosite-cn",
    server: "dns-direct",
  });
  pushProxiedDns({ rule_set: "geosite-geolocation-!cn" });
  if (aiSuiteProxyEnabled && aiSuiteIdeProcessRegexes.length > 0) {
    pushProxiedDns({ process_path_regex: aiSuiteIdeProcessRegexes });
  }
  if (fakeIp) {
    dnsRules.push({
      query_type: ["A", "AAAA"],
      server: "dns-fakeip",
    });
  } else if (!dnsLeakProtection) {
    dnsRules.push({
      action: "evaluate",
      server: "dns-direct",
      tag: "cn-probe",
      timeout: "500ms",
    });
    dnsRules.push({
      match_response: "cn-probe",
      rule_set: "geoip-cn",
      action: "respond",
    });
  }

  // 路由规则合成：300ms 协议嗅探 + 回环死锁保护 + 强制直连超越全局代理 + 白名单优先于去广告 + 国内/海外精准分流
  const routeRules: Record<string, unknown>[] = [
    {
      action: "sniff",
      timeout: "300ms",
    },
    {
      protocol: "dns",
      action: "hijack-dns",
    },
    {
      ip_cidr: ["127.0.0.0/8", "::1/128"],
      outbound: "direct",
    },
    {
      domain_suffix: PRIVATE_LOCAL_SUFFIXES,
      action: "resolve",
    },
    {
      rule_set: "geosite-private",
      action: "resolve",
    },
    {
      domain_suffix: PRIVATE_LOCAL_SUFFIXES,
      outbound: "direct-local",
    },
    {
      rule_set: "geosite-private",
      outbound: "direct-local",
    },
    ...(exitLockConcrete
      ? []
      : [
          {
            clash_mode: "direct",
            outbound: "direct",
          },
        ]),
  ];

  // 用户自定义：强制直连置顶（冲突时高于强制代理，且在 Global 全局代理模式下依然保护网银/内网/微信直连）
  if (forceDirectProcessRegexes.length > 0) {
    routeRules.push({
      process_path_regex: forceDirectProcessRegexes,
      outbound: "direct",
    });
  }
  if (forceDirectDomainMatcher) {
    routeRules.push({
      ...forceDirectDomainMatcher,
      outbound: "direct",
    });
  }
  if (forceDirect.ipCidrs.length > 0) {
    routeRules.push({
      ip_cidr: forceDirect.ipCidrs,
      outbound: "direct",
    });
  }

  // 用户自定义显式代理网段（如异地组网 10.8.0.0/16）优先于通用 ip_is_private，其余局域网私网段一律直连
  if (forceProxy.ipCidrs.length > 0) {
    if (input.tunMode) {
      routeRules.push({
        ip_cidr: forceProxy.ipCidrs,
        protocol: "quic",
        port: 443,
        action: "reject",
      });
    }
    routeRules.push({
      ip_cidr: forceProxy.ipCidrs,
      outbound: "proxy",
    });
  }
  routeRules.push({
    ip_is_private: true,
    outbound: "direct",
  });

  // 用户自定义：强制代理（置于去广告与全局代理之上，确保白名单与防套娃拦截稳定生效）
  if (forceProxyProcessRegexes.length > 0) {
    if (input.tunMode) {
      routeRules.push({
        process_path_regex: forceProxyProcessRegexes,
        protocol: "quic",
        port: 443,
        action: "reject",
      });
    }
    routeRules.push({
      process_path_regex: forceProxyProcessRegexes,
      outbound: "proxy",
    });
  }
  if (forceProxyDomainMatcher) {
    if (input.tunMode) {
      routeRules.push({
        ...forceProxyDomainMatcher,
        protocol: "quic",
        port: 443,
        action: "reject",
      });
    }
    routeRules.push({
      ...forceProxyDomainMatcher,
      outbound: "proxy",
    });
  }

  // 内置 AI 核心服务域名与纯海外客户端进程优先走代理（位于去广告与 geosite-cn / geoip-cn 之上，防止误杀或漏直连触发风控）
  if (aiSuiteProxyEnabled) {
    if (input.tunMode) {
      routeRules.push({
        domain_suffix: AI_SUITE_FORCE_PROXY_DOMAINS,
        protocol: "quic",
        port: 443,
        action: "reject",
      });
    }
    routeRules.push({
      domain_suffix: AI_SUITE_FORCE_PROXY_DOMAINS,
      outbound: "proxy",
    });
    if (aiSuiteStrictProcessRegexes.length > 0) {
      if (input.tunMode) {
        routeRules.push({
          process_path_regex: aiSuiteStrictProcessRegexes,
          protocol: "quic",
          port: 443,
          action: "reject",
        });
      }
      routeRules.push({
        process_path_regex: aiSuiteStrictProcessRegexes,
        outbound: "proxy",
      });
    }
  }

  // 去广告与防追踪（默认开启）：秋风与 DustinWin anti-AD 取并集后毫秒级 reject；受安全白名单与用户黑白名单保护，且在全局直连下自动绕过
  if (adBlockEnabled) {
    routeRules.push(createAdBlockRejectRule());
  }

  // 全局代理模式（已保护回环、局域网、用户强制直连/强制代理白名单与安全去广告拦截）
  if (input.tunMode) {
    routeRules.push({
      clash_mode: "global",
      protocol: "quic",
      port: 443,
      action: "reject",
    });
  }
  routeRules.push({
    clash_mode: "global",
    outbound: "proxy",
  });

  // 五级极速精准分流流水线：
  // 1) 国内主流域名内存直中 -> 0ms 直连（保留国内 B 站/抖音完整 HTTP/3 QUIC）
  // 2) TUN 模式下其余非国内 IP 的 UDP 443 QUIC 统一拒绝，促使海外流量零损耗回退 TCP
  // 3) 海外主流域名内存直中 -> 0ms 透传域名直发远端代理
  // 4) 纯国内 IP 直中 -> 0ms 直连
  // 5) AI 套件进程兜底海外未知域名走代理 + BitTorrent P2P 流量强制直连防封号/防跑流
  // 6) 未收录尾部未知域名 -> 显式 resolve，命中私网 / 国内 IP 走直连，其余走 final: "proxy"
  routeRules.push({
    rule_set: "geosite-cn",
    outbound: "direct",
  });

  if (input.tunMode) {
    routeRules.push({
      type: "logical",
      mode: "and",
      rules: [
        {
          protocol: "quic",
          port: 443,
        },
        {
          rule_set: ["geosite-cn", "geoip-cn"],
          invert: true,
        },
      ],
      action: "reject",
    });
  }

  routeRules.push({
    rule_set: "geosite-geolocation-!cn",
    outbound: "proxy",
  });
  routeRules.push({
    rule_set: "geoip-cn",
    outbound: "direct",
  });

  if (aiSuiteProxyEnabled && aiSuiteIdeProcessRegexes.length > 0) {
    routeRules.push({
      process_path_regex: aiSuiteIdeProcessRegexes,
      outbound: "proxy",
    });
  }

  routeRules.push({
    protocol: "bittorrent",
    outbound: "direct",
  });

  routeRules.push(
    fakeIp
      ? {
          action: "resolve",
          server: dnsLeakProtection ? "dns-remote" : "dns-direct",
          strategy: "ipv4_only",
        }
      : { action: "resolve" },
  );
  if (forceDirect.ipCidrs.length > 0) {
    routeRules.push({
      ip_cidr: forceDirect.ipCidrs,
      outbound: "direct",
    });
  }
  if (forceProxy.ipCidrs.length > 0) {
    routeRules.push({
      ip_cidr: forceProxy.ipCidrs,
      outbound: "proxy",
    });
  }
  routeRules.push({
    ip_is_private: true,
    outbound: "direct",
  });
  routeRules.push({
    rule_set: "geoip-cn",
    outbound: "direct",
  });

  return {
    log: {
      level: "info",
      timestamp: true,
    },
    dns: {
      servers: [
        {
          type: "hosts",
          tag: "dns-hosts",
          predefined: {
            localhost: ["127.0.0.1", "::1"],
          },
        },
        {
          type: "local",
          tag: "dns-local",
          prefer_go: true,
        },
        {
          type: "udp",
          tag: "dns-direct",
          server: "223.5.5.5",
        },
        {
          type: "https",
          tag: "dns-remote",
          server: "1.1.1.1",
          detour: "proxy",
        },
        // 198.19.0.0/16 避开 TUN 地址 198.18.0.1/30。2001:2::/48 不在 route_exclude 的 fc00::/7 里。
        ...(fakeIp
          ? [
              {
                type: "fakeip",
                tag: "dns-fakeip",
                inet4_range: "198.19.0.0/16",
                inet6_range: "2001:2::/48",
              },
            ]
          : []),
      ],
      rules: privacyRules?.dns ?? dnsRules,
      final: "dns-remote",
      strategy: input.tunMode ? "ipv4_only" : "prefer_ipv4",
      optimistic: true,
    },
    inbounds,
    outbounds,
    route: {
      auto_detect_interface: true,
      default_domain_resolver: "dns-direct",
      rules: privacyRules?.route ?? routeRules,
      rule_set: [
        {
          type: "remote",
          tag: "geosite-private",
          format: "binary",
          url: "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-private.srs",
          http_client: { detour: "proxy" },
          update_interval: "3d",
        },
        {
          type: "remote",
          tag: "geosite-cn",
          format: "binary",
          url: "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-cn.srs",
          http_client: { detour: "proxy" },
          update_interval: "3d",
        },
        {
          type: "remote",
          tag: "geosite-geolocation-!cn",
          format: "binary",
          url: "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-geolocation-!cn.srs",
          http_client: { detour: "proxy" },
          update_interval: "3d",
        },
        {
          type: "remote",
          tag: "geoip-cn",
          format: "binary",
          url: "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-cn.srs",
          http_client: { detour: "proxy" },
          update_interval: "3d",
        },
        ...(adBlockEnabled
          ? ADBLOCK_RULE_SETS.map((ruleSet) => ({
              type: "remote",
              tag: ruleSet.tag,
              format: ruleSet.format,
              url: ruleSet.url,
              http_client: { detour: "proxy" },
              update_interval: "3d",
            }))
          : []),
      ],
      final: "proxy",
    },
    experimental: {
      cache_file: {
        enabled: true,
        path: "cache.db",
        ...(fakeIp ? { store_fakeip: true } : {}),
      },
      clash_api: {
        external_controller: `127.0.0.1:${clashApiPort}`,
        default_mode: privacy ? "global" : exitLockConcrete && input.routingMode === "direct" ? "rule" : input.routingMode,
        ...(input.clashApiSecret ? { secret: input.clashApiSecret } : {}),
        access_control_allow_origin:
          input.clashApiAllowedOrigins && input.clashApiAllowedOrigins.length > 0
            ? input.clashApiAllowedOrigins
            : ["http://tauri.localhost"],
        access_control_allow_private_network: true,
      },
    },
  };
}
