// https://code.claude.com/docs/en/desktop#network-access-requirements
// https://code.claude.com/docs/en/network-config#network-access-requirements
export const CLAUDE_DOMAINS = [
  "claude.ai", "claude.com", "claude.app", "claude.gg", "clau.de",
  "anthropic.com", "anthropic.ai", "claudeusercontent.com",
  "claudemcpclient.com", "claudemcpcontent.com",
  "http-intake.logs.us5.datadoghq.com", "browser-intake-us5-datadoghq.com",
];

export const CLAUDE_PROCESSES = [
  "Claude.exe", "claude-code.exe", "cowork-svc.exe",
  "claude-ssh-broker.exe", "claude-ssh-proxy.exe",
];

// 只使用服务入口段。https://platform.claude.com/docs/en/api/ip-addresses
export const CLAUDE_INGRESS = ["160.79.104.0/23", "153.61.224.0/22", "2607:6bc0::/48"];
export const PROTECTED_DOMAINS = [
  ...CLAUDE_DOMAINS,
  // 人机校验、SSO 与 OAuth 登录鉴权
  "hcaptcha.com", "challenges.cloudflare.com", "cloudflareinsights.com", "recaptcha.net",
  "arkoselabs.com", "funcaptcha.com", "accounts.google.com", "workos.com", "authkit.app",
  // 地区特性开关与灰名单下发 (Statsig)
  "statsig.com", "statsigapi.net", "featuregates.org",
  "prodregistryv2.org", "beyondwickedmapping.org",
  // 支付反欺诈设备指纹与账号风控 (Stripe Radar / Sift)
  "stripe.com", "stripe.network", "stripecdn.com",
  "sift.com", "siftscience.com",
  // 客服会话、前端埋点与全区异常遥测（携带 IP / 时区上报）
  "intercom.io", "intercomcdn.com", "intercomassets.com",
  "segment.io", "segment.com", "sentry.io", "datadoghq.com", "datadoghq.eu",
  // 官方文档与 Artifacts 公共库依赖
  "claude.googleapis.com", "storage.googleapis.com", "registry.npmjs.org",
  "github.com", "raw.githubusercontent.com", "cdnjs.cloudflare.com", "cdn.jsdelivr.net",
];

/**
 * 严禁加入严格隐私模式「直连例外」的高危通用宿主进程：
 * 浏览器、WebView、JS/Python 运行时、AI IDE 与终端网络工具均可直接承载 claude.ai 网页或 Claude Code CLI / MCP，
 * 一旦放行直连会导致未命中精确域名规则的流量或子进程直接暴露本机真实公网 IP。
 */
export const HIGH_RISK_DIRECT_PROCESSES = [
  // 浏览器与 WebView 宿主
  "chrome.exe", "msedge.exe", "msedgewebview2.exe", "firefox.exe", "brave.exe",
  "opera.exe", "vivaldi.exe", "arc.exe", "chromium.exe", "waterfox.exe",
  "librewolf.exe", "tor.exe", "qqbrowser.exe", "360chrome.exe", "360se.exe",
  "sogouexplorer.exe", "2345explorer.exe", "maxthon.exe", "liebao.exe", "ucbrowser.exe",
  // 脚本运行时与编码代理 / IDE 宿主（承载 npm/bun 版 Claude Code CLI 与 MCP Server）
  "node.exe", "bun.exe", "deno.exe", "python.exe", "python3.exe", "pythonw.exe", "uv.exe",
  "code.exe", "code - insiders.exe", "cursor.exe", "cursor-agent.exe",
  "windsurf.exe", "antigravity.exe", "zed.exe", "trae.exe",
  // 终端与命令行网络工具
  "powershell.exe", "pwsh.exe", "cmd.exe", "wt.exe", "wsl.exe",
  "bash.exe", "sh.exe", "curl.exe", "ssh.exe", "git.exe",
];

// Claude Artifacts 的其余公共字体和库。仅保护明确列出的主机，不扩大到整个 CDN。
// https://code.claude.com/docs/en/network-config#third-party-hosts-for-artifact-fonts-and-libraries
export const CLAUDE_ASSET_HOSTS = [
  "fonts.googleapis.com", "fonts.gstatic.com", "cdn.tailwindcss.com",
  "code.jquery.com", "unpkg.com", "cdn.plot.ly",
];

// VMware NAT 下的 EasyConnect 入口，仅为这个主机的 A 查询返回真实地址。
export const EASYCONNECT_HOST = "app.guangzhou.csg.cn";

// 限定目录和可执行文件，尤其不能把所有 et.exe、浏览器或整个腾讯域名放行。
export const PRIVACY_APPS = [
  {
    id: "weixin", label: "微信", detail: "桌面端及小程序",
    patterns: [
      String.raw`(?i)[\\/](Weixin|WeChat)[\\/]([\d.]+[\\/])?(Weixin|WeChat|WeixinExt|WeixinUpdate|WeChatAppEx)\.exe$`,
      String.raw`(?i)[\\/]Tencent[\\/](xwechat|WeChat)[\\/].*[\\/]WeChatAppEx\.exe$`,
    ],
  },
  {
    id: "elink", label: "南网 eLink", detail: "WXWorkLocal 及内置组件",
    patterns: [
      String.raw`(?i)[\\/]WXWorkLocal[\\/](.*[\\/])?(WXWorkLocal|WXWorkLocalUpgrader|WXWorkLocalUpgradeService|TBSWebRenderer|WeChatAppEx|WeMailNode(_V12)?|WemeetClient|wwmapp|WMExternal|XnnExternal)\.exe$`,
    ],
  },
  {
    id: "wps", label: "WPS Office", detail: "文档、表格、演示及云服务",
    patterns: [
      String.raw`(?i)[\\/]WPS Office[\\/]([\d.]+[\\/])?(office6[\\/])?(wps|wpp|et|wpspdf|wpscloudsvr|wpscloudlaunch|wpscenter|wpsoffice|wpscli|wpslingxi|wpsupdate|ksolaunch|promecefpluginhost|ksystemsharehost)\.exe$`,
    ],
  },
  {
    id: "vmware", label: "VMware NAT", detail: "所有 NAT 虚拟机 · 南网入口用真实 IPv4",
    patterns: [String.raw`(?i)[\\/]Windows[\\/](SysWOW64|System32)[\\/]vmnat\.exe$`],
  },
] as const;

export type PrivacyAppId = (typeof PRIVACY_APPS)[number]["id"];
export interface PrivacySettings {
  enabled: boolean;
  apps: PrivacyAppId[];
  exceptions: string;
}

function shouldDropObsoleteExceptionLine(rawLine: string): boolean {
  const trimmed = rawLine.trim();
  if (!trimmed || trimmed.startsWith("#")) return false;
  const lower = trimmed.toLowerCase();
  if (CLAUDE_ASSET_HOSTS.includes(lower)) return true;
  if (HIGH_RISK_DIRECT_PROCESSES.some((p) => p.toLowerCase() === lower)) return true;
  const checked = parsePrivacyExceptions(trimmed);
  return checked.errors.some(
    (err) => err.includes("与 Claude 保护域名冲突") || err.includes("高危通用宿主进程"),
  );
}

export function readPrivacySettings(raw?: unknown): PrivacySettings {
  const value = raw && typeof raw === "object" ? raw as Partial<PrivacySettings> : null;
  const apps = PRIVACY_APPS.map(({ id }) => id);
  return {
    enabled: value?.enabled === true,
    apps: value ? apps.filter((id) => Array.isArray(value.apps) && value.apps.includes(id)) : apps,
    // 旧版本可保存这些主机或高危宿主进程。升级时仅剔除新增保护冲突项，避免拒绝启动整份配置。
    exceptions: typeof value?.exceptions === "string"
      ? value.exceptions.split(/\r?\n/).filter((line) => !shouldDropObsoleteExceptionLine(line)).join("\n")
      : "",
  };
}

export function privacyAppPatterns(settings: PrivacySettings): string[] {
  return PRIVACY_APPS.filter(({ id }) => settings.apps.includes(id)).flatMap(({ patterns }) => [...patterns]);
}

export interface PrivacyExceptions {
  domains: string[];
  suffixes: string[];
  cidrs: string[];
  processes: string[];
  text: string;
  errors: string[];
}

function ipv4Number(address: string): number {
  return address.split(".").reduce((n, part) => n * 256 + Number(part), 0);
}

function intersectsProtectedRange(start: number, size: number): boolean {
  return CLAUDE_INGRESS.some((range) => {
    if (range.includes(":")) return false;
    const [address, prefix] = range.split("/");
    const other = ipv4Number(address!);
    return start < other + 2 ** (32 - Number(prefix)) && other < start + size;
  });
}

/** 单独解析，避免把格式错误、进程名或关键词意外扩大成直连范围。 */
export function parsePrivacyExceptions(text: string): PrivacyExceptions {
  const domains: string[] = [];
  const suffixes: string[] = [];
  const cidrs: string[] = [];
  const processes: string[] = [];
  const lines = new Set<string>();
  const errors: string[] = [];
  for (const [index, line] of text.split(/\r?\n/).entries()) {
    const raw = line.trim();
    if (!raw || raw.startsWith("#")) continue;
    const fail = (message: string) => errors.push(`第 ${index + 1} 行${message}`);
    if (/\.exe$/i.test(raw) && !/^https?:\/\//i.test(raw)) {
      const name = raw.toLowerCase();
      if (!/^[\p{L}\d_. -]+\.exe$/u.test(name) || name.startsWith(".")) {
        fail("请只填写进程文件名，如 MyApp.exe");
        continue;
      }
      if (CLAUDE_PROCESSES.some((p) => p.toLowerCase() === name)) {
        fail("是 Claude 进程，不能直连");
        continue;
      }
      if (HIGH_RISK_DIRECT_PROCESSES.some((p) => p.toLowerCase() === name)) {
        fail("是浏览器/终端/脚本等高危通用宿主进程，不能直连");
        continue;
      }
      if (!lines.has(name)) processes.push(name);
      lines.add(name);
      continue;
    }
    const wildcard = raw.startsWith("*.");
    let host = wildcard ? raw.slice(2) : raw;
    if (/^https?:\/\//i.test(host) && !wildcard) {
      try {
        const url = new URL(host);
        if (url.username || url.password) throw new Error();
        host = url.hostname;
      } catch {
        fail("的网址无效，请只填写主机名");
        continue;
      }
    }
    if (/^[\d.]+(?:\/\d+)?$/.test(host)) {
      const [address, bits = "32"] = host.split("/");
      const octets = address!.split(".");
      if (wildcard || octets.length !== 4 ||
          !octets.every((s) => /^(0|[1-9]\d{0,2})$/.test(s) && Number(s) <= 255) ||
          !/^([1-9]|[12]\d|3[0-2])$/.test(bits)) {
        fail("的 IPv4 地址或网段无效");
        continue;
      }
      const size = 2 ** (32 - Number(bits));
      const start = ipv4Number(address!);
      if (start % size !== 0) {
        fail("请填写网段起始地址");
        continue;
      }
      if (intersectsProtectedRange(start, size)) {
        fail("包含 Claude 服务地址，不能直连");
        continue;
      }
      const cidr = `${address}/${bits}`;
      if (!lines.has(cidr)) cidrs.push(cidr);
      lines.add(cidr);
      continue;
    }
    if (/[\s\\/:@?#%\[\]*]/.test(host)) {
      fail("请填写域名、网址或 IPv4 网段");
      continue;
    }
    try {
      host = new URL(`https://${host}`).hostname.replace(/\.$/, "");
    } catch {
      fail("的域名无效");
      continue;
    }
    if (host.length > 253 || !host.includes(".") || /(?:\.exe|\.\d+)$/i.test(host) ||
        !host.split(".").every((s) => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(s))) {
      fail("请填写完整域名，不支持关键词");
      continue;
    }
    if ((!wildcard && CLAUDE_ASSET_HOSTS.includes(host)) ||
        PROTECTED_DOMAINS.some((d) => host === d || host.endsWith("." + d) ||
        (wildcard && d.endsWith("." + host)))) {
      fail("与 Claude 保护域名冲突，不能直连");
      continue;
    }
    const normalized = wildcard ? "*." + host : host;
    if (!lines.has(normalized)) (wildcard ? suffixes : domains).push(host);
    lines.add(normalized);
  }
  return { domains, suffixes, cidrs, processes, text: [...lines].join("\n"), errors };
}
