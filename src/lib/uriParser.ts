import { tryParseClashSubscription } from "./clashSubscription";
import { VPN365 } from "./vpn365";
import type {
  Hy2BbrProfile,
  NodeTransportConfig,
  ProxyNode,
} from "../types/proxy";

const SUPPORTED_SCHEMES = [
  "vless://",
  "hy2://",
  "hysteria2://",
  "ss://",
  "trojan://",
  "vmess://",
];

export const UTLS_NAMES = new Set([
  "chrome",
  "firefox",
  "safari",
  "ios",
  "android",
  "edge",
  "360",
  "qq",
  "random",
  "randomized",
  "chrome_psk",
  "chrome_psk_shuffle",
  "chrome_padding",
  "chrome_pq",
  "chrome_pq_psk",
  "ios_auto",
  "hellchrome",
]);

export const SUPPORTED_SS_CIPHERS = new Set([
  "2022-blake3-aes-128-gcm",
  "2022-blake3-aes-256-gcm",
  "2022-blake3-chacha20-poly1305",
  "aes-128-gcm",
  "aes-192-gcm",
  "aes-256-gcm",
  "chacha20-ietf-poly1305",
  "xchacha20-ietf-poly1305",
  "none",
]);

export function normalizeUtlsFingerprint(value: unknown): string | undefined {
  if (typeof value !== "string") return undefined;
  const lower = value.trim().toLowerCase();
  return UTLS_NAMES.has(lower) ? lower : undefined;
}

export function normalizeVlessFlow(
  value: unknown,
): { flow?: string; unsupported: boolean } {
  if (typeof value !== "string") return { unsupported: false };
  const trimmed = value.trim().toLowerCase();
  if (!trimmed) return { unsupported: false };
  if (trimmed === "xtls-rprx-vision" || trimmed === "xtls-rprx-vision-udp443") {
    return { flow: "xtls-rprx-vision", unsupported: false };
  }
  return { unsupported: true };
}

export function normalizePacketEncoding(value: unknown): string {
  if (typeof value !== "string") return "xudp";
  const lower = value.trim().toLowerCase();
  if (lower === "packetaddr") return "packetaddr";
  if (lower === "none") return "";
  return "xudp";
}

export function stripEarlyData(path: string): { path: string; earlyData?: number } {
  const matched = path.match(/^(.*?)(?:\?|&)ed=(\d+)(.*)$/i);
  if (!matched) return { path };
  const prefix = matched[1] || "/";
  const rest = matched[3] ? matched[3].replace(/^[?&]/, "") : "";
  const sep = prefix.includes("?") ? "&" : "?";
  const suffix = rest ? `${sep}${rest}` : "";
  const earlyData = Number(matched[2]);
  return {
    path: `${prefix}${suffix}` || "/",
    ...(earlyData > 0 ? { earlyData } : {}),
  };
}

const VMESS_SECURITY = new Set([
  "auto",
  "aes-128-gcm",
  "chacha20-poly1305",
  "none",
  "zero",
]);

function safeDecodeURIComponent(val: string): string {
  try {
    return decodeURIComponent(val);
  } catch {
    return val;
  }
}

/**
 * 解码 Base64 / Base64URL 字符串并按 UTF-8 还原文本（完美支持中文与国旗 Emoji）
 */
export function decodeBase64Utf8(input: string): string | null {
  const cleaned = input.trim().replace(/\s+/g, "").replace(/-/g, "+").replace(/_/g, "/");
  if (!cleaned || cleaned.length < 4) return null;
  const padLen = (4 - (cleaned.length % 4)) % 4;
  const padded = cleaned + "=".repeat(padLen);
  try {
    const binary = atob(padded);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i);
    }
    return new TextDecoder("utf-8", { fatal: false }).decode(bytes);
  } catch {
    return null;
  }
}

export function makeNodeId(): string {
  if (typeof crypto !== "undefined" && "randomUUID" in crypto) {
    return crypto.randomUUID();
  }
  return `node-${Date.now()}-${Math.random().toString(36).slice(2, 9)}`;
}

/**
 * 将 Hysteria2 端口跳跃表达式（如 "20000-40000"、"443,20000-30000"、"20000:40000"）
 * 严格转换为 sing-box v1.14+ 要求的冒号分隔范围数组：["20000:40000"] 或 ["443:443", "20000:30000"]
 */
export function normalizeMportToSingBox(mportRaw: string): string[] {
  const result: string[] = [];
  const parts = mportRaw
    .split(/[;,]/)
    .map((s) => s.trim())
    .filter(Boolean);

  for (const part of parts) {
    const rangeMatch = part.match(/^(\d{1,5})\s*[-:]\s*(\d{1,5})$/);
    if (rangeMatch) {
      const start = Number(rangeMatch[1]);
      const end = Number(rangeMatch[2]);
      if (start >= 1 && end <= 65535 && start <= end) {
        result.push(`${start}:${end}`);
      }
      continue;
    }
    const singleMatch = part.match(/^(\d{1,5})$/);
    if (singleMatch) {
      const p = Number(singleMatch[1]);
      if (p >= 1 && p <= 65535) {
        result.push(`${p}:${p}`);
      }
    }
  }
  return result;
}

function durationToMs(duration: string): number {
  const m = duration.match(/^(\d+(?:\.\d+)?)(ms|s|m|h)$/);
  if (!m) return 0;
  const n = Number(m[1]);
  if (!Number.isFinite(n) || n <= 0) return 0;
  const unit = m[2];
  if (unit === "ms") return n;
  if (unit === "s") return n * 1000;
  if (unit === "m") return n * 60_000;
  return n * 3_600_000;
}

/** Clash `hop-interval` 或分享链接 `hop`。纯数字按秒，结果是 sing-box duration。 */
export function normalizeHopInterval(value: unknown): string | undefined {
  if (typeof value === "number" && Number.isFinite(value) && value > 0) {
    return `${Math.round(value)}s`;
  }
  if (typeof value !== "string") return undefined;
  const compact = value.trim().replace(/\s+/g, "");
  if (!compact) return undefined;
  if (/^\d+(\.\d+)?$/.test(compact)) {
    const seconds = Number(compact);
    return seconds > 0 ? `${compact}s` : undefined;
  }
  if (/^\d+(\.\d+)?(ms|s|m|h)$/.test(compact) && durationToMs(compact) > 0) {
    return compact;
  }
  return undefined;
}

const VALID_BBR_PROFILES = new Set<Hy2BbrProfile>([
  "conservative",
  "standard",
  "aggressive",
]);

export function normalizeBbrProfile(value: unknown): Hy2BbrProfile | undefined {
  if (typeof value !== "string") return undefined;
  const normalized = value.trim().toLowerCase() as Hy2BbrProfile;
  return VALID_BBR_PROFILES.has(normalized) ? normalized : undefined;
}

/**
 * 解析 Hysteria2 端口跳跃间隔区间（支持 `hop=20s-45s`、`hop=20-45` 或 `hop=20s&hop_max=45s`）。
 */
export function parseHopIntervalRange(
  hopRaw: unknown,
  hopMaxRaw?: unknown,
): { hopInterval?: string; hopIntervalMax?: string } {
  const resolvePair = (minRaw: unknown, maxRaw: unknown) => {
    const hopInterval = normalizeHopInterval(minRaw);
    const rawMax = hopInterval ? normalizeHopInterval(maxRaw) : undefined;
    const hopIntervalMax =
      hopInterval && rawMax && durationToMs(rawMax) > durationToMs(hopInterval)
        ? rawMax
        : undefined;
    return {
      ...(hopInterval ? { hopInterval } : {}),
      ...(hopIntervalMax ? { hopIntervalMax } : {}),
    };
  };

  if (typeof hopRaw === "string") {
    const compact = hopRaw.trim().replace(/\s+/g, "");
    const rangeMatch = compact.match(
      /^(\d+(?:\.\d+)?(?:ms|s|m|h)?)-(\d+(?:\.\d+)?(?:ms|s|m|h)?)$/,
    );
    if (rangeMatch) {
      return resolvePair(rangeMatch[1], rangeMatch[2]);
    }
  }
  return resolvePair(hopRaw, hopMaxRaw);
}

interface ParsedTransportResult {
  transport?: NodeTransportConfig;
  unsupported: boolean;
}

/**
 * 解析通用传输层参数（tcp/raw / ws / httpupgrade / grpc/gun / http/h2）
 * 若遇到当前内核不支持的传输层（如 xhttp / splithttp / kcp / quic），显式标记 unsupported 以避免静默降级为错误裸 TCP
 */
function parseTransport(params: URLSearchParams): ParsedTransportResult {
  const netType = (params.get("type") || params.get("net") || "tcp").trim().toLowerCase();

  if (!netType || netType === "tcp" || netType === "raw" || netType === "none") {
    const headerType = (params.get("headerType") || "none").trim().toLowerCase();
    if (headerType && headerType !== "none") {
      if (headerType === "http") {
        return {
          transport: {
            type: "http",
            path: safeDecodeURIComponent(params.get("path") || "/"),
            host: params.get("host") || undefined,
          },
          unsupported: false,
        };
      }
      return { unsupported: true };
    }
    return { transport: undefined, unsupported: false };
  }

  if (netType === "ws" || netType === "websocket") {
    const stripped = stripEarlyData(safeDecodeURIComponent(params.get("path") || "/"));
    let rawPath = stripped.path;
    const maxEarlyData = stripped.earlyData;
    const earlyDataHeaderName = maxEarlyData ? "Sec-WebSocket-Protocol" : undefined;
    if (!rawPath.startsWith("/")) {
      rawPath = `/${rawPath}`;
    }

    const host = params.get("host") || undefined;
    return {
      transport: {
        type: "ws",
        path: rawPath,
        host,
        maxEarlyData,
        earlyDataHeaderName,
      },
      unsupported: false,
    };
  }

  if (netType === "httpupgrade") {
    const stripped = stripEarlyData(safeDecodeURIComponent(params.get("path") || "/"));
    let rawPath = stripped.path;
    if (!rawPath.startsWith("/")) {
      rawPath = `/${rawPath}`;
    }
    const host = params.get("host") || undefined;
    return {
      transport: {
        type: "httpupgrade",
        path: rawPath,
        host,
      },
      unsupported: false,
    };
  }

  if (netType === "grpc" || netType === "gun") {
    const serviceName = safeDecodeURIComponent(
      params.get("serviceName") || params.get("path") || "",
    ).replace(/^\//, "");
    return {
      transport: {
        type: "grpc",
        serviceName,
      },
      unsupported: false,
    };
  }

  if (netType === "http" || netType === "h2") {
    return {
      transport: {
        type: "http",
        path: safeDecodeURIComponent(params.get("path") || "/"),
        host: params.get("host") || undefined,
      },
      unsupported: false,
    };
  }

  return { unsupported: true };
}

function splitHostPort(hostPortStr: string, defaultPort = 443): {
  host: string;
  port: number;
  inlineMport?: string;
} | null {
  const trimmed = hostPortStr.trim();
  if (!trimmed) return null;

  const parseValidPort = (raw: string): number | null => {
    if (!/^\d+$/.test(raw)) return null;
    const p = Number(raw);
    return Number.isInteger(p) && p >= 1 && p <= 65535 ? p : null;
  };

  // IPv6: [2001:db8::1]:443 或 [2001:db8::1]:20000-40000
  if (trimmed.startsWith("[")) {
    const closeIdx = trimmed.indexOf("]");
    if (closeIdx === -1) return null;
    const host = trimmed.slice(1, closeIdx);
    if (!host) return null;
    const rest = trimmed.slice(closeIdx + 1);
    if (!rest) {
      return { host, port: defaultPort };
    }
    if (!rest.startsWith(":")) {
      return null;
    }
    const portSpec = rest.slice(1);
    const exactPort = parseValidPort(portSpec);
    if (exactPort !== null) {
      return { host, port: exactPort };
    }
    const firstNum = portSpec.match(/^(\d+)/);
    const firstPort = firstNum ? parseValidPort(firstNum[1]!) : null;
    if (firstPort === null) return null;
    return {
      host,
      port: firstPort,
      inlineMport: portSpec,
    };
  }

  const colonIdx = trimmed.lastIndexOf(":");
  if (colonIdx === -1) {
    return { host: trimmed, port: defaultPort };
  }
  // 拒绝未加方括号的多冒号裸 IPv6 地址（如 2001:db8::1）
  if (trimmed.indexOf(":") !== colonIdx) {
    return null;
  }
  const host = trimmed.slice(0, colonIdx);
  const portSpec = trimmed.slice(colonIdx + 1);
  if (!host) return null;
  const exactPort = parseValidPort(portSpec);
  if (exactPort !== null) {
    return { host, port: exactPort };
  }
  const firstNum = portSpec.match(/^(\d+)/);
  const firstPort = firstNum ? parseValidPort(firstNum[1]!) : null;
  if (firstPort === null) return null;
  return {
    host,
    port: firstPort,
    inlineMport: portSpec,
  };
}

/**
 * 通用解析形如 scheme://userinfo@host:port/?query#hash 的链接（兼容非数字端口跳跃区间）
 */
function dissectStandardProxyUri(uri: string, defaultPort = 443): {
  userinfo: string;
  host: string;
  port: number;
  inlineMport?: string;
  params: URLSearchParams;
  remark: string;
} | null {
  const schemeIdx = uri.indexOf("://");
  if (schemeIdx === -1) return null;
  let rest = uri.slice(schemeIdx + 3);

  let remark = "";
  const hashIdx = rest.indexOf("#");
  if (hashIdx !== -1) {
    remark = safeDecodeURIComponent(rest.slice(hashIdx + 1)).trim();
    rest = rest.slice(0, hashIdx);
  }

  let queryStr = "";
  const qIdx = rest.indexOf("?");
  if (qIdx !== -1) {
    queryStr = rest.slice(qIdx + 1);
    rest = rest.slice(0, qIdx);
  }

  // 必须先按最后一个 @ 拆分认证信息与主机端口，再剥离主机端口后的路径 /，防止密码含 / 时截断 @host:port
  const atIdx = rest.lastIndexOf("@");
  let userinfo = "";
  let hostPortPart = rest;
  if (atIdx !== -1) {
    userinfo = safeDecodeURIComponent(rest.slice(0, atIdx));
    hostPortPart = rest.slice(atIdx + 1);
  }

  const slashIdx = hostPortPart.indexOf("/");
  if (slashIdx !== -1) {
    hostPortPart = hostPortPart.slice(0, slashIdx);
  }

  const hp = splitHostPort(hostPortPart, defaultPort);
  if (!hp || !hp.host) return null;

  return {
    userinfo,
    host: hp.host,
    port: hp.port,
    inlineMport: hp.inlineMport,
    params: new URLSearchParams(queryStr),
    remark,
  };
}

function parseVlessUri(uri: string): ProxyNode | null {
  const parsed = dissectStandardProxyUri(uri, 443);
  if (!parsed || !parsed.userinfo) return null;

  const { userinfo: uuid, host, port, params, remark } = parsed;
  const encryption = (params.get("encryption") || "none").trim().toLowerCase();
  if (encryption !== "none") return null;

  const security = (params.get("security") || "none").toLowerCase();
  const isReality = security === "reality" || Boolean(params.get("pbk"));
  const isTls = isReality || security === "tls" || security === "xtls";

  const sni = params.get("sni") || params.get("peer") || undefined;
  const fp = normalizeUtlsFingerprint(params.get("fp")) ?? (isReality ? "chrome" : undefined);
  const flowResult = normalizeVlessFlow(params.get("flow"));
  if (flowResult.unsupported) return null;
  const packetEncoding = normalizePacketEncoding(params.get("packetEncoding"));
  const insecure =
    params.get("allowInsecure") === "1" ||
    params.get("allowInsecure") === "true" ||
    params.get("insecure") === "1" ||
    params.get("insecure") === "true";

  const alpnRaw = params.get("alpn");
  const alpn = alpnRaw
    ? safeDecodeURIComponent(alpnRaw)
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean)
    : undefined;

  const { transport, unsupported } = parseTransport(params);
  if (unsupported) return null;

  let reality: { publicKey: string; shortId: string } | undefined;
  if (isReality) {
    const publicKey = params.get("pbk") || "";
    if (!publicKey) return null;
    const shortId = params.get("sid") || "";
    reality = { publicKey, shortId };
  }

  const name = remark || `VLESS ${host}:${port}`;
  const id = makeNodeId();
  return {
    id,
    tag: makeStableOutboundTag(id),
    name,
    protocol: "vless",
    server: host,
    serverPort: port,
    rawUri: uri,
    vless: {
      uuid,
      flow: transport ? undefined : flowResult.flow,
      packetEncoding,
      tlsEnabled: isTls,
      serverName: sni || (isTls ? host : undefined),
      insecure: insecure || undefined,
      alpn,
      fingerprint: fp,
      reality,
      transport,
    },
  };
}

/**
 * 将各种常见的整张证书 SHA-256 指纹格式规范化为 sing-box v1.15 `tls.certificate_sha256` 所需的标准 44 位 Base64。
 * 支持：64 位 hex（可选冒号分隔）、`sha256:`/`sha256/`/`sha-256:`/`sha-256/` 前缀、标准/URL-safe Base64（43 或 44 位）。
 */
export function normalizeCertificateSha256(raw: string): string | null {
  let stripped = raw.trim();
  if (!stripped) return null;
  stripped = stripped.replace(/^sha-?256[:/]/i, "").trim();
  if (!stripped) return null;

  const hex = stripped.replace(/:/g, "");
  if (/^[0-9a-f]{64}$/i.test(hex)) {
    let binary = "";
    for (let i = 0; i < hex.length; i += 2) {
      binary += String.fromCharCode(parseInt(hex.slice(i, i + 2), 16));
    }
    return btoa(binary);
  }

  let normalized = stripped.replace(/-/g, "+").replace(/_/g, "/");
  if (normalized.length === 43) {
    normalized += "=";
  }
  if (!/^[A-Za-z0-9+/]{43}=$/.test(normalized)) {
    return null;
  }
  try {
    const decoded = atob(normalized);
    if (decoded.length !== 32) return null;
    if (btoa(decoded) !== normalized) return null;
    return normalized;
  } catch {
    return null;
  }
}

/**
 * 将规范化的标准 Base64 证书指纹转换回 64 位小写 hex（用于 Hysteria2 分享链接 `pinSHA256`）。
 */
export function certificateSha256ToHex(base64Pin: string): string {
  const decoded = atob(base64Pin);
  let hex = "";
  for (let i = 0; i < decoded.length; i++) {
    hex += decoded.charCodeAt(i).toString(16).padStart(2, "0");
  }
  return hex;
}

function extractHysteria2PinSha256Param(
  uri: string | null | undefined,
): string | null {
  if (!uri) return null;
  const trimmed = uri.trim();
  const schemeIdx = trimmed.indexOf("://");
  if (schemeIdx <= 0) return null;
  const scheme = trimmed.slice(0, schemeIdx).toLowerCase();
  if (scheme !== "hy2" && scheme !== "hysteria2") return null;

  let rest = trimmed.slice(schemeIdx + 3);
  const hashIdx = rest.indexOf("#");
  if (hashIdx !== -1) rest = rest.slice(0, hashIdx);
  const queryIdx = rest.indexOf("?");
  if (queryIdx === -1) return null;

  const params = new URLSearchParams(rest.slice(queryIdx + 1));
  for (const [key, value] of params.entries()) {
    if (key.toLowerCase() === "pinsha256" && value.trim() !== "") {
      return value.trim();
    }
  }
  return null;
}

export function extractValidHysteria2CertPin(
  uri: string | null | undefined,
): string | undefined {
  const raw = extractHysteria2PinSha256Param(uri);
  if (raw === null) return undefined;
  return normalizeCertificateSha256(raw) ?? undefined;
}

/**
 * 内置 sing-box 1.15 已支持 `tls.certificate_sha256` 整张证书指纹校验；
 * 若链接里的 `pinSHA256` 格式无效，则不能静默忽略，必须跳过节点。
 */
export const HYSTERIA2_CERT_PIN_SKIP_REASON =
  "Hysteria2 的 pinSHA256 证书指纹格式无效，已跳过该节点";

export type CertPinSkipEffect = "fallback-auto" | "stay-disconnected";

export function formatCertPinSkipSummary(
  count: number,
  effect?: CertPinSkipEffect,
): string {
  const base =
    count === 1
      ? HYSTERIA2_CERT_PIN_SKIP_REASON
      : `已跳过 ${count} 个 Hysteria2 节点：pinSHA256 证书指纹格式无效`;
  if (effect === "stay-disconnected") {
    return `${base}。没有其他可用节点，已保持断开`;
  }
  if (effect === "fallback-auto") {
    return `${base}。已回退到自动选择`;
  }
  return base;
}

/**
 * 导入时的跳过说明。全部是整证指纹时沿用原来的文案（含回退/保持断开）；
 * 其他原因按实际跳过内容汇总，避免把不支持的协议说成证书指纹问题。
 */
export function formatSkipSummary(
  skipped: SkippedShareLink[],
  effect?: CertPinSkipEffect,
): string {
  if (skipped.length === 0) return "";
  if (skipped.every((item) => item.reason === HYSTERIA2_CERT_PIN_SKIP_REASON)) {
    return formatCertPinSkipSummary(skipped.length, effect);
  }

  const counts = new Map<string, number>();
  for (const item of skipped) {
    counts.set(item.reason, (counts.get(item.reason) ?? 0) + 1);
  }
  if (counts.size === 1 && skipped.length === 1) {
    return skipped[0]!.reason;
  }
  const parts = [...counts.entries()].map(([reason, count]) => {
    const text = reason.replace(/，已跳过$/, "");
    return count === 1 ? text : `${text} ×${count}`;
  });
  return `已跳过 ${skipped.length} 个节点：${parts.join("；")}`;
}

/** 分享链接是否包含当前无法校验的整证指纹（即 Hysteria2 查询参数 `pinSHA256` 存在但格式无效）。 */
export function shareUriRequiresUnsupportedCertPin(
  uri: string | null | undefined,
): boolean {
  const raw = extractHysteria2PinSha256Param(uri);
  if (raw === null) return false;
  return normalizeCertificateSha256(raw) === null;
}

export function omitUnsupportedCertPinNodes(nodes: ProxyNode[]): ProxyNode[] {
  return nodes.filter((node) => !shareUriRequiresUnsupportedCertPin(node.rawUri));
}

function parseHysteria2Uri(uri: string): ProxyNode | null {
  const rawPin = extractHysteria2PinSha256Param(uri);
  const certificateSha256 =
    rawPin !== null ? normalizeCertificateSha256(rawPin) : null;
  if (rawPin !== null && !certificateSha256) return null;
  const parsed = dissectStandardProxyUri(uri, 443);
  if (!parsed) return null;

  const { userinfo, host, port, inlineMport, params, remark } = parsed;
  const password = userinfo || params.get("auth") || "";

  const mportRaw = [inlineMport, params.get("mport")]
    .filter(Boolean)
    .join(",");
  const serverPorts = mportRaw ? normalizeMportToSingBox(mportRaw) : undefined;

  const sni = params.get("sni") || params.get("peer") || host;
  const insecure =
    params.get("insecure") === "1" ||
    params.get("insecure") === "true" ||
    params.get("allowInsecure") === "1" ||
    params.get("allowInsecure") === "true";

  const obfsType = (params.get("obfs") || "").trim().toLowerCase();
  if (obfsType && obfsType !== "salamander") return null;
  const obfsPassword =
    obfsType === "salamander"
      ? (params.get("obfs-password") || params.get("obfsParam") || "").trim()
      : undefined;
  if (obfsType === "salamander" && !obfsPassword) return null;

  const alpnRaw = params.get("alpn");
  const alpn = alpnRaw
    ? safeDecodeURIComponent(alpnRaw)
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean)
    : undefined;

  const upRaw = Number(params.get("upmbps") || params.get("up") || "");
  const downRaw = Number(params.get("downmbps") || params.get("down") || "");
  const upMbps = Number.isFinite(upRaw) && upRaw > 0 ? Math.round(upRaw) : undefined;
  const downMbps = Number.isFinite(downRaw) && downRaw > 0 ? Math.round(downRaw) : undefined;
  const { hopInterval, hopIntervalMax } = parseHopIntervalRange(
    params.get("hop") || params.get("hop-interval") || "",
    params.get("hop_max") ||
      params.get("hop-interval-max") ||
      params.get("hop_interval_max") ||
      "",
  );
  const bbrProfile = normalizeBbrProfile(
    params.get("bbr_profile") || params.get("bbr-profile") || "",
  );

  const name = remark || `HY2 ${host}:${port}`;
  const id = makeNodeId();
  return {
    id,
    tag: makeStableOutboundTag(id),
    name,
    protocol: "hysteria2",
    server: host,
    serverPort: port,
    rawUri: uri,
    hysteria2: {
      password,
      serverPorts: serverPorts && serverPorts.length > 0 ? serverPorts : undefined,
      ...(hopInterval ? { hopInterval } : {}),
      ...(hopIntervalMax ? { hopIntervalMax } : {}),
      ...(bbrProfile ? { bbrProfile } : {}),
      sni,
      insecure: insecure || undefined,
      alpn,
      ...(certificateSha256 ? { certificateSha256 } : {}),
      obfsPassword,
      upMbps,
      downMbps,
    },
  };
}

function parseShadowsocksUri(uri: string): ProxyNode | null {
  let body = uri.slice("ss://".length).trim();
  let remark = "";
  const hashIdx = body.indexOf("#");
  if (hashIdx !== -1) {
    remark = safeDecodeURIComponent(body.slice(hashIdx + 1)).trim();
    body = body.slice(0, hashIdx);
  }

  let queryStr = "";
  const qIdx = body.indexOf("?");
  if (qIdx !== -1) {
    queryStr = body.slice(qIdx + 1);
    body = body.slice(0, qIdx);
  }
  body = body.replace(/\/$/, "");

  // 若整体不含 @，说明是 Legacy 全量 Base64 格式 ss://BASE64(method:password@host:port)，兼容 URL 编码填充符 %3D
  if (!body.includes("@")) {
    const decodedAll =
      decodeBase64Utf8(body) ?? decodeBase64Utf8(safeDecodeURIComponent(body));
    if (!decodedAll || !decodedAll.includes("@")) return null;
    body = decodedAll.trim();
    const innerQ = body.indexOf("?");
    if (innerQ !== -1) {
      if (!queryStr) queryStr = body.slice(innerQ + 1);
      body = body.slice(0, innerQ);
    }
    body = body.replace(/\/$/, "");
  }

  const atIdx = body.lastIndexOf("@");
  if (atIdx === -1) return null;
  let userPart = safeDecodeURIComponent(body.slice(0, atIdx));
  const hostPortPart = body.slice(atIdx + 1).replace(/\/.*$/, "");

  if (!userPart.includes(":")) {
    const decodedUser = decodeBase64Utf8(userPart);
    if (decodedUser && decodedUser.includes(":")) {
      userPart = decodedUser;
    }
  }

  const colonIdx = userPart.indexOf(":");
  if (colonIdx === -1) return null;
  const method = userPart.slice(0, colonIdx).trim().toLowerCase();
  const password = userPart.slice(colonIdx + 1);
  if (!method || !SUPPORTED_SS_CIPHERS.has(method)) return null;

  const hp = splitHostPort(hostPortPart, 8388);
  if (!hp || !hp.host) return null;

  const params = new URLSearchParams(queryStr);
  const pluginParam = params.get("plugin");
  let plugin: string | undefined;
  let pluginOpts: string | undefined;
  if (pluginParam) {
    const decodedPlugin = safeDecodeURIComponent(pluginParam);
    const semiIdx = decodedPlugin.indexOf(";");
    const rawPlugin = (semiIdx !== -1 ? decodedPlugin.slice(0, semiIdx) : decodedPlugin)
      .trim()
      .toLowerCase();
    if (rawPlugin === "simple-obfs" || rawPlugin === "obfs" || rawPlugin === "obfs-local") {
      plugin = "obfs-local";
    } else if (rawPlugin === "v2ray-plugin") {
      plugin = "v2ray-plugin";
    } else if (rawPlugin) {
      return null;
    }
    if (semiIdx !== -1) {
      pluginOpts = decodedPlugin.slice(semiIdx + 1);
    }
  }

  const name = remark || `SS ${hp.host}:${hp.port}`;
  const id = makeNodeId();
  return {
    id,
    tag: makeStableOutboundTag(id),
    name,
    protocol: "shadowsocks",
    server: hp.host,
    serverPort: hp.port,
    rawUri: uri,
    shadowsocks: {
      method,
      password,
      plugin,
      pluginOpts,
    },
  };
}

function encodeBase64Utf8(text: string): string {
  const bytes = new TextEncoder().encode(text);
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

function readLooseInt(value: unknown): number | null {
  if (typeof value === "number" && Number.isFinite(value)) return Math.trunc(value);
  if (typeof value === "string" && /^-?\d+$/.test(value.trim())) return Number(value.trim());
  return null;
}

function readLooseBool(value: unknown): boolean {
  if (typeof value === "boolean") return value;
  if (typeof value === "number") return value === 1;
  if (typeof value !== "string") return false;
  const text = value.trim().toLowerCase();
  return text === "1" || text === "true" || text === "tls" || text === "yes";
}

export type VmessParseResult =
  | { ok: true; node: ProxyNode }
  | { ok: false; reason: string };

/**
 * v2rayN 的 `vmess://` 是 Base64(JSON)。`port` / `aid` 既可能是数字也可能是字符串。
 * kcp、quic、xhttp 以及 TCP 的 HTTP 头混淆不能降级成裸 TCP。
 */
export function parseVmessShareJson(payload: Record<string, unknown>): VmessParseResult {
  const serverRaw = typeof payload.add === "string" ? payload.add.trim() : "";
  const server = serverRaw.replace(/^\[(.+)\]$/, "$1");
  const port = readLooseInt(payload.port);
  const uuid = typeof payload.id === "string" ? payload.id.trim() : "";
  if (!server || port === null || port < 1 || port > 65535 || !uuid) {
    return { ok: false, reason: "VMess 链接缺少服务器、端口或 UUID，已跳过" };
  }

  const securityRaw = typeof payload.scy === "string" ? payload.scy.trim().toLowerCase() : "";
  const security = securityRaw || "auto";
  if (!VMESS_SECURITY.has(security)) {
    return { ok: false, reason: `VMess 加密 ${security} 不受支持，已跳过` };
  }

  const alterRaw = payload.aid === undefined ? 0 : readLooseInt(payload.aid);
  if (alterRaw === null || alterRaw < 0 || alterRaw > 65535) {
    return { ok: false, reason: "VMess alterId 无效，已跳过" };
  }

  const net = typeof payload.net === "string" ? payload.net.trim().toLowerCase() : "tcp";
  const headerType = typeof payload.type === "string" ? payload.type.trim().toLowerCase() : "none";
  const host = typeof payload.host === "string" ? payload.host.trim() : "";
  const path = typeof payload.path === "string" ? payload.path : "";
  let transport: NodeTransportConfig | undefined;
  if (!net || net === "tcp" || net === "raw" || net === "none") {
    if (headerType && headerType !== "none") {
      return { ok: false, reason: `VMess 使用了不支持的传输层 ${headerType}，已跳过` };
    }
  } else if (net === "ws" || net === "websocket") {
    const stripped = stripEarlyData(path || "/");
    let rawPath = stripped.path || "/";
    if (!rawPath.startsWith("/")) rawPath = `/${rawPath}`;
    transport = {
      type: "ws",
      path: rawPath,
      ...(host ? { host } : {}),
      ...(stripped.earlyData && stripped.earlyData > 0
        ? {
            maxEarlyData: stripped.earlyData,
            earlyDataHeaderName: "Sec-WebSocket-Protocol",
          }
        : {}),
    };
  } else if (net === "httpupgrade") {
    const stripped = stripEarlyData(path || "/");
    let rawPath = stripped.path || "/";
    if (!rawPath.startsWith("/")) rawPath = `/${rawPath}`;
    transport = { type: "httpupgrade", path: rawPath, ...(host ? { host } : {}) };
  } else if (net === "grpc" || net === "gun") {
    transport = { type: "grpc", serviceName: path.replace(/^\//, "") };
  } else if (net === "http" || net === "h2") {
    transport = {
      type: "http",
      path: path || "/",
      ...(host ? { host } : {}),
    };
  } else {
    return { ok: false, reason: `VMess 使用了不支持的传输层 ${net}，已跳过` };
  }

  const tlsEnabled = readLooseBool(payload.tls);
  const firstHost = host.split(",")[0]?.trim() ?? "";
  const sni =
    (typeof payload.sni === "string" && payload.sni.trim()) ||
    (tlsEnabled ? firstHost || server : "");
  const alpnRaw = typeof payload.alpn === "string" ? payload.alpn : "";
  const alpn = alpnRaw
    .split(",")
    .map((item) => item.trim())
    .filter(Boolean);
  const fingerprint = normalizeUtlsFingerprint(payload.fp) ?? "";
  const insecure = readLooseBool(payload.allowInsecure) || readLooseBool(payload.insecure);
  const remark = typeof payload.ps === "string" ? payload.ps.trim() : "";
  const name = remark || `VMess ${server}:${port}`;
  const id = makeNodeId();
  return {
    ok: true,
    node: {
      id,
      tag: makeStableOutboundTag(id),
      name,
      protocol: "vmess",
      server,
      serverPort: port,
      rawUri: `vmess://${encodeBase64Utf8(JSON.stringify(payload))}`,
      vmess: {
        uuid,
        security,
        alterId: alterRaw,
        tlsEnabled,
        ...(sni ? { serverName: sni } : {}),
        ...(insecure ? { insecure: true } : {}),
        ...(alpn.length > 0 ? { alpn } : {}),
        ...(fingerprint ? { fingerprint } : {}),
        ...(transport ? { transport } : {}),
      },
    },
  };
}

function parseVmessUri(uri: string): VmessParseResult {
  const encoded = uri.slice("vmess://".length).trim();
  const hashIdx = encoded.indexOf("#");
  const body = hashIdx === -1 ? encoded : encoded.slice(0, hashIdx);
  const decoded = decodeBase64Utf8(body);
  if (!decoded) return { ok: false, reason: "VMess 链接不是有效的 Base64 JSON，已跳过" };
  let payload: unknown;
  try {
    payload = JSON.parse(decoded);
  } catch {
    return { ok: false, reason: "VMess 链接不是有效的 Base64 JSON，已跳过" };
  }
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
    return { ok: false, reason: "VMess 链接不是有效的 Base64 JSON，已跳过" };
  }
  return parseVmessShareJson(payload as Record<string, unknown>);
}

function parseTrojanUri(uri: string): ProxyNode | null {
  const parsed = dissectStandardProxyUri(uri, 443);
  if (!parsed || !parsed.userinfo) return null;

  const { userinfo: password, host, port, params, remark } = parsed;
  const sni = params.get("sni") || params.get("peer") || host;
  const insecure =
    params.get("allowInsecure") === "1" ||
    params.get("allowInsecure") === "true" ||
    params.get("insecure") === "1" ||
    params.get("insecure") === "true";
  const fp = normalizeUtlsFingerprint(params.get("fp"));

  const alpnRaw = params.get("alpn");
  const alpn = alpnRaw
    ? safeDecodeURIComponent(alpnRaw)
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean)
    : undefined;

  const { transport, unsupported } = parseTransport(params);
  if (unsupported) return null;
  const name = remark || `Trojan ${host}:${port}`;
  const id = makeNodeId();

  return {
    id,
    tag: makeStableOutboundTag(id),
    name,
    protocol: "trojan",
    server: host,
    serverPort: port,
    rawUri: uri,
    trojan: {
      password,
      sni,
      insecure: insecure || undefined,
      alpn,
      fingerprint: fp,
      transport,
    },
  };
}

export function parseSingleShareUri(rawLine: string): ProxyNode | null {
  const line = rawLine.trim();
  if (!line) return null;
  const lower = line.toLowerCase();
  if (lower.startsWith("vless://")) return parseVlessUri(line);
  if (lower.startsWith("hy2://") || lower.startsWith("hysteria2://")) {
    return parseHysteria2Uri(line);
  }
  if (lower.startsWith("ss://")) return parseShadowsocksUri(line);
  if (lower.startsWith("trojan://")) return parseTrojanUri(line);
  if (lower.startsWith("vmess://")) {
    const parsed = parseVmessUri(line);
    return parsed.ok ? parsed.node : null;
  }
  return null;
}

export interface SkippedShareLink {
  raw: string;
  reason: string;
}

export interface ParsedShareBatch {
  nodes: ProxyNode[];
  skipped: SkippedShareLink[];
}

function finishParsedBatch(batch: ParsedShareBatch): ParsedShareBatch {
  return {
    nodes: ensureUniqueTags(batch.nodes),
    skipped: batch.skipped,
  };
}

/**
 * 批量解析分享链接、Base64 订阅或 Clash YAML（`proxies` 列表）。
 * 要求整证指纹的 Hysteria2 节点不会进入可用列表，同批其余节点继续可用。
 */
export function parseShareBatch(
  rawText: string,
  subscriptionId?: string,
): ParsedShareBatch {
  const trimmed = rawText.trim();
  if (!trimmed) return { nodes: [], skipped: [] };

  const directClash = tryParseClashSubscription(trimmed, subscriptionId);
  if (directClash) return finishParsedBatch(directClash);

  let candidateText = trimmed;
  const hasDirectScheme = SUPPORTED_SCHEMES.some((s) =>
    trimmed.toLowerCase().includes(s),
  );

  if (!hasDirectScheme) {
    const decoded = decodeBase64Utf8(trimmed)?.trim();
    if (decoded && decoded !== trimmed) {
      const decodedClash = tryParseClashSubscription(decoded, subscriptionId);
      if (decodedClash) return finishParsedBatch(decodedClash);
      if (SUPPORTED_SCHEMES.some((s) => decoded.toLowerCase().includes(s))) {
        candidateText = decoded;
      }
    }
  }

  const lines = candidateText
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l && !l.startsWith("#") && !l.startsWith("//"));

  const nodes: ProxyNode[] = [];
  const skipped: SkippedShareLink[] = [];
  for (const line of lines) {
    if (shareUriRequiresUnsupportedCertPin(line)) {
      skipped.push({ raw: line, reason: HYSTERIA2_CERT_PIN_SKIP_REASON });
      continue;
    }
    if (line.toLowerCase().startsWith("vmess://")) {
      const parsed = parseVmessUri(line);
      if (!parsed.ok) {
        skipped.push({ raw: line, reason: parsed.reason });
        continue;
      }
      if (subscriptionId) parsed.node.subscriptionId = subscriptionId;
      nodes.push(parsed.node);
      continue;
    }
    const parsed = parseSingleShareUri(line);
    if (parsed) {
      if (subscriptionId) {
        parsed.subscriptionId = subscriptionId;
      }
      nodes.push(parsed);
    }
  }

  return { nodes: ensureUniqueTags(nodes), skipped };
}

/**
 * 批量智能解析剪贴板或订阅文本（分享链接、Base64、Clash YAML）
 */
export function parseBatchSubscriptionContent(
  rawText: string,
  subscriptionId?: string,
): ProxyNode[] {
  return parseShareBatch(rawText, subscriptionId).nodes;
}

export const RESERVED_OUTBOUND_TAGS = new Set([
  VPN365,
  "proxy",
  "auto",
  "direct",
  "direct-local",
  "dns-hosts",
  "dns-local",
  "dns-direct",
  "dns-remote",
]);

/**
 * 编辑 Hysteria2 节点参数时规范化重建 rawUri，清理可能残留在主机端口段的内联跳跃区间（如 :20000-40000）
 */
export function rebuildHysteria2RawUri(
  node: ProxyNode,
  patch: {
    name: string;
    mport?: string;
    downMbps?: number;
    upMbps?: number;
  },
): string {
  const hashIdx = node.rawUri.indexOf("#");
  const withoutHash =
    hashIdx === -1 ? node.rawUri : node.rawUri.slice(0, hashIdx);
  const qIdx = withoutHash.indexOf("?");
  const rawPrefix = qIdx === -1 ? withoutHash : withoutHash.slice(0, qIdx);
  const params = new URLSearchParams(
    qIdx === -1 ? "" : withoutHash.slice(qIdx + 1),
  );

  // 将 scheme://userinfo@host:inlineRange 规范还原为单端口 scheme://userinfo@host:serverPort
  const schemeIdx = rawPrefix.indexOf("://");
  let cleanPrefix = rawPrefix;
  if (schemeIdx !== -1) {
    const schemePart = rawPrefix.slice(0, schemeIdx + 3);
    const authority = rawPrefix.slice(schemeIdx + 3);
    const atIdx = authority.lastIndexOf("@");
    const userPrefix = atIdx === -1 ? "" : `${authority.slice(0, atIdx + 1)}`;
    const hostFormatted =
      node.server.includes(":") && !node.server.startsWith("[")
        ? `[${node.server}]`
        : node.server;
    cleanPrefix = `${schemePart}${userPrefix}${hostFormatted}:${node.serverPort}`;
  }

  if (patch.mport && patch.mport.trim()) {
    params.set("mport", patch.mport.trim());
  } else {
    params.delete("mport");
  }
  if (patch.downMbps && patch.downMbps > 0) {
    params.set("downmbps", String(patch.downMbps));
    params.delete("down");
  } else {
    params.delete("downmbps");
    params.delete("down");
  }
  if (patch.upMbps && patch.upMbps > 0) {
    params.set("upmbps", String(patch.upMbps));
    params.delete("up");
  } else {
    params.delete("upmbps");
    params.delete("up");
  }

  const qs = params.toString();
  return `${cleanPrefix}${qs ? `?${qs}` : ""}#${encodeURIComponent(patch.name)}`;
}

/**
 * 基于稳定节点 ID 生成 sing-box / Clash 内部出站 tag，避免因备注重名、修改名称或排序变化导致 tag 漂移
 */
export function makeStableOutboundTag(id: string): string {
  const clean = id.trim();
  return clean.startsWith("node-") ? clean : `node-${clean}`;
}

function normalizeTransportForKey(t?: NodeTransportConfig) {
  if (!t) return null;
  return {
    type: t.type,
    path: t.path ?? "",
    host: t.host ?? "",
    serviceName: t.serviceName ?? "",
    maxEarlyData: t.maxEarlyData ?? null,
    earlyDataHeaderName: t.earlyDataHeaderName ?? "",
  };
}

/**
 * 计算同一订阅内用于识别节点身份的连接特征键（忽略备注显示名、延迟与内部 tag）
 */
export function getNodeConnectionKey(node: ProxyNode): string {
  const base = {
    protocol: node.protocol,
    server: node.server.trim().toLowerCase(),
    serverPort: node.serverPort,
  };

  if (node.protocol === "vless" && node.vless) {
    return JSON.stringify({
      ...base,
      uuid: node.vless.uuid,
      flow: node.vless.flow ?? "",
      packetEncoding: node.vless.packetEncoding ?? "",
      tlsEnabled: node.vless.tlsEnabled,
      serverName: node.vless.serverName ?? "",
      insecure: Boolean(node.vless.insecure),
      alpn: node.vless.alpn ?? [],
      fingerprint: node.vless.fingerprint ?? "",
      certificateSha256: node.vless.certificateSha256 ?? "",
      reality: node.vless.reality ?? null,
      transport: normalizeTransportForKey(node.vless.transport),
    });
  }

  if (node.protocol === "hysteria2" && node.hysteria2) {
    return JSON.stringify({
      ...base,
      password: node.hysteria2.password,
      serverPorts: node.hysteria2.serverPorts ?? [],
      hopInterval: node.hysteria2.hopInterval ?? "",
      hopIntervalMax: node.hysteria2.hopIntervalMax ?? "",
      bbrProfile: node.hysteria2.bbrProfile ?? "",
      sni: node.hysteria2.sni ?? "",
      insecure: Boolean(node.hysteria2.insecure),
      alpn: node.hysteria2.alpn ?? [],
      certificateSha256: node.hysteria2.certificateSha256 ?? "",
      obfsPassword: node.hysteria2.obfsPassword ?? "",
    });
  }

  if (node.protocol === "shadowsocks" && node.shadowsocks) {
    return JSON.stringify({
      ...base,
      method: node.shadowsocks.method,
      password: node.shadowsocks.password,
      plugin: node.shadowsocks.plugin ?? "",
      pluginOpts: node.shadowsocks.pluginOpts ?? "",
    });
  }

  if (node.protocol === "vmess" && node.vmess) {
    return JSON.stringify({
      ...base,
      uuid: node.vmess.uuid,
      security: node.vmess.security,
      alterId: node.vmess.alterId,
      tlsEnabled: node.vmess.tlsEnabled,
      serverName: node.vmess.serverName ?? "",
      insecure: Boolean(node.vmess.insecure),
      alpn: node.vmess.alpn ?? [],
      fingerprint: node.vmess.fingerprint ?? "",
      certificateSha256: node.vmess.certificateSha256 ?? "",
      transport: normalizeTransportForKey(node.vmess.transport),
    });
  }

  if (node.protocol === "trojan" && node.trojan) {
    return JSON.stringify({
      ...base,
      password: node.trojan.password,
      sni: node.trojan.sni ?? "",
      insecure: Boolean(node.trojan.insecure),
      alpn: node.trojan.alpn ?? [],
      fingerprint: node.trojan.fingerprint ?? "",
      certificateSha256: node.trojan.certificateSha256 ?? "",
      transport: normalizeTransportForKey(node.trojan.transport),
    });
  }

  return JSON.stringify(base);
}

/**
 * 订阅刷新时在同一订阅内按连接特征匹配原节点并复用其稳定 ID（及内部 tag）
 */
export function matchSubscriptionNodeIds(
  existingSubNodes: ProxyNode[],
  parsedSubNodes: ProxyNode[],
): ProxyNode[] {
  const buckets = new Map<string, ProxyNode[]>();
  for (const prev of existingSubNodes) {
    const key = getNodeConnectionKey(prev);
    const list = buckets.get(key);
    if (list) {
      list.push(prev);
    } else {
      buckets.set(key, [prev]);
    }
  }

  return parsedSubNodes.map((next) => {
    const key = getNodeConnectionKey(next);
    const list = buckets.get(key);
    const matched = list?.shift();
    if (!matched) {
      return next;
    }
    return {
      ...next,
      id: matched.id,
      tag: makeStableOutboundTag(matched.id),
      latency: matched.latency,
    };
  });
}

/**
 * 为 UI / 托盘生成独立于内部 outbound tag 的可读显示名（仅在展示层对重名节点追加 `#2` 后缀）
 */
export function getNodeDisplayMap(nodes: ProxyNode[]): Map<string, string> {
  const used = new Set<string>(RESERVED_OUTBOUND_TAGS);
  used.add("365VPN");
  const map = new Map<string, string>();
  for (const node of nodes) {
    const baseName = (node.name || `${node.protocol}-${node.server}`).trim();
    let label = baseName;
    let counter = 2;
    while (used.has(label)) {
      label = `${baseName} #${counter}`;
      counter++;
    }
    used.add(label);
    map.set(node.id, label);
  }
  return map;
}

/**
 * 根据内部 outbound tag 或节点 ID 还原可读节点名称（供界面、自动优选展示、连接透视与托盘使用）
 */
export function resolveNodeDisplayName(
  nodes: ProxyNode[],
  idOrTag: string | null | undefined,
  displayMap?: Map<string, string>,
): string | null {
  if (!idOrTag) return null;
  if (idOrTag === "auto") return "自动选择";
  if (idOrTag === VPN365) return "365VPN";
  if (idOrTag === "direct") return "direct";
  const matched = nodes.find((n) => n.id === idOrTag || n.tag === idOrTag);
  if (!matched) return idOrTag;
  return (displayMap ?? getNodeDisplayMap(nodes)).get(matched.id) ?? matched.name;
}

/**
 * 确保所有节点的稳定 `id` 与内部 sing-box / Clash outbound `tag` 全局唯一且不与内置保留 tag 冲突
 */
export function ensureUniqueTags(nodes: ProxyNode[]): ProxyNode[] {
  const seenIds = new Set<string>(RESERVED_OUTBOUND_TAGS);
  const usedTags = new Set<string>(RESERVED_OUTBOUND_TAGS);

  return nodes.map((node) => {
    let id = typeof node.id === "string" ? node.id.trim() : "";
    if (!id || seenIds.has(id)) {
      do {
        id = makeNodeId();
      } while (seenIds.has(id));
    }
    seenIds.add(id);

    let candidate = makeStableOutboundTag(id);
    let suffix = 2;
    while (usedTags.has(candidate)) {
      candidate = `${makeStableOutboundTag(id)}-${suffix}`;
      suffix++;
    }
    usedTags.add(candidate);

    return {
      ...node,
      id,
      tag: candidate,
    };
  });
}
