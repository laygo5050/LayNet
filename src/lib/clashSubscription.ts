import { parse as parseYaml } from "yaml";
import type { Hy2BbrProfile, NodeTransportConfig, ProxyNode } from "../types/proxy";
import {
  certificateSha256ToHex,
  HYSTERIA2_CERT_PIN_SKIP_REASON,
  makeNodeId,
  makeStableOutboundTag,
  normalizeBbrProfile,
  normalizeCertificateSha256,
  normalizeMportToSingBox,
  normalizePacketEncoding,
  normalizeUtlsFingerprint,
  normalizeVlessFlow,
  parseHopIntervalRange,
  stripEarlyData,
  SUPPORTED_SS_CIPHERS,
  UTLS_NAMES,
  type ParsedShareBatch,
  type SkippedShareLink,
} from "./uriParser";

const SHARE_SCHEME = /(?:vless|hy2|hysteria2|ss|trojan|vmess):\/\//i;

const VMESS_SECURITY = new Set([
  "auto",
  "aes-128-gcm",
  "chacha20-poly1305",
  "none",
  "zero",
]);

type Converted =
  | { ok: true; node: ProxyNode }
  | { ok: false; skip: SkippedShareLink };

/**
 * 把 Clash / Mihomo 订阅（含完整配置或单独的 proxies 列表）转成 LayNet 节点。
 * 不是 Clash 文档时返回 null，交给分享链接解析。
 * Hysteria2 的 `fingerprint` 在 Clash 里是整张证书的 SHA-256，和分享链接的 `pinSHA256` 一样，
 * 在 sing-box 1.15+ 中映射到 `tls.certificate_sha256`；格式无效时才跳过节点。
 * `chrome` 这类 uTLS 名字不是证书指纹，不能据此丢弃节点。
 */
export function tryParseClashSubscription(
  rawText: string,
  subscriptionId?: string,
): ParsedShareBatch | null {
  const text = rawText.replace(/^\uFEFF/, "").trim();
  if (!text || !looksLikeClashDocument(text)) return null;

  let doc: unknown;
  try {
    doc = parseYaml(text, {
      merge: true,
      uniqueKeys: false,
      logLevel: "silent",
    });
  } catch {
    if (SHARE_SCHEME.test(text)) return null;
    return {
      nodes: [],
      skipped: [{ raw: "", reason: "Clash 配置无法解析" }],
    };
  }

  const proxies = extractProxyList(doc);
  if (!proxies) return null;
  if (proxies.length === 0) {
    return {
      nodes: [],
      skipped: [{ raw: "", reason: "Clash 配置里没有节点" }],
    };
  }

  const nodes: ProxyNode[] = [];
  const skipped: SkippedShareLink[] = [];
  let recognized = 0;
  for (const item of proxies) {
    const proxy = asRecord(item);
    const type = proxy ? scalarString(proxy.type) : "";
    if (!proxy || !type) continue;
    recognized += 1;
    const converted = convertProxy(proxy, subscriptionId);
    if (converted.ok) nodes.push(converted.node);
    else skipped.push(converted.skip);
  }
  if (recognized === 0) {
    return {
      nodes: [],
      skipped: [{ raw: "", reason: "Clash 配置里没有可识别的节点" }],
    };
  }
  return { nodes, skipped };
}

function looksLikeClashDocument(text: string): boolean {
  if (text.startsWith("{") || text.startsWith("[")) return true;
  return (
    /(^|\n)\s*proxies\s*:/i.test(text) ||
    (/(^|\n)\s*-\s+name\s*:/i.test(text) && /(^|\n)\s*type\s*:/i.test(text))
  );
}

function extractProxyList(doc: unknown): unknown[] | null {
  if (Array.isArray(doc)) {
    const proxyLike = doc.some((item) => {
      const record = asRecord(item);
      return Boolean(record && scalarString(record.type) && scalarString(record.server));
    });
    return proxyLike ? doc : null;
  }
  const record = asRecord(doc);
  if (!record) return null;
  const list = record.proxies ?? record.Proxies;
  if (!Array.isArray(list)) return null;
  return list;
}

function convertProxy(
  proxy: Record<string, unknown>,
  subscriptionId?: string,
): Converted {
  const type = scalarString(proxy.type).toLowerCase();
  const label = scalarString(proxy.name) || type || "未命名节点";
  if (scalarString(field(proxy, "dialer-proxy"))) {
    return skip(label, `节点「${label}」依赖前置代理，已跳过`);
  }
  if (type === "hysteria2" || type === "hy2") {
    return convertHysteria2(proxy, label, subscriptionId);
  }
  if (type === "vless") return convertVless(proxy, label, subscriptionId);
  if (type === "ss" || type === "shadowsocks") {
    return convertShadowsocks(proxy, label, subscriptionId);
  }
  if (type === "trojan") return convertTrojan(proxy, label, subscriptionId);
  if (type === "vmess") return convertVmess(proxy, label, subscriptionId);
  return skip(label, `不支持的 Clash 节点类型 ${type || "未知"}，已跳过`);
}

function convertVmess(
  proxy: Record<string, unknown>,
  label: string,
  subscriptionId?: string,
): Converted {
  const endpoint = readEndpoint(proxy);
  if (!endpoint) return skip(label, `节点「${label}」缺少服务器或端口，已跳过`);
  const uuid = scalarString(field(proxy, "uuid", "id"));
  if (!uuid) return skip(label, `节点「${label}」缺少 UUID，已跳过`);
  const security = (scalarString(field(proxy, "cipher", "security")) || "auto").toLowerCase();
  if (!VMESS_SECURITY.has(security)) {
    return skip(label, `节点「${label}」使用了不支持的 VMess 加密 ${security}，已跳过`);
  }
  const alterRaw = field(proxy, "alterId", "alter-id", "aid");
  const alterId = alterRaw === undefined ? 0 : parseAlterId(alterRaw);
  if (alterId === undefined) {
    return skip(label, `节点「${label}」的 alterId 无效，已跳过`);
  }
  const client = readClientFingerprint(proxy);
  if (client.invalidCertPin) {
    return skip(label, `节点「${label}」的证书指纹格式无效，已跳过`);
  }
  const insecure = bool(field(proxy, "skip-cert-verify", "insecure"));
  if (requiresCustomCa(proxy, insecure)) {
    return skip(label, `节点「${label}」要求自定义 CA，已跳过`);
  }
  const transportResult = parseClashTransport(proxy);
  if (transportResult.unsupported) {
    return skip(
      label,
      `节点「${label}」使用了不支持的传输层 ${transportResult.unsupported}，已跳过`,
    );
  }
  const tlsEnabled = bool(field(proxy, "tls"));
  const serverName =
    scalarString(field(proxy, "servername", "server-name", "sni")) ||
    (tlsEnabled ? endpoint.server : "");
  const alpn = stringList(field(proxy, "alpn"));
  const name = scalarString(proxy.name) || `VMess ${endpoint.server}:${endpoint.port}`;
  const payload: Record<string, unknown> = {
    v: "2",
    ps: name,
    add: endpoint.server,
    port: endpoint.port,
    id: uuid,
    aid: alterId,
    scy: security,
    net: transportResult.transport?.type ?? "tcp",
    type: "none",
    host: transportResult.transport?.host ?? serverName,
    path:
      transportResult.transport?.type === "grpc"
        ? transportResult.transport.serviceName ?? ""
        : transportResult.transport?.path ?? "",
    tls: tlsEnabled ? "tls" : "",
    sni: serverName,
    fp: client.fingerprint ?? "",
    alpn: alpn.join(","),
  };
  if (insecure) payload.allowInsecure = "1";
  const rawUri = `vmess://${encodeBase64Utf8(JSON.stringify(payload))}`;
  return ok(
    createNode("vmess", name, endpoint, rawUri, subscriptionId, {
      vmess: {
        uuid,
        security,
        alterId,
        tlsEnabled,
        ...(serverName ? { serverName } : {}),
        ...(insecure ? { insecure: true } : {}),
        ...(alpn.length > 0 ? { alpn } : {}),
        ...(client.fingerprint ? { fingerprint: client.fingerprint } : {}),
        ...(tlsEnabled && client.certificateSha256
          ? { certificateSha256: client.certificateSha256 }
          : {}),
        ...(transportResult.transport ? { transport: transportResult.transport } : {}),
      },
    }),
  );
}

function convertHysteria2(
  proxy: Record<string, unknown>,
  label: string,
  subscriptionId?: string,
): Converted {
  const endpoint = readEndpoint(proxy);
  if (!endpoint) return skip(label, `节点「${label}」缺少服务器或端口，已跳过`);
  const passwordValue = field(proxy, "password", "auth");
  if (passwordValue === undefined) {
    return skip(label, `节点「${label}」缺少密码，已跳过`);
  }
  const password = scalarString(passwordValue);
  const rawFingerprint = scalarString(field(proxy, "fingerprint"));
  let certificateSha256: string | undefined;
  if (rawFingerprint && !UTLS_NAMES.has(rawFingerprint.toLowerCase())) {
    const normalized = normalizeCertificateSha256(rawFingerprint);
    if (!normalized) {
      return skip(label, HYSTERIA2_CERT_PIN_SKIP_REASON);
    }
    certificateSha256 = normalized;
  }
  const insecure = bool(field(proxy, "skip-cert-verify", "insecure"));
  if (requiresCustomCa(proxy, insecure)) {
    return skip(label, `节点「${label}」要求自定义 CA，已跳过`);
  }

  const obfs = scalarString(field(proxy, "obfs")).toLowerCase();
  const obfsPassword = scalarString(
    field(proxy, "obfs-password", "obfs_password", "obfs-param", "obfsParam"),
  );
  if (obfs && obfs !== "salamander") {
    return skip(label, `节点「${label}」使用了不支持的 Hysteria2 混淆 ${obfs}，已跳过`);
  }
  if ((obfs === "salamander" || obfsPassword) && !obfsPassword) {
    return skip(label, `节点「${label}」缺少 salamander 混淆密码，已跳过`);
  }

  const name = scalarString(proxy.name) || `HY2 ${endpoint.server}:${endpoint.port}`;
  const sni = scalarString(field(proxy, "sni", "servername", "server-name")) || endpoint.server;
  const alpn = stringList(field(proxy, "alpn"));
  const upMbps = parseMbps(field(proxy, "up", "upmbps", "up-mbps"));
  const downMbps = parseMbps(field(proxy, "down", "downmbps", "down-mbps"));
  const { hopInterval, hopIntervalMax } = parseHopIntervalRange(
    field(proxy, "hop-interval", "hop"),
    field(proxy, "hop-interval-max", "hop_interval_max", "hop-max", "hop_max"),
  );
  const bbrProfile = normalizeBbrProfile(
    field(proxy, "bbr-profile", "bbr_profile"),
  );
  const rawUri = buildHy2Uri({
    name,
    server: endpoint.server,
    port: endpoint.port,
    password,
    sni,
    insecure,
    obfsPassword: obfsPassword || undefined,
    alpn,
    certificateSha256,
    serverPorts: endpoint.serverPorts,
    hopInterval,
    hopIntervalMax,
    bbrProfile,
    upMbps,
    downMbps,
  });

  return ok(
    createNode("hysteria2", name, endpoint, rawUri, subscriptionId, {
      hysteria2: {
        password,
        ...(endpoint.serverPorts ? { serverPorts: endpoint.serverPorts } : {}),
        ...(hopInterval ? { hopInterval } : {}),
        ...(hopIntervalMax ? { hopIntervalMax } : {}),
        ...(bbrProfile ? { bbrProfile } : {}),
        sni,
        ...(insecure ? { insecure: true } : {}),
        ...(alpn.length > 0 ? { alpn } : {}),
        ...(certificateSha256 ? { certificateSha256 } : {}),
        ...(obfsPassword ? { obfsPassword } : {}),
        ...(upMbps ? { upMbps } : {}),
        ...(downMbps ? { downMbps } : {}),
      },
    }),
  );
}

function convertVless(
  proxy: Record<string, unknown>,
  label: string,
  subscriptionId?: string,
): Converted {
  const endpoint = readEndpoint(proxy);
  if (!endpoint) return skip(label, `节点「${label}」缺少服务器或端口，已跳过`);
  const uuid = scalarString(field(proxy, "uuid"));
  if (!uuid) return skip(label, `节点「${label}」缺少 UUID，已跳过`);
  const encryption = scalarString(field(proxy, "encryption")).toLowerCase();
  if (encryption && encryption !== "none") {
    return skip(label, `节点「${label}」使用了不支持的 VLESS 加密，已跳过`);
  }
  const client = readClientFingerprint(proxy);
  if (client.invalidCertPin) {
    return skip(label, `节点「${label}」的证书指纹格式无效，已跳过`);
  }
  const insecure = bool(field(proxy, "skip-cert-verify", "insecure"));
  if (requiresCustomCa(proxy, insecure)) {
    return skip(label, `节点「${label}」要求自定义 CA，已跳过`);
  }
  const reality = readReality(proxy);
  if (reality === "missing-key") {
    return skip(label, `节点「${label}」缺少 Reality 公钥，已跳过`);
  }
  if (reality && client.certificateSha256) {
    return skip(label, `节点「${label}」不能同时启用 Reality 与证书指纹，已跳过`);
  }
  const transportResult = parseClashTransport(proxy);
  if (transportResult.unsupported) {
    return skip(
      label,
      `节点「${label}」使用了不支持的传输层 ${transportResult.unsupported}，已跳过`,
    );
  }

  const security = scalarString(field(proxy, "security")).toLowerCase();
  const tlsEnabled =
    bool(field(proxy, "tls")) ||
    Boolean(reality) ||
    security === "tls" ||
    security === "reality";
  const serverName =
    scalarString(field(proxy, "servername", "server-name", "sni")) ||
    (tlsEnabled ? endpoint.server : "");
  const alpn = stringList(field(proxy, "alpn"));
  const flowResult = transportResult.transport
    ? { flow: undefined, unsupported: false }
    : normalizeVlessFlow(field(proxy, "flow"));
  if (flowResult.unsupported) {
    return skip(
      label,
      `节点「${label}」使用了不支持的 VLESS flow ${scalarString(field(proxy, "flow"))}，已跳过`,
    );
  }
  const flow = flowResult.flow;
  const packetEncoding = normalizePacketEncoding(
    field(proxy, "packet-encoding", "packetEncoding"),
  );
  const fingerprint =
    client.fingerprint || (reality ? "chrome" : undefined);
  const name = scalarString(proxy.name) || `VLESS ${endpoint.server}:${endpoint.port}`;
  const rawUri = buildVlessUri({
    name,
    server: endpoint.server,
    port: endpoint.port,
    uuid,
    tlsEnabled,
    serverName,
    insecure,
    alpn,
    fingerprint,
    reality: reality || undefined,
    flow,
    packetEncoding,
    transport: transportResult.transport,
  });

  return ok(
    createNode("vless", name, endpoint, rawUri, subscriptionId, {
      vless: {
        uuid,
        ...(flow ? { flow } : {}),
        packetEncoding,
        tlsEnabled,
        ...(serverName ? { serverName } : {}),
        ...(insecure ? { insecure: true } : {}),
        ...(alpn.length > 0 ? { alpn } : {}),
        ...(fingerprint ? { fingerprint } : {}),
        ...(tlsEnabled && client.certificateSha256
          ? { certificateSha256: client.certificateSha256 }
          : {}),
        ...(reality ? { reality } : {}),
        ...(transportResult.transport ? { transport: transportResult.transport } : {}),
      },
    }),
  );
}

function convertTrojan(
  proxy: Record<string, unknown>,
  label: string,
  subscriptionId?: string,
): Converted {
  const endpoint = readEndpoint(proxy);
  if (!endpoint) return skip(label, `节点「${label}」缺少服务器或端口，已跳过`);
  const passwordValue = field(proxy, "password");
  if (passwordValue === undefined) {
    return skip(label, `节点「${label}」缺少密码，已跳过`);
  }
  const password = scalarString(passwordValue);
  const client = readClientFingerprint(proxy);
  if (client.invalidCertPin) {
    return skip(label, `节点「${label}」的证书指纹格式无效，已跳过`);
  }
  const insecure = bool(field(proxy, "skip-cert-verify", "insecure"));
  if (requiresCustomCa(proxy, insecure)) {
    return skip(label, `节点「${label}」要求自定义 CA，已跳过`);
  }
  const transportResult = parseClashTransport(proxy);
  if (transportResult.unsupported) {
    return skip(
      label,
      `节点「${label}」使用了不支持的传输层 ${transportResult.unsupported}，已跳过`,
    );
  }

  const sni =
    scalarString(field(proxy, "sni", "servername", "server-name")) || endpoint.server;
  const alpn = stringList(field(proxy, "alpn"));
  const name = scalarString(proxy.name) || `Trojan ${endpoint.server}:${endpoint.port}`;
  const rawUri = buildTrojanUri({
    name,
    server: endpoint.server,
    port: endpoint.port,
    password,
    sni,
    insecure,
    alpn,
    fingerprint: client.fingerprint,
    transport: transportResult.transport,
  });

  return ok(
    createNode("trojan", name, endpoint, rawUri, subscriptionId, {
      trojan: {
        password,
        sni,
        ...(insecure ? { insecure: true } : {}),
        ...(alpn.length > 0 ? { alpn } : {}),
        ...(client.fingerprint ? { fingerprint: client.fingerprint } : {}),
        ...(client.certificateSha256
          ? { certificateSha256: client.certificateSha256 }
          : {}),
        ...(transportResult.transport ? { transport: transportResult.transport } : {}),
      },
    }),
  );
}

function convertShadowsocks(
  proxy: Record<string, unknown>,
  label: string,
  subscriptionId?: string,
): Converted {
  const endpoint = readEndpoint(proxy);
  if (!endpoint) return skip(label, `节点「${label}」缺少服务器或端口，已跳过`);
  const method = scalarString(field(proxy, "cipher", "method")).toLowerCase();
  if (!method) return skip(label, `节点「${label}」缺少加密方式，已跳过`);
  if (!SUPPORTED_SS_CIPHERS.has(method)) {
    return skip(label, `节点「${label}」使用了不支持的 Shadowsocks 加密 ${method}，已跳过`);
  }
  const passwordValue = field(proxy, "password");
  if (passwordValue === undefined) {
    return skip(label, `节点「${label}」缺少密码，已跳过`);
  }
  const password = scalarString(passwordValue);
  const plugin = convertSsPlugin(proxy);
  if (plugin.error) return skip(label, `节点「${label}」${plugin.error}，已跳过`);

  const name = scalarString(proxy.name) || `SS ${endpoint.server}:${endpoint.port}`;
  const rawUri = buildSsUri({
    name,
    server: endpoint.server,
    port: endpoint.port,
    method,
    password,
    plugin: plugin.plugin,
    pluginOpts: plugin.pluginOpts,
  });
  return ok(
    createNode("shadowsocks", name, endpoint, rawUri, subscriptionId, {
      shadowsocks: {
        method,
        password,
        ...(plugin.plugin ? { plugin: plugin.plugin } : {}),
        ...(plugin.pluginOpts ? { pluginOpts: plugin.pluginOpts } : {}),
      },
    }),
  );
}

interface Endpoint {
  server: string;
  port: number;
  serverPorts?: string[];
}

function readEndpoint(proxy: Record<string, unknown>): Endpoint | null {
  const server = scalarString(proxy.server).replace(/^\[(.+)\]$/, "$1");
  if (!server) return null;
  const portsRaw = scalarString(field(proxy, "ports", "mport", "port-range"));
  let serverPorts = portsRaw ? normalizeMportToSingBox(portsRaw) : [];
  let port = parsePort(proxy.port);
  if (port === undefined && serverPorts.length > 0) {
    const first = Number(serverPorts[0]!.split(":")[0]);
    if (Number.isInteger(first) && first >= 1 && first <= 65535) port = first;
  }
  if (
    serverPorts.length === 1 &&
    serverPorts[0]!.split(":")[0] === serverPorts[0]!.split(":")[1]
  ) {
    serverPorts = [];
  }
  if (port === undefined) return null;
  return {
    server,
    port,
    ...(serverPorts.length > 0 ? { serverPorts } : {}),
  };
}

function readReality(
  proxy: Record<string, unknown>,
): { publicKey: string; shortId: string } | "missing-key" | null {
  const opts = asRecord(field(proxy, "reality-opts"));
  if (!opts) return null;
  const publicKey = scalarString(field(opts, "public-key", "publicKey", "pbk"));
  if (!publicKey) return "missing-key";
  return {
    publicKey,
    shortId: scalarString(field(opts, "short-id", "shortId", "sid")),
  };
}

function readClientFingerprint(proxy: Record<string, unknown>): {
  fingerprint?: string;
  certificateSha256?: string;
  invalidCertPin: boolean;
} {
  const pinned = scalarString(field(proxy, "fingerprint"));
  const clientFp = normalizeUtlsFingerprint(field(proxy, "client-fingerprint"));
  if (pinned && !UTLS_NAMES.has(pinned.toLowerCase())) {
    const normalized = normalizeCertificateSha256(pinned);
    if (normalized) {
      return {
        ...(clientFp ? { fingerprint: clientFp } : {}),
        certificateSha256: normalized,
        invalidCertPin: false,
      };
    }
    if (isMalformedCertPin(pinned)) {
      return { invalidCertPin: true };
    }
  }
  const fingerprint = clientFp || normalizeUtlsFingerprint(pinned);
  if (!fingerprint) return { invalidCertPin: false };
  return { fingerprint, invalidCertPin: false };
}

interface TransportParse {
  transport?: NodeTransportConfig;
  unsupported?: string;
}

function parseClashTransport(proxy: Record<string, unknown>): TransportParse {
  const network = scalarString(field(proxy, "network", "net")).toLowerCase();
  if (!network || network === "tcp" || network === "raw" || network === "none") {
    return {};
  }
  if (network === "ws" || network === "websocket") {
    const opts = asRecord(field(proxy, "ws-opts", "ws-opt")) ?? {};
    if (bool(opts["v2ray-http-upgrade"])) return parseHttpUpgrade(opts);
    return parseWs(opts);
  }
  if (network === "httpupgrade") {
    const opts =
      asRecord(field(proxy, "httpupgrade-opts", "http-upgrade-opts", "ws-opts")) ?? {};
    return parseHttpUpgrade(opts);
  }
  if (network === "grpc" || network === "gun") {
    const opts = asRecord(field(proxy, "grpc-opts")) ?? {};
    const serviceName = scalarString(
      field(opts, "grpc-service-name", "service-name", "serviceName") ??
        field(proxy, "grpc-service-name"),
    ).replace(/^\//, "");
    return { transport: { type: "grpc", serviceName } };
  }
  if (network === "h2" || network === "http") {
    const opts = asRecord(field(proxy, "h2-opts", "http-opts")) ?? {};
    const h2Hosts = stringList(opts.host);
    const host = (h2Hosts.length > 0 ? h2Hosts.join(",") : headerHost(opts.headers)) || undefined;
    return {
      transport: {
        type: "http",
        path: normalizePath(firstString(opts.path) || "/"),
        ...(host ? { host } : {}),
      },
    };
  }
  return { unsupported: network };
}

function parseWs(opts: Record<string, unknown>): TransportParse {
  const stripped = stripEarlyData(firstString(opts.path) || "/");
  const path = normalizePath(stripped.path);
  const maxEarlyData = positiveInt(opts["max-early-data"]) ?? stripped.earlyData;
  const headerName = scalarString(opts["early-data-header-name"]);
  const host = headerHost(opts.headers);
  const transport: NodeTransportConfig = { type: "ws", path };
  if (host) transport.host = host;
  if (maxEarlyData && maxEarlyData > 0) {
    transport.maxEarlyData = maxEarlyData;
    transport.earlyDataHeaderName = headerName || "Sec-WebSocket-Protocol";
  }
  return { transport };
}

function parseHttpUpgrade(opts: Record<string, unknown>): TransportParse {
  const stripped = stripEarlyData(firstString(opts.path) || "/");
  const host = scalarString(opts.host) || headerHost(opts.headers);
  return {
    transport: {
      type: "httpupgrade",
      path: normalizePath(stripped.path),
      ...(host ? { host } : {}),
    },
  };
}

function convertSsPlugin(proxy: Record<string, unknown>): {
  plugin?: string;
  pluginOpts?: string;
  error?: string;
} {
  const rawName = scalarString(field(proxy, "plugin")).toLowerCase();
  if (!rawName) return {};
  const opts = asRecord(field(proxy, "plugin-opts", "plugin-opt")) ?? {};
  if (rawName === "obfs" || rawName === "simple-obfs" || rawName === "obfs-local") {
    const mode = scalarString(opts.mode).toLowerCase() || "http";
    if (mode !== "http" && mode !== "tls") {
      return { error: `的 Shadowsocks 插件模式 ${mode} 无法转换` };
    }
    const host = scalarString(opts.host);
    if (hasPluginDelimiter(mode) || hasPluginDelimiter(host)) {
      return { error: "的 Shadowsocks 插件参数包含无法转换的字符" };
    }
    const parts = [`obfs=${mode}`];
    if (host) parts.push(`obfs-host=${host}`);
    return { plugin: "obfs-local", pluginOpts: parts.join(";") };
  }
  if (rawName === "v2ray-plugin") {
    const mode = scalarString(opts.mode);
    const host = scalarString(opts.host);
    const path = scalarString(opts.path);
    if ([mode, host, path].some(hasPluginDelimiter)) {
      return { error: "的 Shadowsocks 插件参数包含无法转换的字符" };
    }
    const parts: string[] = [];
    if (mode) parts.push(`mode=${mode}`);
    if (host) parts.push(`host=${host}`);
    if (path) parts.push(`path=${path}`);
    if (bool(opts.tls)) parts.push("tls");
    if (bool(opts["skip-cert-verify"])) parts.push("skip-cert-verify");
    if (bool(opts.mux)) parts.push("mux");
    return {
      plugin: "v2ray-plugin",
      ...(parts.length > 0 ? { pluginOpts: parts.join(";") } : {}),
    };
  }
  return { error: `的 Shadowsocks 插件 ${rawName} 无法转换` };
}

function buildHy2Uri(input: {
  name: string;
  server: string;
  port: number;
  password: string;
  sni: string;
  insecure: boolean;
  obfsPassword?: string;
  alpn: string[];
  certificateSha256?: string;
  serverPorts?: string[];
  hopInterval?: string;
  hopIntervalMax?: string;
  bbrProfile?: Hy2BbrProfile;
  upMbps?: number;
  downMbps?: number;
}): string {
  const query = buildQuery([
    ["sni", input.sni],
    ["insecure", input.insecure ? "1" : undefined],
    ["obfs", input.obfsPassword ? "salamander" : undefined],
    ["obfs-password", input.obfsPassword],
    ["alpn", input.alpn.length > 0 ? input.alpn.join(",") : undefined],
    [
      "pinSHA256",
      input.certificateSha256
        ? certificateSha256ToHex(input.certificateSha256)
        : undefined,
    ],
    ["mport", input.serverPorts ? formatServerPorts(input.serverPorts) : undefined],
    ["hop", input.hopInterval],
    ["hop_max", input.hopIntervalMax],
    ["bbr_profile", input.bbrProfile],
    ["upmbps", input.upMbps ? String(input.upMbps) : undefined],
    ["downmbps", input.downMbps ? String(input.downMbps) : undefined],
  ]);
  return `hy2://${encodeURIComponent(input.password)}@${formatHost(input.server)}:${input.port}${query}#${encodeURIComponent(input.name)}`;
}

function buildVlessUri(input: {
  name: string;
  server: string;
  port: number;
  uuid: string;
  tlsEnabled: boolean;
  serverName: string;
  insecure: boolean;
  alpn: string[];
  fingerprint?: string;
  reality?: { publicKey: string; shortId: string };
  flow?: string;
  packetEncoding: string;
  transport?: NodeTransportConfig;
}): string {
  const query = buildQuery([
    ["encryption", "none"],
    ["security", input.reality ? "reality" : input.tlsEnabled ? "tls" : "none"],
    ["pbk", input.reality?.publicKey],
    ["sid", input.reality ? input.reality.shortId : undefined],
    ["sni", input.serverName || undefined],
    ["fp", input.fingerprint],
    ["alpn", input.alpn.length > 0 ? input.alpn.join(",") : undefined],
    ["allowInsecure", input.insecure ? "1" : undefined],
    ["flow", input.flow],
    ["packetEncoding", input.packetEncoding !== "xudp" ? input.packetEncoding : undefined],
    ...transportQuery(input.transport),
  ]);
  return `vless://${encodeURIComponent(input.uuid)}@${formatHost(input.server)}:${input.port}${query}#${encodeURIComponent(input.name)}`;
}

function buildTrojanUri(input: {
  name: string;
  server: string;
  port: number;
  password: string;
  sni: string;
  insecure: boolean;
  alpn: string[];
  fingerprint?: string;
  transport?: NodeTransportConfig;
}): string {
  const query = buildQuery([
    ["sni", input.sni],
    ["allowInsecure", input.insecure ? "1" : undefined],
    ["alpn", input.alpn.length > 0 ? input.alpn.join(",") : undefined],
    ["fp", input.fingerprint],
    ...transportQuery(input.transport),
  ]);
  return `trojan://${encodeURIComponent(input.password)}@${formatHost(input.server)}:${input.port}${query}#${encodeURIComponent(input.name)}`;
}

function buildSsUri(input: {
  name: string;
  server: string;
  port: number;
  method: string;
  password: string;
  plugin?: string;
  pluginOpts?: string;
}): string {
  const user = encodeURIComponent(encodeBase64Utf8(`${input.method}:${input.password}`));
  const plugin = input.plugin
    ? input.pluginOpts
      ? `${input.plugin};${input.pluginOpts}`
      : input.plugin
    : undefined;
  const query = buildQuery([["plugin", plugin]]);
  return `ss://${user}@${formatHost(input.server)}:${input.port}${query}#${encodeURIComponent(input.name)}`;
}

function transportQuery(
  transport?: NodeTransportConfig,
): Array<[string, string | undefined]> {
  if (!transport) return [];
  if (transport.type === "grpc") {
    return [
      ["type", "grpc"],
      ["serviceName", transport.serviceName || undefined],
    ];
  }
  const path =
    transport.type === "ws"
      ? encodePathWithEarlyData(transport.path || "/", transport.maxEarlyData)
      : transport.path || "/";
  return [
    ["type", transport.type],
    ["path", path],
    ["host", transport.host],
  ];
}

function createNode(
  protocol: ProxyNode["protocol"],
  name: string,
  endpoint: Endpoint,
  rawUri: string,
  subscriptionId: string | undefined,
  extra: Partial<ProxyNode>,
): ProxyNode {
  const id = makeNodeId();
  return {
    id,
    tag: makeStableOutboundTag(id),
    name,
    protocol,
    server: endpoint.server,
    serverPort: endpoint.port,
    rawUri,
    ...(subscriptionId ? { subscriptionId } : {}),
    ...extra,
  };
}

function ok(node: ProxyNode): Converted {
  return { ok: true, node };
}

function skip(label: string, reason: string): Converted {
  return { ok: false, skip: { raw: label, reason } };
}

function requiresCustomCa(proxy: Record<string, unknown>, insecure: boolean): boolean {
  if (insecure) return false;
  return Boolean(scalarString(field(proxy, "ca", "ca-str")));
}

function formatServerPorts(ports: string[]): string {
  return ports
    .map((range) => {
      const [start, end] = range.split(":");
      return start === end ? start : `${start}-${end}`;
    })
    .join(",");
}

function formatHost(server: string): string {
  if (server.includes(":") && !server.startsWith("[")) return `[${server}]`;
  return server;
}

function buildQuery(entries: Array<[string, string | undefined]>): string {
  const params = new URLSearchParams();
  for (const [key, value] of entries) {
    if (value === undefined || value === "") continue;
    params.set(key, value);
  }
  const query = params.toString();
  return query ? `?${query}` : "";
}

function encodePathWithEarlyData(path: string, maxEarlyData?: number): string {
  if (!maxEarlyData || /[?&]ed=\d+/i.test(path)) return path;
  return path.includes("?") ? `${path}&ed=${maxEarlyData}` : `${path}?ed=${maxEarlyData}`;
}

function encodeBase64Utf8(input: string): string {
  const bytes = new TextEncoder().encode(input);
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

function normalizePath(path: string): string {
  if (!path) return "/";
  return path.startsWith("/") ? path : `/${path}`;
}

function parseMbps(value: unknown): number | undefined {
  if (typeof value === "number" && Number.isFinite(value) && value > 0) {
    return Math.round(value);
  }
  if (typeof value !== "string") return undefined;
  const matched = value.trim().match(/^(\d+(?:\.\d+)?)\s*([kmg])?(bps|Bps|B|b)?$/i);
  if (!matched) return undefined;
  const amount = Number(matched[1]);
  const unit = (matched[2] || "").toLowerCase();
  const rawSuffix = matched[3] || "";
  if (!unit && !rawSuffix) return amount > 0 ? Math.round(amount) : undefined;
  const exp = unit === "k" ? 1 : unit === "m" ? 2 : unit === "g" ? 3 : 0;
  let bits = amount * 1000 ** exp;
  if (rawSuffix.startsWith("B")) bits *= 8;
  const mbps = bits / 1_000_000;
  if (!(mbps > 0)) return undefined;
  return Math.round(mbps);
}

function isMalformedCertPin(value: string): boolean {
  const trimmed = value.trim();
  if (!trimmed || UTLS_NAMES.has(trimmed.toLowerCase())) return false;
  return (
    trimmed.includes(":") ||
    /^sha-?256[:/]/i.test(trimmed) ||
    (/^[0-9a-f]+$/i.test(trimmed) && trimmed.length >= 32) ||
    (/^[A-Za-z0-9+/_=-]+$/.test(trimmed) && trimmed.length >= 32)
  );
}

function hasPluginDelimiter(value: string): boolean {
  return value.includes(";") || value.includes("=");
}

function headerHost(headers: unknown): string | undefined {
  const record = asRecord(headers);
  if (!record) return undefined;
  for (const [key, value] of Object.entries(record)) {
    if (key.toLowerCase() !== "host") continue;
    const hosts = Array.isArray(value)
      ? value.map((v) => scalarString(v)).filter(Boolean)
      : [scalarString(value)].filter(Boolean);
    return hosts.length > 0 ? hosts.join(",") : undefined;
  }
  return undefined;
}

function firstString(value: unknown): string {
  if (Array.isArray(value)) return scalarString(value[0]);
  return scalarString(value);
}

function stringList(value: unknown): string[] {
  if (Array.isArray(value)) {
    return value.map((item) => scalarString(item)).filter(Boolean);
  }
  const single = scalarString(value);
  if (!single) return [];
  return single
    .split(",")
    .map((item) => item.trim())
    .filter(Boolean);
}

function positiveInt(value: unknown): number | undefined {
  const numeric = typeof value === "number" ? value : Number(scalarString(value));
  if (!Number.isFinite(numeric) || numeric <= 0) return undefined;
  return Math.round(numeric);
}

function parseAlterId(value: unknown): number | undefined {
  if (value === undefined || value === null || value === "") return undefined;
  const numeric = typeof value === "number" ? value : Number(scalarString(value));
  if (!Number.isInteger(numeric) || numeric < 0 || numeric > 65535) return undefined;
  return numeric;
}

function parsePort(value: unknown): number | undefined {
  if (value === undefined || value === null || value === "") return undefined;
  const numeric = typeof value === "number" ? value : Number(scalarString(value));
  if (!Number.isInteger(numeric) || numeric < 1 || numeric > 65535) return undefined;
  return numeric;
}

function bool(value: unknown): boolean {
  if (typeof value === "boolean") return value;
  if (typeof value === "number") return value !== 0;
  if (typeof value === "string") {
    const normalized = value.trim().toLowerCase();
    return normalized === "true" || normalized === "yes" || normalized === "1" || normalized === "on";
  }
  return false;
}

function scalarString(value: unknown): string {
  if (typeof value === "string") return value.trim();
  if (typeof value === "number" && Number.isFinite(value)) return String(value);
  if (typeof value === "boolean") return value ? "true" : "false";
  return "";
}

function field(source: Record<string, unknown>, ...keys: string[]): unknown {
  for (const key of keys) {
    const value = source[key];
    if (value !== undefined && value !== null && (typeof value !== "string" || value.trim() !== "")) {
      return value;
    }
  }
  return undefined;
}

function asRecord(value: unknown): Record<string, unknown> | null {
  if (!value || typeof value !== "object" || Array.isArray(value)) return null;
  return value as Record<string, unknown>;
}
