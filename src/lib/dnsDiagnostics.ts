import type {
  EffectivePolicySummary,
  EvidenceStatus,
  PolicyStatus,
  RoutingMode,
  SelectedOutboundKind,
} from "../types/proxy";
import { buildSingBoxConfig, countCustomRules, parseCustomRuleLines } from "./configBuilder";
import type { PrivacySettings } from "./strictPrivacy";

export interface DraftPolicySnapshotInput {
  privacy?: PrivacySettings;
  routingMode: RoutingMode;
  tunMode: boolean;
  sysProxy: boolean;
  dnsLeakProtection: boolean;
  fakeIpEnabled: boolean;
  adBlockEnabled: boolean;
  aiSuiteProxyEnabled: boolean;
  selectedOutbound: string;
  forceProxyText: string;
  forceDirectText: string;
  rulesDirty?: boolean;
}

export interface PolicyDraftDiff {
  hasPendingChanges: boolean;
  pendingItems: string[];
  pendingDnsItems: string[];
  pendingRoutingItems: string[];
}

export interface DnsBranchDescription {
  id: string;
  title: string;
  resolver: string;
  condition: string;
  scope: string;
}

export interface DnsPolicyDescription {
  policySource: "effective" | "saved";
  policyStatus: PolicyStatus;
  connected: boolean;
  routingMode: RoutingMode;
  tunMode: boolean;
  sysProxy: boolean;
  dnsLeakProtection: boolean;
  fakeIpActive: boolean;
  coverageScope: string;
  summary: string;
  branches: DnsBranchDescription[];
  draftDiff: PolicyDraftDiff;
  observabilityGapReason: string;
  /** 未命中 Hosts、私有域名、自定义规则、广告和已知规则集的公网 A 查询。 */
  unknownPublicA: string;
  /** TUN 公网 AAAA。无 TUN 时说明该规则未启用。 */
  tunPublicAaaa: string;
  privateDomainDns: string;
  forceDirectDomainDns: string;
  strategyConfirmed: boolean;
}

const UNCONFIRMED_DNS_STRATEGY = "未确认";

interface DnsRuleRecord {
  action?: string;
  server?: string;
  tag?: string;
  domain?: string[];
  domain_suffix?: string[];
  domain_keyword?: string[];
  rule_set?: string | string[];
  query_type?: string[];
  clash_mode?: string;
  process_path_regex?: string[];
  match_response?: string;
  type?: string;
}

interface DnsWalkQuery {
  qtype: "A" | "AAAA";
  domain: string;
  routingMode: RoutingMode;
  isPrivate: boolean;
  inGeositeCn: boolean;
  inGeositeNotCn: boolean;
}

export interface EffectiveDnsStrategy {
  unknownPublicA: string;
  tunPublicAaaa: string;
  privateDomainDns: string;
  forceDirectDomainDns: string;
}

function asRule(value: unknown): DnsRuleRecord | null {
  if (!value || typeof value !== "object") return null;
  return value as DnsRuleRecord;
}

function domainMatchesList(domain: string, list: string[] | undefined, mode: "exact" | "suffix" | "keyword"): boolean {
  if (!list || list.length === 0) return false;
  const host = domain.trim().toLowerCase();
  if (!host) return false;
  if (mode === "exact") return list.some((item) => item.toLowerCase() === host);
  if (mode === "keyword") return list.some((item) => host.includes(item.toLowerCase()));
  return list.some((item) => {
    const suffix = item.trim().toLowerCase();
    return suffix.length > 0 && (host === suffix || host.endsWith(`.${suffix}`));
  });
}

function ruleApplies(rule: DnsRuleRecord, query: DnsWalkQuery): boolean {
  if (Array.isArray(rule.query_type) && !rule.query_type.includes(query.qtype)) {
    return false;
  }
  if (typeof rule.clash_mode === "string" && rule.clash_mode !== query.routingMode) {
    return false;
  }
  const hasDomain = Array.isArray(rule.domain);
  const hasSuffix = Array.isArray(rule.domain_suffix);
  const hasKeyword = Array.isArray(rule.domain_keyword);
  if (hasDomain || hasSuffix || hasKeyword) {
    const matched =
      (hasDomain && domainMatchesList(query.domain, rule.domain!, "exact")) ||
      (hasSuffix && domainMatchesList(query.domain, rule.domain_suffix!, "suffix")) ||
      (hasKeyword && domainMatchesList(query.domain, rule.domain_keyword!, "keyword"));
    if (!matched) return false;
  }
  if (typeof rule.rule_set === "string") {
    if (rule.rule_set === "geosite-private") return query.isPrivate;
    if (rule.rule_set === "geosite-cn") return query.inGeositeCn;
    if (rule.rule_set === "geosite-geolocation-!cn") return query.inGeositeNotCn;
    return false;
  }
  if (Array.isArray(rule.rule_set) || rule.type === "logical" || rule.process_path_regex) {
    return false;
  }
  return true;
}

function walkDnsRules(
  rules: DnsRuleRecord[],
  finalServer: string,
  query: DnsWalkQuery,
): { server: string; emptyResponse: boolean; sawCnProbe: boolean; matchedClashMode: string | null } {
  let sawCnProbe = false;
  for (const rule of rules) {
    if (rule.action === "evaluate") {
      if (rule.tag === "cn-probe") sawCnProbe = true;
      continue;
    }
    if (rule.match_response) continue;
    if (!ruleApplies(rule, query)) continue;
    if (rule.action === "predefined") {
      return { server: "", emptyResponse: true, sawCnProbe, matchedClashMode: null };
    }
    if (typeof rule.server === "string" && rule.server) {
      return {
        server: rule.server,
        emptyResponse: false,
        sawCnProbe,
        matchedClashMode: typeof rule.clash_mode === "string" ? rule.clash_mode : null,
      };
    }
  }
  return { server: finalServer, emptyResponse: false, sawCnProbe, matchedClashMode: null };
}

/**
 * 按 buildSingBoxConfig 实际生成的 dns.rules 顺序解释查询会落到哪里。
 * 未知公网域名故意不命中 Hosts、私有后缀、自定义规则、广告和已知规则集。
 */
export function explainEffectiveDnsStrategy(input: {
  routingMode: RoutingMode;
  tunMode: boolean;
  dnsLeakProtection: boolean;
  fakeIpEnabled: boolean;
  adBlockEnabled: boolean;
  aiSuiteProxyEnabled: boolean;
  hasForceDirectRules: boolean;
  hasForceProxyRules: boolean;
}): EffectiveDnsStrategy {
  const forceDirectText = input.hasForceDirectRules ? "forced-direct.example" : "";
  const forceProxyText = input.hasForceProxyRules ? "forced-proxy.example" : "";
  const config = buildSingBoxConfig({
    nodes: [],
    selectedOutbound: "direct",
    routingMode: input.routingMode,
    tunMode: input.tunMode,
    forceProxyText,
    forceDirectText,
    aiSuiteProxyEnabled: input.aiSuiteProxyEnabled,
    dnsLeakProtection: input.dnsLeakProtection,
    fakeIpEnabled: input.fakeIpEnabled,
    adBlockEnabled: input.adBlockEnabled,
    clashApiSecret: "",
  });
  const dns = config.dns as { rules?: unknown[]; final?: string };
  const rules = (dns.rules ?? [])
    .map(asRule)
    .filter((rule): rule is DnsRuleRecord => rule !== null);
  const finalServer = typeof dns.final === "string" ? dns.final : "dns-remote";
  const hasFakeIpRule = rules.some((rule) => rule.server === "dns-fakeip");
  const hasCnProbe = rules.some((rule) => rule.tag === "cn-probe");
  const hasEmptyAaaa = rules.some(
    (rule) => rule.action === "predefined" && rule.query_type?.includes("AAAA"),
  );

  const baseQuery = {
    routingMode: input.routingMode,
    isPrivate: false,
    inGeositeCn: false,
    inGeositeNotCn: false,
  };
  const unknownA = walkDnsRules(rules, finalServer, {
    ...baseQuery,
    qtype: "A",
    domain: "probe-unknown.invalid",
  });
  const unknownAaaa = walkDnsRules(rules, finalServer, {
    ...baseQuery,
    qtype: "AAAA",
    domain: "probe-unknown.invalid",
  });
  const privateA = walkDnsRules(rules, finalServer, {
    ...baseQuery,
    qtype: "A",
    domain: "printer.local",
    isPrivate: true,
  });
  const forceDirectA = input.hasForceDirectRules
    ? walkDnsRules(rules, finalServer, {
        ...baseQuery,
        qtype: "A",
        domain: "forced-direct.example",
      })
    : null;

  let unknownPublicA: string;
  if (unknownA.matchedClashMode === "direct" && unknownA.server === "dns-direct") {
    unknownPublicA = hasFakeIpRule ? "dns-direct，直连先于 FakeIP" : "dns-direct";
  } else if (unknownA.matchedClashMode === "global" && unknownA.server === "dns-remote") {
    unknownPublicA = hasCnProbe
      ? "dns-remote，全局代理先于国内探测"
      : "dns-remote（全局代理直走远程解析）";
  } else if (unknownA.sawCnProbe && unknownA.server === "dns-remote") {
    unknownPublicA = "先执行 500 ms 国内探测，未命中国内地址后走远程解析";
  } else if (unknownA.server === "dns-remote") {
    unknownPublicA = "远程解析（dns-remote）";
  } else if (unknownA.server === "dns-fakeip") {
    unknownPublicA = "dns-fakeip 占位，不代表远端解析成功";
  } else if (unknownA.server) {
    unknownPublicA = unknownA.server;
  } else {
    unknownPublicA = UNCONFIRMED_DNS_STRATEGY;
  }

  const tunPublicAaaa = !input.tunMode
    ? "未启用 TUN，公网 AAAA 不走空响应规则"
    : unknownAaaa.emptyResponse || hasEmptyAaaa
      ? "按规则返回空 NOERROR 响应，不是 FakeIP 占位"
      : UNCONFIRMED_DNS_STRATEGY;

  const privateDomainDns =
    privateA.server === "dns-local"
      ? "私有域名在公网规则之前走本地解析（dns-local），适用于 .local/.lan 等后缀和 geosite-private"
      : UNCONFIRMED_DNS_STRATEGY;

  const forceDirectDomainDns = !input.hasForceDirectRules
    ? "当前生效配置没有强制直连域名；未命中该分支"
    : forceDirectA?.server === "dns-direct"
      ? "仅当域名命中强制直连规则，且没有被更早的 Hosts、私有域名或 TUN 公网 AAAA 空响应截获时，走直连解析（dns-direct）"
      : UNCONFIRMED_DNS_STRATEGY;

  return {
    unknownPublicA,
    tunPublicAaaa,
    privateDomainDns,
    forceDirectDomainDns,
  };
}

export type DnsQueryKind = "normal" | "fakeip" | "private";

export interface DnsPathProbeEvidenceInput {
  connected: boolean;
  queryToken: string;
  queryDomain: string;
  queryKind: DnsQueryKind;
  expectedResolver: string;
  windowStartMs: number;
  windowEndMs: number;
  responseStatus: "ok" | "timeout" | "error";
  errorMessage?: string;
  observedAtMs?: number | null;
  matchedQueryToken?: string | null;
  observedResolver?: string | null;
  returnedIps?: string[];
  cacheHit?: boolean;
  clashApiServerField?: string | null;
}

export interface DnsPathProbeEvaluation {
  status: EvidenceStatus;
  expectedResolver: string;
  observedResolver: string | null;
  reason: string;
  isCacheHit: boolean;
  isFakeIpSynthetic: boolean;
  isStaleEvidence: boolean;
}

export const SING_BOX_DNS_OBSERVABILITY_REPORT = {
  coreVersion: "sing-box 1.15.0-alpha.17",
  endpointsChecked: [
    "GET /dns/query?name=<domain>&type=A",
    "WS /logs?level=debug",
  ],
  observedFields: {
    clashDnsQuery: ["Question", "Answer", "Status", "Server"],
    debugLogs: [
      "dns: exchange <domain>. IN <qtype>",
      "dns: match[N] <matcher> => route(<server_tag>) | evaluate(<server_tag>)",
      "dns: cached <domain> <rcode> <ttl>",
      "dns: exchanged <qtype> <domain>. <ttl> IN <qtype> <rdata>",
    ],
  },
  missingEvidence: [
    "GET /dns/query 的 Server 字段恒返回 \"internal\"，不返回实际选中的上游 DNS server tag。",
    "WS /logs?level=debug 即使在 log.level=\"info\" 时也会推送 debug 行，但 dns: match[N] 行不含域名或请求 ID，并发查询时无法无歧义绑定到某次特定查询。",
    "当查询落入 dns.final（例如默认开启 dnsLeakProtection 且未开启 FakeIP 时的未知尾部域名走 dns-remote）时，sing-box 1.15.0-alpha.17 不输出任何 route(dns-remote) 日志，仅输出 exchange 与 exchanged，缺少观察到的解析器证据。",
  ],
} as const;

export function toSelectedOutboundKind(
  selectedOutbound: string,
): SelectedOutboundKind {
  if (selectedOutbound === "auto") return "auto";
  if (selectedOutbound === "direct") return "direct";
  return "node";
}

/**
 * 从运行中已确认的快照提取只读脱敏摘要，绝不携带节点列表、密码、secret 或原始自定义规则文本。
 */
export function extractEffectivePolicySummary(
  snapshot: DraftPolicySnapshotInput,
  configVersion: number,
  capturedAt = Date.now(),
): EffectivePolicySummary {
  const forceProxyCount = countCustomRules(
    parseCustomRuleLines(snapshot.forceProxyText),
  );
  const privacy = snapshot.privacy;
  const hasForceDirectRules = privacy?.enabled
    ? privacy.apps.length > 0 || !!privacy.exceptions.trim()
    : countCustomRules(parseCustomRuleLines(snapshot.forceDirectText)) > 0;

  return {
    configVersion,
    capturedAt,
    routingMode: snapshot.routingMode,
    tunMode: snapshot.tunMode,
    sysProxy: snapshot.sysProxy,
    dnsLeakProtection: snapshot.dnsLeakProtection,
    fakeIpConfigured: snapshot.fakeIpEnabled,
    fakeIpActive: Boolean(snapshot.tunMode && snapshot.fakeIpEnabled),
    adBlockEnabled: snapshot.adBlockEnabled,
    aiSuiteProxyEnabled: snapshot.aiSuiteProxyEnabled,
    selectedOutboundKind: toSelectedOutboundKind(snapshot.selectedOutbound),
    hasForceProxyRules: forceProxyCount > 0,
    hasForceDirectRules,
    ...(privacy?.enabled ? { strictPrivacy: true } : {}),
  };
}

export function computeDraftPolicyDiff(
  effective: EffectivePolicySummary | null,
  draft: DraftPolicySnapshotInput,
): PolicyDraftDiff {
  if (!effective) {
    return {
      hasPendingChanges: false,
      pendingItems: [],
      pendingDnsItems: [],
      pendingRoutingItems: [],
    };
  }

  const pendingDnsItems: string[] = [];
  const pendingRoutingItems: string[] = [];

  if (effective.dnsLeakProtection !== draft.dnsLeakProtection) {
    pendingDnsItems.push(
      `DNS 防泄露（草稿：${draft.dnsLeakProtection ? "开启" : "关闭"}，当前生效：${effective.dnsLeakProtection ? "开启" : "关闭"}）`,
    );
  }
  const draftFakeIpActive = Boolean(draft.tunMode && draft.fakeIpEnabled);
  if (effective.fakeIpConfigured !== draft.fakeIpEnabled || effective.fakeIpActive !== draftFakeIpActive) {
    pendingDnsItems.push(
      `FakeIP（草稿：${draft.fakeIpEnabled ? "开启" : "关闭"}，当前生效：${effective.fakeIpActive ? "生效中" : effective.fakeIpConfigured ? "已保存(仅TUN生效)" : "关闭"}）`,
    );
  }
  if (effective.tunMode !== draft.tunMode) {
    pendingRoutingItems.push(
      `TUN 模式（草稿：${draft.tunMode ? "开启" : "关闭"}，当前生效：${effective.tunMode ? "开启" : "关闭"}）`,
    );
  }
  if (effective.sysProxy !== draft.sysProxy) {
    pendingRoutingItems.push(
      `系统代理（草稿：${draft.sysProxy ? "开启" : "关闭"}，当前生效：${effective.sysProxy ? "开启" : "关闭"}）`,
    );
  }
  if (effective.routingMode !== draft.routingMode) {
    pendingRoutingItems.push(
      `分流模式（草稿：${draft.routingMode}，当前生效：${effective.routingMode}）`,
    );
  }
  if (effective.adBlockEnabled !== draft.adBlockEnabled) {
    pendingRoutingItems.push(
      `去广告规则（草稿：${draft.adBlockEnabled ? "开启" : "关闭"}，当前生效：${effective.adBlockEnabled ? "开启" : "关闭"}）`,
    );
  }
  if (effective.aiSuiteProxyEnabled !== draft.aiSuiteProxyEnabled) {
    pendingRoutingItems.push(
      `AI 套件规则（草稿：${draft.aiSuiteProxyEnabled ? "开启" : "关闭"}，当前生效：${effective.aiSuiteProxyEnabled ? "开启" : "关闭"}）`,
    );
  }
  if (draft.rulesDirty) {
    pendingRoutingItems.push("自定义分流规则草稿尚未应用（当前仍按上次生效配置运行）");
    pendingDnsItems.push("自定义域名规则变更尚未应用到 DNS 规则");
  }

  const pendingItems = [...pendingRoutingItems, ...pendingDnsItems];
  return {
    hasPendingChanges: pendingItems.length > 0,
    pendingItems,
    pendingDnsItems,
    pendingRoutingItems,
  };
}

export function describeDnsPolicy(input: {
  connected: boolean;
  effectivePolicy: EffectivePolicySummary | null;
  draftPolicy: DraftPolicySnapshotInput;
}): DnsPolicyDescription {
  const policySource: "effective" | "saved" =
    input.connected && input.effectivePolicy ? "effective" : "saved";

  const active =
    policySource === "effective" && input.effectivePolicy
      ? input.effectivePolicy
      : extractEffectivePolicySummary(input.draftPolicy, 0);

  const draftDiff =
    policySource === "effective"
      ? computeDraftPolicyDiff(input.effectivePolicy, input.draftPolicy)
      : {
          hasPendingChanges: false,
          pendingItems: [],
          pendingDnsItems: [],
          pendingRoutingItems: [],
        };

  const policyStatus: PolicyStatus =
    draftDiff.pendingDnsItems.length > 0
      ? "pending_apply"
      : active.dnsLeakProtection
        ? "enabled"
        : "disabled";

  const strategyConfirmed = policySource === "effective";
  const confirmedStrategy = strategyConfirmed
    ? explainEffectiveDnsStrategy({
        routingMode: active.routingMode,
        tunMode: active.tunMode,
        dnsLeakProtection: active.dnsLeakProtection,
        fakeIpEnabled: active.fakeIpConfigured,
        adBlockEnabled: active.adBlockEnabled,
        aiSuiteProxyEnabled: active.aiSuiteProxyEnabled,
        hasForceDirectRules: active.hasForceDirectRules,
        hasForceProxyRules: active.hasForceProxyRules,
      })
    : null;
  const unknownPublicA = confirmedStrategy?.unknownPublicA ?? UNCONFIRMED_DNS_STRATEGY;
  const tunPublicAaaa = confirmedStrategy?.tunPublicAaaa ?? UNCONFIRMED_DNS_STRATEGY;
  const privateDomainDns = active.strictPrivacy && strategyConfirmed
    ? "局域网后缀使用 dns-local，仅放行解析到私网的连接"
    : confirmedStrategy?.privateDomainDns ?? UNCONFIRMED_DNS_STRATEGY;
  const forceDirectDomainDns = active.strictPrivacy && strategyConfirmed
    ? "公网 A 默认使用 FakeIP。开启 VMware NAT 直连时，南网 EasyConnect 入口由 dns-direct 返回真实 IPv4"
    : confirmedStrategy?.forceDirectDomainDns ?? UNCONFIRMED_DNS_STRATEGY;

  let coverageScope: string;
  if (!input.connected) {
    coverageScope = "未连接代理（仅展示已保存的策略，当前不接管系统或应用 DNS）";
  } else if (active.tunMode) {
    coverageScope = "TUN 模式 (LayTun)：接管本机三层流量与 53 端口 DNS 劫持";
  } else if (active.sysProxy) {
    coverageScope =
      "系统代理模式 (127.0.0.1:7890)：仅覆盖遵循系统代理的应用，不声称覆盖全部进程";
  } else {
    coverageScope =
      "内核本地端口模式 (127.0.0.1:7890)：仅覆盖显式配置本地代理端口的应用";
  }

  const branches: DnsBranchDescription[] = [
    {
      id: "hosts-private",
      title: "本机 Hosts 与私有域名",
      resolver: "dns-hosts → dns-local",
      condition: "始终优先匹配",
      scope: "localhost、.local/.lan 等私有后缀及 geosite-private 仅在本机/局域网解析",
    },
  ];

  // 仅在 TUN 模式真正启用时才展示 TUN AAAA / HTTPS / SVCB 空响应分支
  if (active.tunMode) {
    branches.push({
      id: "tun-aaaa",
      title: "TUN 公网 AAAA / HTTPS / SVCB 处理",
      resolver: "predefined NOERROR (空记录)",
      condition: "仅 TUN 模式生效",
      scope:
        "在私有域名之后对公网 AAAA 与 HTTPS/SVCB 返回空 NOERROR，阻断双栈泄露与 TLS ECH 绕过 SNI 嗅探",
    });
  }

  branches.push({
    id: "direct-branch",
    title: "全局直连与强制直连白名单",
    resolver: "dns-direct (223.5.5.5)",
    condition:
      active.routingMode === "direct"
        ? "当前处于全局直连模式（优先生效）"
        : active.hasForceDirectRules
          ? "命中强制直连规则时生效"
          : "仅全局直连模式或添加强制直连规则后生效",
    scope: "clash_mode=direct 与用户强制直连规则优先走国内 UDP DNS",
  });

  if (active.fakeIpActive) {
    branches.push({
      id: "tun-fakeip",
      title: "TUN FakeIP 合成响应",
      resolver: "dns-fakeip (198.19.0.0/16, 2001:2::/48)",
      condition: "仅 TUN + FakeIP 开启时生效",
      scope:
        "代理分支的 A/AAAA 立即返回保留网段占位地址；合成地址不代表远端解析成功，国内与强制直连仍解析真实地址",
    });
  }

  if (active.routingMode !== "direct") {
    branches.push({
      id: "proxy-known-domains",
      title: "已知代理/国内分流域名",
      resolver:
        active.routingMode === "global"
          ? "dns-remote (1.1.1.1 DoH 经 proxy)"
          : "geosite-cn → dns-direct；海外/强制代理/AI → dns-remote",
      condition:
        active.routingMode === "global"
          ? "全局代理模式"
          : "规则分流模式（不经 cn-probe）",
      scope:
        active.routingMode === "global"
          ? "除强制直连与私有域名外，域名解析走远程 DoH"
          : "已知国内外域名、强制代理及 AI 核心域名按规则表分流",
    });

    branches.push({
      id: "unknown-tail",
      title: "未知尾部域名",
      resolver: unknownPublicA,
      condition: strategyConfirmed ? "按已生效 DNS 规则顺序" : "没有可靠的运行态快照",
      scope: unknownPublicA,
    });
  }

  const summary = !strategyConfirmed
    ? "未确认：没有可靠的运行态快照，以上只反映已保存设置，当前路径未验证。"
    : `已生效配置：未知公网 A 查询为 ${unknownPublicA}。`;

  return {
    policySource,
    policyStatus,
    connected: input.connected,
    routingMode: active.routingMode,
    tunMode: active.tunMode,
    sysProxy: active.sysProxy,
    dnsLeakProtection: active.dnsLeakProtection,
    fakeIpActive: active.fakeIpActive,
    coverageScope,
    summary,
    branches: active.strictPrivacy ? [
      { id: "privacy", title: "严格隐私", resolver: "FakeIP + ECH 阻断", condition: "公网 A 默认返回占位地址，AAAA/HTTPS/SVCB 返回空 NOERROR 防 ECH 绕过嗅探，其余查询经代理 DoH", scope: unknownPublicA },
      { id: "exceptions", title: "直连例外", resolver: "dns-direct", condition: "命中直连例外后按需解析，Claude 优先代理", scope: forceDirectDomainDns },
      { id: "private", title: "局域网后缀", resolver: "dns-local", condition: "仅放行私网地址", scope: privateDomainDns },
    ] : branches,
    draftDiff,
    observabilityGapReason:
      "随包内核 (sing-box 1.15.0-alpha.17) 的 /dns/query 仅返回 Server=\"internal\"，且落入 dns.final 的远程解析不输出 route(dns-remote) 日志，故无法将单次未知域名查询与实际远端解析器可靠绑定。",
    unknownPublicA,
    tunPublicAaaa,
    privateDomainDns,
    forceDirectDomainDns,
    strategyConfirmed,
  };
}

export function isFakeIpAddress(ip: string): boolean {
  const trimmed = ip.trim().toLowerCase();
  if (!trimmed) return false;
  // 198.19.0.0/16
  const v4 = trimmed.match(/^198\.19\.(\d{1,3})\.(\d{1,3})$/);
  if (v4) {
    const o3 = Number(v4[1]);
    const o4 = Number(v4[2]);
    return (
      /^(0|[1-9]\d{0,2})$/.test(v4[1]!) &&
      /^(0|[1-9]\d{0,2})$/.test(v4[2]!) &&
      o3 <= 255 &&
      o4 <= 255
    );
  }
  // 2001:2::/48 (RFC 5952 canonical forms & expanded forms where first 3 hextets are 2001:0002:0000)
  if (!trimmed.includes(":")) return false;
  const halves = trimmed.split("::");
  if (halves.length > 2) return false;
  const parsePart = (part: string) => (part ? part.split(":") : []);
  let groups: string[];
  if (halves.length === 2) {
    const left = parsePart(halves[0]!);
    const right = parsePart(halves[1]!);
    const missing = 8 - left.length - right.length;
    if (missing <= 0) return false;
    groups = [...left, ...Array<string>(missing).fill("0"), ...right];
  } else {
    groups = parsePart(trimmed);
    if (groups.length !== 8) return false;
  }
  if (!groups.every((g) => /^[0-9a-f]{1,4}$/.test(g))) return false;
  return (
    parseInt(groups[0]!, 16) === 0x2001 &&
    parseInt(groups[1]!, 16) === 0x0002 &&
    parseInt(groups[2]!, 16) === 0x0000
  );
}

export interface ParsedSingBoxDnsLog {
  kind: "exchange" | "match" | "cached" | "exchanged" | "other";
  domain?: string;
  resolverTag?: string;
}

export function parseSingBoxDnsLogLine(payload: string): ParsedSingBoxDnsLog {
  const exchangeMatch = payload.match(/dns:\s+exchange\s+([^\s]+?)\.?\s+IN\s+/i);
  if (exchangeMatch) {
    return { kind: "exchange", domain: exchangeMatch[1]!.toLowerCase() };
  }
  const routeMatch = payload.match(
    /dns:\s+match\[\d+\].*?=>\s*(?:route|evaluate)\(([^,)]+)/i,
  );
  if (routeMatch) {
    return { kind: "match", resolverTag: routeMatch[1]!.trim() };
  }
  const exchangedMatch = payload.match(
    /dns:\s+(?:exchanged|cached)\s+(?:A|AAAA|HTTPS|SVCB|CNAME|TXT|MX|NS|PTR|SRV|SOA)\s+([^\s]+?)\.\s+/i,
  );
  if (exchangedMatch) {
    return { kind: "exchanged", domain: exchangedMatch[1]!.toLowerCase() };
  }
  const cachedMatch = payload.match(/dns:\s+cached\s+([^\s]+?)\.?\s+/i);
  if (cachedMatch) {
    return { kind: "cached", domain: cachedMatch[1]!.toLowerCase() };
  }
  return { kind: "other" };
}

/**
 * 评估一次受控 DNS 查询的证据状态（严格区分「预期解析器」与「观察到的解析器」）。
 */
export function evaluateDnsPathProbe(
  input: DnsPathProbeEvidenceInput,
): DnsPathProbeEvaluation {
  if (!input.connected) {
    return {
      status: "not_applicable",
      expectedResolver: input.expectedResolver,
      observedResolver: null,
      reason: "当前未连接代理，跳过在线解析路径验证",
      isCacheHit: false,
      isFakeIpSynthetic: false,
      isStaleEvidence: false,
    };
  }

  if (input.responseStatus === "timeout" || input.responseStatus === "error") {
    return {
      status: "failed",
      expectedResolver: input.expectedResolver,
      observedResolver: null,
      reason: input.errorMessage || "受控 DNS 探测超时或执行失败",
      isCacheHit: false,
      isFakeIpSynthetic: false,
      isStaleEvidence: false,
    };
  }

  const ips = input.returnedIps ?? [];
  const isFakeIpSynthetic = ips.some(isFakeIpAddress);
  const isCacheHit = Boolean(input.cacheHit);

  // 校验一次性查询标识与时间窗口，防止上一轮/过期证据污染本次判定
  const tokenMismatch =
    !input.matchedQueryToken || input.matchedQueryToken !== input.queryToken;
  const outsideWindow =
    typeof input.observedAtMs !== "number" ||
    !Number.isFinite(input.observedAtMs) ||
    input.observedAtMs < input.windowStartMs ||
    input.observedAtMs > input.windowEndMs;

  if (tokenMismatch || outsideWindow) {
    return {
      status: "unverified",
      expectedResolver: input.expectedResolver,
      observedResolver: null,
      reason: tokenMismatch
        ? "未匹配到本次一次性查询标识，视为过期或无关证据"
        : "证据时间戳超出本轮查询时间窗口，已判定为过期证据",
      isCacheHit,
      isFakeIpSynthetic,
      isStaleEvidence: true,
    };
  }

  if (isCacheHit) {
    return {
      status: "unverified",
      expectedResolver: input.expectedResolver,
      observedResolver: input.observedResolver ?? null,
      reason: "本次命中小节缓存 (dns: cached)，未向远端解析器发起全新查询",
      isCacheHit: true,
      isFakeIpSynthetic,
      isStaleEvidence: false,
    };
  }

  // FakeIP 合成地址在普通远端解析测试中绝不能当作“远端 DNS 解析成功”的证据
  if (input.queryKind === "normal" && isFakeIpSynthetic) {
    return {
      status: "unverified",
      expectedResolver: input.expectedResolver,
      observedResolver: "dns-fakeip",
      reason:
        "返回的是 FakeIP 合成占位地址（198.19.0.0/16 或 2001:2::/48），不能作为远端真实 DNS 解析路径的证据",
      isCacheHit: false,
      isFakeIpSynthetic: true,
      isStaleEvidence: false,
    };
  }

  const observed =
    input.observedResolver &&
    input.observedResolver !== "internal" &&
    input.observedResolver.trim() !== ""
      ? input.observedResolver.trim()
      : null;

  if (!observed) {
    return {
      status: "unverified",
      expectedResolver: input.expectedResolver,
      observedResolver: null,
      reason:
        input.clashApiServerField === "internal"
          ? "内核仅返回 Server=\"internal\" 且无关联的上游 route 日志（如 dns.final 分支），缺乏可验证的实际解析器证据"
          : "缺少可与本次查询关联的上游解析器证据",
      isCacheHit: false,
      isFakeIpSynthetic,
      isStaleEvidence: false,
    };
  }

  if (observed === input.expectedResolver) {
    return {
      status: "matched",
      expectedResolver: input.expectedResolver,
      observedResolver: observed,
      reason: `观察到的解析器 (${observed}) 与预期解析器 (${input.expectedResolver}) 一致`,
      isCacheHit: false,
      isFakeIpSynthetic,
      isStaleEvidence: false,
    };
  }

  return {
    status: "mismatched",
    expectedResolver: input.expectedResolver,
    observedResolver: observed,
    reason: `预期走 ${input.expectedResolver}，但观察到的解析器为 ${observed}`,
    isCacheHit: false,
    isFakeIpSynthetic,
    isStaleEvidence: false,
  };
}
