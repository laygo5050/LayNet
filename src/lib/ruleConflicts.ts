import type { RoutingMode } from "../types/proxy";
import {
  AI_SUITE_FORCE_PROXY_DOMAINS,
  AI_SUITE_FORCE_PROXY_PROCESSES,
  parseCustomRuleEntries,
  type CustomRuleKind,
  type ParsedCustomRuleEntry,
} from "./configBuilder";

export type RuleSourceList = "forceDirect" | "forceProxy" | "builtinAi";

export type ConflictSeverity = "definite" | "possible";

export interface RuleSourceRef {
  source: RuleSourceList;
  sourceLabel: string;
  lineNumber: number | null;
  rawLine: string;
  kind: CustomRuleKind;
  value: string;
}

export interface RoutingRuleConflictItem {
  id: string;
  severity: ConflictSeverity;
  category:
    | "domain_exact"
    | "domain_suffix"
    | "process"
    | "ip_cidr"
    | "keyword"
    | "cross_dimension";
  winner: RuleSourceRef;
  overridden: RuleSourceRef;
  summary: string;
  routeImpact: string;
  dnsImpact: string;
}

export interface RoutingConflictAnalysisInput {
  forceProxyText: string;
  forceDirectText: string;
  aiSuiteProxyEnabled: boolean;
  routingMode: RoutingMode;
  selectedOutbound: string;
  tunMode?: boolean;
}

export interface RoutingConflictAnalysisResult {
  hasIssues: boolean;
  definiteConflicts: RoutingRuleConflictItem[];
  possibleConflicts: RoutingRuleConflictItem[];
  modeNotes: string[];
  disclaimer: string;
  directCount: number;
  proxyCount: number;
}

function sourceLabelOf(source: RuleSourceList): string {
  switch (source) {
    case "forceDirect":
      return "强制直连";
    case "forceProxy":
      return "强制代理";
    case "builtinAi":
      return "内置 AI 套件规则";
  }
}

function toRef(
  source: RuleSourceList,
  entry: Pick<ParsedCustomRuleEntry, "kind" | "value" | "lineNumber" | "rawLine">,
): RuleSourceRef {
  return {
    source,
    sourceLabel: sourceLabelOf(source),
    lineNumber: entry.lineNumber > 0 ? entry.lineNumber : null,
    rawLine: entry.rawLine,
    kind: entry.kind,
    value: entry.value,
  };
}

export function formatRuleSourceRef(ref: RuleSourceRef): string {
  return ref.lineNumber !== null
    ? `${ref.sourceLabel} 第 ${ref.lineNumber} 行 (${ref.rawLine})`
    : `${ref.sourceLabel} (${ref.rawLine})`;
}

/**
 * 严格按 DNS 标签边界判断 suffix 是否包含 target（例如 example.org 包含 api.example.org，但不包含 badexample.org）。
 */
export function domainSuffixCovers(suffix: string, target: string): boolean {
  const s = suffix.trim().toLowerCase();
  const t = target.trim().toLowerCase();
  if (!s || !t) return false;
  return t === s || t.endsWith(`.${s}`);
}

interface ParsedCidrRange {
  family: 4 | 6;
  start: bigint;
  end: bigint;
}

function ipv4ToBigInt(ip: string): bigint | null {
  const parts = ip.split(".");
  if (parts.length !== 4) return null;
  let acc = 0n;
  for (const part of parts) {
    if (!/^(0|[1-9]\d{0,2})$/.test(part)) return null;
    const n = Number(part);
    if (n < 0 || n > 255) return null;
    acc = (acc << 8n) + BigInt(n);
  }
  return acc;
}

function expandIpv6Groups(ip: string): bigint | null {
  const lower = ip.toLowerCase();
  const halves = lower.split("::");
  if (halves.length > 2) return null;

  const parseSide = (side: string): number[] | null => {
    if (!side) return [];
    const tokens = side.split(":");
    const out: number[] = [];
    for (let i = 0; i < tokens.length; i++) {
      const tok = tokens[i]!;
      if (tok.includes(".")) {
        if (i !== tokens.length - 1) return null;
        const v4 = ipv4ToBigInt(tok);
        if (v4 === null) return null;
        out.push(Number((v4 >> 16n) & 0xffffn), Number(v4 & 0xffffn));
      } else {
        if (!/^[0-9a-f]{1,4}$/i.test(tok)) return null;
        out.push(parseInt(tok, 16));
      }
    }
    return out;
  };

  if (halves.length === 2) {
    const left = parseSide(halves[0]!);
    const right = parseSide(halves[1]!);
    if (!left || !right) return null;
    const missing = 8 - (left.length + right.length);
    if (missing <= 0) return null;
    const groups = [...left, ...Array<number>(missing).fill(0), ...right];
    return groups.reduce((acc, g) => (acc << 16n) + BigInt(g), 0n);
  }

  const full = parseSide(lower);
  if (!full || full.length !== 8) return null;
  return full.reduce((acc, g) => (acc << 16n) + BigInt(g), 0n);
}

export function parseCidrRange(cidr: string): ParsedCidrRange | null {
  const slash = cidr.indexOf("/");
  if (slash === -1) return null;
  const addr = cidr.slice(0, slash).trim();
  const prefixRaw = cidr.slice(slash + 1).trim();
  if (!/^\d{1,3}$/.test(prefixRaw)) return null;
  const prefix = Number(prefixRaw);
  if (!Number.isInteger(prefix) || prefix < 0) return null;

  if (addr.includes(".")) {
    if (prefix > 32) return null;
    const val = ipv4ToBigInt(addr);
    if (val === null) return null;
    const hostBits = BigInt(32 - prefix);
    const allOnes = (1n << 32n) - 1n;
    const mask = hostBits === 32n ? 0n : allOnes ^ ((1n << hostBits) - 1n);
    const start = val & mask;
    const end = start | ((1n << hostBits) - 1n);
    return { family: 4, start, end };
  }

  if (addr.includes(":")) {
    if (prefix > 128) return null;
    const val = expandIpv6Groups(addr);
    if (val === null) return null;
    const hostBits = BigInt(128 - prefix);
    const allOnes = (1n << 128n) - 1n;
    const mask = hostBits === 128n ? 0n : allOnes ^ ((1n << hostBits) - 1n);
    const start = val & mask;
    const end = start | ((1n << hostBits) - 1n);
    return { family: 6, start, end };
  }

  return null;
}

export function cidrRangesIntersect(cidrA: string, cidrB: string): boolean {
  const a = parseCidrRange(cidrA);
  const b = parseCidrRange(cidrB);
  if (!a || !b) return false;
  if (a.family !== b.family) return false;
  return a.start <= b.end && b.start <= a.end;
}

/**
 * 纯函数静态冲突分析：
 * 保持既有配置优先级，不改写或删除任何规则，在保存前解释来源、行号、优先规则、连接路由与 DNS 影响范围。
 */
export function analyzeRoutingRuleConflicts(
  input: RoutingConflictAnalysisInput,
): RoutingConflictAnalysisResult {
  const directEntries = parseCustomRuleEntries(input.forceDirectText);
  const proxyEntries = parseCustomRuleEntries(input.forceProxyText);

  const builtinAiDomainRefs: RuleSourceRef[] = input.aiSuiteProxyEnabled
    ? AI_SUITE_FORCE_PROXY_DOMAINS.map((d) => ({
        source: "builtinAi",
        sourceLabel: sourceLabelOf("builtinAi"),
        lineNumber: null,
        rawLine: d,
        kind: "domain_suffix",
        value: d,
      }))
    : [];

  const builtinAiProcessRefs: RuleSourceRef[] = input.aiSuiteProxyEnabled
    ? AI_SUITE_FORCE_PROXY_PROCESSES.map((p) => ({
        source: "builtinAi",
        sourceLabel: sourceLabelOf("builtinAi"),
        lineNumber: null,
        rawLine: p,
        kind: "process",
        value: p,
      }))
    : [];

  const directRefs = directEntries.map((e) => toRef("forceDirect", e));
  const proxyRefs = proxyEntries.map((e) => toRef("forceProxy", e));
  const allProxyDomainAndProcRefs = [
    ...proxyRefs,
    ...builtinAiDomainRefs,
    ...builtinAiProcessRefs,
  ];

  const definiteConflicts: RoutingRuleConflictItem[] = [];
  const possibleConflicts: RoutingRuleConflictItem[] = [];
  const seenKeys = new Set<string>();

  const pushConflict = (item: RoutingRuleConflictItem) => {
    const key = `${item.severity}|${item.category}|${item.winner.source}:${item.winner.lineNumber}:${item.winner.kind}:${item.winner.value}|${item.overridden.source}:${item.overridden.lineNumber}:${item.overridden.kind}:${item.overridden.value}`;
    if (seenKeys.has(key)) return;
    seenKeys.add(key);
    if (item.severity === "definite") {
      definiteConflicts.push(item);
    } else {
      possibleConflicts.push(item);
    }
  };

  // 1. 强制直连 vs 强制代理 / 内置 AI 规则（强制直连在路由和 DNS 中始终优先于自定义代理与内置 AI）
  for (const dRef of directRefs) {
    for (const pRef of allProxyDomainAndProcRefs) {
      // 同类精确域名 / 后缀域名重叠
      if (
        (dRef.kind === "domain" || dRef.kind === "domain_suffix") &&
        (pRef.kind === "domain" || pRef.kind === "domain_suffix")
      ) {
        if (dRef.kind === "domain" && pRef.kind === "domain") {
          if (dRef.value === pRef.value) {
            pushConflict({
              id: `c-${definiteConflicts.length + possibleConflicts.length + 1}`,
              severity: "definite",
              category: "domain_exact",
              winner: dRef,
              overridden: pRef,
              summary: `${formatRuleSourceRef(dRef)} 与 ${formatRuleSourceRef(pRef)} 命中同一精确域名「${dRef.value}」`,
              routeImpact: `强制直连优先级高于${pRef.sourceLabel}，连接路由将直连 (direct)。`,
              dnsImpact: "DNS 规则同样按强制直连优先，该域名将使用 dns-direct 解析。",
            });
          }
          continue;
        }

        if (dRef.kind === "domain_suffix" && pRef.kind === "domain") {
          if (domainSuffixCovers(dRef.value, pRef.value)) {
            pushConflict({
              id: `c-${definiteConflicts.length + possibleConflicts.length + 1}`,
              severity: "definite",
              category: "domain_suffix",
              winner: dRef,
              overridden: pRef,
              summary: `${formatRuleSourceRef(dRef)} 的后缀范围覆盖 ${formatRuleSourceRef(pRef)}`,
              routeImpact: `强制直连置顶于${pRef.sourceLabel}之前，精确域名「${pRef.value}」的连接路由将被直连规则覆盖。`,
              dnsImpact: `DNS 规则中强制直连同样优先，「${pRef.value}」的查询将走 dns-direct（而非代理 DoH）。`,
            });
          }
          continue;
        }

        if (dRef.kind === "domain" && pRef.kind === "domain_suffix") {
          if (domainSuffixCovers(pRef.value, dRef.value)) {
            pushConflict({
              id: `c-${definiteConflicts.length + possibleConflicts.length + 1}`,
              severity: "definite",
              category: "domain_suffix",
              winner: dRef,
              overridden: pRef,
              summary: `${formatRuleSourceRef(dRef)} 与 ${formatRuleSourceRef(pRef)} 在精确主机「${dRef.value}」上重叠`,
              routeImpact: `访问「${dRef.value}」时由强制直连覆盖，同后缀的其余子域名仍按${pRef.sourceLabel}处理。`,
              dnsImpact: `「${dRef.value}」的 DNS 查询优先走 dns-direct，其余子域名仍走代理 DNS。`,
            });
          }
          continue;
        }

        if (dRef.kind === "domain_suffix" && pRef.kind === "domain_suffix") {
          const dCoversP = domainSuffixCovers(dRef.value, pRef.value);
          const pCoversD = domainSuffixCovers(pRef.value, dRef.value);
          if (dCoversP || pCoversD) {
            const overlapScope = dCoversP ? pRef.value : dRef.value;
            pushConflict({
              id: `c-${definiteConflicts.length + possibleConflicts.length + 1}`,
              severity: "definite",
              category: "domain_suffix",
              winner: dRef,
              overridden: pRef,
              summary: `${formatRuleSourceRef(dRef)} 与 ${formatRuleSourceRef(pRef)} 后缀重叠（交集范围：${overlapScope}）`,
              routeImpact: `在「${overlapScope}」及其子域名上，强制直连优先于${pRef.sourceLabel}。`,
              dnsImpact: `在「${overlapScope}」及其子域名上，DNS 也将优先走 dns-direct。`,
            });
          }
          continue;
        }
      }

      // 同名进程（忽略大小写）
      if (dRef.kind === "process" && pRef.kind === "process") {
        if (dRef.value.toLowerCase() === pRef.value.toLowerCase()) {
          const scopeHint = input.tunMode
            ? "（TUN 模式下可匹配全部进程；若切回系统代理则仅限遵循系统代理的应用）"
            : "（提示：进程名规则主要在开启 TUN 模式时接管）";
          pushConflict({
            id: `c-${definiteConflicts.length + possibleConflicts.length + 1}`,
            severity: "definite",
            category: "process",
            winner: dRef,
            overridden: pRef,
            summary: `${formatRuleSourceRef(dRef)} 与 ${formatRuleSourceRef(pRef)} 匹配同一进程（忽略大小写）`,
            routeImpact: `强制直连进程规则优先于${pRef.sourceLabel}，该进程流量将走直连${scopeHint}。`,
            dnsImpact:
              pRef.source === "builtinAi"
                ? "内置 AI 进程规则本身不置顶于强制直连 DNS；该进程的 DNS 解析也将优先命中强制直连的 dns-direct。"
                : "在 DNS 规则中强制直连进程同样位于强制代理进程之前，优先走 dns-direct。",
          });
        }
        continue;
      }

      // 同地址族 CIDR 相交
      if (dRef.kind === "ip_cidr" && pRef.kind === "ip_cidr") {
        if (cidrRangesIntersect(dRef.value, pRef.value)) {
          pushConflict({
            id: `c-${definiteConflicts.length + possibleConflicts.length + 1}`,
            severity: "definite",
            category: "ip_cidr",
            winner: dRef,
            overridden: pRef,
            summary: `${formatRuleSourceRef(dRef)} 与 ${formatRuleSourceRef(pRef)} 网段存在交集`,
            routeImpact:
              "IP 连接路由阶段强制直连 CIDR 位于强制代理 CIDR 之前，交集目标 IP 的连接将直连。",
            dnsImpact:
              "CIDR 规则仅作用于连接路由（IP 层），不能直接推断域名的 DNS 解析路径。",
          });
        }
        continue;
      }

      // 关键词可能重叠（仅提示用户自定义代理或精确域名，避免对内置大清单过度刷屏）
      if (
        (dRef.kind === "domain_keyword" &&
          (pRef.kind === "domain" ||
            pRef.kind === "domain_suffix" ||
            pRef.kind === "domain_keyword")) ||
        (pRef.kind === "domain_keyword" &&
          (dRef.kind === "domain" || dRef.kind === "domain_suffix"))
      ) {
        const kw = dRef.kind === "domain_keyword" ? dRef.value : pRef.value;
        const other = dRef.kind === "domain_keyword" ? pRef.value : dRef.value;
        if (
          pRef.source !== "builtinAi" ||
          other.includes(kw) ||
          kw.includes(other)
        ) {
          pushConflict({
            id: `c-${definiteConflicts.length + possibleConflicts.length + 1}`,
            severity: "possible",
            category: "keyword",
            winner: dRef,
            overridden: pRef,
            summary: `关键词规则可能重叠：${formatRuleSourceRef(dRef)} 与 ${formatRuleSourceRef(pRef)}`,
            routeImpact:
              "若实际访问域名同时包含关键词与后缀条件，强制直连优先命中。",
            dnsImpact:
              "若查询域名同时匹配两项条件，DNS 规则中同样由强制直连优先走 dns-direct。",
          });
        }
      }
    }
  }

  // 2. 强制代理（用户自定义域名）vs 内置 AI 域名（用户强制代理置顶于内置 AI 之前，且均为 proxy，此处提示跨规则冗余/或无冲突；仅当强制代理进程 vs 内置 AI 仅提醒）
  // 3. 跨维度规则存在时的简洁可能重叠提示（例如进程 vs 域名/CIDR，或 CIDR vs 域名）
  const directHasProc = directRefs.some((r) => r.kind === "process");
  const proxyHasDomainOrCidr = proxyRefs.some(
    (r) => r.kind !== "process",
  );
  const proxyHasProc =
    proxyRefs.some((r) => r.kind === "process") ||
    builtinAiProcessRefs.length > 0;
  const directHasDomainOrCidr = directRefs.some(
    (r) => r.kind !== "process",
  );

  if (directHasProc && proxyHasDomainOrCidr) {
    const firstDirectProc = directRefs.find((r) => r.kind === "process")!;
    const firstProxyNet = proxyRefs.find((r) => r.kind !== "process")!;
    pushConflict({
      id: `c-cross-dp`,
      severity: "possible",
      category: "cross_dimension",
      winner: firstDirectProc,
      overridden: firstProxyNet,
      summary: `跨维度可能重叠：强制直连包含进程规则（如 ${formatRuleSourceRef(firstDirectProc)}），强制代理包含域名/CIDR 规则`,
      routeImpact:
        "当该直连进程访问强制代理中的域名/IP 时，因强制直连置顶，该进程发起的连接会走直连。",
      dnsImpact:
        "该进程发出的 DNS 查询（若规则带进程特征）会优先走 dns-direct；CIDR 不直接决定域名 DNS 路径。",
    });
  }

  if (proxyHasProc && directHasDomainOrCidr) {
    const firstDirectNet = directRefs.find((r) => r.kind !== "process")!;
    const firstProxyProc =
      proxyRefs.find((r) => r.kind === "process") ?? builtinAiProcessRefs[0]!;
    pushConflict({
      id: `c-cross-pd`,
      severity: "possible",
      category: "cross_dimension",
      winner: firstDirectNet,
      overridden: firstProxyProc,
      summary: `跨维度可能重叠：强制直连包含域名/CIDR 规则（如 ${formatRuleSourceRef(firstDirectNet)}），代理侧包含进程规则（如 ${formatRuleSourceRef(firstProxyProc)}）`,
      routeImpact:
        "即使进程在代理列表中，只要访问命中强制直连域名或 CIDR，连接路由仍按强制直连处理。",
      dnsImpact:
        firstDirectNet.kind === "ip_cidr"
          ? "注意：强制直连 CIDR 仅作用于连接路由（IP 层），不会自动改变该域名的 DNS 解析器。"
          : "命中强制直连域名的 DNS 查询优先走 dns-direct。",
    });
  }

  const directDomainSample = directRefs.find(
    (r) => r.kind === "domain" || r.kind === "domain_suffix" || r.kind === "domain_keyword",
  );
  const directCidrSample = directRefs.find((r) => r.kind === "ip_cidr");
  const proxyDomainSample = proxyRefs.find(
    (r) => r.kind === "domain" || r.kind === "domain_suffix" || r.kind === "domain_keyword",
  );
  const proxyCidrSample = proxyRefs.find((r) => r.kind === "ip_cidr");

  if (directDomainSample && proxyCidrSample) {
    pushConflict({
      id: "c-cross-direct-domain-proxy-cidr",
      severity: "possible",
      category: "cross_dimension",
      winner: directDomainSample,
      overridden: proxyCidrSample,
      summary: "跨维度（强制直连域名与强制代理 IP/CIDR）可能存在运行时重叠",
      routeImpact:
        "域名规则在 resolve 前即命中「强制直连」，不会落入后续 resolve 后的强制代理 CIDR 规则。",
      dnsImpact:
        "CIDR 规则不参与 DNS 解析分流，强制直连域名仍走 dns-direct。",
    });
  } else if (directCidrSample && proxyDomainSample) {
    pushConflict({
      id: "c-cross-direct-cidr-proxy-domain",
      severity: "possible",
      category: "cross_dimension",
      winner: proxyDomainSample,
      overridden: directCidrSample,
      summary: "跨维度（强制代理域名与强制直连 IP/CIDR）可能存在运行时重叠",
      routeImpact:
        "对域名访问而言，强制代理域名规则在 resolve 前即命中「proxy」；仅当直接连接目标 IP 且命中强制直连 CIDR 时才走直连。",
      dnsImpact:
        "CIDR 规则不参与 DNS 解析分流，强制代理域名仍优先走 dns-remote。",
    });
  }

  const modeNotes: string[] = [];
  if (input.routingMode === "direct") {
    modeNotes.push(
      "当前处于「全局直连 (Direct)」模式：在规则表顶部 clash_mode=direct 优先命中，所有「强制代理」与「内置 AI 代理规则」均被全局直连覆盖，DNS 也将优先走 dns-direct。",
    );
  } else if (input.routingMode === "global" && directRefs.length > 0) {
    modeNotes.push(
      "当前处于「全局代理 (Global)」模式：用户「强制直连」规则位于全局代理规则之前，仍会保持优先直连并走 dns-direct。",
    );
  }
  if (input.selectedOutbound === "direct") {
    modeNotes.push(
      "当前「proxy」选择组指向「直连 (direct)」：即使命中「强制代理」或「内置 AI」进入 proxy 出站组，实际连接仍会从直连出口发出（DNS 远程解析亦可能无法经代理转发）。",
    );
  }

  const hasIssues =
    definiteConflicts.length > 0 ||
    possibleConflicts.length > 0 ||
    modeNotes.length > 0;

  return {
    hasIssues,
    definiteConflicts,
    possibleConflicts,
    modeNotes,
    disclaimer:
      "以上为基于当前规则优先级的静态冲突解释，不代表某条特定连接在运行时的实际命中结果。",
    directCount: directEntries.length,
    proxyCount: proxyEntries.length,
  };
}
