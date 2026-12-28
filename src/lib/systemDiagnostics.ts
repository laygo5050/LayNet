export type DiagnosticGroupId =
  | "proxy"
  | "ports"
  | "adapters"
  | "hosts"
  | "time"
  | "certs"
  | "system"
  | "security";

export const DEFAULT_DIAGNOSTIC_GROUPS: readonly DiagnosticGroupId[] = [
  "proxy",
  "ports",
  "adapters",
  "hosts",
  "time",
  "certs",
  "system",
] as const;

export const ALL_DIAGNOSTIC_GROUPS: readonly DiagnosticGroupId[] = [
  ...DEFAULT_DIAGNOSTIC_GROUPS,
  "security",
] as const;

export type GroupReadStatus = "ok" | "partial" | "unavailable" | "unsupported";

export type DiagnosticReasonCode =
  | "access_denied"
  | "timeout"
  | "truncated"
  | "parse_error"
  | "source_missing"
  | "service_stopped"
  | "busy"
  | "unsupported_platform"
  | "io_error"
  | "invalid_payload";

export type DiagnosticBatchPhase =
  | "idle"
  | "running"
  | "completed"
  | "invalidated";

export type DiagnosticVerdict =
  | "read"
  | "normal"
  | "attention"
  | "confirmed_conflict"
  | "unconfirmed";

export type ProxyTargetKind =
  | "laynet_endpoint"
  | "other_loopback"
  | "external_target"
  | "unset"
  | "unknown";

export type ProxySchemeCategory =
  | "http"
  | "https"
  | "socks"
  | "mixed"
  | "none"
  | "unknown";

export interface ProxyProtocolTarget {
  protocol: "http" | "https" | "ftp" | "socks" | "other";
  targetKind: ProxyTargetKind;
}

export interface ProxyEnvEntry {
  set: boolean;
  targetKind: ProxyTargetKind;
  schemeCategory: ProxySchemeCategory;
  hasCredentials: boolean;
  hasProtocolMap: boolean;
}

export interface NoProxyEnvEntry {
  set: boolean;
  entryCount: number;
}

export interface ProxyEnvSummary {
  httpProxy: ProxyEnvEntry;
  httpsProxy: ProxyEnvEntry;
  allProxy: ProxyEnvEntry;
  noProxy: NoProxyEnvEntry;
}

export interface ProxyGroupSummary {
  wininet: {
    status: GroupReadStatus;
    reasonCode: DiagnosticReasonCode | null;
    flagsReadable: boolean;
    manualEnabled: boolean | null;
    manualTargetKind: ProxyTargetKind;
    hasCredentials: boolean;
    hasProtocolMap: boolean;
    protocolTargets: ProxyProtocolTarget[];
    schemeCategory: ProxySchemeCategory;
    bypassPresent: boolean | null;
    bypassCount: number | null;
    pacUrlConfigured: boolean | null;
    pacFlagEnabled: boolean | null;
    autoDetectEnabled: boolean | null;
  };
  winhttp: {
    status: GroupReadStatus;
    reasonCode: DiagnosticReasonCode | null;
    accessType:
      | "default"
      | "no_proxy"
      | "named_proxy"
      | "automatic"
      | "unknown";
    targetKind: ProxyTargetKind;
    hasCredentials: boolean;
    hasProtocolMap: boolean;
    schemeCategory: ProxySchemeCategory;
    bypassPresent: boolean | null;
    bypassCount: number | null;
  };
  processEnv: ProxyEnvSummary;
  userEnv: {
    status: GroupReadStatus;
    reasonCode: DiagnosticReasonCode | null;
    vars: ProxyEnvSummary;
  };
}

export type EndpointKind =
  | "ipv4_localhost"
  | "ipv4_other_loopback"
  | "ipv4_unspecified"
  | "ipv4_other"
  | "ipv6_loopback"
  | "ipv6_unspecified"
  | "ipv6_other";

export interface PortListenerEntry {
  port: 7890 | 9090;
  family: "ipv4" | "ipv6";
  bindScope: "loopback" | "unspecified" | "other";
  endpointKind: EndpointKind;
  isTargetEndpoint: boolean;
  ownerKind: "managed_core" | "foreign" | "unknown";
  processAccess: "ok" | "access_denied" | "exited" | "pid_changed";
  processName: string | null;
  stableAcrossSamples: boolean | null;
  pidChangedAcrossSamples: boolean;
}

export interface PortsGroupSummary {
  managedCoreRunning: boolean;
  managedCorePidKnown: boolean;
  ipv4TableStatus: GroupReadStatus;
  ipv4TableReason: DiagnosticReasonCode | null;
  ipv6TableStatus: GroupReadStatus;
  ipv6TableReason: DiagnosticReasonCode | null;
  resampledForStability: boolean;
  listeners: PortListenerEntry[];
  truncated: boolean;
}

export type AdapterKind =
  | "laytun"
  | "loopback"
  | "physical"
  | "virtual_other"
  | "unknown";

export type DnsAddressCategory =
  | "loopback"
  | "private_lan"
  | "link_local"
  | "cgnat_or_virtual"
  | "public_unicast"
  | "ula"
  | "unknown";

export interface AdapterDnsEntry {
  order: number;
  refId: string;
  family: "ipv4" | "ipv6" | "unknown";
  category: DnsAddressCategory;
  masked: string;
}

export interface AdapterDiagEntry {
  index: number;
  kind: AdapterKind;
  operStatus: "up" | "down" | "other";
  hasIpv4: boolean;
  hasIpv6: boolean;
  dnsCount: number;
  dnsTruncated: boolean;
  dnsEntries: AdapterDnsEntry[];
}

export interface AdaptersGroupSummary {
  adapterCount: number;
  upAdapterCount: number;
  truncated: boolean;
  retriesUsed: number;
  adapters: AdapterDiagEntry[];
}

export interface HostsGroupSummary {
  fileEmpty: boolean;
  mappingCount: number;
  localhostMappingCount: number;
  commentLineCount: number;
  invalidLineCount: number;
  multiAddressGroupCount: number;
  conflictLineNumbers: number[];
  conflictLinesTruncated: boolean;
  truncated: boolean;
}

export interface TimeGroupSummary {
  syncType: "ntp" | "nt5ds" | "all_sync" | "no_sync" | "unknown";
  ntpConfig: {
    configured: boolean;
    serverCount: number;
    category:
      | "microsoft_default"
      | "domain_or_internal"
      | "custom_or_public"
      | "unset"
      | "unknown";
  };
  serviceStart: "auto" | "manual" | "disabled" | "unknown";
  serviceStatus: GroupReadStatus;
  serviceReason: DiagnosticReasonCode | null;
  serviceRuntime: "running" | "stopped" | "unknown";
  currentSourceCategory:
    | "local_cmos"
    | "free_running"
    | "domain_hierarchy"
    | "ntp_server"
    | "vm_ic"
    | "unspecified"
    | "unknown";
  lastSyncStatus: "ok" | "unspecified" | "ambiguous" | "parse_error" | "unavailable";
  lastSyncIso: string | null;
  lastSyncTimeKind: "utc" | "local" | "offset" | "none";
  lastSyncDisplay: string | null;
}

export interface CertsGroupSummary {
  currentUserCount: number | null;
  currentUserStatus: GroupReadStatus;
  currentUserReason: DiagnosticReasonCode | null;
  localMachineCount: number | null;
  localMachineStatus: GroupReadStatus;
  localMachineReason: DiagnosticReasonCode | null;
  deduplicatedTotal: number | null;
  overlapCount: number | null;
  publicRootBaselineStatus: "unverified";
  truncated: boolean;
}

export interface SystemGroupSummary {
  osFamily: "windows" | "other" | "unknown";
  osDisplayVersion: string | null;
  buildNumber: number | null;
  sessionType: "local" | "remote" | "unknown";
  rdpSetting: "enabled" | "disabled" | "unknown";
}

export interface SecurityGroupSummary {
  secureBoot: {
    status: GroupReadStatus;
    reasonCode: DiagnosticReasonCode | null;
    state: "enabled" | "disabled" | "unknown";
    source: "registry_config";
  };
  defender: {
    status: GroupReadStatus;
    reasonCode: DiagnosticReasonCode | null;
    configState:
      | "realtime_disabled_in_config"
      | "realtime_not_disabled_in_config"
      | "antispyware_disabled_in_config"
      | "unknown";
    serviceStart: "auto" | "manual" | "disabled" | "unknown";
    realtimeState: "unknown";
    source: "registry_config";
  };
  bitlocker: {
    status: GroupReadStatus;
    reasonCode: DiagnosticReasonCode | null;
    protectionState: "on" | "off" | "unknown";
    source: "manage_bde_system_volume" | "unavailable";
  };
}

export interface DiagnosticSummaryMap {
  proxy: ProxyGroupSummary;
  ports: PortsGroupSummary;
  adapters: AdaptersGroupSummary;
  hosts: HostsGroupSummary;
  time: TimeGroupSummary;
  certs: CertsGroupSummary;
  system: SystemGroupSummary;
  security: SecurityGroupSummary;
}

export interface DiagnosticGroupEnvelope<T = unknown> {
  group: DiagnosticGroupId;
  sampledAt: number;
  readStatus: GroupReadStatus;
  reasonCode: DiagnosticReasonCode | null;
  summary: T | null;
  queueWaitMs?: number;
  durationMs?: number;
}

export interface DiagnosticCompareContext {
  connected: boolean;
  effectiveConfigConfirmed: boolean;
  outboundUnconfirmed: boolean;
  effectiveSysProxy: boolean | null;
  effectiveTunMode: boolean | null;
  httpDateClock?: {
    status: "matched" | "mismatched" | "unverified";
    offsetSec: number | null;
    reason?: string;
  } | null;
}

export interface DiagnosticEvaluation {
  group: DiagnosticGroupId;
  title: string;
  verdict: DiagnosticVerdict;
  verdictLabel: string;
  reasonCode: DiagnosticReasonCode | null;
  headline: string;
  sourceLabel: string;
  details: string[];
  nextSteps: string[];
}

export const DIAGNOSTIC_GROUP_TITLES: Record<DiagnosticGroupId, string> = {
  proxy: "系统代理",
  ports: "本地端口",
  adapters: "网卡与 DNS",
  hosts: "Hosts",
  time: "时间服务",
  certs: "根证书库",
  system: "系统与会话",
  security: "系统安全状态",
};

export const DIAGNOSTIC_VERDICT_LABELS: Record<DiagnosticVerdict, string> = {
  read: "已读取",
  normal: "正常",
  attention: "需关注",
  confirmed_conflict: "已确认冲突",
  unconfirmed: "未确认",
};

const VALID_READ_STATUS = new Set<GroupReadStatus>([
  "ok",
  "partial",
  "unavailable",
  "unsupported",
]);

const VALID_REASON_CODES = new Set<DiagnosticReasonCode>([
  "access_denied",
  "timeout",
  "truncated",
  "parse_error",
  "source_missing",
  "service_stopped",
  "busy",
  "unsupported_platform",
  "io_error",
  "invalid_payload",
]);

const VALID_TARGET_KINDS = new Set<ProxyTargetKind>([
  "laynet_endpoint",
  "other_loopback",
  "external_target",
  "unset",
  "unknown",
]);

const VALID_SCHEME_CATEGORIES = new Set<ProxySchemeCategory>([
  "http",
  "https",
  "socks",
  "mixed",
  "none",
  "unknown",
]);

const VALID_PROTOCOLS = new Set<ProxyProtocolTarget["protocol"]>([
  "http",
  "https",
  "ftp",
  "socks",
  "other",
]);

const VALID_ADAPTER_KINDS = new Set<AdapterKind>([
  "laytun",
  "loopback",
  "physical",
  "virtual_other",
  "unknown",
]);

const VALID_DNS_CATEGORIES = new Set<DnsAddressCategory>([
  "loopback",
  "private_lan",
  "link_local",
  "cgnat_or_virtual",
  "public_unicast",
  "ula",
  "unknown",
]);

const VALID_SERVICE_STARTS = new Set<TimeGroupSummary["serviceStart"]>([
  "auto",
  "manual",
  "disabled",
  "unknown",
]);

function isRecord(v: unknown): v is Record<string, unknown> {
  return Boolean(v) && typeof v === "object" && !Array.isArray(v);
}

function asBool(v: unknown): boolean | null {
  return typeof v === "boolean" ? v : null;
}

function asNonNegInt(v: unknown, max = 1_000_000): number | null {
  if (typeof v !== "number" || !Number.isInteger(v) || v < 0 || v > max) {
    return null;
  }
  return v;
}

function asEnum<T extends string>(v: unknown, set: Set<T>): T | null {
  return typeof v === "string" && set.has(v as T) ? (v as T) : null;
}

function asSafeShortName(v: unknown): string | null {
  if (v === null) return null;
  if (typeof v !== "string") return null;
  const trimmed = v.trim();
  if (!trimmed || trimmed.length > 64) return null;
  if (/[\\/:*?"<>|]/.test(trimmed)) return null;
  if (!/^[A-Za-z0-9._\-() ]+$/.test(trimmed)) return null;
  return trimmed;
}

function asSafeRefId(v: unknown): string | null {
  if (typeof v !== "string") return null;
  return /^D[1-9]\d{0,3}$/.test(v) ? v : null;
}

function asSafeMaskedDns(v: unknown): string | null {
  if (typeof v !== "string") return null;
  return v === "IPv4 *.*.*.*" || v === "IPv6 *::*" || v === "未知地址族"
    ? v
    : null;
}

function asSafeOsVersion(v: unknown): string | null {
  if (v === null) return null;
  if (typeof v !== "string") return null;
  const trimmed = v.trim();
  if (!trimmed || trimmed.length > 96) return null;
  if (!/^[A-Za-z0-9 .()_\-]+$/.test(trimmed)) return null;
  return trimmed;
}

function asSafeIsoTime(v: unknown): string | null {
  if (v === null) return null;
  if (typeof v !== "string") return null;
  const trimmed = v.trim();
  if (
    !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,3})?(?:Z|[+-]\d{2}:\d{2})$/.test(
      trimmed,
    )
  ) {
    return null;
  }
  return Number.isFinite(Date.parse(trimmed)) ? trimmed : null;
}

function asSafeSyncDisplay(v: unknown): string | null {
  if (v === null) return null;
  if (typeof v !== "string") return null;
  const trimmed = v.trim();
  if (
    !/^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d{1,3})?(?:Z|[+-]\d{2}:\d{2})?$/.test(
      trimmed,
    )
  ) {
    return null;
  }
  return trimmed;
}

function sanitizeProxyEnvEntry(raw: unknown): ProxyEnvEntry | null {
  if (!isRecord(raw)) return null;
  const set = asBool(raw.set);
  const targetKind = asEnum(raw.targetKind, VALID_TARGET_KINDS);
  const schemeCategory = asEnum(raw.schemeCategory, VALID_SCHEME_CATEGORIES);
  const hasCredentials = asBool(raw.hasCredentials);
  const hasProtocolMap = asBool(raw.hasProtocolMap);
  if (
    set === null ||
    !targetKind ||
    !schemeCategory ||
    hasCredentials === null ||
    hasProtocolMap === null
  ) {
    return null;
  }
  return { set, targetKind, schemeCategory, hasCredentials, hasProtocolMap };
}

function sanitizeProxyEnvSummary(raw: unknown): ProxyEnvSummary | null {
  if (!isRecord(raw)) return null;
  const httpProxy = sanitizeProxyEnvEntry(raw.httpProxy);
  const httpsProxy = sanitizeProxyEnvEntry(raw.httpsProxy);
  const allProxy = sanitizeProxyEnvEntry(raw.allProxy);
  if (!httpProxy || !httpsProxy || !allProxy || !isRecord(raw.noProxy)) {
    return null;
  }
  const npSet = asBool(raw.noProxy.set);
  const npCount = asNonNegInt(raw.noProxy.entryCount, 10_000);
  if (npSet === null || npCount === null) return null;
  return {
    httpProxy,
    httpsProxy,
    allProxy,
    noProxy: { set: npSet, entryCount: npCount },
  };
}

function sanitizeSummary(
  group: DiagnosticGroupId,
  raw: unknown,
): DiagnosticSummaryMap[DiagnosticGroupId] | null {
  if (raw === null) return null;
  if (!isRecord(raw)) return null;

  if (group === "proxy") {
    if (!isRecord(raw.wininet) || !isRecord(raw.winhttp) || !isRecord(raw.userEnv)) {
      return null;
    }
    const wiStatus = asEnum(raw.wininet.status, VALID_READ_STATUS);
    const wiReason =
      raw.wininet.reasonCode === null
        ? null
        : asEnum(raw.wininet.reasonCode, VALID_REASON_CODES);
    const flagsReadable = asBool(raw.wininet.flagsReadable);
    const manualEnabled =
      raw.wininet.manualEnabled === null ? null : asBool(raw.wininet.manualEnabled);
    const manualTargetKind = asEnum(raw.wininet.manualTargetKind, VALID_TARGET_KINDS);
    const wiCreds = asBool(raw.wininet.hasCredentials);
    const wiProtoMap = asBool(raw.wininet.hasProtocolMap);
    const wiScheme = asEnum(raw.wininet.schemeCategory, VALID_SCHEME_CATEGORIES);
    const wiBypassPresent =
      raw.wininet.bypassPresent === null ? null : asBool(raw.wininet.bypassPresent);
    const wiBypassCount =
      raw.wininet.bypassCount === null
        ? null
        : asNonNegInt(raw.wininet.bypassCount, 10_000);
    const pacUrlConfigured =
      raw.wininet.pacUrlConfigured === null ? null : asBool(raw.wininet.pacUrlConfigured);
    const pacFlagEnabled =
      raw.wininet.pacFlagEnabled === null ? null : asBool(raw.wininet.pacFlagEnabled);
    const autoDetectEnabled =
      raw.wininet.autoDetectEnabled === null ? null : asBool(raw.wininet.autoDetectEnabled);

    if (
      !wiStatus ||
      (raw.wininet.reasonCode !== null && !wiReason) ||
      flagsReadable === null ||
      (raw.wininet.manualEnabled !== null && manualEnabled === null) ||
      !manualTargetKind ||
      wiCreds === null ||
      wiProtoMap === null ||
      !wiScheme ||
      (raw.wininet.bypassPresent !== null && wiBypassPresent === null) ||
      (raw.wininet.bypassCount !== null && wiBypassCount === null) ||
      (raw.wininet.pacUrlConfigured !== null && pacUrlConfigured === null) ||
      (raw.wininet.pacFlagEnabled !== null && pacFlagEnabled === null) ||
      (raw.wininet.autoDetectEnabled !== null && autoDetectEnabled === null) ||
      !Array.isArray(raw.wininet.protocolTargets) ||
      raw.wininet.protocolTargets.length > 16
    ) {
      return null;
    }

    const protocolTargets: ProxyProtocolTarget[] = [];
    for (const pt of raw.wininet.protocolTargets) {
      if (!isRecord(pt)) return null;
      const protocol = asEnum(pt.protocol, VALID_PROTOCOLS);
      const targetKind = asEnum(pt.targetKind, VALID_TARGET_KINDS);
      if (!protocol || !targetKind) return null;
      protocolTargets.push({ protocol, targetKind });
    }

    const whStatus = asEnum(raw.winhttp.status, VALID_READ_STATUS);
    const whReason =
      raw.winhttp.reasonCode === null
        ? null
        : asEnum(raw.winhttp.reasonCode, VALID_REASON_CODES);
    const accessType = asEnum(
      raw.winhttp.accessType,
      new Set<ProxyGroupSummary["winhttp"]["accessType"]>([
        "default",
        "no_proxy",
        "named_proxy",
        "automatic",
        "unknown",
      ]),
    );
    const whTargetKind = asEnum(raw.winhttp.targetKind, VALID_TARGET_KINDS);
    const whCreds = asBool(raw.winhttp.hasCredentials);
    const whProtoMap = asBool(raw.winhttp.hasProtocolMap);
    const whScheme = asEnum(raw.winhttp.schemeCategory, VALID_SCHEME_CATEGORIES);
    const whBypassPresent =
      raw.winhttp.bypassPresent === null ? null : asBool(raw.winhttp.bypassPresent);
    const whBypassCount =
      raw.winhttp.bypassCount === null
        ? null
        : asNonNegInt(raw.winhttp.bypassCount, 10_000);

    const processEnv = sanitizeProxyEnvSummary(raw.processEnv);
    const ueStatus = asEnum(raw.userEnv.status, VALID_READ_STATUS);
    const ueReason =
      raw.userEnv.reasonCode === null
        ? null
        : asEnum(raw.userEnv.reasonCode, VALID_REASON_CODES);
    const ueVars = sanitizeProxyEnvSummary(raw.userEnv.vars);

    if (
      !whStatus ||
      (raw.winhttp.reasonCode !== null && !whReason) ||
      !accessType ||
      !whTargetKind ||
      whCreds === null ||
      whProtoMap === null ||
      !whScheme ||
      (raw.winhttp.bypassPresent !== null && whBypassPresent === null) ||
      (raw.winhttp.bypassCount !== null && whBypassCount === null) ||
      !processEnv ||
      !ueStatus ||
      (raw.userEnv.reasonCode !== null && !ueReason) ||
      !ueVars
    ) {
      return null;
    }

    const res: ProxyGroupSummary = {
      wininet: {
        status: wiStatus,
        reasonCode: wiReason,
        flagsReadable,
        manualEnabled,
        manualTargetKind,
        hasCredentials: wiCreds,
        hasProtocolMap: wiProtoMap,
        protocolTargets,
        schemeCategory: wiScheme,
        bypassPresent: wiBypassPresent,
        bypassCount: wiBypassCount,
        pacUrlConfigured,
        pacFlagEnabled,
        autoDetectEnabled,
      },
      winhttp: {
        status: whStatus,
        reasonCode: whReason,
        accessType,
        targetKind: whTargetKind,
        hasCredentials: whCreds,
        hasProtocolMap: whProtoMap,
        schemeCategory: whScheme,
        bypassPresent: whBypassPresent,
        bypassCount: whBypassCount,
      },
      processEnv,
      userEnv: { status: ueStatus, reasonCode: ueReason, vars: ueVars },
    };
    return res;
  }

  if (group === "ports") {
    const managedCoreRunning = asBool(raw.managedCoreRunning);
    const managedCorePidKnown = asBool(raw.managedCorePidKnown);
    const ipv4TableStatus = asEnum(raw.ipv4TableStatus, VALID_READ_STATUS);
    const ipv4TableReason =
      raw.ipv4TableReason === null
        ? null
        : asEnum(raw.ipv4TableReason, VALID_REASON_CODES);
    const ipv6TableStatus = asEnum(raw.ipv6TableStatus, VALID_READ_STATUS);
    const ipv6TableReason =
      raw.ipv6TableReason === null
        ? null
        : asEnum(raw.ipv6TableReason, VALID_REASON_CODES);
    const resampledForStability = asBool(raw.resampledForStability);
    const truncated = asBool(raw.truncated);
    if (
      managedCoreRunning === null ||
      managedCorePidKnown === null ||
      !ipv4TableStatus ||
      (raw.ipv4TableReason !== null && !ipv4TableReason) ||
      !ipv6TableStatus ||
      (raw.ipv6TableReason !== null && !ipv6TableReason) ||
      resampledForStability === null ||
      truncated === null ||
      !Array.isArray(raw.listeners) ||
      raw.listeners.length > 64
    ) {
      return null;
    }
    const listeners: PortListenerEntry[] = [];
    for (const item of raw.listeners) {
      if (!isRecord(item)) return null;
      const port = item.port === 7890 || item.port === 9090 ? item.port : null;
      const family = asEnum(item.family, new Set<"ipv4" | "ipv6">(["ipv4", "ipv6"]));
      const bindScope = asEnum(
        item.bindScope,
        new Set<PortListenerEntry["bindScope"]>(["loopback", "unspecified", "other"]),
      );
      const endpointKind = asEnum(
        item.endpointKind,
        new Set<EndpointKind>([
          "ipv4_localhost",
          "ipv4_other_loopback",
          "ipv4_unspecified",
          "ipv4_other",
          "ipv6_loopback",
          "ipv6_unspecified",
          "ipv6_other",
        ]),
      );
      const isTargetEndpoint = asBool(item.isTargetEndpoint);
      const ownerKind = asEnum(
        item.ownerKind,
        new Set<PortListenerEntry["ownerKind"]>(["managed_core", "foreign", "unknown"]),
      );
      const processAccess = asEnum(
        item.processAccess,
        new Set<PortListenerEntry["processAccess"]>([
          "ok",
          "access_denied",
          "exited",
          "pid_changed",
        ]),
      );
      const processName = asSafeShortName(item.processName);
      const stableAcrossSamples =
        item.stableAcrossSamples === null ? null : asBool(item.stableAcrossSamples);
      const pidChangedAcrossSamples = asBool(item.pidChangedAcrossSamples);
      if (
        !port ||
        !family ||
        !bindScope ||
        !endpointKind ||
        isTargetEndpoint === null ||
        !ownerKind ||
        !processAccess ||
        (item.processName !== null && processName === null) ||
        (item.stableAcrossSamples !== null && stableAcrossSamples === null) ||
        pidChangedAcrossSamples === null
      ) {
        return null;
      }
      listeners.push({
        port,
        family,
        bindScope,
        endpointKind,
        isTargetEndpoint,
        ownerKind,
        processAccess,
        processName,
        stableAcrossSamples,
        pidChangedAcrossSamples,
      });
    }
    const res: PortsGroupSummary = {
      managedCoreRunning,
      managedCorePidKnown,
      ipv4TableStatus,
      ipv4TableReason,
      ipv6TableStatus,
      ipv6TableReason,
      resampledForStability,
      listeners,
      truncated,
    };
    return res;
  }

  if (group === "adapters") {
    const adapterCount = asNonNegInt(raw.adapterCount, 1024);
    const upAdapterCount = asNonNegInt(raw.upAdapterCount, 1024);
    const truncated = asBool(raw.truncated);
    const retriesUsed = asNonNegInt(raw.retriesUsed, 16);
    if (
      adapterCount === null ||
      upAdapterCount === null ||
      truncated === null ||
      retriesUsed === null ||
      !Array.isArray(raw.adapters) ||
      raw.adapters.length > 64
    ) {
      return null;
    }
    const adapters: AdapterDiagEntry[] = [];
    for (const a of raw.adapters) {
      if (!isRecord(a)) return null;
      const index = asNonNegInt(a.index, 1024);
      const kind = asEnum(a.kind, VALID_ADAPTER_KINDS);
      const operStatus = asEnum(
        a.operStatus,
        new Set<AdapterDiagEntry["operStatus"]>(["up", "down", "other"]),
      );
      const hasIpv4 = asBool(a.hasIpv4);
      const hasIpv6 = asBool(a.hasIpv6);
      const dnsCount = asNonNegInt(a.dnsCount, 1024);
      const dnsTruncated = asBool(a.dnsTruncated);
      if (
        index === null ||
        index < 1 ||
        !kind ||
        !operStatus ||
        hasIpv4 === null ||
        hasIpv6 === null ||
        dnsCount === null ||
        dnsTruncated === null ||
        !Array.isArray(a.dnsEntries) ||
        a.dnsEntries.length > 16
      ) {
        return null;
      }
      const dnsEntries: AdapterDnsEntry[] = [];
      for (const d of a.dnsEntries) {
        if (!isRecord(d)) return null;
        const order = asNonNegInt(d.order, 64);
        const refId = asSafeRefId(d.refId);
        const family = asEnum(
          d.family,
          new Set<AdapterDnsEntry["family"]>(["ipv4", "ipv6", "unknown"]),
        );
        const category = asEnum(d.category, VALID_DNS_CATEGORIES);
        const masked = asSafeMaskedDns(d.masked);
        if (order === null || order < 1 || !refId || !family || !category || !masked) {
          return null;
        }
        dnsEntries.push({ order, refId, family, category, masked });
      }
      adapters.push({
        index,
        kind,
        operStatus,
        hasIpv4,
        hasIpv6,
        dnsCount,
        dnsTruncated,
        dnsEntries,
      });
    }
    const res: AdaptersGroupSummary = {
      adapterCount,
      upAdapterCount,
      truncated,
      retriesUsed,
      adapters,
    };
    return res;
  }

  if (group === "hosts") {
    const fileEmpty = asBool(raw.fileEmpty);
    const mappingCount = asNonNegInt(raw.mappingCount, 200_000);
    const localhostMappingCount = asNonNegInt(raw.localhostMappingCount, 200_000);
    const commentLineCount = asNonNegInt(raw.commentLineCount, 200_000);
    const invalidLineCount = asNonNegInt(raw.invalidLineCount, 200_000);
    const multiAddressGroupCount = asNonNegInt(raw.multiAddressGroupCount, 100_000);
    const conflictLinesTruncated = asBool(raw.conflictLinesTruncated);
    const truncated = asBool(raw.truncated);
    if (
      fileEmpty === null ||
      mappingCount === null ||
      localhostMappingCount === null ||
      commentLineCount === null ||
      invalidLineCount === null ||
      multiAddressGroupCount === null ||
      conflictLinesTruncated === null ||
      truncated === null ||
      !Array.isArray(raw.conflictLineNumbers) ||
      raw.conflictLineNumbers.length > 100
    ) {
      return null;
    }
    const conflictLineNumbers: number[] = [];
    for (const ln of raw.conflictLineNumbers) {
      const n = asNonNegInt(ln, 200_000);
      if (n === null || n < 1) return null;
      conflictLineNumbers.push(n);
    }
    const res: HostsGroupSummary = {
      fileEmpty,
      mappingCount,
      localhostMappingCount,
      commentLineCount,
      invalidLineCount,
      multiAddressGroupCount,
      conflictLineNumbers,
      conflictLinesTruncated,
      truncated,
    };
    return res;
  }

  if (group === "time") {
    const syncType = asEnum(
      raw.syncType,
      new Set<TimeGroupSummary["syncType"]>([
        "ntp",
        "nt5ds",
        "all_sync",
        "no_sync",
        "unknown",
      ]),
    );
    if (!isRecord(raw.ntpConfig)) return null;
    const configured = asBool(raw.ntpConfig.configured);
    const serverCount = asNonNegInt(raw.ntpConfig.serverCount, 64);
    const category = asEnum(
      raw.ntpConfig.category,
      new Set<TimeGroupSummary["ntpConfig"]["category"]>([
        "microsoft_default",
        "domain_or_internal",
        "custom_or_public",
        "unset",
        "unknown",
      ]),
    );
    const serviceStart = asEnum(raw.serviceStart, VALID_SERVICE_STARTS);
    const serviceStatus = asEnum(raw.serviceStatus, VALID_READ_STATUS);
    const serviceReason =
      raw.serviceReason === null
        ? null
        : asEnum(raw.serviceReason, VALID_REASON_CODES);
    const serviceRuntime = asEnum(
      raw.serviceRuntime,
      new Set<TimeGroupSummary["serviceRuntime"]>(["running", "stopped", "unknown"]),
    );
    const currentSourceCategory = asEnum(
      raw.currentSourceCategory,
      new Set<TimeGroupSummary["currentSourceCategory"]>([
        "local_cmos",
        "free_running",
        "domain_hierarchy",
        "ntp_server",
        "vm_ic",
        "unspecified",
        "unknown",
      ]),
    );
    const lastSyncStatus = asEnum(
      raw.lastSyncStatus,
      new Set<TimeGroupSummary["lastSyncStatus"]>([
        "ok",
        "unspecified",
        "ambiguous",
        "parse_error",
        "unavailable",
      ]),
    );
    const lastSyncIso = asSafeIsoTime(raw.lastSyncIso);
    const lastSyncTimeKind = asEnum(
      raw.lastSyncTimeKind,
      new Set<TimeGroupSummary["lastSyncTimeKind"]>([
        "utc",
        "local",
        "offset",
        "none",
      ]),
    );
    const lastSyncDisplay = asSafeSyncDisplay(raw.lastSyncDisplay);
    if (
      !syncType ||
      configured === null ||
      serverCount === null ||
      !category ||
      !serviceStart ||
      !serviceStatus ||
      (raw.serviceReason !== null && !serviceReason) ||
      !serviceRuntime ||
      !currentSourceCategory ||
      !lastSyncStatus ||
      (raw.lastSyncIso !== null && lastSyncIso === null) ||
      !lastSyncTimeKind ||
      (raw.lastSyncDisplay !== null && lastSyncDisplay === null)
    ) {
      return null;
    }
    const res: TimeGroupSummary = {
      syncType,
      ntpConfig: { configured, serverCount, category },
      serviceStart,
      serviceStatus,
      serviceReason,
      serviceRuntime,
      currentSourceCategory,
      lastSyncStatus,
      lastSyncIso,
      lastSyncTimeKind,
      lastSyncDisplay,
    };
    return res;
  }

  if (group === "certs") {
    const currentUserCount =
      raw.currentUserCount === null ? null : asNonNegInt(raw.currentUserCount, 100_000);
    const currentUserStatus = asEnum(raw.currentUserStatus, VALID_READ_STATUS);
    const currentUserReason =
      raw.currentUserReason === null
        ? null
        : asEnum(raw.currentUserReason, VALID_REASON_CODES);
    const localMachineCount =
      raw.localMachineCount === null
        ? null
        : asNonNegInt(raw.localMachineCount, 100_000);
    const localMachineStatus = asEnum(raw.localMachineStatus, VALID_READ_STATUS);
    const localMachineReason =
      raw.localMachineReason === null
        ? null
        : asEnum(raw.localMachineReason, VALID_REASON_CODES);
    const deduplicatedTotal =
      raw.deduplicatedTotal === null
        ? null
        : asNonNegInt(raw.deduplicatedTotal, 200_000);
    const overlapCount =
      raw.overlapCount === null ? null : asNonNegInt(raw.overlapCount, 100_000);
    const truncated = asBool(raw.truncated);
    if (
      (raw.currentUserCount !== null && currentUserCount === null) ||
      !currentUserStatus ||
      (raw.currentUserReason !== null && !currentUserReason) ||
      (raw.localMachineCount !== null && localMachineCount === null) ||
      !localMachineStatus ||
      (raw.localMachineReason !== null && !localMachineReason) ||
      (raw.deduplicatedTotal !== null && deduplicatedTotal === null) ||
      (raw.overlapCount !== null && overlapCount === null) ||
      raw.publicRootBaselineStatus !== "unverified" ||
      truncated === null
    ) {
      return null;
    }
    const res: CertsGroupSummary = {
      currentUserCount,
      currentUserStatus,
      currentUserReason,
      localMachineCount,
      localMachineStatus,
      localMachineReason,
      deduplicatedTotal,
      overlapCount,
      publicRootBaselineStatus: "unverified",
      truncated,
    };
    return res;
  }

  if (group === "system") {
    const osFamily = asEnum(
      raw.osFamily,
      new Set<SystemGroupSummary["osFamily"]>(["windows", "other", "unknown"]),
    );
    const osDisplayVersion = asSafeOsVersion(raw.osDisplayVersion);
    const buildNumber =
      raw.buildNumber === null ? null : asNonNegInt(raw.buildNumber, 1_000_000);
    const sessionType = asEnum(
      raw.sessionType,
      new Set<SystemGroupSummary["sessionType"]>(["local", "remote", "unknown"]),
    );
    const rdpSetting = asEnum(
      raw.rdpSetting,
      new Set<SystemGroupSummary["rdpSetting"]>(["enabled", "disabled", "unknown"]),
    );
    if (
      !osFamily ||
      (raw.osDisplayVersion !== null && osDisplayVersion === null) ||
      (raw.buildNumber !== null && buildNumber === null) ||
      !sessionType ||
      !rdpSetting
    ) {
      return null;
    }
    const res: SystemGroupSummary = {
      osFamily,
      osDisplayVersion,
      buildNumber,
      sessionType,
      rdpSetting,
    };
    return res;
  }

  // security
  if (!isRecord(raw.secureBoot) || !isRecord(raw.defender) || !isRecord(raw.bitlocker)) {
    return null;
  }
  const sbStatus = asEnum(raw.secureBoot.status, VALID_READ_STATUS);
  const sbReason =
    raw.secureBoot.reasonCode === null
      ? null
      : asEnum(raw.secureBoot.reasonCode, VALID_REASON_CODES);
  const sbState = asEnum(
    raw.secureBoot.state,
    new Set<SecurityGroupSummary["secureBoot"]["state"]>([
      "enabled",
      "disabled",
      "unknown",
    ]),
  );
  const defStatus = asEnum(raw.defender.status, VALID_READ_STATUS);
  const defReason =
    raw.defender.reasonCode === null
      ? null
      : asEnum(raw.defender.reasonCode, VALID_REASON_CODES);
  const defConfigState = asEnum(
    raw.defender.configState,
    new Set<SecurityGroupSummary["defender"]["configState"]>([
      "realtime_disabled_in_config",
      "realtime_not_disabled_in_config",
      "antispyware_disabled_in_config",
      "unknown",
    ]),
  );
  const defServiceStart = asEnum(raw.defender.serviceStart, VALID_SERVICE_STARTS);
  const blStatus = asEnum(raw.bitlocker.status, VALID_READ_STATUS);
  const blReason =
    raw.bitlocker.reasonCode === null
      ? null
      : asEnum(raw.bitlocker.reasonCode, VALID_REASON_CODES);
  const blState = asEnum(
    raw.bitlocker.protectionState,
    new Set<SecurityGroupSummary["bitlocker"]["protectionState"]>([
      "on",
      "off",
      "unknown",
    ]),
  );
  const blSource = asEnum(
    raw.bitlocker.source,
    new Set<SecurityGroupSummary["bitlocker"]["source"]>([
      "manage_bde_system_volume",
      "unavailable",
    ]),
  );

  if (
    !sbStatus ||
    (raw.secureBoot.reasonCode !== null && !sbReason) ||
    !sbState ||
    raw.secureBoot.source !== "registry_config" ||
    !defStatus ||
    (raw.defender.reasonCode !== null && !defReason) ||
    !defConfigState ||
    !defServiceStart ||
    raw.defender.realtimeState !== "unknown" ||
    raw.defender.source !== "registry_config" ||
    !blStatus ||
    (raw.bitlocker.reasonCode !== null && !blReason) ||
    !blState ||
    !blSource
  ) {
    return null;
  }

  const res: SecurityGroupSummary = {
    secureBoot: {
      status: sbStatus,
      reasonCode: sbReason,
      state: sbState,
      source: "registry_config",
    },
    defender: {
      status: defStatus,
      reasonCode: defReason,
      configState: defConfigState,
      serviceStart: defServiceStart,
      realtimeState: "unknown",
      source: "registry_config",
    },
    bitlocker: {
      status: blStatus,
      reasonCode: blReason,
      protectionState: blState,
      source: blSource,
    },
  };
  return res;
}

export function parseDiagnosticGroupEnvelope(
  expectedGroup: DiagnosticGroupId,
  raw: unknown,
  fallbackNow: () => number = Date.now,
): DiagnosticGroupEnvelope {
  if (!isRecord(raw)) {
    return {
      group: expectedGroup,
      sampledAt: fallbackNow(),
      readStatus: "unavailable",
      reasonCode: "invalid_payload",
      summary: null,
    };
  }
  const group = raw.group;
  const sampledAt =
    typeof raw.sampledAt === "number" && Number.isFinite(raw.sampledAt) && raw.sampledAt >= 0
      ? raw.sampledAt
      : null;
  const readStatus = asEnum(raw.readStatus, VALID_READ_STATUS);
  const reasonCode =
    raw.reasonCode === null
      ? null
      : asEnum(raw.reasonCode, VALID_REASON_CODES);

  if (
    group !== expectedGroup ||
    sampledAt === null ||
    !readStatus ||
    (raw.reasonCode !== null && !reasonCode)
  ) {
    return {
      group: expectedGroup,
      sampledAt: fallbackNow(),
      readStatus: "unavailable",
      reasonCode: "invalid_payload",
      summary: null,
    };
  }

  if (readStatus === "unavailable" || readStatus === "unsupported") {
    return {
      group: expectedGroup,
      sampledAt,
      readStatus,
      reasonCode: reasonCode ?? (readStatus === "unsupported" ? "unsupported_platform" : "io_error"),
      summary: null,
      ...(typeof raw.queueWaitMs === "number" && Number.isFinite(raw.queueWaitMs) && raw.queueWaitMs >= 0
        ? { queueWaitMs: Math.round(raw.queueWaitMs) }
        : {}),
      ...(typeof raw.durationMs === "number" && Number.isFinite(raw.durationMs) && raw.durationMs >= 0
        ? { durationMs: Math.round(raw.durationMs) }
        : {}),
    };
  }

  const sanitized = sanitizeSummary(expectedGroup, raw.summary);
  if (!sanitized) {
    return {
      group: expectedGroup,
      sampledAt,
      readStatus: "unavailable",
      reasonCode: "invalid_payload",
      summary: null,
    };
  }

  return {
    group: expectedGroup,
    sampledAt,
    readStatus,
    reasonCode,
    summary: sanitized,
    ...(typeof raw.queueWaitMs === "number" && Number.isFinite(raw.queueWaitMs) && raw.queueWaitMs >= 0
      ? { queueWaitMs: Math.round(raw.queueWaitMs) }
      : {}),
    ...(typeof raw.durationMs === "number" && Number.isFinite(raw.durationMs) && raw.durationMs >= 0
      ? { durationMs: Math.round(raw.durationMs) }
      : {}),
  };
}

export function describeReasonCode(code: DiagnosticReasonCode | null): string {
  switch (code) {
    case "access_denied":
      return "权限不足，无法读取";
    case "timeout":
      return "读取超时";
    case "truncated":
      return "数据超出上限已截断";
    case "parse_error":
      return "格式无法识别或解码失败";
    case "source_missing":
      return "目标文件或配置项不存在";
    case "service_stopped":
      return "相关系统服务未运行";
    case "busy":
      return "同组检查仍在后台执行";
    case "unsupported_platform":
      return "仅桌面端可用";
    case "io_error":
      return "读取时发生本地错误";
    case "invalid_payload":
      return "返回数据校验失败";
    default:
      return "未知原因";
  }
}

function targetKindLabel(kind: ProxyTargetKind): string {
  switch (kind) {
    case "laynet_endpoint":
      return "本程序端点";
    case "other_loopback":
      return "其他回环地址";
    case "external_target":
      return "外部目标";
    case "unset":
      return "未设置";
    default:
      return "未知";
  }
}

function schemeLabel(scheme: ProxySchemeCategory): string {
  switch (scheme) {
    case "http":
      return "HTTP";
    case "https":
      return "HTTPS";
    case "socks":
      return "SOCKS";
    case "mixed":
      return "多协议";
    case "none":
      return "无";
    default:
      return "未知";
  }
}

function formatEnvEntry(label: string, entry: ProxyEnvEntry): string {
  if (!entry.set) return `${label}：未设置`;
  const parts = [`${targetKindLabel(entry.targetKind)} (${schemeLabel(entry.schemeCategory)})`];
  if (entry.hasCredentials) parts.push("含认证信息已隐藏");
  if (entry.hasProtocolMap) parts.push("分协议映射");
  return `${label}：${parts.join(" · ")}`;
}

function adapterKindLabel(kind: AdapterKind): string {
  switch (kind) {
    case "laytun":
      return "LayTun";
    case "loopback":
      return "回环";
    case "physical":
      return "物理";
    case "virtual_other":
      return "其他虚拟";
    default:
      return "未知";
  }
}

function dnsCategoryLabel(category: DnsAddressCategory): string {
  switch (category) {
    case "loopback":
      return "回环";
    case "private_lan":
      return "局域网私网";
    case "link_local":
      return "链路本地";
    case "cgnat_or_virtual":
      return "CGNAT/虚拟";
    case "public_unicast":
      return "公网单播";
    case "ula":
      return "ULA";
    default:
      return "未知类别";
  }
}

function evalResult(
  group: DiagnosticGroupId,
  verdict: DiagnosticVerdict,
  reasonCode: DiagnosticReasonCode | null,
  headline: string,
  sourceLabel: string,
  details: string[],
  nextSteps: string[] = [],
): DiagnosticEvaluation {
  return {
    group,
    title: DIAGNOSTIC_GROUP_TITLES[group],
    verdict,
    verdictLabel: DIAGNOSTIC_VERDICT_LABELS[verdict],
    reasonCode,
    headline,
    sourceLabel,
    details,
    nextSteps,
  };
}

export function evaluateDiagnosticGroup(
  envelope: DiagnosticGroupEnvelope,
  context: DiagnosticCompareContext,
): DiagnosticEvaluation {
  const title = DIAGNOSTIC_GROUP_TITLES[envelope.group];
  if (envelope.readStatus === "unsupported") {
    return evalResult(
      envelope.group,
      "unconfirmed",
      envelope.reasonCode ?? "unsupported_platform",
      "仅桌面端可用，预览环境不提供模拟检测值",
      "平台限制",
      [`${title}依赖 Windows 本机只读接口。`],
      ["请在 LayNet 桌面客户端中执行本机诊断。"],
    );
  }
  if (envelope.readStatus === "unavailable" || !envelope.summary) {
    const code = envelope.reasonCode ?? "io_error";
    return evalResult(
      envelope.group,
      "unconfirmed",
      code,
      `未读取：${describeReasonCode(code)}`,
      "本机只读采样",
      ["未取得有效数据，不会按空值或正常状态处理。"],
      ["可稍后单组重试；若提示权限不足，不需自动提权。"],
    );
  }

  const canCompareRuntime =
    context.connected &&
    context.effectiveConfigConfirmed &&
    !context.outboundUnconfirmed;

  switch (envelope.group) {
    case "proxy": {
      const s = envelope.summary as ProxyGroupSummary;
      const details: string[] = [];
      const wi = s.wininet;
      details.push(
        `WinINet 手动代理：${
          wi.status === "unavailable"
            ? `未确认（${describeReasonCode(wi.reasonCode)}）`
            : wi.manualEnabled === null
              ? "状态未确认"
              : wi.manualEnabled
                ? `已开启 · ${targetKindLabel(wi.manualTargetKind)}`
                : "未开启"
        }${wi.hasCredentials ? " · 含认证信息已隐藏" : ""}${wi.hasProtocolMap ? " · 分协议配置" : ""}`,
      );
      if (wi.protocolTargets.length > 0) {
        details.push(
          `分协议目标：${wi.protocolTargets
            .map((p) => `${p.protocol}=${targetKindLabel(p.targetKind)}`)
            .join("，")}`,
        );
      }
      details.push(
        `WinINet 旁路列表：${
          wi.bypassPresent === null
            ? "未确认"
            : wi.bypassPresent
              ? `已设置（${wi.bypassCount ?? 0} 条）`
              : "未设置"
        }`,
      );
      details.push(
        `PAC / 自动检测：PAC 地址${
          wi.pacUrlConfigured === null
            ? "未确认"
            : wi.pacUrlConfigured
              ? "已配置"
              : "未配置"
        }（开关${
          wi.pacFlagEnabled === null
            ? "未确认"
            : wi.pacFlagEnabled
              ? "已开启"
              : "未开启"
        }）· 自动检测${
          wi.autoDetectEnabled === null
            ? "未确认"
            : wi.autoDetectEnabled
              ? "已开启"
              : "未开启"
        }`,
      );
      details.push(
        `WinHTTP 默认配置：${
          s.winhttp.status === "unavailable"
            ? `未确认（${describeReasonCode(s.winhttp.reasonCode)}）`
            : `${s.winhttp.accessType === "named_proxy" ? `指定代理（${targetKindLabel(s.winhttp.targetKind)}）` : s.winhttp.accessType === "no_proxy" ? "直连" : s.winhttp.accessType === "automatic" ? "自动代理" : "默认"}${
                s.winhttp.bypassPresent ? ` · 旁路 ${s.winhttp.bypassCount ?? 0} 条` : ""
              }`
        }`,
      );
      details.push(
        `LayNet 进程环境：${formatEnvEntry("HTTP", s.processEnv.httpProxy)}；${formatEnvEntry("HTTPS", s.processEnv.httpsProxy)}；${formatEnvEntry("ALL", s.processEnv.allProxy)}；NO_PROXY ${s.processEnv.noProxy.set ? `${s.processEnv.noProxy.entryCount} 条` : "未设置"}`,
      );
      details.push(
        `用户持久化环境：${
          s.userEnv.status === "unavailable"
            ? `未确认（${describeReasonCode(s.userEnv.reasonCode)}）`
            : `${formatEnvEntry("HTTP", s.userEnv.vars.httpProxy)}；${formatEnvEntry("HTTPS", s.userEnv.vars.httpsProxy)}；${formatEnvEntry("ALL", s.userEnv.vars.allProxy)}；NO_PROXY ${s.userEnv.vars.noProxy.set ? `${s.userEnv.vars.noProxy.entryCount} 条` : "未设置"}`
        }`,
      );
      details.push("说明：未获取或执行 PAC 脚本，也不据此推断其他进程的真实出站路径。");

      if (wi.status === "unavailable" || !wi.flagsReadable || wi.manualEnabled === null) {
        return evalResult(
          "proxy",
          "unconfirmed",
          wi.reasonCode ?? envelope.reasonCode ?? "access_denied",
          "无法完整确认当前用户 WinINet 代理状态",
          "WinINet / WinHTTP / 环境变量",
          details,
          ["检查当前会话对代理设置的读取权限后重试。"],
        );
      }

      if (canCompareRuntime && context.effectiveSysProxy === true) {
        if (wi.manualEnabled && wi.manualTargetKind === "laynet_endpoint") {
          return evalResult(
            "proxy",
            "normal",
            null,
            "已启用系统代理，当前目标与 LayNet 端点一致",
            "WinINet / WinHTTP / 环境变量",
            details,
            ["如部分命令行工具未跟随，可核对进程与用户环境变量差异。"],
          );
        }
        return evalResult(
          "proxy",
          "attention",
          null,
          wi.manualEnabled
            ? "已启用系统代理，当前目标与 LayNet 不同"
            : "当前运行态要求接管系统代理，但 WinINet 手动代理未开启",
          "WinINet / WinHTTP / 环境变量",
          details,
          ["先核对是否与企业代理或其他软件共存，不要盲目覆盖外部配置。"],
        );
      }

      return evalResult(
        "proxy",
        "read",
        envelope.reasonCode,
        wi.manualEnabled
          ? `已读取代理来源（WinINet 手动代理指向${targetKindLabel(wi.manualTargetKind)}）`
          : "已读取代理来源（当前未要求接管系统代理或配置未确认）",
        "WinINet / WinHTTP / 环境变量",
        details,
        ["仅展示本机事实；连接且确认使用系统代理后再核对一致性。"],
      );
    }

    case "ports": {
      const s = envelope.summary as PortsGroupSummary;
      const details: string[] = [];
      details.push(
        `TCP 监听表读取：IPv4 ${s.ipv4TableStatus === "ok" ? "已读取" : describeReasonCode(s.ipv4TableReason)} · IPv6 ${s.ipv6TableStatus === "ok" ? "已读取" : describeReasonCode(s.ipv6TableReason)}`,
      );
      if (s.listeners.length === 0) {
        details.push("7890 与 9090 当前无监听记录。");
      } else {
        for (const l of s.listeners) {
          const scopeMap: Record<EndpointKind, string> = {
            ipv4_localhost: "IPv4 127.0.0.1",
            ipv4_other_loopback: "IPv4 其他回环",
            ipv4_unspecified: "IPv4 通配",
            ipv4_other: "IPv4 其他地址",
            ipv6_loopback: "IPv6 回环",
            ipv6_unspecified: "IPv6 通配",
            ipv6_other: "IPv6 其他地址",
          };
          const scope = scopeMap[l.endpointKind] ?? `${l.family.toUpperCase()} ${l.bindScope}`;
          const owner =
            l.ownerKind === "managed_core"
              ? "当前受管内核"
              : l.ownerKind === "foreign"
                ? `非受管进程${l.processName ? ` (${l.processName})` : ""}`
                : `归属未确认（${
                    l.processAccess === "access_denied"
                      ? "权限不足"
                      : l.processAccess === "exited"
                        ? "进程已退出"
                        : l.processAccess === "pid_changed"
                          ? "PID 已变化"
                          : "受管身份不明"
                  }）`;
          const stable =
            l.stableAcrossSamples === null
              ? "单次采样"
              : l.stableAcrossSamples
                ? "复采一致"
                : "复采变化";
          details.push(`TCP ${l.port} · ${scope} · ${owner} · ${stable}`);
        }
      }
      if (s.truncated) {
        details.push("监听记录超出显示上限，已截断。");
      }

      const expectedMeta: Record<
        EndpointKind,
        {
          family: "ipv4" | "ipv6";
          bindScope: PortListenerEntry["bindScope"];
          isTargetEndpoint: boolean;
        }
      > = {
        ipv4_localhost: { family: "ipv4", bindScope: "loopback", isTargetEndpoint: true },
        ipv4_other_loopback: { family: "ipv4", bindScope: "loopback", isTargetEndpoint: false },
        ipv4_unspecified: { family: "ipv4", bindScope: "unspecified", isTargetEndpoint: false },
        ipv4_other: { family: "ipv4", bindScope: "other", isTargetEndpoint: false },
        ipv6_loopback: { family: "ipv6", bindScope: "loopback", isTargetEndpoint: false },
        ipv6_unspecified: { family: "ipv6", bindScope: "unspecified", isTargetEndpoint: false },
        ipv6_other: { family: "ipv6", bindScope: "other", isTargetEndpoint: false },
      };
      const hasInconsistentMetadata =
        (s.listeners.length > 0 && !s.resampledForStability) ||
        s.listeners.some((l) => {
          const exp = expectedMeta[l.endpointKind];
          return (
            !exp ||
            l.family !== exp.family ||
            l.bindScope !== exp.bindScope ||
            l.isTargetEndpoint !== exp.isTargetEndpoint
          );
        });
      if (hasInconsistentMetadata) {
        return evalResult(
          "ports",
          "unconfirmed",
          "invalid_payload",
          "监听采样元数据不一致或未完成复采，暂不判定端口状态",
          "IP Helper TCP 监听表",
          details,
          ["请重试单组检查以取得一致的双次复采快照。"],
        );
      }

      const tablesComplete =
        !s.truncated &&
        envelope.readStatus === "ok" &&
        s.ipv4TableStatus === "ok" &&
        s.ipv6TableStatus === "ok";
      const managedPidUnknownWhileActive =
        (context.connected || s.managedCoreRunning) && !s.managedCorePidKnown;
      const activeDemand =
        context.connected &&
        context.effectiveConfigConfirmed &&
        !context.outboundUnconfirmed;

      if (!tablesComplete) {
        return evalResult(
          "ports",
          "unconfirmed",
          s.truncated
            ? "truncated"
            : s.ipv4TableStatus !== "ok"
              ? (s.ipv4TableReason ?? "io_error")
              : s.ipv6TableStatus !== "ok"
                ? (s.ipv6TableReason ?? "io_error")
                : (envelope.reasonCode ?? "io_error"),
          "本地监听表读取不完整或复采未确认，无法判定端口归属或空闲状态",
          "IP Helper TCP 监听表",
          details,
          ["请重试单组检查以取得完整双次复采快照。"],
        );
      }

      if (managedPidUnknownWhileActive) {
        return evalResult(
          "ports",
          "unconfirmed",
          null,
          "受管内核 PID 不明，暂不判定端口冲突或归属",
          "IP Helper TCP 监听表",
          details,
          ["请等待内核状态确认后重新检查。"],
        );
      }

      // Check confirmed conflict: active demand + complete tables + known managed PID + exact IPv4 127.0.0.1 + foreign + readable + stable same identity
      const confirmedForeign = s.listeners.filter(
        (l) =>
          activeDemand &&
          l.family === "ipv4" &&
          l.bindScope === "loopback" &&
          l.isTargetEndpoint === true &&
          l.ownerKind === "foreign" &&
          l.processAccess === "ok" &&
          l.stableAcrossSamples === true &&
          !l.pidChangedAcrossSamples,
      );
      if (confirmedForeign.length > 0) {
        return evalResult(
          "ports",
          "confirmed_conflict",
          null,
          `已确认 ${confirmedForeign.map((l) => l.port).join("、")} 端口（127.0.0.1）被非受管程序稳定占用`,
          "IP Helper TCP 监听表（双次复采）",
          details,
          ["请核对占用程序短名；本诊断不会结束任何进程。"],
        );
      }

      if (!context.connected && !s.managedCoreRunning && s.listeners.length === 0) {
        return evalResult(
          "ports",
          "normal",
          null,
          "未连接，7890 与 9090 当前空闲",
          "IP Helper TCP 监听表",
          details,
        );
      }

      const ipv4Managed7890 = s.listeners.some(
        (l) =>
          l.port === 7890 &&
          l.family === "ipv4" &&
          l.isTargetEndpoint === true &&
          l.ownerKind === "managed_core" &&
          l.stableAcrossSamples === true,
      );
      const ipv4Managed9090 = s.listeners.some(
        (l) =>
          l.port === 9090 &&
          l.family === "ipv4" &&
          l.isTargetEndpoint === true &&
          l.ownerKind === "managed_core" &&
          l.stableAcrossSamples === true,
      );
      const hasUncertain = s.listeners.some(
        (l) =>
          l.ownerKind === "unknown" ||
          l.processAccess !== "ok" ||
          l.stableAcrossSamples !== true ||
          l.pidChangedAcrossSamples ||
          l.bindScope === "unspecified",
      );
      if (hasUncertain) {
        return evalResult(
          "ports",
          "unconfirmed",
          s.listeners.some((l) => l.processAccess === "access_denied")
            ? "access_denied"
            : null,
          "监听归属存在权限不足、通配绑定或进程变化，暂不判定冲突",
          "IP Helper TCP 监听表",
          details,
          ["单次快照或受限进程信息不足以确认冲突，可稍后重新检查。"],
        );
      }

      if (
        activeDemand &&
        ipv4Managed7890 &&
        ipv4Managed9090 &&
        s.listeners.every((l) => l.ownerKind === "managed_core")
      ) {
        return evalResult(
          "ports",
          "normal",
          null,
          "两个监听端口均属当前受管内核",
          "IP Helper TCP 监听表",
          details,
        );
      }

      const hasForeign = s.listeners.some((l) => l.ownerKind === "foreign");
      if (hasForeign) {
        const onlyNonTarget = s.listeners
          .filter((l) => l.ownerKind === "foreign")
          .every((l) => !l.isTargetEndpoint);
        return evalResult(
          "ports",
          "attention",
          null,
          onlyNonTarget
            ? "其他回环地址或地址族存在同端口监听（非 127.0.0.1），未构成目标端点冲突"
            : context.connected
              ? "存在非回环或非稳定监听记录，建议核对"
              : "当前未连接，检测到本地端口已有程序监听",
          "IP Helper TCP 监听表",
          details,
          ["核对占用程序短名及是否与其他代理客户端共存。"],
        );
      }

      return evalResult(
        "ports",
        "read",
        null,
        `已读取端口监听快照（${s.listeners.length} 条记录）`,
        "IP Helper TCP 监听表",
        details,
      );
    }

    case "adapters": {
      const s = envelope.summary as AdaptersGroupSummary;
      const details: string[] = [];
      for (const a of s.adapters) {
        const caps = [a.hasIpv4 ? "IPv4" : null, a.hasIpv6 ? "IPv6" : null]
          .filter(Boolean)
          .join("/") || "无单播协议栈";
        const dnsText =
          a.dnsEntries.length === 0
            ? `DNS 0 项`
            : `DNS ${a.dnsCount} 项：${a.dnsEntries
                .map((d) => `${d.order}.${d.refId}(${dnsCategoryLabel(d.category)} ${d.masked})`)
                .join("，")}${a.dnsTruncated ? "（已截断）" : ""}`;
        details.push(
          `#${a.index} ${adapterKindLabel(a.kind)} · ${a.operStatus === "up" ? "已启用" : a.operStatus === "down" ? "未连接" : "其他"} · ${caps} · ${dnsText}`,
        );
      }
      if (s.retriesUsed > 0) {
        details.push(`枚举期间网卡列表变化，已重试 ${s.retriesUsed} 次。`);
      }
      details.push("说明：网卡 DNS、内核策略与某次请求实际解析路径相互独立，不会据此判定 DNS 泄漏。");
      if (s.truncated || envelope.readStatus === "partial") {
        return evalResult(
          "adapters",
          "unconfirmed",
          envelope.reasonCode ?? (s.truncated ? "truncated" : "io_error"),
          `网卡或 DNS 列表已截断（当前 ${s.upAdapterCount} 个活动接口），实际解析路径未验证`,
          "GetAdaptersAddresses 只读枚举",
          details,
          ["存在大量接口或 DNS 项时已按上限截断，不会据此报异常。"],
        );
      }
      return evalResult(
        "adapters",
        "read",
        null,
        `${s.upAdapterCount} 个活动接口，共 ${s.adapterCount} 个，实际解析路径未验证`,
        "GetAdaptersAddresses 只读枚举",
        details,
        ["多网卡、虚拟机或不同接口配置不同 DNS 均属常见合法状态。"],
      );
    }

    case "hosts": {
      const s = envelope.summary as HostsGroupSummary;
      const details = [
        s.fileEmpty
          ? "文件为空（0 字节）。"
          : `有效映射（去重后）：${s.mappingCount} 条（含 localhost ${s.localhostMappingCount} 条）。`,
        `注释行：${s.commentLineCount} 行；无法解析的非注释行：${s.invalidLineCount} 行。`,
      ];
      if (s.multiAddressGroupCount > 0) {
        details.push(
          `同名多地址组：${s.multiAddressGroupCount} 组，相关行号：${s.conflictLineNumbers.join("、")}${s.conflictLinesTruncated ? "（已截断）" : ""}`,
        );
      }
      details.push("出于隐私保护，不展示 Hosts 文件原文、IP 或主机名。");

      if (s.truncated || s.invalidLineCount > 0) {
        return evalResult(
          "hosts",
          "unconfirmed",
          s.truncated ? "truncated" : "parse_error",
          `已部分解析 ${s.mappingCount} 条映射（存在截断或无法解析行）`,
          "Windows 本机 Hosts 只读解析",
          details,
          ["如需核对，请自行用编辑器查看对应行号；本功能不会修改 Hosts。"],
        );
      }
      if (s.multiAddressGroupCount > 0) {
        return evalResult(
          "hosts",
          "attention",
          null,
          `${s.mappingCount} 条自定义映射，存在 ${s.multiAddressGroupCount} 组同名多地址（可能合法，请核对）`,
          "Windows 本机 Hosts 只读解析",
          details,
          ["同名多地址在多宿或本地调试场景中常见；请核对行号是否符合预期。"],
        );
      }
      return evalResult(
        "hosts",
        "read",
        null,
        s.fileEmpty
          ? "Hosts 文件为空"
          : `${s.mappingCount} 条映射，未发现同名多地址组`,
        "Windows 本机 Hosts 只读解析",
        details,
      );
    }

    case "time": {
      const s = envelope.summary as TimeGroupSummary;
      const syncTypeLabel =
        s.syncType === "nt5ds"
          ? "域层次同步 (NT5DS)"
          : s.syncType === "ntp"
            ? "NTP 同步"
            : s.syncType === "all_sync"
              ? "混合同步 (AllSync)"
              : s.syncType === "no_sync"
                ? "未同步 (NoSync)"
                : "未识别";
      const ntpCatLabel =
        s.ntpConfig.category === "microsoft_default"
          ? "系统默认源"
          : s.ntpConfig.category === "domain_or_internal"
            ? "域/内网源"
            : s.ntpConfig.category === "custom_or_public"
              ? "自定义/公网源"
              : s.ntpConfig.category === "unset"
                ? "未配置"
                : "未识别";
      const sourceLabelMap: Record<TimeGroupSummary["currentSourceCategory"], string> = {
        local_cmos: "本地 CMOS 时钟",
        free_running: "自由运行系统时钟",
        domain_hierarchy: "域层次结构",
        ntp_server: "NTP 服务器",
        vm_ic: "虚拟机时间同步",
        unspecified: "未指定",
        unknown: "未确认",
      };
      const lastSyncText =
        s.lastSyncStatus === "ok" && s.lastSyncDisplay
          ? s.lastSyncTimeKind === "local"
            ? `${s.lastSyncDisplay}（本机时间）`
            : s.lastSyncTimeKind === "utc"
              ? `${s.lastSyncDisplay}（UTC）`
              : s.lastSyncDisplay
          : s.lastSyncStatus === "unspecified"
            ? "未指定"
            : s.lastSyncStatus === "ambiguous"
              ? "日期格式存在歧义，未采信"
              : s.lastSyncStatus === "parse_error"
                ? "时间格式无法识别"
                : "未确认";
      const details = [
        `配置同步类型：${syncTypeLabel}`,
        `配置源摘要：${ntpCatLabel}（${s.ntpConfig.serverCount} 项）`,
        `时间服务状态：启动类型 ${s.serviceStart} · 运行态 ${s.serviceRuntime === "running" ? "运行中" : s.serviceRuntime === "stopped" ? "已停止" : "未知"}`,
        `当前来源类别：${sourceLabelMap[s.currentSourceCategory]}`,
        `上次成功同步时间：${lastSyncText}`,
      ];
      if (context.httpDateClock) {
        details.push(
          `HTTP Date 偏差（已有探测）：${
            context.httpDateClock.status === "unverified" || context.httpDateClock.offsetSec === null
              ? "未校验"
              : `${context.httpDateClock.offsetSec > 0 ? "+" : ""}${context.httpDateClock.offsetSec}s`
          }`,
        );
      }
      if (s.serviceStatus !== "ok" || envelope.readStatus === "partial") {
        const code = s.serviceReason ?? envelope.reasonCode ?? "service_stopped";
        return evalResult(
          "time",
          "unconfirmed",
          code,
          `时间服务详情未完整读取（${describeReasonCode(code)}）`,
          "注册表配置与 w32tm 只读查询",
          details,
          ["不会自动启动时间服务或执行校时；如需校时请使用现有手动入口。"],
        );
      }
      return evalResult(
        "time",
        "read",
        null,
        `已读取时间配置（${syncTypeLabel} · ${sourceLabelMap[s.currentSourceCategory]}）`,
        "注册表配置与 w32tm 只读查询",
        details,
        ["域同步无需手填 NTP 源；本检查不会更改系统时钟。"],
      );
    }

    case "certs": {
      const s = envelope.summary as CertsGroupSummary;
      const details = [
        `当前用户 ROOT：${s.currentUserCount !== null ? `${s.currentUserCount} 张` : `未读取（${describeReasonCode(s.currentUserReason)}）`}`,
        `本机 ROOT：${s.localMachineCount !== null ? `${s.localMachineCount} 张` : `未读取（${describeReasonCode(s.localMachineReason)}）`}`,
        `去重合计：${s.deduplicatedTotal !== null ? `${s.deduplicatedTotal} 张（两视图重叠 ${s.overlapCount ?? 0} 张）` : "未完成双视图完整读取，不计算合计"}`,
        "公共根归属基线：未核验（缺少同版本可信对照清单）。",
        "说明：仅统计本机可见数量，不输出证书原文、主题或指纹，也不据此推断 TLS 拦截。",
      ];
      if (envelope.readStatus === "partial" || s.truncated || s.deduplicatedTotal === null) {
        return evalResult(
          "certs",
          "unconfirmed",
          envelope.reasonCode ?? (s.truncated ? "truncated" : "access_denied"),
          "根证书库部分未读取或已截断，公共根归属未核验",
          "Windows ROOT 证书存储（只读）",
          details,
        );
      }
      return evalResult(
        "certs",
        "read",
        null,
        `去重共 ${s.deduplicatedTotal} 张根证书，公共根归属未核验`,
        "Windows ROOT 证书存储（只读）",
        details,
      );
    }

    case "system": {
      const s = envelope.summary as SystemGroupSummary;
      const sessionText =
        s.sessionType === "remote"
          ? "远程会话"
          : s.sessionType === "local"
            ? "本地会话"
            : "会话类型未确认";
      const rdpText =
        s.rdpSetting === "enabled"
          ? "允许远程桌面"
          : s.rdpSetting === "disabled"
            ? "未允许远程桌面"
            : "远程桌面设置未确认";
      const details = [
        `系统版本：${s.osDisplayVersion ?? "未读取"}`,
        `当前会话：${sessionText}`,
        `系统设置：${rdpText}（与当前是否处于远程会话分开判定）`,
      ];
      if (envelope.readStatus === "partial") {
        return evalResult(
          "system",
          "unconfirmed",
          envelope.reasonCode,
          `已部分读取系统信息（${sessionText}）`,
          "Windows 版本注册表与会话 API",
          details,
        );
      }
      return evalResult(
        "system",
        "read",
        null,
        `${s.osDisplayVersion ?? "Windows"} · ${sessionText}`,
        "Windows 版本注册表与会话 API",
        details,
      );
    }

    case "security": {
      const s = envelope.summary as SecurityGroupSummary;
      const sbText =
        s.secureBoot.status === "ok"
          ? s.secureBoot.state === "enabled"
            ? "配置值显示已启用"
            : s.secureBoot.state === "disabled"
              ? "配置值显示未启用"
              : "未知"
          : `未确认（${describeReasonCode(s.secureBoot.reasonCode)}）`;
      const defCfgMap = {
        realtime_disabled_in_config: "配置项标记禁用实时保护",
        realtime_not_disabled_in_config: "配置项未禁用实时保护（实时运行态未确认）",
        antispyware_disabled_in_config: "配置项标记禁用反间谍",
        unknown: "配置项未识别",
      } as const;
      const defText =
        s.defender.status === "ok"
          ? `${defCfgMap[s.defender.configState]} · 服务启动 ${s.defender.serviceStart} · 实时状态未知`
          : `未确认（${describeReasonCode(s.defender.reasonCode)}）`;
      const blText =
        s.bitlocker.status === "ok"
          ? s.bitlocker.protectionState === "on"
            ? "系统卷保护已开启"
            : s.bitlocker.protectionState === "off"
              ? "系统卷保护未开启"
              : "未知"
          : `未确认（${describeReasonCode(s.bitlocker.reasonCode)}）`;
      const details = [
        `Secure Boot（来源：注册表配置快照）：${sbText}`,
        `Defender（来源：注册表配置快照）：${defText}`,
        `BitLocker（来源：${s.bitlocker.source === "manage_bde_system_volume" ? "manage-bde 系统卷摘要" : "不可用"}）：${blText}`,
        "说明：仅查到配置项时只展示配置值，不据此推断实时防护状态；不可用时不会触发提权。",
      ];
      if (envelope.readStatus === "partial") {
        return evalResult(
          "security",
          "unconfirmed",
          envelope.reasonCode,
          "安全状态仅部分可读，请查看各项来源与范围",
          "按需只读安全摘要",
          details,
        );
      }
      return evalResult(
        "security",
        "read",
        null,
        "已读取可选安全状态配置摘要",
        "按需只读安全摘要",
        details,
      );
    }
  }
}

export interface DiagnosticGroupSlot {
  group: DiagnosticGroupId;
  loading: boolean;
  envelope: DiagnosticGroupEnvelope | null;
  comparisonValid: boolean;
  invalidated: boolean;
}

export interface SystemDiagnosticsState {
  phase: DiagnosticBatchPhase;
  contextKey: string | null;
  lastSampledAt: number | null;
  batchSeq: number;
  groups: Record<DiagnosticGroupId, DiagnosticGroupSlot>;
}

export interface DiagnosticsCoordinatorOptions {
  invokeGroup: (group: DiagnosticGroupId) => Promise<unknown>;
  concurrencyLimit?: number;
  groupTimeoutMs?: number;
  batchTimeoutMs?: number;
  now?: () => number;
  setTimer?: (fn: () => void, ms: number) => number;
  clearTimer?: (id: number) => void;
  onChange?: (state: SystemDiagnosticsState) => void;
}

export interface SystemDiagnosticsCoordinator {
  startBatch: (
    contextKey: string,
    groups?: readonly DiagnosticGroupId[],
  ) => boolean;
  retryGroup: (group: DiagnosticGroupId, contextKey: string) => boolean;
  readSecurityGroup: (contextKey: string) => boolean;
  cancel: () => void;
  invalidate: () => void;
  dispose: () => void;
  getState: () => SystemDiagnosticsState;
  subscribe: (listener: (state: SystemDiagnosticsState) => void) => () => void;
}

function createInitialGroups(): Record<DiagnosticGroupId, DiagnosticGroupSlot> {
  return {
    proxy: { group: "proxy", loading: false, envelope: null, comparisonValid: false, invalidated: false },
    ports: { group: "ports", loading: false, envelope: null, comparisonValid: false, invalidated: false },
    adapters: { group: "adapters", loading: false, envelope: null, comparisonValid: false, invalidated: false },
    hosts: { group: "hosts", loading: false, envelope: null, comparisonValid: false, invalidated: false },
    time: { group: "time", loading: false, envelope: null, comparisonValid: false, invalidated: false },
    certs: { group: "certs", loading: false, envelope: null, comparisonValid: false, invalidated: false },
    system: { group: "system", loading: false, envelope: null, comparisonValid: false, invalidated: false },
    security: { group: "security", loading: false, envelope: null, comparisonValid: false, invalidated: false },
  };
}

export function createSystemDiagnosticsCoordinator(
  options: DiagnosticsCoordinatorOptions,
): SystemDiagnosticsCoordinator {
  const concurrencyLimit = Math.max(1, Math.min(4, options.concurrencyLimit ?? 2));
  const groupTimeoutMs = options.groupTimeoutMs ?? 3000;
  const batchTimeoutMs = options.batchTimeoutMs ?? 10_000;
  const nowFn = options.now ?? Date.now;
  const setTimer =
    options.setTimer ?? ((fn: () => void, ms: number) => setTimeout(fn, ms) as unknown as number);
  const clearTimer =
    options.clearTimer ?? ((id: number) => clearTimeout(id as unknown as ReturnType<typeof setTimeout>));

  let state: SystemDiagnosticsState = {
    phase: "idle",
    contextKey: null,
    lastSampledAt: null,
    batchSeq: 0,
    groups: createInitialGroups(),
  };

  let disposed = false;
  let batchTimerId: number | null = null;
  let batchTimerToken: symbol | null = null;
  let activeTokens = new Set<symbol>();
  let queue: Array<{
    group: DiagnosticGroupId;
    runSeq: number;
    groupSeq: number;
    contextKey: string;
    enqueuedAt: number;
  }> = [];
  let activeBatchTargets = new Set<DiagnosticGroupId>();
  let groupSeqs: Record<DiagnosticGroupId, number> = {
    proxy: 0,
    ports: 0,
    adapters: 0,
    hosts: 0,
    time: 0,
    certs: 0,
    system: 0,
    security: 0,
  };
  let requestTimers = new Map<symbol, number>();
  const listeners = new Set<(s: SystemDiagnosticsState) => void>();
  if (options.onChange) {
    listeners.add(options.onChange);
  }

  function snapshot(): SystemDiagnosticsState {
    const groupsCopy = { ...state.groups };
    for (const key of ALL_DIAGNOSTIC_GROUPS) {
      groupsCopy[key] = { ...state.groups[key] };
    }
    return {
      ...state,
      groups: groupsCopy,
    };
  }

  function emit() {
    const snap = snapshot();
    for (const l of listeners) {
      l(snap);
    }
  }

  function clearBatchTimer() {
    if (batchTimerId !== null) {
      clearTimer(batchTimerId);
      batchTimerId = null;
    }
    batchTimerToken = null;
  }

  function clearRequestTimer(token: symbol) {
    const id = requestTimers.get(token);
    if (id !== undefined) {
      clearTimer(id);
      requestTimers.delete(token);
    }
  }

  function clearAllTimers() {
    clearBatchTimer();
    for (const id of requestTimers.values()) {
      clearTimer(id);
    }
    requestTimers.clear();
  }

  function armBatchTimeoutIfNeeded(runSeq: number, contextKey: string) {
    if (batchTimerId !== null) return;
    const token = Symbol("batch");
    batchTimerToken = token;
    batchTimerId = setTimer(() => {
      if (
        disposed ||
        batchTimerToken !== token ||
        state.batchSeq !== runSeq ||
        state.contextKey !== contextKey
      ) {
        return;
      }
      clearAllTimers();
      queue = [];
      activeTokens = new Set<symbol>();
      const updated = { ...state.groups };
      const ts = nowFn();
      for (const g of activeBatchTargets) {
        if (updated[g].loading) {
          groupSeqs[g] += 1;
          updated[g] = {
            group: g,
            loading: false,
            envelope: {
              group: g,
              sampledAt: ts,
              readStatus: "unavailable",
              reasonCode: "timeout",
              summary: null,
            },
            comparisonValid: true,
            invalidated: false,
          };
        }
      }
      state = {
        ...state,
        phase: "completed",
        lastSampledAt: ts,
        groups: updated,
      };
      emit();
    }, batchTimeoutMs);
  }

  function isBatchDone(): boolean {
    if (queue.length > 0) return false;
    for (const g of activeBatchTargets) {
      if (state.groups[g].loading) return false;
    }
    return true;
  }

  function finishGroupSlot(
    group: DiagnosticGroupId,
    runSeq: number,
    gSeq: number,
    contextKey: string,
    token: symbol,
    envelope: DiagnosticGroupEnvelope,
  ) {
    if (disposed) return;
    if (runSeq !== state.batchSeq || gSeq !== groupSeqs[group] || contextKey !== state.contextKey) {
      return;
    }
    clearRequestTimer(token);
    state = {
      ...state,
      lastSampledAt: envelope.sampledAt,
      groups: {
        ...state.groups,
        [group]: {
          group,
          loading: false,
          envelope,
          comparisonValid: true,
          invalidated: false,
        },
      },
    };
    if (isBatchDone()) {
      clearBatchTimer();
      state = { ...state, phase: "completed" };
    }
    emit();
  }

  function pumpQueue() {
    if (disposed) return;
    while (activeTokens.size < concurrencyLimit && queue.length > 0) {
      const task = queue.shift()!;
      if (
        task.runSeq !== state.batchSeq ||
        task.groupSeq !== groupSeqs[task.group] ||
        task.contextKey !== state.contextKey
      ) {
        continue;
      }
      const startedAt = nowFn();
      const queueWaitMs = Math.max(0, startedAt - task.enqueuedAt);
      const token = Symbol(task.group);
      const runTokens = activeTokens;
      runTokens.add(token);
      let settled = false;

      const timerId = setTimer(() => {
        if (settled) return;
        settled = true;
        requestTimers.delete(token);
        runTokens.delete(token);
        finishGroupSlot(task.group, task.runSeq, task.groupSeq, task.contextKey, token, {
          group: task.group,
          sampledAt: nowFn(),
          readStatus: "unavailable",
          reasonCode: "timeout",
          summary: null,
          queueWaitMs,
          durationMs: Math.max(0, nowFn() - startedAt),
        });
        pumpQueue();
      }, groupTimeoutMs);
      requestTimers.set(token, timerId);

      let promise: Promise<unknown>;
      try {
        promise = Promise.resolve(options.invokeGroup(task.group));
      } catch {
        promise = Promise.reject(new Error("invoke_failed"));
      }

      promise
        .then((raw) => {
          if (settled) return;
          settled = true;
          clearRequestTimer(token);
          runTokens.delete(token);
          if (
            disposed ||
            task.runSeq !== state.batchSeq ||
            task.groupSeq !== groupSeqs[task.group] ||
            task.contextKey !== state.contextKey
          ) {
            return;
          }
          const parsed = parseDiagnosticGroupEnvelope(task.group, raw, nowFn);
          finishGroupSlot(task.group, task.runSeq, task.groupSeq, task.contextKey, token, {
            ...parsed,
            queueWaitMs: parsed.queueWaitMs ?? queueWaitMs,
            durationMs: parsed.durationMs ?? Math.max(0, nowFn() - startedAt),
          });
        })
        .catch(() => {
          if (settled) return;
          settled = true;
          clearRequestTimer(token);
          runTokens.delete(token);
          if (
            disposed ||
            task.runSeq !== state.batchSeq ||
            task.groupSeq !== groupSeqs[task.group] ||
            task.contextKey !== state.contextKey
          ) {
            return;
          }
          finishGroupSlot(task.group, task.runSeq, task.groupSeq, task.contextKey, token, {
            group: task.group,
            sampledAt: nowFn(),
            readStatus: "unavailable",
            reasonCode: "io_error",
            summary: null,
            queueWaitMs,
            durationMs: Math.max(0, nowFn() - startedAt),
          });
        })
        .finally(() => {
          if (!disposed) {
            pumpQueue();
          }
        });
    }
  }

  function startBatch(
    contextKey: string,
    groups: readonly DiagnosticGroupId[] = DEFAULT_DIAGNOSTIC_GROUPS,
  ): boolean {
    if (disposed) return false;
    if (state.phase === "running" && activeBatchTargets.size > 0 && !isBatchDone()) {
      return false;
    }
    const uniqueGroups = Array.from(new Set(groups));
    if (uniqueGroups.length === 0) return false;

    const contextChanged = state.contextKey !== null && state.contextKey !== contextKey;
    clearAllTimers();
    queue = [];
    activeTokens = new Set<symbol>();

    const runSeq = state.batchSeq + 1;
    const enqueuedAt = nowFn();
    const nextGroups = { ...state.groups };
    activeBatchTargets = new Set(uniqueGroups);

    if (contextChanged) {
      for (const g of ALL_DIAGNOSTIC_GROUPS) {
        if (!activeBatchTargets.has(g) && nextGroups[g].envelope !== null) {
          groupSeqs[g] += 1;
          nextGroups[g] = {
            ...nextGroups[g],
            loading: false,
            comparisonValid: false,
            invalidated: true,
          };
        }
      }
    }

    for (const g of uniqueGroups) {
      groupSeqs[g] += 1;
      nextGroups[g] = {
        ...nextGroups[g],
        loading: true,
        comparisonValid: false,
        invalidated: false,
      };
      queue.push({
        group: g,
        runSeq,
        groupSeq: groupSeqs[g],
        contextKey,
        enqueuedAt,
      });
    }

    state = {
      ...state,
      phase: "running",
      contextKey,
      batchSeq: runSeq,
      groups: nextGroups,
    };

    armBatchTimeoutIfNeeded(runSeq, contextKey);
    emit();
    pumpQueue();
    return true;
  }

  function runSingleGroup(group: DiagnosticGroupId, contextKey: string): boolean {
    if (disposed) return false;
    if (state.groups[group].loading) return false;

    const effectiveContext =
      state.phase === "invalidated" || state.contextKey === null
        ? contextKey
        : state.contextKey;
    if (effectiveContext !== contextKey) {
      invalidate();
      return runSingleGroup(group, contextKey);
    }

    const runSeq = state.batchSeq === 0 ? 1 : state.batchSeq;
    groupSeqs[group] += 1;
    activeBatchTargets.add(group);
    const nextGroups = {
      ...state.groups,
      [group]: {
        ...state.groups[group],
        loading: true,
        comparisonValid: false,
        invalidated: false,
      },
    };
    state = {
      ...state,
      phase: "running",
      batchSeq: runSeq,
      contextKey,
      groups: nextGroups,
    };
    queue.push({
      group,
      runSeq,
      groupSeq: groupSeqs[group],
      contextKey,
      enqueuedAt: nowFn(),
    });
    armBatchTimeoutIfNeeded(runSeq, contextKey);
    emit();
    pumpQueue();
    return true;
  }

  function invalidate() {
    clearAllTimers();
    queue = [];
    activeTokens = new Set<symbol>();
    activeBatchTargets.clear();
    const nextGroups = { ...state.groups };
    for (const g of ALL_DIAGNOSTIC_GROUPS) {
      groupSeqs[g] += 1;
      nextGroups[g] = {
        ...nextGroups[g],
        loading: false,
        comparisonValid: false,
        invalidated: nextGroups[g].envelope !== null,
      };
    }
    state = {
      ...state,
      phase: "invalidated",
      contextKey: null,
      batchSeq: state.batchSeq + 1,
      groups: nextGroups,
    };
    emit();
  }

  function cancel() {
    if (disposed) return;
    invalidate();
  }

  function dispose() {
    if (disposed) return;
    disposed = true;
    clearAllTimers();
    queue = [];
    activeTokens = new Set<symbol>();
    activeBatchTargets.clear();
    state = {
      ...state,
      phase: "invalidated",
      contextKey: null,
      batchSeq: state.batchSeq + 1,
    };
    listeners.clear();
  }

  return {
    startBatch,
    retryGroup: runSingleGroup,
    readSecurityGroup: (contextKey) => runSingleGroup("security", contextKey),
    cancel,
    invalidate,
    dispose,
    getState: snapshot,
    subscribe: (listener) => {
      listeners.add(listener);
      return () => {
        listeners.delete(listener);
      };
    },
  };
}
