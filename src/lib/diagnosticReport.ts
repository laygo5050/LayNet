import type {
  NetworkEventCounts,
  NetworkEventEntry,
  NetworkEventType,
} from "../store/useTelemetryStore";
import type {
  ClockCheckStatus,
  EffectivePolicySummary,
  EvidenceStatus,
  RoutingMode,
  SelectedOutboundKind,
} from "../types/proxy";
import { SING_BOX_DNS_OBSERVABILITY_REPORT } from "./dnsDiagnostics";
import type {
  ClockCrossCheckResult,
  DualStackProbeResult,
  DualStackTargetStatus,
} from "./dualStackClock";
import type { NetworkQualitySummary } from "./networkQuality";

export const APP_VERSION = "0.1.1";

const SAFE_REASON_CODE_RE = /^[a-z][a-z0-9_]{1,47}$/;

function sanitizeReasonCode(raw: string | undefined | null): string {
  if (!raw) return "unspecified";
  const trimmed = raw.trim();
  return SAFE_REASON_CODE_RE.test(trimmed) ? trimmed : "redacted_reason";
}

function toIsoTime(ts: number | null | undefined): string {
  if (typeof ts !== "number" || !Number.isFinite(ts) || ts <= 0) {
    return new Date(0).toISOString();
  }
  return new Date(ts).toISOString();
}

export interface BuildSanitizedReportInput {
  generatedAtMs?: number;
  connected: boolean;
  effectivePolicy: EffectivePolicySummary | null;
  draftRoutingMode: RoutingMode;
  draftTunMode: boolean;
  draftSysProxy: boolean;
  draftDnsLeakProtection: boolean;
  draftFakeIpEnabled: boolean;
  draftAdBlockEnabled: boolean;
  draftAiSuiteProxyEnabled: boolean;
  hasPendingDraftChanges: boolean;
  dnsPathStatus: EvidenceStatus;
  dnsPathReasonCode?: string;
  clockCrossCheck: ClockCrossCheckResult | null;
  fallbackClockStatus?: ClockCheckStatus;
  fallbackClockOffsetSec?: number | null;
  qualitySummary: NetworkQualitySummary | null;
  dualStackResult: DualStackProbeResult | null;
  monitoringStartedAt: number;
  eventCounts: NetworkEventCounts;
  networkEvents: NetworkEventEntry[];
  posture?: SanitizedDiagnosticReport["posture"];
}

export interface SanitizedDiagnosticReport {
  schemaVersion: 2;
  appVersion: string;
  coreVersion: string;
  generatedAt: string;
  monitoring: {
    startedAt: string;
    windowCoverage: "foreground_window_only";
    blindSpotScope: "tray_window_destroyed_period_unobserved";
  };
  mode: {
    connected: boolean;
    effectiveConfigVersion: number;
    routingMode: RoutingMode;
    tunMode: boolean;
    sysProxy: boolean;
    dnsLeakProtection: boolean;
    fakeIpActive: boolean;
    adBlockEnabled: boolean;
    aiSuiteProxyEnabled: boolean;
    selectedOutboundKind: SelectedOutboundKind | null;
    hasPendingDraftChanges: boolean;
  };
  verificationScope: {
    dnsPathStatus: EvidenceStatus;
    dnsPathReasonCode: string;
    dualStackPathScope:
      | "final_outbound_unconfirmed"
      | "not_tested"
      | "disconnected";
    clockCheckScope: "http_date_headers_only" | "not_tested";
    envComparisonScope: "local_os_preferences_only";
  };
  metrics: {
    clockCheck: {
      status: ClockCheckStatus;
      offsetSec: number | null;
      disagreementSec: number | null;
      validSourceCount: number;
      reasonCode: string;
    } | null;
    qualityTest: {
      sampleCount: number;
      successCount: number;
      failureCount: number;
      excludedCount: number;
      successRatePct: number | null;
      httpFailureRatePct: number | null;
      medianMs: number | null;
      jitterMeanAbsDiffMs: number | null;
      insufficientData: boolean;
      authFailed: boolean;
      cancelled: boolean;
    } | null;
    dualStack: {
      ipv4Status: DualStackTargetStatus;
      ipv4LatencyMs: number | null;
      ipv4ReasonCode: string;
      ipv4FinalOutbound: "unconfirmed";
      ipv6Status: DualStackTargetStatus;
      ipv6LatencyMs: number | null;
      ipv6ReasonCode: string;
      ipv6FinalOutbound: "unconfirmed";
    } | null;
    eventCounts: NetworkEventCounts;
    recentEventReasonCodes: Array<{
      ts: string;
      type: NetworkEventType;
      reasonCode: string;
      count: number;
    }>;
  };
  reasonCodes: string[];
  posture: {
    leakGuard: "armed" | "enabled_inactive" | "off" | "intercepting";
    exitLock: "locked" | "unlocked" | "missing";
    intercepting: boolean;
    displayLanguage: "matched" | "mismatched" | "unknown";
    autoTimezone: "enabled" | "disabled" | "unknown";
    locationConsent: "allow" | "deny" | "unknown";
    physicalIpv6: "present" | "absent" | "tun_intercepted" | "unknown";
    geoCrossCheck: "consistent" | "conflict" | "insufficient" | "not_run";
    geoCrossCheckSources: number;
    startupRecovery: "elevated_ready" | "standard" | "off";
  };
}

/**
 * 严格按字段白名单组装脱敏诊断 JSON：
 * 仅输出版本、模式、时间戳、汇总数值指标、原因码与验证范围，
 * 彻底排除 IP、域名、节点名、订阅 URL、进程路径、secret/令牌、原始配置、日志与异常文本。
 */
export function buildSanitizedDiagnosticReport(
  input: BuildSanitizedReportInput,
): SanitizedDiagnosticReport {
  const generatedAtMs = input.generatedAtMs ?? Date.now();
  const eff = input.connected ? input.effectivePolicy : null;

  const routingMode = eff ? eff.routingMode : input.draftRoutingMode;
  const tunMode = eff ? eff.tunMode : input.draftTunMode;
  const sysProxy = eff ? eff.sysProxy : input.draftSysProxy;
  const dnsLeakProtection = eff
    ? eff.dnsLeakProtection
    : input.draftDnsLeakProtection;
  const fakeIpActive = eff
    ? eff.fakeIpActive
    : Boolean(input.draftTunMode && input.draftFakeIpEnabled);
  const adBlockEnabled = eff ? eff.adBlockEnabled : input.draftAdBlockEnabled;
  const aiSuiteProxyEnabled = eff
    ? eff.aiSuiteProxyEnabled
    : input.draftAiSuiteProxyEnabled;

  const dnsReasonCode = sanitizeReasonCode(
    input.dnsPathReasonCode ??
      (input.connected
        ? "dns_observability_insufficient"
        : "proxy_disconnected"),
  );

  const clockMetric = input.clockCrossCheck
    ? {
        status: input.clockCrossCheck.status,
        offsetSec: input.clockCrossCheck.offsetSec,
        disagreementSec: input.clockCrossCheck.disagreementSec,
        validSourceCount: input.clockCrossCheck.validSourceCount,
        reasonCode: sanitizeReasonCode(input.clockCrossCheck.reasonCode),
      }
    : input.fallbackClockStatus
      ? {
          status: input.fallbackClockStatus,
          offsetSec: input.fallbackClockOffsetSec ?? null,
          disagreementSec: null,
          validSourceCount: input.fallbackClockStatus === "unverified" ? 0 : 1,
          reasonCode:
            input.fallbackClockStatus === "matched"
              ? "clock_single_probe_ok"
              : input.fallbackClockStatus === "mismatched"
                ? "clock_single_probe_drift"
                : "clock_single_probe_unverified",
        }
      : null;

  const qualityMetric = input.qualitySummary
    ? {
        sampleCount: input.qualitySummary.sampleCount,
        successCount: input.qualitySummary.successCount,
        failureCount: input.qualitySummary.failureCount,
        excludedCount: input.qualitySummary.excludedCount,
        successRatePct: input.qualitySummary.successRatePct,
        httpFailureRatePct: input.qualitySummary.httpFailureRatePct,
        medianMs: input.qualitySummary.medianMs,
        jitterMeanAbsDiffMs: input.qualitySummary.jitterMeanAbsDiffMs,
        insufficientData: input.qualitySummary.insufficientData,
        authFailed: input.qualitySummary.authFailed,
        cancelled: input.qualitySummary.cancelled,
      }
    : null;

  const dualStackMetric =
    input.dualStackResult && !input.dualStackResult.discarded
      ? {
          ipv4Status: input.dualStackResult.ipv4.status,
          ipv4LatencyMs: input.dualStackResult.ipv4.latencyMs,
          ipv4ReasonCode: sanitizeReasonCode(
            input.dualStackResult.ipv4.reasonCode,
          ),
          ipv4FinalOutbound: "unconfirmed" as const,
          ipv6Status: input.dualStackResult.ipv6.status,
          ipv6LatencyMs: input.dualStackResult.ipv6.latencyMs,
          ipv6ReasonCode: sanitizeReasonCode(
            input.dualStackResult.ipv6.reasonCode,
          ),
          ipv6FinalOutbound: "unconfirmed" as const,
        }
      : null;

  const safeEventCounts: NetworkEventCounts = {
    manual_disconnect: Number(input.eventCounts.manual_disconnect) || 0,
    core_exited: Number(input.eventCounts.core_exited) || 0,
    reconnected: Number(input.eventCounts.reconnected) || 0,
    config_rollback: Number(input.eventCounts.config_rollback) || 0,
    manual_switch: Number(input.eventCounts.manual_switch) || 0,
    auto_winner_changed: Number(input.eventCounts.auto_winner_changed) || 0,
  };

  const recentEventReasonCodes = input.networkEvents.slice(-20).map((ev) => ({
    ts: toIsoTime(ev.ts),
    type: ev.type,
    reasonCode: sanitizeReasonCode(ev.reasonCode),
    count: Number(ev.count) || 1,
  }));

  const reasonCodeSet = new Set<string>([dnsReasonCode]);
  if (clockMetric) reasonCodeSet.add(clockMetric.reasonCode);
  if (dualStackMetric) {
    reasonCodeSet.add(dualStackMetric.ipv4ReasonCode);
    reasonCodeSet.add(dualStackMetric.ipv6ReasonCode);
  }
  if (qualityMetric?.authFailed) reasonCodeSet.add("quality_auth_401");
  if (qualityMetric?.cancelled) reasonCodeSet.add("quality_cancelled");
  if (qualityMetric?.insufficientData) {
    reasonCodeSet.add("quality_insufficient_data");
  }
  for (const ev of recentEventReasonCodes) {
    reasonCodeSet.add(ev.reasonCode);
  }

  return {
    schemaVersion: 2,
    appVersion: APP_VERSION,
    coreVersion: SING_BOX_DNS_OBSERVABILITY_REPORT.coreVersion,
    generatedAt: toIsoTime(generatedAtMs),
    monitoring: {
      startedAt: toIsoTime(input.monitoringStartedAt),
      windowCoverage: "foreground_window_only",
      blindSpotScope: "tray_window_destroyed_period_unobserved",
    },
    mode: {
      connected: Boolean(input.connected),
      effectiveConfigVersion: eff?.configVersion ?? 0,
      routingMode,
      tunMode,
      sysProxy,
      dnsLeakProtection,
      fakeIpActive,
      adBlockEnabled,
      aiSuiteProxyEnabled,
      selectedOutboundKind: eff?.selectedOutboundKind ?? null,
      hasPendingDraftChanges: Boolean(input.hasPendingDraftChanges),
    },
    verificationScope: {
      dnsPathStatus: input.dnsPathStatus,
      dnsPathReasonCode: dnsReasonCode,
      dualStackPathScope: !input.connected
        ? "disconnected"
        : dualStackMetric
          ? "final_outbound_unconfirmed"
          : "not_tested",
      clockCheckScope: clockMetric ? "http_date_headers_only" : "not_tested",
      envComparisonScope: "local_os_preferences_only",
    },
    metrics: {
      clockCheck: clockMetric,
      qualityTest: qualityMetric,
      dualStack: dualStackMetric,
      eventCounts: safeEventCounts,
      recentEventReasonCodes,
    },
    reasonCodes: Array.from(reasonCodeSet),
    posture: {
      leakGuard: input.posture?.leakGuard ?? "off",
      exitLock: input.posture?.exitLock ?? "unlocked",
      intercepting: Boolean(input.posture?.intercepting),
      displayLanguage: input.posture?.displayLanguage ?? "unknown",
      autoTimezone: input.posture?.autoTimezone ?? "unknown",
      locationConsent: input.posture?.locationConsent ?? "unknown",
      physicalIpv6: input.posture?.physicalIpv6 ?? "unknown",
      geoCrossCheck: input.posture?.geoCrossCheck ?? "not_run",
      geoCrossCheckSources: Number(input.posture?.geoCrossCheckSources) || 0,
      startupRecovery: input.posture?.startupRecovery ?? "off",
    },
  };
}
