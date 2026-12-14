import type { ClockCheckStatus } from "../types/proxy";
import { fetchProxyProbe, type ProxyProbeResult } from "./tauriBridge";

export type DualStackTargetStatus =
  | "reachable"
  | "unreachable"
  | "not_applicable";

export type DualStackIngress =
  | "disconnected"
  | "browser_fetch"
  | "local_http_proxy"
  | "tun";

/** 没有与本次请求绑定的最终出站证据时只能是未确认。 */
export type DualStackFinalOutbound = "unconfirmed";

export interface StackProbeRecord {
  family: "ipv4" | "ipv6";
  status: DualStackTargetStatus;
  latencyMs: number | null;
  ingress: DualStackIngress;
  finalOutbound: DualStackFinalOutbound;
  limitation: string;
  reasonCode: string;
  sampledAt: number;
}

export interface DualStackProbeResult {
  sampledAt: number;
  discarded: boolean;
  ipv4: StackProbeRecord;
  ipv6: StackProbeRecord;
}

export const DUAL_STACK_TARGETS = {
  ipv4: "https://1.1.1.1/cdn-cgi/trace",
  ipv6: "https://[2606:4700:4700::1111]/cdn-cgi/trace",
} as const;

export const CLOCK_CROSS_CHECK_SOURCES = [
  { id: "cloudflare", label: "Cloudflare (1.1.1.1)", url: "https://1.1.1.1/cdn-cgi/trace" },
  { id: "google-204", label: "Google (gstatic 204)", url: "https://www.gstatic.com/generate_204" },
] as const;

export async function probeDualStackViaProxy(options: {
  connected: boolean;
  tunMode: boolean;
  sysProxy: boolean;
  /** 浏览器预览是普通 fetch；桌面端经本地 7890。都不等于最终出站。 */
  ingress?: DualStackIngress;
  isStale?: () => boolean;
  fetcher?: (url: string) => Promise<ProxyProbeResult>;
  nowFn?: () => number;
}): Promise<DualStackProbeResult> {
  const fetcher = options.fetcher ?? fetchProxyProbe;
  const nowFn = options.nowFn ?? Date.now;
  const sampledAt = nowFn();
  const ingress: DualStackIngress = !options.connected
    ? "disconnected"
    : options.ingress ?? (options.tunMode ? "tun" : "local_http_proxy");

  const sharedLimitation =
    "本次请求只说明目标是否可达，最终出站未确认。不能根据 TUN 或 HTTP 成功判断经过代理节点，也不能证明本机物理网卡直连具备 IPv4/IPv6 双栈能力。";

  const blank = (
    family: "ipv4" | "ipv6",
    status: DualStackTargetStatus,
    reasonCode: string,
  ): StackProbeRecord => ({
    family,
    status,
    latencyMs: null,
    ingress,
    finalOutbound: "unconfirmed",
    limitation: sharedLimitation,
    reasonCode,
    sampledAt,
  });

  if (!options.connected || options.isStale?.()) {
    return {
      sampledAt,
      discarded: Boolean(options.connected && options.isStale?.()),
      ipv4: blank(
        "ipv4",
        "not_applicable",
        options.connected ? "dual_stack_discarded" : "dual_stack_disconnected",
      ),
      ipv6: blank(
        "ipv6",
        "not_applicable",
        options.connected ? "dual_stack_discarded" : "dual_stack_disconnected",
      ),
    };
  }

  const probeOne = async (
    family: "ipv4" | "ipv6",
    url: string,
  ): Promise<StackProbeRecord> => {
    if (options.isStale?.()) {
      return blank(family, "not_applicable", "dual_stack_discarded");
    }
    const start = nowFn();
    try {
      await fetcher(url);
      const end = nowFn();
      if (options.isStale?.()) {
        return blank(family, "not_applicable", "dual_stack_discarded");
      }
      return {
        family,
        status: "reachable",
        latencyMs: Math.max(1, end - start),
        ingress,
        finalOutbound: "unconfirmed",
        limitation: sharedLimitation,
        reasonCode: `dual_stack_${family}_reachable`,
        sampledAt: end,
      };
    } catch {
      const end = nowFn();
      if (options.isStale?.()) {
        return blank(family, "not_applicable", "dual_stack_discarded");
      }
      return {
        family,
        status: "unreachable",
        latencyMs: null,
        ingress,
        finalOutbound: "unconfirmed",
        limitation: sharedLimitation,
        reasonCode: `dual_stack_${family}_unreachable`,
        sampledAt: end,
      };
    }
  };

  const [ipv4, ipv6] = await Promise.all([
    probeOne("ipv4", DUAL_STACK_TARGETS.ipv4),
    probeOne("ipv6", DUAL_STACK_TARGETS.ipv6),
  ]);
  const discarded =
    Boolean(options.isStale?.()) ||
    ipv4.reasonCode === "dual_stack_discarded" ||
    ipv6.reasonCode === "dual_stack_discarded";

  return { sampledAt: nowFn(), discarded, ipv4, ipv6 };
}

export interface ClockSourceSample {
  id: string;
  label: string;
  serverDate: string | null;
  sampledAtMs: number;
}

export interface EvaluatedClockSource {
  id: string;
  label: string;
  valid: boolean;
  serverUtcMs: number | null;
  offsetSec: number | null;
}

export interface ClockCrossCheckResult {
  status: ClockCheckStatus;
  offsetSec: number | null;
  disagreementSec: number | null;
  validSourceCount: number;
  totalSourceCount: number;
  sources: EvaluatedClockSource[];
  reasonCode: string;
  reason: string;
  sampledAt: number;
}

export function evaluateClockCrossCheck(
  samples: ClockSourceSample[],
  options: {
    thresholdSec?: number;
    maxDisagreementSec?: number;
    nowMs?: number;
  } = {},
): ClockCrossCheckResult {
  const thresholdSec = options.thresholdSec ?? 30;
  const maxDisagreementSec = options.maxDisagreementSec ?? 10;
  const sampledAt =
    samples[samples.length - 1]?.sampledAtMs ?? options.nowMs ?? Date.now();

  const evaluated: EvaluatedClockSource[] = samples.map((s) => {
    const parsedMs =
      s.serverDate && s.serverDate.trim() ? Date.parse(s.serverDate) : NaN;
    if (!Number.isFinite(parsedMs) || parsedMs <= 0) {
      return {
        id: s.id,
        label: s.label,
        valid: false,
        serverUtcMs: null,
        offsetSec: null,
      };
    }
    return {
      id: s.id,
      label: s.label,
      valid: true,
      serverUtcMs: parsedMs,
      offsetSec: Math.round((s.sampledAtMs - parsedMs) / 1000),
    };
  });

  const validOffsets = evaluated
    .filter((e): e is EvaluatedClockSource & { offsetSec: number } => e.valid && e.offsetSec !== null)
    .map((e) => e.offsetSec);

  if (validOffsets.length === 0) {
    return {
      status: "unverified",
      offsetSec: null,
      disagreementSec: null,
      validSourceCount: 0,
      totalSourceCount: samples.length,
      sources: evaluated,
      reasonCode: "clock_no_valid_source",
      reason: "时间源响应缺失或 HTTP Date 无效，结果未确定（不会自动修改系统时间）",
      sampledAt,
    };
  }

  const minOffset = Math.min(...validOffsets);
  const maxOffset = Math.max(...validOffsets);
  const disagreementSec = validOffsets.length >= 2 ? maxOffset - minOffset : 0;

  if (validOffsets.length >= 2 && disagreementSec > maxDisagreementSec) {
    return {
      status: "unverified",
      offsetSec: null,
      disagreementSec,
      validSourceCount: validOffsets.length,
      totalSourceCount: samples.length,
      sources: evaluated,
      reasonCode: "clock_sources_disagree",
      reason: `多个独立时间源偏差分歧达 ${disagreementSec}s（超过 ${maxDisagreementSec}s 阈值），结果未确定（禁止自动改时）`,
      sampledAt,
    };
  }

  const sorted = [...validOffsets].sort((a, b) => a - b);
  const mid = Math.floor(sorted.length / 2);
  const combinedOffset =
    sorted.length % 2 === 1
      ? sorted[mid]!
      : Math.round((sorted[mid - 1]! + sorted[mid]!) / 2);

  if (Math.abs(combinedOffset) <= thresholdSec) {
    return {
      status: "matched",
      offsetSec: combinedOffset,
      disagreementSec,
      validSourceCount: validOffsets.length,
      totalSourceCount: samples.length,
      sources: evaluated,
      reasonCode:
        validOffsets.length >= 2 ? "clock_cross_check_ok" : "clock_single_source_ok",
      reason: `${validOffsets.length} 个独立时间源交叉校验偏差 ${combinedOffset}s（在 ±${thresholdSec}s 内）`,
      sampledAt,
    };
  }

  return {
    status: "mismatched",
    offsetSec: combinedOffset,
    disagreementSec,
    validSourceCount: validOffsets.length,
    totalSourceCount: samples.length,
    sources: evaluated,
    reasonCode: "clock_drift_exceeded",
    reason: `多源交叉校验偏差 ${combinedOffset > 0 ? "+" : ""}${combinedOffset}s，超出 ±${thresholdSec}s 阈值（仅提示，不自动修改系统时间）`,
    sampledAt,
  };
}

export async function probeClockCrossCheck(options: {
  connected: boolean;
  fetcher?: (url: string) => Promise<ProxyProbeResult>;
  nowFn?: () => number;
}): Promise<ClockCrossCheckResult> {
  const fetcher = options.fetcher ?? fetchProxyProbe;
  const nowFn = options.nowFn ?? Date.now;
  if (!options.connected) {
    return {
      status: "unverified",
      offsetSec: null,
      disagreementSec: null,
      validSourceCount: 0,
      totalSourceCount: CLOCK_CROSS_CHECK_SOURCES.length,
      sources: [],
      reasonCode: "clock_disconnected",
      reason: "未连接代理，无法发起代理时间源交叉校验",
      sampledAt: nowFn(),
    };
  }

  const samples: ClockSourceSample[] = await Promise.all(
    CLOCK_CROSS_CHECK_SOURCES.map(async (src) => {
      try {
        const res = await fetcher(src.url);
        return {
          id: src.id,
          label: src.label,
          serverDate: res.serverDate,
          sampledAtMs: nowFn(),
        };
      } catch {
        return {
          id: src.id,
          label: src.label,
          serverDate: null,
          sampledAtMs: nowFn(),
        };
      }
    }),
  );

  return evaluateClockCrossCheck(samples, { nowMs: nowFn() });
}
