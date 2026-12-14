import { ClashUnauthorizedError, measureNodeHttp204Delay } from "./clashApi";

export type QualitySampleStatus =
  | "ok"
  | "timeout"
  | "cancelled"
  | "unauthorized"
  | "stale";

export interface QualityProbeSample {
  seq: number;
  status: QualitySampleStatus;
  delayMs: number | null;
}

export interface NetworkQualitySummary {
  sampleCount: number;
  successCount: number;
  failureCount: number;
  excludedCount: number;
  successRatePct: number | null;
  httpFailureRatePct: number | null;
  medianMs: number | null;
  jitterMeanAbsDiffMs: number | null;
  consecutiveSuccessPairs: number;
  insufficientData: boolean;
  authFailed: boolean;
  cancelled: boolean;
  statusLabel: string;
}

export function computeQualitySummary(
  samples: QualityProbeSample[],
): NetworkQualitySummary {
  const authFailed = samples.some((s) => s.status === "unauthorized");
  const cancelled = samples.some((s) => s.status === "cancelled");

  // 取消、401 鉴权失败、切换节点后的过期样本不计入网络失败或样本总数
  const effectiveSamples = samples.filter(
    (s) => s.status === "ok" || s.status === "timeout",
  );
  const excludedCount = samples.length - effectiveSamples.length;

  const sampleCount = effectiveSamples.length;
  const okDelays = effectiveSamples
    .filter(
      (s): s is QualityProbeSample & { delayMs: number } =>
        s.status === "ok" &&
        typeof s.delayMs === "number" &&
        Number.isFinite(s.delayMs) &&
        s.delayMs > 0,
    )
    .map((s) => s.delayMs);

  const successCount = okDelays.length;
  const failureCount = sampleCount - successCount;

  const successRatePct =
    sampleCount > 0 ? Math.round((successCount / sampleCount) * 100) : null;
  const httpFailureRatePct =
    successRatePct !== null ? 100 - successRatePct : null;

  let medianMs: number | null = null;
  if (okDelays.length > 0) {
    const sorted = [...okDelays].sort((a, b) => a - b);
    const mid = Math.floor(sorted.length / 2);
    medianMs =
      sorted.length % 2 === 1
        ? sorted[mid]!
        : Math.round(((sorted[mid - 1]! + sorted[mid]!) / 2) * 10) / 10;
  }

  // 严格按原始样本序列相邻位置计算连续成功样本的延迟差绝对值均值
  let diffSum = 0;
  let consecutiveSuccessPairs = 0;
  for (let i = 1; i < effectiveSamples.length; i++) {
    const prev = effectiveSamples[i - 1]!;
    const curr = effectiveSamples[i]!;
    if (
      prev.status === "ok" &&
      curr.status === "ok" &&
      typeof prev.delayMs === "number" &&
      prev.delayMs > 0 &&
      typeof curr.delayMs === "number" &&
      curr.delayMs > 0
    ) {
      diffSum += Math.abs(curr.delayMs - prev.delayMs);
      consecutiveSuccessPairs += 1;
    }
  }
  const jitterMeanAbsDiffMs =
    consecutiveSuccessPairs > 0
      ? Math.round((diffSum / consecutiveSuccessPairs) * 10) / 10
      : null;

  const insufficientData = sampleCount < 2 || successCount === 0;

  let statusLabel: string;
  if (authFailed) {
    statusLabel = "鉴权失败 (HTTP 401)";
  } else if (sampleCount === 0) {
    statusLabel = cancelled ? "已取消（数据不足）" : "数据不足";
  } else if (successCount === 0) {
    statusLabel = "全部探测失败（不显示 0 ms）";
  } else if (insufficientData) {
    statusLabel = cancelled ? "已取消（部分数据不足）" : "数据不足";
  } else if (jitterMeanAbsDiffMs === null) {
    statusLabel = cancelled
      ? "已取消（抖动样本不足）"
      : "已完成（抖动样本不足）";
  } else if (cancelled) {
    statusLabel = "已取消（已汇总有效样本）";
  } else {
    statusLabel = "已完成";
  }

  return {
    sampleCount,
    successCount,
    failureCount,
    excludedCount,
    successRatePct,
    httpFailureRatePct,
    medianMs,
    jitterMeanAbsDiffMs,
    consecutiveSuccessPairs,
    insufficientData,
    authFailed,
    cancelled,
    statusLabel,
  };
}

export interface RunSerialQualityTestOptions {
  nodeTag: string;
  count?: number;
  timeoutMs?: number;
  signal?: AbortSignal;
  isStale?: () => boolean;
  probeFn?: (
    nodeTag: string,
    timeoutMs: number,
    signal?: AbortSignal,
  ) => Promise<number>;
  onProgress?: (
    samples: QualityProbeSample[],
    summary: NetworkQualitySummary,
  ) => void;
}

export interface SerialQualityTestResult {
  samples: QualityProbeSample[];
  summary: NetworkQualitySummary;
  completedAt: number;
}

/**
 * 对当前节点串行执行 HTTP 204 质量短测（默认 5 次，单次上限 5000 ms，可取消）。
 */
export async function runSerialQualityTest(
  options: RunSerialQualityTestOptions,
): Promise<SerialQualityTestResult> {
  const count = Math.max(1, Math.min(options.count ?? 5, 10));
  const timeoutMs = Math.min(Math.max(500, options.timeoutMs ?? 5000), 5000);
  const probeFn = options.probeFn ?? measureNodeHttp204Delay;
  const samples: QualityProbeSample[] = [];

  for (let i = 0; i < count; i++) {
    if (options.signal?.aborted) {
      samples.push({ seq: i + 1, status: "cancelled", delayMs: null });
      break;
    }
    if (options.isStale?.()) {
      samples.push({ seq: i + 1, status: "stale", delayMs: null });
      break;
    }

    try {
      const delay = await probeFn(options.nodeTag, timeoutMs, options.signal);
      if (options.signal?.aborted) {
        samples.push({ seq: i + 1, status: "cancelled", delayMs: null });
        break;
      }
      if (options.isStale?.()) {
        samples.push({ seq: i + 1, status: "stale", delayMs: null });
        break;
      }
      if (delay > 0) {
        samples.push({ seq: i + 1, status: "ok", delayMs: delay });
      } else {
        samples.push({ seq: i + 1, status: "timeout", delayMs: null });
      }
    } catch (err) {
      if (err instanceof ClashUnauthorizedError) {
        samples.push({ seq: i + 1, status: "unauthorized", delayMs: null });
        options.onProgress?.([...samples], computeQualitySummary(samples));
        break;
      }
      if (
        options.signal?.aborted ||
        (err instanceof Error && err.name === "AbortError")
      ) {
        samples.push({ seq: i + 1, status: "cancelled", delayMs: null });
        options.onProgress?.([...samples], computeQualitySummary(samples));
        break;
      }
      if (options.isStale?.()) {
        samples.push({ seq: i + 1, status: "stale", delayMs: null });
        options.onProgress?.([...samples], computeQualitySummary(samples));
        break;
      }
      samples.push({ seq: i + 1, status: "timeout", delayMs: null });
    }

    options.onProgress?.([...samples], computeQualitySummary(samples));
  }

  return {
    samples,
    summary: computeQualitySummary(samples),
    completedAt: Date.now(),
  };
}
