import type { ClashConnection } from "../types/proxy";

/** 同时限制等待时间和取消底层请求。即使传输层忽略 abort，调用方也能释放切换锁。 */
export async function runSelectorRequest<T>(
  session: AbortSignal,
  timeoutMs: number,
  request: (signal: AbortSignal) => Promise<T>,
  onLateSuccess?: () => void,
): Promise<T | null> {
  if (session.aborted) return null;
  const transport = new AbortController();
  let expire!: () => void;
  const deadline = new Promise<null>((resolve) => {
    expire = () => {
      resolve(null);
      transport.abort();
    };
  });
  const timer = setTimeout(expire, timeoutMs);
  session.addEventListener("abort", expire, { once: true });
  try {
    const result = request(transport.signal).then((value) => {
      if (transport.signal.aborted && !session.aborted) onLateSuccess?.();
      return value;
    });
    return await Promise.race([result, deadline]);
  } finally {
    clearTimeout(timer);
    session.removeEventListener("abort", expire);
  }
}

export interface ConnectionsSnapshotLike {
  connections: ClashConnection[];
  uploadTotal?: number;
  downloadTotal?: number;
}

export interface OutboundSwitchImpactAnalysis {
  snapshotAvailable: boolean;
  timedOut: boolean;
  affectedCount: number;
  undeterminedCount: number;
  longestDurationSec: number | null;
  hasIncompleteTime: boolean;
  totalUniqueConnections: number;
  reason: string;
}

export function formatConnectionDuration(sec: number | null): string {
  if (sec === null || !Number.isFinite(sec) || sec < 0) {
    return "时长未知";
  }
  const whole = Math.floor(sec);
  if (whole < 60) {
    return `${whole} 秒`;
  }
  const mins = Math.floor(whole / 60);
  const remSec = whole % 60;
  if (mins < 60) {
    return remSec > 0 ? `${mins} 分 ${remSec} 秒` : `${mins} 分钟`;
  }
  const hours = Math.floor(mins / 60);
  const remMin = mins % 60;
  return remMin > 0 ? `${hours} 小时 ${remMin} 分` : `${hours} 小时`;
}

/**
 * 分析切换选择组前可能受 `interrupt_exist_connections` 影响的活跃连接：
 * - 以非空 `id` 去重；
 * - 按 `chains` 是否包含目标选择组（默认 `proxy`）判定是否受影响；
 * - 缺少 `id` 或缺少/空 `chains` 的条目单独计入 `undeterminedCount`；
 * - 使用 `start` 估算最长存续时间，绝不根据存续时间推断某个具体 AI 任务正在运行。
 */
export function analyzeAffectedProxyConnections(
  snapshot: ConnectionsSnapshotLike | null,
  options: {
    selectorGroup?: string;
    nowMs?: number;
    timedOut?: boolean;
  } = {},
): OutboundSwitchImpactAnalysis {
  const selectorGroup = (options.selectorGroup ?? "proxy").trim().toLowerCase();
  const nowMs = options.nowMs ?? Date.now();
  const timedOut = Boolean(options.timedOut);

  if (timedOut || !snapshot || !Array.isArray(snapshot.connections)) {
    return {
      snapshotAvailable: false,
      timedOut,
      affectedCount: 0,
      undeterminedCount: 0,
      longestDurationSec: null,
      hasIncompleteTime: false,
      totalUniqueConnections: 0,
      reason: timedOut
        ? "读取活跃连接快照超时，信息不足，无法确认是否存在经过代理选择组的长连接。"
        : "无法读取当前活跃连接快照（返回为空或格式异常），信息不足，无法确认受影响连接数量。",
    };
  }

  const seenIds = new Set<string>();
  let affectedCount = 0;
  let undeterminedCount = 0;
  let totalUniqueConnections = 0;
  let longestDurationSec: number | null = null;
  let hasIncompleteTime = false;

  for (const conn of snapshot.connections) {
    if (!conn || typeof conn !== "object") {
      undeterminedCount += 1;
      totalUniqueConnections += 1;
      continue;
    }
    const rawId = typeof conn.id === "string" ? conn.id.trim() : "";
    if (rawId) {
      if (seenIds.has(rawId)) continue;
      seenIds.add(rawId);
    }
    totalUniqueConnections += 1;

    if (!rawId || !Array.isArray(conn.chains) || conn.chains.length === 0) {
      undeterminedCount += 1;
      continue;
    }

    const chainsLower = conn.chains
      .filter((c): c is string => typeof c === "string")
      .map((c) => c.trim().toLowerCase());

    if (!chainsLower.includes(selectorGroup)) {
      continue;
    }

    affectedCount += 1;
    const startMs =
      typeof conn.start === "string" && conn.start.trim()
        ? Date.parse(conn.start)
        : NaN;
    if (Number.isFinite(startMs) && startMs > 0) {
      const durSec = Math.max(0, Math.floor((nowMs - startMs) / 1000));
      if (longestDurationSec === null || durSec > longestDurationSec) {
        longestDurationSec = durSec;
      }
    } else {
      hasIncompleteTime = true;
    }
  }

  if (affectedCount === 0 && undeterminedCount === 0) {
    return {
      snapshotAvailable: true,
      timedOut: false,
      affectedCount: 0,
      undeterminedCount: 0,
      longestDurationSec: null,
      hasIncompleteTime: false,
      totalUniqueConnections,
      reason: "当前没有经过 proxy 选择组的活跃连接，可直接切换。",
    };
  }

  const parts: string[] = [];
  if (affectedCount > 0) {
    const durText =
      longestDurationSec !== null
        ? `最长已持续 ${formatConnectionDuration(longestDurationSec)}`
        : "部分连接缺少开始时间";
    parts.push(`检测到 ${affectedCount} 条经过 proxy 选择组的活跃连接（${durText}）`);
  }
  if (undeterminedCount > 0) {
    parts.push(`另有 ${undeterminedCount} 条连接信息不完整、无法判定归属`);
  }
  if (hasIncompleteTime && affectedCount > 0 && longestDurationSec !== null) {
    parts.push("部分受影响连接缺少有效的开始时间戳");
  }

  return {
    snapshotAvailable: true,
    timedOut: false,
    affectedCount,
    undeterminedCount,
    longestDurationSec,
    hasIncompleteTime,
    totalUniqueConnections,
    reason: `${parts.join("；")}。当前选择组启用了 interrupt_exist_connections，切换节点会中断现有代理连接。`,
  };
}

export function shouldPromptSwitch(
  analysis: OutboundSwitchImpactAnalysis,
): boolean {
  return (
    !analysis.snapshotAvailable ||
    analysis.affectedCount > 0 ||
    analysis.undeterminedCount > 0
  );
}

/**
 * 节点卡片上的测速、编辑、复制、删除按钮获得焦点时，回车和空格只执行按钮本身。
 * 事件目标不是卡片根节点时，不把这次按键当成切换出站。
 */
export function cardActivationShouldSwitch(
  eventTarget: unknown,
  currentTarget: unknown,
): boolean {
  return eventTarget != null && eventTarget === currentTarget;
}
