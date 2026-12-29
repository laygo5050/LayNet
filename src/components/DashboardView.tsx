import {
  Activity,
  AlertTriangle,
  ArrowDown,
  ArrowUp,
  Check,
  ChevronRight,
  Copy,
  Globe,
  ListFilter,
  Loader2,
  Network,
  Power,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  X,
} from "lucide-react";
import { memo, useCallback, useEffect, useMemo, useState } from "react";
import { countCustomRules, parseCustomRuleLines } from "../lib/configBuilder";
import { ELEVATED_ORPHAN_MESSAGE } from "../lib/coreConnectFailure";
import { formatBytes, formatSpeed } from "../lib/formatters";
import {
  analyzeRoutingRuleConflicts,
  formatRuleSourceRef,
  type RoutingConflictAnalysisResult,
} from "../lib/ruleConflicts";
import { getNodeDisplayMap, resolveNodeDisplayName } from "../lib/uriParser";
import { VPN365 } from "../lib/vpn365";
import {
  confirmedRulesDraft,
  rulesDraftEqual,
  useAppStore,
  visibleRulesDraft,
  type RulesSaveConfirmation,
} from "../store/useAppStore";
import { useTelemetryStore } from "../store/useTelemetryStore";
import type { RoutingMode } from "../types/proxy";
import { PrivacyDialog } from "./PrivacyDialog";

/**
 * 零中间对象分配的单遍三次贝塞尔平滑路径生成
 */
function buildSmoothPath(
  history: { up: number; down: number }[],
  pick: "down" | "up",
  width: number,
  height: number,
  maxVal: number,
  padTop = 10,
  padBottom = 4,
): { linePath: string; areaPath: string } {
  const len = history.length;
  if (len === 0) return { linePath: "", areaPath: "" };

  const usableH = height - padTop - padBottom;
  const stepX = width / Math.max(len - 1, 1);

  const yAt = (idx: number) => {
    const raw = history[idx]?.[pick] ?? 0;
    const ratio = maxVal > 0 ? Math.min(raw / maxVal, 1) : 0;
    return padTop + usableH * (1 - ratio);
  };

  let prevX = 0;
  let prevY = yAt(0);
  let d = `M ${prevX.toFixed(1)} ${prevY.toFixed(1)}`;

  for (let i = 1; i < len; i++) {
    const currX = i * stepX;
    const currY = yAt(i);
    const midX = ((prevX + currX) * 0.5).toFixed(1);
    d += ` C ${midX} ${prevY.toFixed(1)}, ${midX} ${currY.toFixed(1)}, ${currX.toFixed(1)} ${currY.toFixed(1)}`;
    prevX = currX;
    prevY = currY;
  }

  const area = `${d} L ${prevX.toFixed(1)} ${height} L 0.0 ${height} Z`;
  return { linePath: d, areaPath: area };
}

/**
 * 独立订阅 1Hz 遥测流的速率波形卡：将每秒重绘严格隔离在此叶子组件内，控制台其余区域 0 重绘
 */
const TrafficMonitorCard = memo(function TrafficMonitorCard({
  connected,
  onOpenConnections,
}: {
  connected: boolean;
  onOpenConnections: () => void;
}) {
  const traffic = useTelemetryStore((s) => s.traffic);
  const trafficHistory = useTelemetryStore((s) => s.trafficHistory);
  const connCount = useTelemetryStore((s) => s.connectionCount);

  const sparkData = useMemo(() => {
    let peak = 0;
    for (let i = 0; i < trafficHistory.length; i++) {
      const item = trafficHistory[i];
      if (!item) continue;
      if (item.down > peak) peak = item.down;
      if (item.up > peak) peak = item.up;
    }
    const scaleMax = Math.max(peak * 1.2, 32 * 1024);
    return {
      down: buildSmoothPath(trafficHistory, "down", 360, 110, scaleMax),
      up: buildSmoothPath(trafficHistory, "up", 360, 110, scaleMax),
      peak,
    };
  }, [trafficHistory]);

  return (
    <div className="lg-card col-span-7 flex min-h-0 flex-col justify-between rounded-[26px] p-4">
      <div className="flex items-start justify-between gap-2">
        <div className="flex items-center gap-5">
          <div className="tabular-nums">
            <div className="flex items-center gap-1 text-[11px] font-medium text-slate-400 dark:text-slate-500">
              <ArrowDown className="h-3.5 w-3.5 text-emerald-500" />
              <span>下行</span>
            </div>
            <div className="mt-0.5 text-[15px] font-bold tracking-tight text-slate-900 dark:text-white">
              {formatSpeed(traffic.down)}
            </div>
            <div className="font-mono text-[10px] text-slate-400 dark:text-slate-500">
              {formatBytes(traffic.downTotal)}
            </div>
          </div>

          <div className="h-9 w-px bg-black/[0.06] dark:bg-white/[0.07]" />

          <div className="tabular-nums">
            <div className="flex items-center gap-1 text-[11px] font-medium text-slate-400 dark:text-slate-500">
              <ArrowUp className="h-3.5 w-3.5 text-[#3291ff]" />
              <span>上行</span>
            </div>
            <div className="mt-0.5 text-[15px] font-bold tracking-tight text-slate-900 dark:text-white">
              {formatSpeed(traffic.up)}
            </div>
            <div className="font-mono text-[10px] text-slate-400 dark:text-slate-500">
              {formatBytes(traffic.upTotal)}
            </div>
          </div>
        </div>

        <button
          type="button"
          onClick={onOpenConnections}
          className="lg-pill flex items-center gap-1.5 rounded-full px-3 py-1 text-[10.5px] font-semibold text-slate-600 dark:text-slate-300 cursor-pointer"
        >
          <Activity className="h-3 w-3 text-[#3291ff]" />
          <span className="tabular-nums">
            {connected ? `${connCount} 连接` : "待机"}
          </span>
        </button>
      </div>

      <div className="lg-stage relative mt-3 min-h-0 flex-1 overflow-hidden rounded-[18px] px-2 pt-2">
        {sparkData.peak > 0 && (
          <span className="pointer-events-none absolute right-2.5 top-2 font-mono text-[10px] text-slate-400/85">
            峰值 {formatSpeed(sparkData.peak)}
          </span>
        )}
        <svg
          viewBox="0 0 360 110"
          preserveAspectRatio="none"
          className="h-full w-full"
        >
          <defs>
            <linearGradient id="laynetDownGrad" x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor="#10B981" stopOpacity="0.24" />
              <stop offset="100%" stopColor="#10B981" stopOpacity="0.01" />
            </linearGradient>
            <linearGradient id="laynetUpGrad" x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor="#3291FF" stopOpacity="0.18" />
              <stop offset="100%" stopColor="#3291FF" stopOpacity="0.01" />
            </linearGradient>
          </defs>

          <line
            x1="0"
            y1="38"
            x2="360"
            y2="38"
            stroke="currentColor"
            strokeDasharray="3 4"
            className="text-slate-300/45 dark:text-white/[0.055]"
          />
          <line
            x1="0"
            y1="74"
            x2="360"
            y2="74"
            stroke="currentColor"
            strokeDasharray="3 4"
            className="text-slate-300/45 dark:text-white/[0.055]"
          />

          <path d={sparkData.up.areaPath} fill="url(#laynetUpGrad)" />
          <path
            d={sparkData.up.linePath}
            fill="none"
            stroke="#3291FF"
            strokeWidth="1.75"
            strokeLinecap="round"
            strokeOpacity="0.8"
          />

          <path d={sparkData.down.areaPath} fill="url(#laynetDownGrad)" />
          <path
            d={sparkData.down.linePath}
            fill="none"
            stroke="#10B981"
            strokeWidth="2.15"
            strokeLinecap="round"
          />
        </svg>
      </div>
    </div>
  );
});

const ROUTING_MODES: readonly { id: RoutingMode; label: string }[] = [
  { id: "rule", label: "规则分流" },
  { id: "global", label: "全局代理" },
  { id: "direct", label: "全局直连" },
];

export function DashboardView() {
  const connected = useAppStore((s) => s.connected);
  const connecting = useAppStore((s) => s.connecting);
  const toggleConnection = useAppStore((s) => s.toggleConnection);
  const nodes = useAppStore((s) => s.nodes);
  const selectedOutbound = useAppStore((s) =>
    s.outboundUnconfirmed ? null : s.selectedOutbound,
  );
  const autoWinnerNode = useAppStore((s) => s.autoWinnerNode);
  const setActiveTab = useAppStore((s) => s.setActiveTab);
  const setSettingsSubTab = useAppStore((s) => s.setSettingsSubTab);

  const routingMode = useAppStore((s) => s.routingMode);
  const setRoutingMode = useAppStore((s) => s.setRoutingMode);

  const sysProxy = useAppStore((s) => s.sysProxy);
  const toggleSysProxy = useAppStore((s) => s.toggleSysProxy);
  const proxyHijackedBy = useAppStore((s) => s.proxyHijackedBy);
  const reclaimSystemProxy = useAppStore((s) => s.reclaimSystemProxy);
  const egressUnreachable = useAppStore((s) => s.egressUnreachable);
  const vpn365Warning = useAppStore((s) => s.selectedOutbound === VPN365 ? s.vpn365Warning : null);
  const reloadCoreConfig = useAppStore((s) => s.reloadCoreConfig);
  const tunMode = useAppStore((s) => s.tunMode);
  const toggleTunMode = useAppStore((s) => s.toggleTunMode);
  const elevatedOrphanBlocked = useAppStore((s) => s.elevatedOrphanBlocked);
  const leakGuardIntercepting = useAppStore((s) => s.leakGuardIntercepting);
  const pendingProtection = useAppStore((s) => s.pendingProtection);
  const confirmProtection = useAppStore((s) => s.confirmProtection);
  const cancelProtection = useAppStore((s) => s.cancelProtection);
  const releaseLeakGuard = useAppStore((s) => s.releaseLeakGuard);
  const connectCore = useAppStore((s) => s.connectCore);
  const relaunchForElevatedOrphan = useAppStore(
    (s) => s.relaunchForElevatedOrphan,
  );

  const terminalShell = useAppStore((s) => s.terminalShell);
  const setTerminalShell = useAppStore((s) => s.setTerminalShell);
  const copyTerminalProxy = useAppStore((s) => s.copyTerminalProxy);

  const committedProxyText = useAppStore((s) => s.forceProxyText);
  const committedDirectText = useAppStore((s) => s.forceDirectText);
  const committedAiSuite = useAppStore((s) => s.aiSuiteProxyEnabled);
  const rulesDraft = useAppStore((s) => s.rulesDraft);
  const setForceProxyText = useAppStore((s) => s.setForceProxyText);
  const setForceDirectText = useAppStore((s) => s.setForceDirectText);
  const setAiSuiteProxyEnabled = useAppStore((s) => s.setAiSuiteProxyEnabled);
  const rulesDirty = useAppStore((s) => s.rulesDirty);
  const applyCustomRules = useAppStore((s) => s.applyCustomRules);

  const visibleRules = visibleRulesDraft({
    rulesDraft,
    forceProxyText: committedProxyText,
    forceDirectText: committedDirectText,
    aiSuiteProxyEnabled: committedAiSuite,
  });
  const forceProxyText = visibleRules.forceProxyText;
  const forceDirectText = visibleRules.forceDirectText;
  const aiSuiteProxyEnabled = visibleRules.aiSuiteProxyEnabled;

  const [showRulesModal, setShowRulesModal] = useState(false);
  const [showPrivacy, setShowPrivacy] = useState(false);
  const privacy = useAppStore((s) => s.privacy);
  const [pendingConflictReview, setPendingConflictReview] =
    useState<RoutingConflictAnalysisResult | null>(null);
  const [pendingRulesConfirmation, setPendingRulesConfirmation] =
    useState<RulesSaveConfirmation | null>(null);
  const [savingRules, setSavingRules] = useState(false);

  const handleOpenConnections = useCallback(() => {
    setSettingsSubTab("connections");
    setActiveTab("settings");
  }, [setSettingsSubTab, setActiveTab]);

  useEffect(() => {
    if (!showRulesModal) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key !== "Escape") return;
      if (pendingConflictReview) {
        setPendingConflictReview(null);
      } else {
        setShowRulesModal(false);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [showRulesModal, pendingConflictReview]);

  const proxyRuleCount = useMemo(
    () => countCustomRules(parseCustomRuleLines(forceProxyText)),
    [forceProxyText],
  );
  const directRuleCount = useMemo(
    () => countCustomRules(parseCustomRuleLines(forceDirectText)),
    [forceDirectText],
  );
  const totalCustomRules = proxyRuleCount + directRuleCount;

  const displayMap = useMemo(() => getNodeDisplayMap(nodes), [nodes]);

  const activeNodeDisplay = useMemo(() => {
    if (selectedOutbound === null) return "出站待确认";
    if (selectedOutbound === VPN365) return "365VPN";
    if (nodes.length === 0) return "导入或添加节点";
    if (selectedOutbound === "auto") {
      const winnerLabel = resolveNodeDisplayName(
        nodes,
        autoWinnerNode,
        displayMap,
      );
      return winnerLabel ? `自动 · ${winnerLabel}` : "自动选择";
    }
    if (selectedOutbound === "direct") return "直连模式";
    return displayMap.get(selectedOutbound) ?? "自动选择";
  }, [nodes, selectedOutbound, autoWinnerNode, displayMap]);

  const activeLatency = useMemo(() => {
    if (selectedOutbound === null) return undefined;
    if (selectedOutbound === "auto") {
      if (!autoWinnerNode) return undefined;
      return nodes.find(
        (n) => n.tag === autoWinnerNode || n.id === autoWinnerNode,
      )?.latency;
    }
    return nodes.find(
      (n) => n.id === selectedOutbound || n.tag === selectedOutbound,
    )?.latency;
  }, [nodes, selectedOutbound, autoWinnerNode]);

  const commitSaveRules = async (confirmation?: RulesSaveConfirmation) => {
    if (savingRules) return;
    setSavingRules(true);
    try {
      const status = await applyCustomRules(confirmation);
      if (status === "needs_confirmation") {
        const latest = useAppStore.getState();
        const draft = visibleRulesDraft(latest);
        const analysis = analyzeRoutingRuleConflicts({
          ...draft,
          routingMode: latest.routingMode,
          selectedOutbound: latest.selectedOutbound,
          tunMode: latest.tunMode,
        });
        setPendingRulesConfirmation({
          ...draft,
          routingMode: latest.routingMode,
          selectedOutbound: latest.selectedOutbound,
          tunMode: latest.tunMode,
        });
        setPendingConflictReview(analysis.hasIssues ? analysis : null);
        return;
      }
      if (
        status === "applied" ||
        status === "saved_offline" ||
        status === "unchanged"
      ) {
        setPendingConflictReview(null);
        setPendingRulesConfirmation(null);
        setShowRulesModal(false);
      }
    } finally {
      setSavingRules(false);
    }
  };

  const handleSaveRules = async () => {
    if (savingRules) return;
    const latest = useAppStore.getState();
    const draft = visibleRulesDraft(latest);
    if (rulesDraftEqual(draft, confirmedRulesDraft(latest))) {
      await commitSaveRules();
      return;
    }
    const confirmation: RulesSaveConfirmation = {
      ...draft,
      routingMode: latest.routingMode,
      selectedOutbound: latest.selectedOutbound,
      tunMode: latest.tunMode,
    };
    const analysis = analyzeRoutingRuleConflicts(confirmation);
    if (analysis.hasIssues) {
      setPendingRulesConfirmation(confirmation);
      setPendingConflictReview(analysis);
      return;
    }
    await commitSaveRules();
  };

  return (
    <div className="flex h-full flex-col gap-2.5 overflow-hidden p-3.5 pl-2.5">
      {/* 1. 顶部主舞台：左液态电源与当前节点 / 右独立 1Hz 波形遥测 */}
      <div className="grid min-h-0 flex-1 grid-cols-12 gap-2.5">
        <div className="lg-card col-span-5 flex min-h-0 flex-col items-center justify-center overflow-y-auto rounded-[26px] px-4 py-3.5 text-center">
          <div className="relative flex items-center justify-center">
            {connected && (
              <span
                className={`pointer-events-none absolute h-[92px] w-[92px] rounded-full opacity-22 blur-md ${
                  tunMode ? "bg-violet-500" : "bg-[#3291ff]"
                }`}
              />
            )}
            <button
              type="button"
              disabled={connecting}
              onClick={() => void toggleConnection("window")}
              className={`relative flex h-[74px] w-[74px] items-center justify-center rounded-full cursor-pointer ${
                connecting
                  ? "lg-pill text-[#3291ff]"
                  : connected
                    ? tunMode
                      ? "lg-pill-violet"
                      : "lg-pill-brand"
                    : "lg-pill text-slate-400 hover:text-slate-700 dark:text-slate-300 dark:hover:text-white"
              }`}
            >
              {connecting ? (
                <Loader2 className="h-7 w-7 animate-spin" />
              ) : (
                <Power className="h-7 w-7" strokeWidth={2.2} />
              )}
            </button>
          </div>

          <div className="mt-3.5 flex items-center justify-center gap-1.5">
            <span className="text-[15px] font-bold tracking-tight text-slate-900 dark:text-white">
              {connecting
                ? "正在连接..."
                : connected
                  ? tunMode
                    ? "TUN 已连接"
                    : sysProxy
                      ? "代理已连接"
                      : "仅本地端口"
                  : "未连接"}
            </span>
            {connected && (
              <span
                className={`rounded-full px-2 py-0.5 font-mono text-[10px] font-semibold ${
                  tunMode
                    ? "bg-violet-500/12 text-violet-600 dark:text-violet-300"
                    : "bg-[#3291ff]/12 text-[#2484f6] dark:text-[#5ca8ff]"
                }`}
              >
                {tunMode ? "LayTun" : "7890"}
              </span>
            )}
          </div>

          {leakGuardIntercepting && !connected && (
            <div className="mt-2.5 w-full rounded-2xl bg-rose-500/10 px-3 py-2 text-left ring-1 ring-rose-500/20">
              <p className="text-[11px] leading-relaxed text-rose-800 dark:text-rose-200">
                断网保护拦截中（仅放行局域网）。
              </p>
              <div className="mt-1.5 flex gap-1.5">
                <button
                  type="button"
                  onClick={() => void connectCore()}
                  className="rounded-full bg-rose-600 px-3 py-1 text-[11px] font-semibold text-white cursor-pointer"
                >
                  重新连接
                </button>
                <button
                  type="button"
                  onClick={() => void releaseLeakGuard()}
                  className="lg-pill rounded-full px-3 py-1 text-[11px] font-semibold text-rose-700 dark:text-rose-300 cursor-pointer"
                >
                  解除保护
                </button>
              </div>
            </div>
          )}

          {pendingProtection && (
            <div className="mt-2.5 w-full rounded-2xl bg-amber-500/10 px-3 py-2 text-left ring-1 ring-amber-500/20">
              <p className="text-[11px] leading-relaxed text-amber-900 dark:text-amber-100">
                {pendingProtection.kind === "disconnect" && pendingProtection.armed
                  ? "断开后可继续保持拦截，或恢复直连。"
                  : pendingProtection.kind === "switch-to-sysproxy" && pendingProtection.armed
                    ? "切为系统代理将关闭 TUN，断网保护随之解除。"
                    : pendingProtection.kind === "disable-tun" && pendingProtection.armed
                      ? "关闭 TUN 后断网保护不再生效。"
                      : pendingProtection.kind === "direct"
                        ? "切到全局直连后流量不再经节点转发。"
                        : "活跃应用将改走本机网络，建议先确认。"}
                {pendingProtection.aiHits > 0
                  ? `（${pendingProtection.aiHits} 条 AI 连接活跃）`
                  : ""}
              </p>
              <div className="mt-1.5 flex flex-wrap gap-1.5">
                {pendingProtection.kind === "disconnect" && pendingProtection.armed ? (
                  <>
                    <button
                      type="button"
                      onClick={() => void confirmProtection("keep")}
                      className="rounded-full bg-amber-600 px-2.5 py-1 text-[11px] font-semibold text-white cursor-pointer"
                    >
                      保持拦截
                    </button>
                    <button
                      type="button"
                      onClick={() => void confirmProtection("release")}
                      className="lg-pill rounded-full px-2.5 py-1 text-[11px] font-semibold text-amber-800 dark:text-amber-200 cursor-pointer"
                    >
                      恢复直连
                    </button>
                  </>
                ) : (
                  <button
                    type="button"
                    onClick={() => void confirmProtection("keep")}
                    className="rounded-full bg-amber-600 px-3 py-1 text-[11px] font-semibold text-white cursor-pointer"
                  >
                    继续
                  </button>
                )}
                <button
                  type="button"
                  onClick={cancelProtection}
                  className="rounded-full px-2.5 py-1 text-[11px] font-semibold text-slate-500 hover:text-slate-800 dark:text-slate-400 cursor-pointer"
                >
                  取消
                </button>
              </div>
            </div>
          )}

          {elevatedOrphanBlocked && !connected && (
            <div className="mt-2.5 w-full rounded-2xl bg-amber-500/10 px-3 py-2 text-left ring-1 ring-amber-500/20">
              <p className="text-[11px] leading-relaxed text-amber-800 dark:text-amber-200">
                {ELEVATED_ORPHAN_MESSAGE}
              </p>
              <button
                type="button"
                onClick={() => void relaunchForElevatedOrphan()}
                className="mt-1.5 inline-flex items-center gap-1 rounded-full bg-amber-600 px-3 py-1 text-[11px] font-semibold text-white cursor-pointer"
              >
                <ShieldAlert className="h-3 w-3" />
                管理员身份重启
              </button>
            </div>
          )}

          <button
            type="button"
            onClick={() => setActiveTab("nodes")}
            className="lg-pill mt-3 inline-flex max-w-full items-center gap-1.5 rounded-full px-3.5 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 cursor-pointer"
          >
            <span className="truncate">{activeNodeDisplay}</span>
            {activeLatency !== undefined && activeLatency > 0 && (
              <span className="shrink-0 rounded-full bg-emerald-500/14 px-1.5 py-0.2 font-mono text-[10px] font-semibold text-emerald-600 dark:text-emerald-400">
                {activeLatency}ms
              </span>
            )}
            <ChevronRight className="h-3.5 w-3.5 shrink-0 opacity-45" />
          </button>
        </div>

        <TrafficMonitorCard
          connected={connected}
          onOpenConnections={handleOpenConnections}
        />
      </div>

      {/* 异常提醒胶囊（正常态完全隐藏） */}
      {proxyHijackedBy && (
        <div className="flex items-center justify-between rounded-full bg-amber-500/10 px-4 py-1.5 text-xs text-amber-800 ring-1 ring-amber-500/25 dark:text-amber-200">
          <div className="flex min-w-0 items-center gap-2">
            <AlertTriangle className="h-3.5 w-3.5 shrink-0 text-amber-500" />
            <span className="truncate font-medium">
              系统代理被外部更改（当前：{proxyHijackedBy}）
            </span>
          </div>
          <button
            type="button"
            onClick={() => void reclaimSystemProxy()}
            className="ml-2 flex shrink-0 items-center gap-1 rounded-full bg-amber-500 px-3 py-1 text-[11px] font-semibold text-white hover:bg-amber-600 cursor-pointer"
          >
            <RotateCcw className="h-3 w-3" />
            <span>恢复接管</span>
          </button>
        </div>
      )}

      {connected && (egressUnreachable || vpn365Warning) && (
        <div className="flex items-center justify-between rounded-full bg-amber-500/10 px-4 py-1.5 text-xs text-amber-800 ring-1 ring-amber-500/25 dark:text-amber-200">
          <div className="flex min-w-0 items-center gap-2">
            <AlertTriangle className="h-3.5 w-3.5 shrink-0 text-amber-500" />
            <span className="truncate font-medium">{vpn365Warning || "已连接，但当前出站探测不通"}</span>
          </div>
          <button
            type="button"
            onClick={() => void reloadCoreConfig()}
            className="ml-2 flex shrink-0 items-center gap-1 rounded-full bg-amber-500 px-3 py-1 text-[11px] font-semibold text-white hover:bg-amber-600 cursor-pointer"
          >
            <RotateCcw className="h-3 w-3" />
            <span>重新连接</span>
          </button>
        </div>
      )}

      {showPrivacy && <PrivacyDialog onClose={() => setShowPrivacy(false)} />}
      <div className="lg-track grid grid-cols-4 gap-1 rounded-full p-1">
        {ROUTING_MODES.map((m) => {
          const active = !privacy.enabled && routingMode === m.id;
          return (
            <button
              key={m.id}
              type="button"
              disabled={privacy.enabled}
              title={privacy.enabled ? "请先关闭严格隐私模式" : undefined}
              onClick={() => void setRoutingMode(m.id, "window")}
              className={`rounded-full py-1.5 text-xs font-semibold transition-all duration-150 cursor-pointer disabled:cursor-default disabled:opacity-50 ${
                active
                  ? "lg-lens text-slate-900 dark:text-white"
                  : "text-slate-500 hover:text-slate-800 dark:text-slate-400 dark:hover:text-slate-200"
              }`}
            >
              {m.label}
            </button>
          );
        })}
        <button type="button" onClick={() => setShowPrivacy(true)} aria-pressed={privacy.enabled}
          className={`flex cursor-pointer items-center justify-center gap-1 rounded-full py-1.5 text-xs font-semibold ${privacy.enabled ? "lg-pill-violet" : "text-slate-500 hover:text-violet-500 dark:text-slate-400"}`}>
          <ShieldCheck className="h-3.5 w-3.5" />严格隐私
        </button>
      </div>

      {/* 3. 对称双主控接管卡（消除原先三列拥挤感） */}
      <div className="grid grid-cols-2 gap-2.5">
        <div
          onClick={() => void toggleSysProxy("window")}
          role="button"
          tabIndex={0}
          onKeyDown={(e) => {
            if (e.key === "Enter" || e.key === " ") void toggleSysProxy("window");
          }}
          className="lg-card-interactive flex items-center justify-between rounded-[22px] px-4 py-2.5 cursor-pointer"
        >
          <div className="flex items-center gap-3">
            <div
              className={`flex h-9 w-9 items-center justify-center rounded-full transition-colors ${
                sysProxy
                  ? "lg-pill-brand"
                  : "lg-stage text-slate-500 dark:text-slate-400"
              }`}
            >
              <Globe className="h-4 w-4" />
            </div>
            <div>
              <div className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                系统代理
              </div>
              <div className="font-mono text-[10px] text-slate-400 dark:text-slate-500">
                127.0.0.1:7890
              </div>
            </div>
          </div>

          <div className="lg-switch" data-checked={sysProxy}>
            <div className="lg-switch-knob" />
          </div>
        </div>

        <div
          onClick={() => void toggleTunMode("window")}
          role="button"
          tabIndex={0}
          onKeyDown={(e) => {
            if (e.key === "Enter" || e.key === " ") void toggleTunMode("window");
          }}
          className="lg-card-interactive flex items-center justify-between rounded-[22px] px-4 py-2.5 cursor-pointer"
        >
          <div className="flex items-center gap-3">
            <div
              className={`flex h-9 w-9 items-center justify-center rounded-full transition-colors ${
                tunMode
                  ? "lg-pill-violet"
                  : "lg-stage text-slate-500 dark:text-slate-400"
              }`}
            >
              <Network className="h-4 w-4" />
            </div>
            <div>
              <div className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                TUN 模式
              </div>
              <div className="font-mono text-[10px] text-slate-400 dark:text-slate-500">
                LayTun 全局三层网卡
              </div>
            </div>
          </div>

          <div className="lg-switch" data-checked={tunMode} data-tone="violet">
            <div className="lg-switch-knob" />
          </div>
        </div>
      </div>

      {/* 4. 底部精简快捷条：自定义分流规则 + 终端代理命令（移除与左侧导航栏重复的诊断入口） */}
      <div className="grid grid-cols-12 gap-2.5">
        <button
          type="button"
          onClick={() => privacy.enabled ? setShowPrivacy(true) : setShowRulesModal(true)}
          className="lg-card-interactive col-span-7 flex items-center justify-between rounded-full px-3.5 py-2 cursor-pointer"
        >
          <div className="flex min-w-0 items-center gap-2.5">
            <div className="lg-stage flex h-7 w-7 shrink-0 items-center justify-center rounded-full text-slate-500 dark:text-slate-400">
              <ListFilter className="h-3.5 w-3.5" />
            </div>
            <span className="shrink-0 text-xs font-semibold text-slate-800 dark:text-slate-100">
              {privacy.enabled ? "直连例外" : "分流规则"}
            </span>
            {privacy.enabled ? (
              <span className="truncate text-[11px] text-slate-500 dark:text-slate-400">
                {privacy.apps.length} 组应用 · {privacy.exceptions ? privacy.exceptions.split("\n").length : 0} 条自定义
              </span>
            ) : totalCustomRules > 0 ? (
              <div className="flex items-center gap-1.5 overflow-hidden">
                {proxyRuleCount > 0 && (
                  <span className="shrink-0 rounded-full bg-[#3291ff]/12 px-2 py-0.5 font-mono text-[10px] font-semibold text-[#2484f6] dark:text-[#5ca8ff]">
                    代理 {proxyRuleCount}
                  </span>
                )}
                {directRuleCount > 0 && (
                  <span className="shrink-0 rounded-full bg-emerald-500/12 px-2 py-0.5 font-mono text-[10px] font-semibold text-emerald-600 dark:text-emerald-400">
                    直连 {directRuleCount}
                  </span>
                )}
              </div>
            ) : (
              <span className="truncate text-[11px] text-slate-400 dark:text-slate-500">
                {aiSuiteProxyEnabled ? "智能分流 · AI 加速" : "默认智能分流"}
              </span>
            )}
          </div>

          <div className="flex shrink-0 items-center gap-1 text-[11px] font-medium text-slate-400">
            {rulesDirty && !privacy.enabled && (
              <span className="h-1.5 w-1.5 rounded-full bg-amber-500" />
            )}
            <span>{rulesDirty && !privacy.enabled ? "待应用" : "编辑"}</span>
            <ChevronRight className="h-3.5 w-3.5" />
          </div>
        </button>

        <div className="lg-card col-span-5 flex items-center justify-between rounded-full py-1.5 pl-3 pr-2">
          <button
            type="button"
            onClick={() => void copyTerminalProxy()}
            className="group flex min-w-0 flex-1 items-center gap-2 text-left active:scale-[0.98] cursor-pointer"
          >
            <div className="lg-stage flex h-7 w-7 shrink-0 items-center justify-center rounded-full text-slate-500 transition group-hover:text-[#3291ff] dark:text-slate-400">
              <Terminal className="h-3.5 w-3.5" />
            </div>
            <span className="truncate text-xs font-semibold text-slate-800 dark:text-slate-100">
              终端命令
            </span>
            <Copy className="h-3 w-3 shrink-0 text-slate-400 transition group-hover:text-[#3291ff]" />
          </button>

          <div className="lg-track flex rounded-full p-0.5 text-[10px] font-semibold">
            {(["powershell", "cmd"] as const).map((sh) => (
              <button
                key={sh}
                type="button"
                onClick={() => setTerminalShell(sh)}
                className={`rounded-full px-2 py-0.5 transition cursor-pointer ${
                  terminalShell === sh
                    ? "lg-lens text-slate-900 dark:text-white"
                    : "text-slate-400 hover:text-slate-700 dark:hover:text-slate-200"
                }`}
              >
                {sh === "powershell" ? "PS" : "CMD"}
              </button>
            ))}
          </div>
        </div>
      </div>

      {/* 按需弹出的 Liquid Glass 自定义分流编辑窗 */}
      {showRulesModal && (
        <div
          onClick={() => {
            setPendingConflictReview(null);
            setShowRulesModal(false);
          }}
          className="lg-modal-backdrop fixed inset-0 z-40 flex items-center justify-center"
        >
          <div
            onClick={(e) => e.stopPropagation()}
            className="lg-modal flex h-[440px] w-[600px] flex-col rounded-[30px] p-5"
          >
            <div className="mb-3 flex items-center justify-between gap-2">
              <div className="min-w-0">
                <h3 className="text-sm font-bold text-slate-900 dark:text-white">
                  {pendingConflictReview ? "分流规则重叠确认" : "自定义分流规则"}
                </h3>
                <p className="truncate text-[11px] text-slate-400">
                  {pendingConflictReview
                    ? "确认后按现有优先级生效，不会改动您输入的规则"
                    : "支持域名、CIDR、Clash 语法与 .exe 进程名（直连优先于代理）"}
                </p>
              </div>

              <button
                type="button"
                onClick={() => {
                  setPendingConflictReview(null);
                  setShowRulesModal(false);
                }}
                className="flex h-8 w-8 shrink-0 items-center justify-center rounded-full text-slate-400 hover:bg-black/[0.05] hover:text-slate-600 dark:hover:bg-white/[0.08] cursor-pointer"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            {pendingConflictReview ? (
              <>
                <div className="min-h-0 flex-1 space-y-2.5 overflow-y-auto pr-1 text-xs">
                  {pendingConflictReview.modeNotes.length > 0 && (
                    <div className="rounded-[18px] bg-amber-500/10 px-3.5 py-2.5 text-[11px] text-amber-900 ring-1 ring-amber-500/25 dark:text-amber-200">
                      <div className="font-semibold">当前模式覆盖提示</div>
                      <ul className="mt-1 space-y-1">
                        {pendingConflictReview.modeNotes.map((note, idx) => (
                          <li key={idx}>• {note}</li>
                        ))}
                      </ul>
                    </div>
                  )}

                  {pendingConflictReview.definiteConflicts.length > 0 && (
                    <div className="space-y-2">
                      <div className="px-1 text-[11px] font-bold text-rose-600 dark:text-rose-400">
                        确定重叠（{pendingConflictReview.definiteConflicts.length} 项）
                      </div>
                      {pendingConflictReview.definiteConflicts.map((item) => (
                        <div
                          key={item.id}
                          className="lg-stage rounded-[18px] p-3"
                        >
                          <div className="font-semibold text-slate-800 dark:text-slate-100">
                            {item.summary}
                          </div>
                          <div className="mt-1 text-[11px] text-slate-500 dark:text-slate-400">
                            优先规则：{formatRuleSourceRef(item.winner)}
                          </div>
                          <div className="mt-0.5 text-[11px] text-slate-600 dark:text-slate-300">
                            路由：{item.routeImpact} · DNS：{item.dnsImpact}
                          </div>
                        </div>
                      ))}
                    </div>
                  )}

                  {pendingConflictReview.possibleConflicts.length > 0 && (
                    <div className="space-y-2">
                      <div className="px-1 text-[11px] font-bold text-amber-600 dark:text-amber-400">
                        可能重叠（{pendingConflictReview.possibleConflicts.length} 项）
                      </div>
                      {pendingConflictReview.possibleConflicts.map((item) => (
                        <div
                          key={item.id}
                          className="lg-stage rounded-[18px] p-3"
                        >
                          <div className="font-semibold text-slate-800 dark:text-slate-100">
                            {item.summary}
                          </div>
                          <div className="mt-1 text-[11px] text-slate-600 dark:text-slate-300">
                            路由：{item.routeImpact} · DNS：{item.dnsImpact}
                          </div>
                        </div>
                      ))}
                    </div>
                  )}

                  <p className="px-1 text-[10px] text-slate-400">
                    {pendingConflictReview.disclaimer}
                  </p>
                </div>

                <div className="mt-3.5 flex items-center justify-end gap-2">
                  <button
                    type="button"
                    onClick={() => setPendingConflictReview(null)}
                    className="lg-pill rounded-full px-4 py-2 text-xs font-medium text-slate-600 dark:text-slate-300 cursor-pointer"
                  >
                    返回编辑
                  </button>
                  <button
                    type="button"
                    disabled={connecting || savingRules}
                    onClick={() =>
                      void commitSaveRules(pendingRulesConfirmation ?? undefined)
                    }
                    className="lg-pill-brand flex items-center gap-1.5 rounded-full px-4 py-2 text-xs font-semibold disabled:opacity-50 cursor-pointer"
                  >
                    <Check className="h-3.5 w-3.5" />
                    <span>继续应用</span>
                  </button>
                </div>
              </>
            ) : (
              <>
                <div className="grid min-h-0 flex-1 grid-cols-2 gap-3">
                  <div className="lg-stage flex min-h-0 flex-col rounded-[20px] p-3">
                    <div className="mb-2 flex items-center justify-between px-1">
                      <span className="text-xs font-semibold text-slate-700 dark:text-slate-200">
                        强制代理
                      </span>
                      {proxyRuleCount > 0 && (
                        <span className="rounded-full bg-[#3291ff]/12 px-2 py-0.5 font-mono text-[10px] font-semibold text-[#2484f6] dark:text-[#5ca8ff]">
                          {proxyRuleCount}
                        </span>
                      )}
                    </div>
                    <textarea
                      value={forceProxyText}
                      onChange={(e) => setForceProxyText(e.target.value)}
                      spellCheck={false}
                      placeholder={"openai.com\n1.1.1.1/32\nfull:api.example.com\ncursor.exe"}
                      className="min-h-0 flex-1 resize-none bg-transparent px-1 font-mono text-xs leading-relaxed text-slate-800 placeholder:text-slate-400/60 focus:outline-none dark:text-slate-200 dark:placeholder:text-slate-600 select-text"
                    />
                  </div>

                  <div className="lg-stage flex min-h-0 flex-col rounded-[20px] p-3">
                    <div className="mb-2 flex items-center justify-between px-1">
                      <span className="text-xs font-semibold text-slate-700 dark:text-slate-200">
                        强制直连
                      </span>
                      {directRuleCount > 0 && (
                        <span className="rounded-full bg-emerald-500/12 px-2 py-0.5 font-mono text-[10px] font-semibold text-emerald-600 dark:text-emerald-400">
                          {directRuleCount}
                        </span>
                      )}
                    </div>
                    <textarea
                      value={forceDirectText}
                      onChange={(e) => setForceDirectText(e.target.value)}
                      spellCheck={false}
                      placeholder={"qq.com\n10.8.0.0/16\nkeyword:corp\nWeChat.exe"}
                      className="min-h-0 flex-1 resize-none bg-transparent px-1 font-mono text-xs leading-relaxed text-slate-800 placeholder:text-slate-400/60 focus:outline-none dark:text-slate-200 dark:placeholder:text-slate-600 select-text"
                    />
                  </div>
                </div>

                <button
                  type="button"
                  onClick={() => setAiSuiteProxyEnabled(!aiSuiteProxyEnabled)}
                  className="lg-stage mt-3 flex items-center justify-between rounded-[18px] px-3.5 py-2.5 text-left transition hover:bg-black/[0.06] dark:hover:bg-white/[0.08] cursor-pointer"
                >
                  <div className="min-w-0 pr-3">
                    <div className="text-xs font-semibold text-slate-800 dark:text-slate-100">
                      内置 AI 套件加速
                    </div>
                    <div className="truncate text-[10.5px] text-slate-400">
                      AI 核心域名走代理防掉登录 · 编码客户端国内直连、海外自动代理
                    </div>
                  </div>
                  <div className="lg-switch" data-checked={aiSuiteProxyEnabled}>
                    <div className="lg-switch-knob" />
                  </div>
                </button>

                <div className="mt-3.5 flex items-center justify-end gap-2">
                  <button
                    type="button"
                    onClick={() => setShowRulesModal(false)}
                    className="lg-pill rounded-full px-4 py-2 text-xs font-medium text-slate-600 dark:text-slate-300 cursor-pointer"
                  >
                    关闭
                  </button>
                  <button
                    type="button"
                    disabled={connecting || savingRules}
                    onClick={() => void handleSaveRules()}
                    className="lg-pill-brand flex items-center gap-1.5 rounded-full px-4 py-2 text-xs font-semibold disabled:opacity-50 cursor-pointer"
                  >
                    <Check className="h-3.5 w-3.5" />
                    <span>
                      {rulesDirty ? (connected ? "保存并生效" : "保存") : "保存"}
                    </span>
                  </button>
                </div>
              </>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
