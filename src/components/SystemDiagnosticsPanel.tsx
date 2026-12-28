import {
  AlertCircle,
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  HelpCircle,
  Info,
  Loader2,
  RotateCw,
  Shield,
  Square,
  Stethoscope,
} from "lucide-react";
import { useCallback, useLayoutEffect, useMemo, useRef, useState } from "react";
import type { EnvProbeCoordinator } from "../lib/envCheck";
import {
  DEFAULT_DIAGNOSTIC_GROUPS,
  DIAGNOSTIC_GROUP_TITLES,
  createSystemDiagnosticsCoordinator,
  evaluateDiagnosticGroup,
  type DiagnosticCompareContext,
  type DiagnosticGroupId,
  type DiagnosticVerdict,
  type SystemDiagnosticsState,
} from "../lib/systemDiagnostics";
import { isTauriRuntime, runSystemDiagnosticsGroup } from "../lib/tauriBridge";

function formatClock(ts: number | null): string {
  if (!ts || !Number.isFinite(ts)) return "未检测";
  return new Date(ts).toTimeString().slice(0, 8);
}

function verdictStyle(verdict: DiagnosticVerdict): string {
  switch (verdict) {
    case "normal":
      return "bg-emerald-500/12 text-emerald-700 dark:text-emerald-300";
    case "attention":
      return "bg-amber-500/14 text-amber-700 dark:text-amber-300";
    case "confirmed_conflict":
      return "bg-rose-500/14 text-rose-700 dark:text-rose-300";
    case "unconfirmed":
      return "bg-slate-500/14 text-slate-600 dark:text-slate-300";
    default:
      return "lg-stage text-slate-600 dark:text-slate-300";
  }
}

function VerdictIcon({ verdict }: { verdict: DiagnosticVerdict }) {
  switch (verdict) {
    case "normal":
      return <CheckCircle2 className="h-3.5 w-3.5 shrink-0 text-emerald-500" />;
    case "attention":
      return <AlertTriangle className="h-3.5 w-3.5 shrink-0 text-amber-500" />;
    case "confirmed_conflict":
      return <AlertCircle className="h-3.5 w-3.5 shrink-0 text-rose-500" />;
    case "unconfirmed":
      return <HelpCircle className="h-3.5 w-3.5 shrink-0 text-slate-400" />;
    default:
      return <Info className="h-3.5 w-3.5 shrink-0 text-[#3291ff]" />;
  }
}

export interface SystemDiagnosticsPanelProps {
  contextKey: string;
  compareContext: DiagnosticCompareContext;
  contextCoordinator: EnvProbeCoordinator;
  invalidationToken: number;
}

export function SystemDiagnosticsPanel({
  contextKey,
  compareContext,
  contextCoordinator,
  invalidationToken,
}: SystemDiagnosticsPanelProps) {
  const desktopSupported = isTauriRuntime();
  const [panelOpen, setPanelOpen] = useState(false);
  const [securityOpen, setSecurityOpen] = useState(false);
  const [expandedGroup, setExpandedGroup] = useState<DiagnosticGroupId | null>(
    null,
  );
  const coordinatorRef = useRef<ReturnType<
    typeof createSystemDiagnosticsCoordinator
  > | null>(null);
  const [diagState, setDiagState] = useState<SystemDiagnosticsState | null>(
    null,
  );
  const mountedRef = useRef(true);
  const prevContextRef = useRef(contextKey);
  const prevTokenRef = useRef(invalidationToken);
  const contextSeqRef = useRef(0);
  const liveContextKeyRef = useRef(contextKey);
  liveContextKeyRef.current = contextKey;

  const buildCoordinator = useCallback(
    () =>
      createSystemDiagnosticsCoordinator({
        concurrencyLimit: 2,
        groupTimeoutMs: 3000,
        batchTimeoutMs: 10_000,
        invokeGroup: (group) => runSystemDiagnosticsGroup(group),
        onChange: (next) => {
          if (!mountedRef.current) return;
          if (
            next.contextKey !== null &&
            !contextCoordinator.canCommit(
              contextSeqRef.current,
              liveContextKeyRef.current,
            )
          ) {
            return;
          }
          setDiagState(next);
        },
      }),
    [contextCoordinator],
  );

  useLayoutEffect(() => {
    mountedRef.current = true;
    const coord = buildCoordinator();
    coordinatorRef.current = coord;
    setDiagState(coord.getState());
    return () => {
      mountedRef.current = false;
      contextCoordinator.invalidate();
      coord.dispose();
      if (coordinatorRef.current === coord) {
        coordinatorRef.current = null;
      }
    };
  }, [buildCoordinator, contextCoordinator]);

  // Any change to context (connect/disconnect/node/mode/configVersion/rollback) or manual fix invalidates old run
  useLayoutEffect(() => {
    if (
      prevContextRef.current !== contextKey ||
      prevTokenRef.current !== invalidationToken
    ) {
      prevContextRef.current = contextKey;
      prevTokenRef.current = invalidationToken;
      contextCoordinator.invalidate();
      coordinatorRef.current?.invalidate();
    }
  }, [contextKey, invalidationToken, contextCoordinator]);

  const handleStartBatch = () => {
    const coord = coordinatorRef.current;
    if (!coord) return;
    if (!desktopSupported) {
      setPanelOpen(true);
      return;
    }
    if (coord.getState().phase === "running") return;
    contextSeqRef.current = contextCoordinator.begin(contextKey);
    const started = coord.startBatch(contextKey, DEFAULT_DIAGNOSTIC_GROUPS);
    if (started) {
      setPanelOpen(true);
    }
  };

  const handleCancel = () => {
    contextCoordinator.invalidate();
    coordinatorRef.current?.cancel();
  };

  const handleRetryGroup = (group: DiagnosticGroupId) => {
    const coord = coordinatorRef.current;
    if (!coord || !desktopSupported) return;
    contextSeqRef.current = contextCoordinator.begin(contextKey);
    coord.retryGroup(group, contextKey);
  };

  const handleReadSecurity = () => {
    const coord = coordinatorRef.current;
    if (!coord || !desktopSupported) return;
    setSecurityOpen(true);
    contextSeqRef.current = contextCoordinator.begin(contextKey);
    coord.readSecurityGroup(contextKey);
  };

  const evaluations = useMemo(() => {
    if (!diagState) return [];
    return DEFAULT_DIAGNOSTIC_GROUPS.map((g) => {
      const slot = diagState.groups[g];
      if (!slot.envelope || slot.invalidated || !slot.comparisonValid) {
        return {
          group: g,
          slot,
          eval: null,
        };
      }
      return {
        group: g,
        slot,
        eval: evaluateDiagnosticGroup(slot.envelope, compareContext),
      };
    });
  }, [diagState, compareContext]);

  const securitySlot = diagState?.groups.security ?? null;
  const securityEval = useMemo(() => {
    if (
      !securitySlot ||
      !securitySlot.envelope ||
      securitySlot.invalidated ||
      !securitySlot.comparisonValid
    ) {
      return null;
    }
    return evaluateDiagnosticGroup(securitySlot.envelope, compareContext);
  }, [securitySlot, compareContext]);

  const anyInvalidated = useMemo(() => {
    if (!diagState) return false;
    if (securitySlot?.invalidated) return true;
    return DEFAULT_DIAGNOSTIC_GROUPS.some((g) => diagState.groups[g].invalidated);
  }, [diagState, securitySlot]);

  const summaryBadgeText = useMemo(() => {
    if (!desktopSupported) return "仅桌面端可用";
    if (!diagState || diagState.phase === "idle") return "未检测";
    if (diagState.phase === "running") return "检测中";
    let attention = 0;
    let conflicts = 0;
    let unconfirmed = 0;
    let invalidated = 0;
    for (const row of evaluations) {
      if (row.slot.invalidated) {
        invalidated += 1;
        continue;
      }
      if (!row.eval) continue;
      if (row.eval.verdict === "confirmed_conflict") conflicts += 1;
      else if (row.eval.verdict === "attention") attention += 1;
      else if (row.eval.verdict === "unconfirmed") unconfirmed += 1;
    }
    if (securitySlot?.invalidated) invalidated += 1;
    if (diagState.phase === "invalidated" && conflicts === 0 && attention === 0 && unconfirmed === 0) {
      return "已失效";
    }
    const parts: string[] = [];
    if (conflicts > 0) parts.push(`${conflicts} 项冲突`);
    if (attention > 0) parts.push(`${attention} 项需关注`);
    if (unconfirmed > 0) parts.push(`${unconfirmed} 项未确认`);
    if (invalidated > 0) parts.push(`${invalidated} 项已失效`);
    return parts.length > 0 ? parts.join(" · ") : "已完成";
  }, [desktopSupported, diagState, evaluations, securitySlot]);

  const isRunning = diagState?.phase === "running";
  const hasAnySnapshot =
    evaluations.some((r) => r.slot.envelope !== null) ||
    Boolean(securitySlot?.envelope);

  return (
    <div className="lg-card rounded-[22px] p-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <button
          type="button"
          aria-expanded={panelOpen}
          onClick={() => setPanelOpen((v) => !v)}
          className="flex min-w-0 flex-1 items-center gap-2 text-left cursor-pointer"
        >
          {panelOpen ? (
            <ChevronDown className="h-3.5 w-3.5 shrink-0 text-slate-400" />
          ) : (
            <ChevronRight className="h-3.5 w-3.5 shrink-0 text-slate-400" />
          )}
          <Stethoscope className="h-3.5 w-3.5 shrink-0 text-[#3291ff]" />
          <span className="shrink-0 text-xs font-semibold text-slate-800 dark:text-slate-100">
            本机诊断
          </span>
          <span className="shrink-0 font-mono text-[10.5px] text-slate-400">
            {formatClock(diagState?.lastSampledAt ?? null)}
          </span>
          <span className="min-w-0 truncate rounded-full bg-slate-500/10 px-2 py-0.5 text-[10px] font-medium text-slate-600 dark:text-slate-300">
            {summaryBadgeText}
          </span>
        </button>

        <div className="flex shrink-0 items-center gap-1.5">
          {isRunning && (
            <button
              type="button"
              onClick={handleCancel}
              className="lg-pill flex h-7 items-center gap-1 rounded-full px-2.5 text-[11px] font-semibold text-slate-600 dark:text-slate-300 cursor-pointer"
            >
              <Square className="h-3 w-3" />
              <span>取消</span>
            </button>
          )}
          <button
            type="button"
            disabled={!desktopSupported || isRunning}
            onClick={handleStartBatch}
            className="lg-pill flex h-7 items-center gap-1.5 rounded-full px-3 text-[11px] font-semibold text-[#2484f6] disabled:opacity-45 dark:text-[#66b0ff] cursor-pointer"
          >
            {isRunning && <Loader2 className="h-3 w-3 animate-spin" />}
            <span>{hasAnySnapshot ? "重新检查" : "开始检查"}</span>
          </button>
        </div>
      </div>

      {panelOpen && (
        <div className="mt-2.5 space-y-1.5 border-t border-slate-200/60 pt-2.5 dark:border-white/8">
          {!desktopSupported ? (
            <div className="lg-stage rounded-[14px] px-3 py-2 text-[11px] text-slate-600 dark:text-slate-300">
              仅桌面端可用：浏览器预览环境不读取 Windows 本机状态，也不展示示例诊断值。
            </div>
          ) : (
            <>
              {anyInvalidated && (
                <div className="rounded-[12px] bg-amber-500/10 px-3 py-1.5 text-[10.5px] text-amber-700 dark:text-amber-300">
                  连接上下文或配置已变化，未重测的旧结果已失效且不参与当前汇总，请重新检查。
                </div>
              )}

              <div className="text-[10.5px] text-slate-400">
                仅在本地只读采集并保留于当前页面内存；不联网、不改系统、不写入导出报告或剪贴板。
              </div>

              <div className="space-y-1">
                {evaluations.map(({ group, slot, eval: item }) => {
                  const isExpanded = expandedGroup === group;
                  const isRowInvalidated = slot.invalidated && !slot.loading;
                  return (
                    <div key={group} className="lg-stage rounded-[14px] px-2.5 py-1.5">
                      <div className="flex items-start justify-between gap-2">
                        <button
                          type="button"
                          aria-expanded={isExpanded}
                          onClick={() =>
                            setExpandedGroup(isExpanded ? null : group)
                          }
                          className="flex min-w-0 flex-1 items-start gap-2 text-left cursor-pointer"
                        >
                          {slot.loading ? (
                            <Loader2 className="mt-0.5 h-3.5 w-3.5 shrink-0 animate-spin text-[#3291ff]" />
                          ) : isRowInvalidated ? (
                            <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-amber-500" />
                          ) : item ? (
                            <span className="mt-0.5">
                              <VerdictIcon verdict={item.verdict} />
                            </span>
                          ) : (
                            <ChevronRight className="mt-0.5 h-3.5 w-3.5 shrink-0 text-slate-400" />
                          )}
                          <div className="min-w-0 flex-1">
                            <div className="flex flex-wrap items-center gap-1.5">
                              <span className="text-[11px] font-semibold text-slate-800 dark:text-slate-100">
                                {DIAGNOSTIC_GROUP_TITLES[group]}
                              </span>
                              {isRowInvalidated ? (
                                <span className="rounded-full bg-amber-500/14 px-1.5 py-0.5 text-[9.5px] font-semibold text-amber-700 dark:text-amber-300">
                                  已失效
                                </span>
                              ) : item ? (
                                <span
                                  className={`rounded-full px-1.5 py-0.5 text-[9.5px] font-semibold ${verdictStyle(item.verdict)}`}
                                >
                                  {item.verdictLabel}
                                </span>
                              ) : slot.loading ? (
                                <span className="text-[10px] text-[#2484f6] dark:text-[#66b0ff]">
                                  检测中
                                </span>
                              ) : (
                                <span className="text-[10px] text-slate-400">
                                  未检测
                                </span>
                              )}
                            </div>
                            {isRowInvalidated ? (
                              <div className="mt-0.5 break-words text-[10.5px] leading-snug text-amber-700/85 dark:text-amber-300/85">
                                上下文已变更或检查已取消，旧结果已失效，请重新检查
                              </div>
                            ) : item ? (
                              <div className="mt-0.5 break-words text-[10.5px] leading-snug text-slate-500 dark:text-slate-400">
                                {item.headline}
                              </div>
                            ) : null}
                          </div>
                        </button>

                        <button
                          type="button"
                          disabled={slot.loading}
                          onClick={() => handleRetryGroup(group)}
                          title={`重试${DIAGNOSTIC_GROUP_TITLES[group]}`}
                          aria-label={`重试${DIAGNOSTIC_GROUP_TITLES[group]}`}
                          className="lg-pill flex h-6 shrink-0 items-center gap-1 rounded-full px-2 text-[10px] font-medium text-slate-500 disabled:opacity-40 hover:text-slate-800 dark:text-slate-400 dark:hover:text-slate-200 cursor-pointer"
                        >
                          <RotateCw className="h-2.5 w-2.5" />
                          <span>重试</span>
                        </button>
                      </div>

                      {isExpanded && !isRowInvalidated && item && (
                        <div className="mt-2 space-y-1 border-t border-slate-200/50 pt-1.5 text-[10.5px] leading-relaxed text-slate-600 dark:border-white/8 dark:text-slate-300">
                          <div className="break-words text-[10px] text-slate-400">
                            来源：{item.sourceLabel}
                            {slot.envelope?.queueWaitMs !== undefined &&
                            slot.envelope?.durationMs !== undefined
                              ? ` · 队列 ${slot.envelope.queueWaitMs}ms · 执行 ${slot.envelope.durationMs}ms`
                              : ""}
                            {item.reasonCode ? ` · 原因码 ${item.reasonCode}` : ""}
                          </div>
                          {item.details.map((line, i) => (
                            <div key={i} className="break-words">
                              · {line}
                            </div>
                          ))}
                          {item.nextSteps.length > 0 && (
                            <div className="pt-0.5 text-[10px] text-slate-500 dark:text-slate-400">
                              建议：{item.nextSteps.join(" ")}
                            </div>
                          )}
                        </div>
                      )}
                      {isExpanded && isRowInvalidated && (
                        <div className="mt-2 border-t border-slate-200/50 pt-1.5 text-[10.5px] text-amber-700/85 dark:border-white/8 dark:text-amber-300/85">
                          旧采样来自先前上下文（{formatClock(slot.envelope?.sampledAt ?? null)}），不参与当前结论与汇总。请点击右上角「重试」或「重新检查」。
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>

              {/* 可选 B4：安全状态需单独展开并手动点击读取，不并入默认批量检查 */}
              <div className="lg-stage rounded-[14px] px-2.5 py-2">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <button
                    type="button"
                    aria-expanded={securityOpen}
                    onClick={() => setSecurityOpen((v) => !v)}
                    className="flex min-w-0 items-center gap-1.5 text-left text-[11px] font-semibold text-slate-700 dark:text-slate-200 cursor-pointer"
                  >
                    {securityOpen ? (
                      <ChevronDown className="h-3.5 w-3.5 shrink-0 text-slate-400" />
                    ) : (
                      <ChevronRight className="h-3.5 w-3.5 shrink-0 text-slate-400" />
                    )}
                    <Shield className="h-3.5 w-3.5 shrink-0 text-indigo-500" />
                    <span>可选系统安全状态（Secure Boot / Defender / BitLocker）</span>
                  </button>

                  {securityOpen && (
                    <button
                      type="button"
                      disabled={securitySlot?.loading}
                      onClick={handleReadSecurity}
                      className="lg-pill flex h-6 shrink-0 items-center gap-1 rounded-full px-2.5 text-[10px] font-semibold text-indigo-600 disabled:opacity-45 dark:text-indigo-300 cursor-pointer"
                    >
                      {securitySlot?.loading && (
                        <Loader2 className="h-2.5 w-2.5 animate-spin" />
                      )}
                      <span>
                        {securitySlot?.envelope ? "重新读取" : "读取安全状态"}
                      </span>
                    </button>
                  )}
                </div>

                {securityOpen && (
                  <div className="mt-1.5 space-y-1 text-[10.5px] leading-relaxed text-slate-600 dark:text-slate-300">
                    {securitySlot?.invalidated && !securitySlot.loading ? (
                      <div className="flex flex-wrap items-center gap-1.5 text-amber-700 dark:text-amber-300">
                        <AlertTriangle className="h-3.5 w-3.5 shrink-0 text-amber-500" />
                        <span className="rounded-full bg-amber-500/14 px-1.5 py-0.5 text-[9.5px] font-semibold">
                          已失效
                        </span>
                        <span className="break-words">
                          上下文已变更或检查已取消，旧安全状态结果已失效，请点击「重新读取」。
                        </span>
                      </div>
                    ) : !securityEval ? (
                      <div className="text-slate-400">
                        默认不读取；展开后点击「读取安全状态」按需获取只读摘要，不触发提权。
                      </div>
                    ) : (
                      <>
                        <div className="flex flex-wrap items-center gap-1.5">
                          <VerdictIcon verdict={securityEval.verdict} />
                          <span
                            className={`rounded-full px-1.5 py-0.5 text-[9.5px] font-semibold ${verdictStyle(securityEval.verdict)}`}
                          >
                            {securityEval.verdictLabel}
                          </span>
                          <span className="break-words text-slate-700 dark:text-slate-200">
                            {securityEval.headline}
                          </span>
                        </div>
                        {securityEval.details.map((line, i) => (
                          <div key={i} className="break-words">
                            · {line}
                          </div>
                        ))}
                      </>
                    )}
                  </div>
                )}
              </div>
            </>
          )}
        </div>
      )}
    </div>
  );
}
