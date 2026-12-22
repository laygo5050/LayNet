import { Ban, Search, Trash2, X } from "lucide-react";
import { memo, useEffect, useMemo, useState } from "react";
import { ADBLOCK_RULE_SETS } from "../lib/configBuilder";
import { extractProcessName, formatBytes } from "../lib/formatters";
import { getNodeDisplayMap, resolveNodeDisplayName } from "../lib/uriParser";
import { useAppStore } from "../store/useAppStore";
import { useTelemetryStore } from "../store/useTelemetryStore";
import type { ClashConnection, Hy2BbrProfile } from "../types/proxy";

const INITIAL_RENDER_LIMIT = 80;

function isRejectedConnection(conn: ClashConnection): boolean {
  const chains = Array.isArray(conn.chains) ? conn.chains : [];
  for (let i = 0; i < chains.length; i++) {
    const c = (chains[i] ?? "").toLowerCase();
    if (c === "reject" || c === "block") return true;
  }
  const lowerRule = `${conn.rule ?? ""} ${conn.rulePayload ?? ""}`.toLowerCase();
  return (
    lowerRule.includes("reject") ||
    ADBLOCK_RULE_SETS.some((ruleSet) => lowerRule.includes(ruleSet.tag))
  );
}

const BRUTAL_PRESETS: readonly {
  label: string;
  down: number;
  up: number;
  bbrProfile?: Hy2BbrProfile;
  title: string;
}[] = [
  {
    label: "BBR",
    down: 0,
    up: 0,
    bbrProfile: "standard",
    title: "BBR 标准自适应拥塞控制：温和适配物理带宽",
  },
  {
    label: "BBR+",
    down: 0,
    up: 0,
    bbrProfile: "aggressive",
    title: "BBR 激进拥塞控制（推荐跨国高延迟线路）：更快探测带宽并抗丢包",
  },
  {
    label: "100M",
    down: 100,
    up: 50,
    title: "Brutal ↓100 / ↑50 Mbps（适配百兆端口 VPS）",
  },
  {
    label: "500M",
    down: 500,
    up: 50,
    title: "Brutal ↓500 / ↑50 Mbps（适配 500M~1000M 宽带）",
  },
];

const ConnectionRow = memo(function ConnectionRow({
  proc,
  target,
  ruleTitle,
  ruleText,
  outboundLabel,
  tone,
  totalBytes,
}: {
  proc: string;
  target: string;
  ruleTitle: string;
  ruleText: string;
  outboundLabel: string;
  tone: "rejected" | "direct" | "proxy";
  totalBytes: number;
}) {
  const pillClass =
    tone === "rejected"
      ? "bg-rose-500/12 text-rose-600 dark:text-rose-400"
      : tone === "direct"
        ? "bg-emerald-500/12 text-emerald-600 dark:text-emerald-400"
        : "bg-[#3291ff]/12 text-[#2484f6] dark:text-[#66b0ff]";

  return (
    <div className="flex items-center justify-between gap-2 rounded-full px-3 py-1.5 text-[11px] transition hover:bg-black/[0.035] dark:hover:bg-white/[0.04]">
      <div className="flex min-w-0 flex-1 items-center gap-2">
        <span className="lg-stage shrink-0 rounded-full px-2 py-0.5 font-mono text-[10px] font-semibold text-slate-600 dark:text-slate-300">
          {proc}
        </span>
        <span
          className="truncate font-mono text-slate-700 dark:text-slate-200"
          title={target}
        >
          {target}
        </span>
      </div>

      <div className="flex shrink-0 items-center gap-2">
        <span
          className="max-w-[125px] truncate font-mono text-[10px] text-slate-400"
          title={ruleTitle}
        >
          {ruleText}
        </span>

        <span
          className={`rounded-full px-2.5 py-0.5 font-mono text-[10px] font-semibold ${pillClass}`}
        >
          {outboundLabel}
        </span>

        <span className="w-14 text-right font-mono text-[10px] tabular-nums text-slate-400">
          {formatBytes(totalBytes)}
        </span>
      </div>
    </div>
  );
});

export function SettingsView() {
  const connected = useAppStore((s) => s.connected);
  const connecting = useAppStore((s) => s.connecting);
  const autostartEnabled = useAppStore((s) => s.autostartEnabled);
  const autostartBusy = useAppStore((s) => s.autostartBusy);
  const toggleAutostart = useAppStore((s) => s.toggleAutostart);
  const autoRestoreConnect = useAppStore((s) => s.autoRestoreConnect);
  const setAutoRestoreConnect = useAppStore((s) => s.setAutoRestoreConnect);
  const autoRefreshSubs = useAppStore((s) => s.autoRefreshSubs);
  const setAutoRefreshSubs = useAppStore((s) => s.setAutoRefreshSubs);
  const dnsLeakProtection = useAppStore((s) => s.dnsLeakProtection);
  const fakeIpEnabled = useAppStore((s) => s.fakeIpEnabled);
  const tunMode = useAppStore((s) => s.tunMode);
  const setDnsLeakProtection = useAppStore((s) => s.setDnsLeakProtection);
  const setFakeIpEnabled = useAppStore((s) => s.setFakeIpEnabled);
  const adBlockEnabled = useAppStore((s) => s.adBlockEnabled);
  const setAdBlockEnabled = useAppStore((s) => s.setAdBlockEnabled);
  const leakGuard = useAppStore((s) => s.leakGuard);
  const setLeakGuard = useAppStore((s) => s.setLeakGuard);
  const leakGuardIntercepting = useAppStore((s) => s.leakGuardIntercepting);
  const exitLock = useAppStore((s) => s.exitLock);
  const strictPrivacy = useAppStore((s) => s.privacy.enabled);
  const setExitLock = useAppStore((s) => s.setExitLock);
  const brutalDownMbps = useAppStore((s) => s.brutalDownMbps);
  const brutalUpMbps = useAppStore((s) => s.brutalUpMbps);
  const hy2BbrProfile = useAppStore((s) => s.hy2BbrProfile);
  const setBrutalBandwidth = useAppStore((s) => s.setBrutalBandwidth);

  const [customOpen, setCustomOpen] = useState(false);
  const [draftDown, setDraftDown] = useState("");
  const [draftUp, setDraftUp] = useState("");
  const [showAllConns, setShowAllConns] = useState(false);

  const activePreset =
    BRUTAL_PRESETS.find((p) =>
      p.down === 0
        ? (brutalDownMbps <= 0 || brutalUpMbps <= 0) &&
          (p.bbrProfile === "aggressive"
            ? hy2BbrProfile === "aggressive"
            : hy2BbrProfile !== "aggressive")
        : p.down === brutalDownMbps && p.up === brutalUpMbps,
    )?.label ?? null;

  const nodes = useAppStore((s) => s.nodes);
  const connections = useTelemetryStore((s) => s.connections);
  const connectionCount = useTelemetryStore((s) => s.connectionCount);
  const closeAllConnections = useAppStore((s) => s.closeAllConnections);
  const logs = useTelemetryStore((s) => s.logs);
  const clearLogs = useAppStore((s) => s.clearLogs);
  const panelTab = useAppStore((s) => s.settingsSubTab);
  const setPanelTab = useAppStore((s) => s.setSettingsSubTab);

  const [filterText, setFilterText] = useState("");
  const [logLevel, setLogLevel] = useState<"all" | "info" | "warning" | "error">(
    "all",
  );

  useEffect(() => {
    setShowAllConns(false);
  }, [panelTab, filterText]);

  const displayMap = useMemo(() => getNodeDisplayMap(nodes), [nodes]);

  const filteredConnections = useMemo(() => {
    const q = filterText.trim().toLowerCase();
    if (!q) return connections;
    return connections.filter((c) => {
      const chains = Array.isArray(c.chains) ? c.chains : [];
      const proc = extractProcessName(
        c.metadata?.processPath,
        c.metadata?.process,
      ).toLowerCase();
      const target = (
        c.metadata?.host ||
        c.metadata?.destinationIP ||
        ""
      ).toLowerCase();
      const rule = `${c.rule ?? ""} ${c.rulePayload ?? ""}`.toLowerCase();
      const chainLabels = chains
        .map((ch) => resolveNodeDisplayName(nodes, ch, displayMap) ?? ch)
        .join(" ")
        .toLowerCase();
      const rawChain = chains.join(" ").toLowerCase();
      const isRejected = isRejectedConnection(c);
      return (
        proc.includes(q) ||
        target.includes(q) ||
        rule.includes(q) ||
        chainLabels.includes(q) ||
        rawChain.includes(q) ||
        (isRejected &&
          ("已拦截".includes(q) || "拦截".includes(q) || "reject".includes(q)))
      );
    });
  }, [connections, filterText, nodes, displayMap]);

  const visibleConnections = useMemo(
    () =>
      showAllConns || filteredConnections.length <= INITIAL_RENDER_LIMIT
        ? filteredConnections
        : filteredConnections.slice(0, INITIAL_RENDER_LIMIT),
    [filteredConnections, showAllConns],
  );

  const filteredLogs = useMemo(() => {
    const q = filterText.trim().toLowerCase();
    return logs.filter((l) => {
      if (logLevel !== "all" && l.type !== logLevel) return false;
      if (q && !l.payload.toLowerCase().includes(q)) return false;
      return true;
    });
  }, [logs, logLevel, filterText]);

  const totalConnBadge = connections.length || connectionCount;

  const toggleItems: {
    key: string;
    label: string;
    checked: boolean;
    disabled?: boolean;
    tag?: string;
    tagTone?: "muted" | "rose";
    title?: string;
    onToggle: () => void;
  }[] = [
    {
      key: "autostart",
      label: "开机自启",
      checked: autostartEnabled,
      disabled: autostartBusy,
      onToggle: () => void toggleAutostart(),
    },
    {
      key: "autorestore",
      label: "启动自连",
      checked: autoRestoreConnect,
      title: "打开软件或开机静默启动时自动恢复上次连接状态",
      onToggle: () => setAutoRestoreConnect(!autoRestoreConnect),
    },
    {
      key: "autorefresh",
      label: "自动更订阅",
      checked: autoRefreshSubs,
      title: "后台定时静默更新过期订阅",
      onToggle: () => setAutoRefreshSubs(!autoRefreshSubs),
    },
    {
      key: "dnsleak",
      label: "DNS 防泄露",
      checked: dnsLeakProtection,
      disabled: connecting || strictPrivacy,
      title: strictPrivacy ? "严格隐私模式要求开启 DNS 防泄露" : "未知域名仅经代理远程 DoH 解析，国内站点仍直连",
      onToggle: () => void setDnsLeakProtection(!dnsLeakProtection),
    },
    {
      key: "fakeip",
      label: "FakeIP",
      checked: fakeIpEnabled,
      disabled: connecting || strictPrivacy,
      tag: !tunMode ? "TUN" : undefined,
      tagTone: "muted",
      title: "仅 TUN 模式生效：立刻返回占位地址，省去首次远程解析等待",
      onToggle: () => void setFakeIpEnabled(!fakeIpEnabled),
    },
    {
      key: "adblock",
      label: "广告拦截",
      checked: adBlockEnabled,
      disabled: connecting,
      title: "融合秋风规则与 anti-AD，内置支付/登录安全白名单",
      onToggle: () => void setAdBlockEnabled(!adBlockEnabled),
    },
    {
      key: "leakguard",
      label: "断网保护",
      checked: leakGuard,
      disabled: connecting || strictPrivacy,
      tag: leakGuardIntercepting ? "拦截中" : !tunMode ? "TUN" : undefined,
      tagTone: leakGuardIntercepting ? "rose" : "muted",
      title: "仅 TUN 模式生效：内核断开时阻断非局域网直连防漏流，退出 LayNet 后恢复",
      onToggle: () => void setLeakGuard(!leakGuard),
    },
    {
      key: "exitlock",
      label: "锁定出口",
      checked: exitLock,
      disabled: connecting || strictPrivacy,
      title: "锁定当前具体节点，禁止自动择优或切换至直连，直至手动解锁",
      onToggle: () => void setExitLock(!exitLock),
    },
  ];

  return (
    <div className="flex h-full flex-col gap-2.5 overflow-hidden p-3.5 pl-2.5">
      {/* 1. 规整 4×2 等高开关矩阵（移除与侧边栏重复的第 9 块权限卡片，释放连接面板高度） */}
      <div className="grid grid-cols-4 gap-2">
        {toggleItems.map((item) => (
          <button
            key={item.key}
            type="button"
            disabled={item.disabled}
            title={item.title}
            onClick={item.onToggle}
            className="lg-card-interactive flex h-10 items-center justify-between gap-1.5 rounded-[18px] px-3 text-left disabled:opacity-50 cursor-pointer"
          >
            <div className="flex min-w-0 items-center gap-1">
              <span className="truncate text-xs font-semibold text-slate-800 dark:text-slate-100">
                {item.label}
              </span>
              {item.tag && (
                <span
                  className={`shrink-0 rounded-full px-1.5 py-0.2 font-mono text-[9px] font-bold ${
                    item.tagTone === "rose"
                      ? "bg-rose-500/15 text-rose-600 dark:text-rose-400"
                      : "lg-stage text-slate-400 dark:text-slate-500"
                  }`}
                >
                  {item.tag}
                </span>
              )}
            </div>
            <div className="lg-switch scale-90" data-checked={item.checked}>
              <div className="lg-switch-knob" />
            </div>
          </button>
        ))}
      </div>

      {/* 2. HY2 拥塞与默认带宽单行胶囊条 */}
      <div className="lg-card flex flex-col gap-1.5 rounded-[20px] px-3.5 py-1.5">
        <div className="flex items-center justify-between gap-2">
          <span
            className="text-xs font-semibold text-slate-700 dark:text-slate-200"
            title="仅对分享链接未声明 upmbps/downmbps 的 Hysteria2 节点生效"
          >
            HY2 默认拥塞 / 带宽
          </span>
          <div className="lg-track flex items-center gap-0.5 rounded-full p-0.5">
            {BRUTAL_PRESETS.map((opt) => (
              <button
                key={opt.label}
                type="button"
                title={opt.title}
                onClick={() => {
                  setCustomOpen(false);
                  void setBrutalBandwidth(opt.down, opt.up, opt.bbrProfile);
                }}
                className={`rounded-full px-2.5 py-0.5 text-[11px] font-semibold transition cursor-pointer ${
                  !customOpen && activePreset === opt.label
                    ? "lg-lens text-slate-900 dark:text-white"
                    : "text-slate-500 hover:text-slate-800 dark:text-slate-400"
                }`}
              >
                {opt.label}
              </button>
            ))}
            <button
              type="button"
              title="按实际宽带/线路填写上下行 Mbps"
              onClick={() => {
                setDraftDown(String(brutalDownMbps > 0 ? brutalDownMbps : ""));
                setDraftUp(String(brutalUpMbps > 0 ? brutalUpMbps : ""));
                setCustomOpen((v) => !v);
              }}
              className={`rounded-full px-2.5 py-0.5 text-[11px] font-semibold transition cursor-pointer ${
                customOpen || activePreset === null
                  ? "lg-lens text-slate-900 dark:text-white"
                  : "text-slate-500 hover:text-slate-800 dark:text-slate-400"
              }`}
            >
              {activePreset === null && !customOpen
                ? `↓${brutalDownMbps}/↑${brutalUpMbps}`
                : "自定义"}
            </button>
          </div>
        </div>

        {customOpen && (
          <form
            className="flex items-center justify-end gap-2 pb-0.5"
            onSubmit={(e) => {
              e.preventDefault();
              const down = Number(draftDown);
              const up = Number(draftUp);
              if (!(down > 0 && up > 0)) return;
              setCustomOpen(false);
              void setBrutalBandwidth(down, up);
            }}
          >
            <label className="flex items-center gap-1 text-[11px] text-slate-500 dark:text-slate-400">
              下行
              <input
                type="number"
                min={1}
                max={10000}
                value={draftDown}
                onChange={(e) => setDraftDown(e.target.value)}
                placeholder="200"
                autoFocus
                className="lg-input w-16 rounded-full px-2.5 py-0.5 text-right font-mono text-[11px] text-slate-800 dark:text-slate-200 select-text"
              />
            </label>
            <label className="flex items-center gap-1 text-[11px] text-slate-500 dark:text-slate-400">
              上行
              <input
                type="number"
                min={1}
                max={10000}
                value={draftUp}
                onChange={(e) => setDraftUp(e.target.value)}
                placeholder="50"
                className="lg-input w-16 rounded-full px-2.5 py-0.5 text-right font-mono text-[11px] text-slate-800 dark:text-slate-200 select-text"
              />
            </label>
            <span className="text-[10px] text-slate-400">Mbps</span>
            <button
              type="submit"
              disabled={!(Number(draftDown) > 0 && Number(draftUp) > 0)}
              className="lg-pill-brand rounded-full px-3 py-0.5 text-[11px] font-semibold disabled:opacity-35 cursor-pointer"
            >
              应用
            </button>
            <button
              type="button"
              onClick={() => setCustomOpen(false)}
              className="rounded-full px-2 py-0.5 text-[11px] text-slate-500 hover:text-slate-800 dark:text-slate-400 cursor-pointer"
            >
              取消
            </button>
          </form>
        )}
      </div>

      {/* 3. 下半区：按需限量渲染的实时连接与日志检查器 */}
      <div className="lg-card flex min-h-0 flex-1 flex-col overflow-hidden rounded-[26px]">
        <div className="flex items-center justify-between gap-2 px-3.5 py-2.5">
          <div className="lg-track flex items-center gap-0.5 rounded-full p-0.5">
            <button
              type="button"
              onClick={() => setPanelTab("connections")}
              className={`rounded-full px-3.5 py-1 text-xs font-semibold transition cursor-pointer ${
                panelTab === "connections"
                  ? "lg-lens text-slate-900 dark:text-white"
                  : "text-slate-500 hover:text-slate-800 dark:text-slate-400"
              }`}
            >
              连接 {totalConnBadge > 0 ? `· ${totalConnBadge}` : ""}
            </button>
            <button
              type="button"
              onClick={() => setPanelTab("logs")}
              className={`rounded-full px-3.5 py-1 text-xs font-semibold transition cursor-pointer ${
                panelTab === "logs"
                  ? "lg-lens text-slate-900 dark:text-white"
                  : "text-slate-500 hover:text-slate-800 dark:text-slate-400"
              }`}
            >
              日志
            </button>
          </div>

          <div className="flex items-center gap-1.5">
            {panelTab === "logs" && (
              <div className="lg-track flex rounded-full p-0.5 text-[10px] font-semibold">
                {(["all", "info", "warning", "error"] as const).map((lv) => (
                  <button
                    key={lv}
                    type="button"
                    onClick={() => setLogLevel(lv)}
                    className={`rounded-full px-2 py-0.5 uppercase transition cursor-pointer ${
                      logLevel === lv
                        ? "lg-lens text-slate-900 dark:text-white"
                        : "text-slate-400 hover:text-slate-700 dark:hover:text-slate-200"
                    }`}
                  >
                    {lv === "all" ? "全部" : lv}
                  </button>
                ))}
              </div>
            )}

            <div className="relative">
              <Search className="pointer-events-none absolute left-2.5 top-2 h-3.5 w-3.5 text-slate-400" />
              <input
                type="text"
                value={filterText}
                onChange={(e) => setFilterText(e.target.value)}
                placeholder="过滤进程 / 域名 / 规则..."
                className="lg-input h-7.5 w-40 rounded-full pl-7.5 pr-6 text-xs text-slate-800 dark:text-slate-200 select-text"
              />
              {filterText && (
                <button
                  type="button"
                  onClick={() => setFilterText("")}
                  className="absolute right-2 top-2 text-slate-400 hover:text-slate-600 dark:hover:text-slate-200 cursor-pointer"
                >
                  <X className="h-3.5 w-3.5" />
                </button>
              )}
            </div>

            {panelTab === "connections" ? (
              <button
                type="button"
                disabled={!connected || connections.length === 0}
                onClick={() => void closeAllConnections()}
                title="断开全部活跃连接"
                className="lg-pill flex h-7.5 w-7.5 items-center justify-center rounded-full text-slate-500 hover:text-rose-500 disabled:opacity-35 dark:text-slate-300 cursor-pointer"
              >
                <Ban className="h-3.5 w-3.5" />
              </button>
            ) : (
              <button
                type="button"
                onClick={clearLogs}
                title="清空日志"
                className="lg-pill flex h-7.5 w-7.5 items-center justify-center rounded-full text-slate-500 hover:text-rose-500 dark:text-slate-300 cursor-pointer"
              >
                <Trash2 className="h-3.5 w-3.5" />
              </button>
            )}
          </div>
        </div>

        {panelTab === "connections" ? (
          <div className="min-h-0 flex-1 overflow-y-auto px-2 pb-2">
            {!connected ? (
              <div className="flex h-full items-center justify-center text-xs text-slate-400">
                开启连接后实时显示分流明细
              </div>
            ) : filteredConnections.length === 0 ? (
              <div className="flex h-full items-center justify-center text-xs text-slate-400">
                暂无活跃连接
              </div>
            ) : (
              <div className="space-y-0.5 px-1">
                {visibleConnections.map((conn) => {
                  const chains = Array.isArray(conn.chains) ? conn.chains : [];
                  const proc = extractProcessName(
                    conn.metadata?.processPath,
                    conn.metadata?.process,
                  );
                  const host =
                    conn.metadata?.host || conn.metadata?.destinationIP || "-";
                  const port = conn.metadata?.destinationPort;
                  const target = port ? `${host}:${port}` : host;
                  const rawOutbound = chains[0] || "direct";
                  const finalOutbound =
                    resolveNodeDisplayName(nodes, rawOutbound, displayMap) ??
                    rawOutbound;
                  const isRejected = isRejectedConnection(conn);
                  const isDirect =
                    !isRejected &&
                    (rawOutbound.toLowerCase() === "direct" ||
                      chains.some((c) => c.toLowerCase() === "direct"));
                  const ruleText = conn.rulePayload || conn.rule || "final";

                  return (
                    <ConnectionRow
                      key={conn.id}
                      proc={proc}
                      target={target}
                      ruleTitle={`${conn.rule ?? ""}(${conn.rulePayload ?? ""})`}
                      ruleText={ruleText}
                      outboundLabel={
                        isRejected ? "已拦截" : isDirect ? "直连" : finalOutbound
                      }
                      tone={
                        isRejected ? "rejected" : isDirect ? "direct" : "proxy"
                      }
                      totalBytes={conn.download + conn.upload}
                    />
                  );
                })}
                {!showAllConns &&
                  filteredConnections.length > INITIAL_RENDER_LIMIT && (
                    <button
                      type="button"
                      onClick={() => setShowAllConns(true)}
                      className="lg-pill mt-1.5 flex w-full items-center justify-center rounded-full py-1 text-[11px] font-medium text-slate-500 dark:text-slate-300 cursor-pointer"
                    >
                      展开全部 {filteredConnections.length} 条连接（默认仅渲染前{" "}
                      {INITIAL_RENDER_LIMIT} 条以节省内存）
                    </button>
                  )}
              </div>
            )}
          </div>
        ) : (
          <div className="min-h-0 flex-1 space-y-0.5 overflow-y-auto px-3.5 pb-2.5 font-mono text-[11px]">
            {filteredLogs.length === 0 ? (
              <div className="flex h-full items-center justify-center font-sans text-xs text-slate-400">
                暂无日志
              </div>
            ) : (
              filteredLogs.map((log) => {
                const badgeClass =
                  log.type === "error"
                    ? "bg-rose-500/12 text-rose-600 dark:text-rose-400"
                    : log.type === "warning"
                      ? "bg-amber-500/12 text-amber-600 dark:text-amber-400"
                      : "bg-[#3291ff]/10 text-[#2484f6] dark:text-[#66b0ff]";
                return (
                  <div
                    key={log.id}
                    className="flex items-start gap-2 rounded-xl px-2 py-1 hover:bg-black/[0.035] dark:hover:bg-white/[0.04]"
                  >
                    <span className="shrink-0 text-[10px] text-slate-400">
                      {log.time}
                    </span>
                    <span
                      className={`shrink-0 rounded-full px-2 py-0.2 text-[9px] font-bold uppercase ${badgeClass}`}
                    >
                      {log.type}
                    </span>
                    <span className="break-all text-slate-600 dark:text-slate-300 select-text">
                      {log.payload}
                    </span>
                  </div>
                );
              })
            )}
          </div>
        )}
      </div>
    </div>
  );
}
