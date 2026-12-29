import {
  ArrowUpDown,
  Check,
  ClipboardPaste,
  Copy,
  Gauge,
  Globe2,
  Link2,
  Loader2,
  Pencil,
  Plus,
  RefreshCw,
  Search,
  ShieldAlert,
  Sparkles,
  Trash2,
  X,
} from "lucide-react";
import { memo, useCallback, useEffect, useMemo, useState } from "react";
import {
  getNodeCertVerification,
  resolveHy2CongestionControl,
  type NodeCertVerification,
} from "../lib/configBuilder";
import {
  formatRelativeTime,
  formatSubscriptionQuota,
} from "../lib/formatters";
import {
  cardActivationShouldSwitch,
  formatConnectionDuration,
} from "../lib/outboundSwitchGuard";
import { getVpn365Endpoint, writeClipboardText } from "../lib/tauriBridge";
import { VPN365 } from "../lib/vpn365";
import { PrivacyDialog } from "./PrivacyDialog";
import { getNodeDisplayMap, resolveNodeDisplayName } from "../lib/uriParser";
import { useAppStore } from "../store/useAppStore";
import type { Hy2BbrProfile, ProxyNode } from "../types/proxy";

function getNodeBadge(node: ProxyNode): { label: string; color: string } {
  if (node.protocol === "vless") {
    if (node.vless?.reality) {
      return {
        label: "REALITY",
        color:
          "bg-indigo-500/12 text-indigo-600 dark:bg-indigo-500/20 dark:text-indigo-300",
      };
    }
    return {
      label: "VLESS",
      color:
        "bg-[#3291ff]/12 text-[#2484f6] dark:bg-[#3291ff]/20 dark:text-[#66b0ff]",
    };
  }
  if (node.protocol === "hysteria2") {
    return {
      label: "HY2",
      color:
        "bg-violet-500/12 text-violet-600 dark:bg-violet-500/20 dark:text-violet-300",
    };
  }
  if (node.protocol === "shadowsocks") {
    return {
      label: "SS",
      color:
        "bg-cyan-500/12 text-cyan-700 dark:bg-cyan-500/20 dark:text-cyan-300",
    };
  }
  if (node.protocol === "vmess") {
    return {
      label: "VMESS",
      color:
        "bg-teal-500/12 text-teal-700 dark:bg-teal-500/20 dark:text-teal-300",
    };
  }
  return {
    label: "TROJAN",
    color:
      "bg-amber-500/12 text-amber-700 dark:bg-amber-500/20 dark:text-amber-300",
  };
}

function formatMportForDisplay(ports?: string[]): string {
  if (!ports || ports.length === 0) return "";
  return ports
    .map((p) => {
      const [a, b] = p.split(":");
      return a && b && a === b ? a : p.replace(":", "-");
    })
    .join(",");
}

interface NodeCardProps {
  node: ProxyNode;
  displayName: string;
  isSelected: boolean;
  exitLocked: boolean;
  certStatus: NodeCertVerification;
  brutalDownMbps: number;
  brutalUpMbps: number;
  hy2BbrProfile: Hy2BbrProfile;
  onSelect: (id: string) => void;
  onTestDelay?: (id: string) => void;
  onEdit: (node: ProxyNode) => void;
  onCopyUri: (rawUri: string) => void;
  onRemove: (id: string) => void;
}

/**
 * 独立记忆化节点卡：批量测速期间仅被测节点单卡重绘，避免 O(N²) 列表全量重排
 */
const NodeCard = memo(function NodeCard({
  node,
  displayName,
  isSelected,
  exitLocked,
  certStatus,
  brutalDownMbps,
  brutalUpMbps,
  hy2BbrProfile,
  onSelect,
  onTestDelay,
  onEdit,
  onCopyUri,
  onRemove,
}: NodeCardProps) {
  const badge = getNodeBadge(node);

  const latencyPill = (() => {
    if (node.testing) {
      return <Loader2 className="h-3.5 w-3.5 animate-spin text-[#3291ff]" />;
    }
    if (node.latency === undefined) {
      return <span className="text-[10px] text-slate-400">测速</span>;
    }
    if (node.latency < 0) {
      return (
        <span className="text-[10px] font-semibold text-rose-500">超时</span>
      );
    }
    const color =
      node.latency < 160
        ? "bg-emerald-500/12 text-emerald-600 dark:text-emerald-400"
        : node.latency < 380
          ? "bg-amber-500/12 text-amber-600 dark:text-amber-400"
          : "bg-orange-500/12 text-orange-600 dark:text-orange-400";
    return (
      <span
        className={`rounded-full px-2 py-0.5 font-mono text-[10px] font-semibold ${color}`}
      >
        {node.latency}ms
      </span>
    );
  })();

  const hy2Meta =
    node.protocol === "hysteria2"
      ? (() => {
          const cc = resolveHy2CongestionControl(
            node,
            brutalDownMbps,
            brutalUpMbps,
          );
          if (cc.mode === "brutal") {
            return {
              text: ` · ↓${cc.downMbps}/↑${cc.upMbps}M`,
              title:
                cc.source === "node"
                  ? "Brutal 带宽（来自节点参数）"
                  : "Brutal 带宽（来自全局默认）",
            };
          }
          const effBbr = node.hysteria2?.bbrProfile ?? hy2BbrProfile;
          return {
            text: effBbr === "aggressive" ? " · BBR+" : " · BBR",
            title:
              effBbr === "aggressive"
                ? "BBR 激进自适应拥塞控制"
                : "BBR 标准拥塞控制",
          };
        })()
      : null;

  return (
    <div
      onClick={() => onSelect(node.id)}
      role="button"
      tabIndex={0}
      onKeyDown={(e) => {
        if (!cardActivationShouldSwitch(e.target, e.currentTarget)) return;
        if (e.key === "Enter" || e.key === " ") {
          e.preventDefault();
          onSelect(node.id);
        }
      }}
      className={`lg-card-interactive group flex items-center justify-between rounded-[22px] px-3.5 py-2.5 cursor-pointer ${
        isSelected
          ? "!border-[#3291ff] ring-1 ring-[#3291ff]/45"
          : ""
      }`}
    >
      <div className="min-w-0 flex-1 pr-2">
        <div className="flex items-center gap-1.5">
          <span
            className={`shrink-0 rounded-full px-2 py-0.5 font-mono text-[9px] font-bold ${badge.color}`}
          >
            {badge.label}
          </span>
          <span className="truncate text-xs font-semibold text-slate-800 dark:text-slate-100">
            {displayName}
          </span>
          {exitLocked && (
            <span className="shrink-0 rounded-full bg-amber-500/15 px-1.5 py-0.5 text-[9.5px] font-semibold text-amber-700 dark:text-amber-300">
              锁定
            </span>
          )}
          {certStatus === "skipped" && (
            <span
              title="跳过证书校验且无指纹：可能遭受中间人攻击"
              className="shrink-0 rounded-full bg-rose-500/12 px-1.5 py-0.5 text-[9px] font-bold text-rose-600 dark:text-rose-300"
            >
              跳过校验
            </span>
          )}
        </div>
        <div className="mt-0.5 truncate font-mono text-[10px] text-slate-400 dark:text-slate-500">
          {node.server}:{node.serverPort}
          {node.hysteria2?.serverPorts?.length ? " · 跳跃" : ""}
          {certStatus === "pinned" ? " · 锁证" : ""}
          {hy2Meta && <span title={hy2Meta.title}>{hy2Meta.text}</span>}
        </div>
      </div>

      <div className="flex shrink-0 items-center gap-0.5">
        {onTestDelay && <button
          type="button"
          onClick={(e) => {
            e.stopPropagation();
            onTestDelay(node.id);
          }}
          onKeyDown={(e) => {
            if (e.key === "Enter" || e.key === " ") e.stopPropagation();
          }}
          title="测试延迟"
          className="rounded-full px-1.5 py-1 transition hover:bg-black/[0.05] dark:hover:bg-white/[0.07] cursor-pointer"
        >
          {latencyPill}
        </button>}

        <button
          type="button"
          onClick={(e) => {
            e.stopPropagation();
            onEdit(node);
          }}
          onKeyDown={(e) => {
            if (e.key === "Enter" || e.key === " ") e.stopPropagation();
          }}
          title="编辑节点"
          className="hidden h-7 w-7 items-center justify-center rounded-full text-slate-400 hover:bg-black/[0.05] hover:text-slate-700 group-hover:flex dark:hover:bg-white/[0.08] dark:hover:text-slate-200 cursor-pointer"
        >
          <Pencil className="h-3 w-3" />
        </button>

        <button
          type="button"
          onClick={(e) => {
            e.stopPropagation();
            onCopyUri(node.rawUri);
          }}
          onKeyDown={(e) => {
            if (e.key === "Enter" || e.key === " ") e.stopPropagation();
          }}
          title="复制链接"
          className="hidden h-7 w-7 items-center justify-center rounded-full text-slate-400 hover:bg-black/[0.05] hover:text-slate-700 group-hover:flex dark:hover:bg-white/[0.08] dark:hover:text-slate-200 cursor-pointer"
        >
          <Copy className="h-3 w-3" />
        </button>

        <button
          type="button"
          onClick={(e) => {
            e.stopPropagation();
            onRemove(node.id);
          }}
          onKeyDown={(e) => {
            if (e.key === "Enter" || e.key === " ") e.stopPropagation();
          }}
          title="删除"
          className="hidden h-7 w-7 items-center justify-center rounded-full text-slate-400 hover:bg-rose-500/12 hover:text-rose-500 group-hover:flex cursor-pointer"
        >
          <Trash2 className="h-3 w-3" />
        </button>
      </div>
    </div>
  );
});

export function NodesView() {
  const nodes = useAppStore((s) => s.nodes);
  const [showPrivacy, setShowPrivacy] = useState(false);
  const windowVisible = useAppStore((s) => s.windowVisible);
  const [vpnPort, setVpnPort] = useState<number | null | undefined>(undefined);
  useEffect(() => {
    if (!windowVisible) return;
    let disposed = false;
    const refresh = async () => {
      const endpoint = await getVpn365Endpoint().catch(() => null);
      if (!disposed) setVpnPort(endpoint?.port ?? null);
    };
    void refresh();
    const timer = window.setInterval(refresh, 5000);
    return () => { disposed = true; window.clearInterval(timer); };
  }, [windowVisible]);
  const subscriptions = useAppStore((s) => s.subscriptions);
  const selectedOutbound = useAppStore((s) =>
    s.outboundUnconfirmed ? null : s.selectedOutbound,
  );
  const exitLock = useAppStore((s) => s.exitLock);
  const lockedOutboundId = useAppStore((s) => s.selectedOutbound);
  const autoWinnerNode = useAppStore((s) => s.autoWinnerNode);
  const batchTesting = useAppStore((s) => s.batchTesting);
  const pendingOutboundSwitch = useAppStore((s) => s.pendingOutboundSwitch);
  const switchingOutbound = useAppStore((s) => s.switchingOutbound);

  const requestOutboundSwitch = useAppStore((s) => s.requestOutboundSwitch);
  const confirmPendingOutboundSwitch = useAppStore(
    (s) => s.confirmPendingOutboundSwitch,
  );
  const cancelPendingOutboundSwitch = useAppStore(
    (s) => s.cancelPendingOutboundSwitch,
  );
  const importFromClipboard = useAppStore((s) => s.importFromClipboard);
  const importRawLinks = useAppStore((s) => s.importRawLinks);
  const updateNodeConfig = useAppStore((s) => s.updateNodeConfig);
  const sortNodesByLatency = useAppStore((s) => s.sortNodesByLatency);
  const removeNode = useAppStore((s) => s.removeNode);
  const clearAllNodes = useAppStore((s) => s.clearAllNodes);
  const addSubscription = useAppStore((s) => s.addSubscription);
  const refreshSubscription = useAppStore((s) => s.refreshSubscription);
  const refreshAllSubscriptions = useAppStore((s) => s.refreshAllSubscriptions);
  const removeSubscription = useAppStore((s) => s.removeSubscription);
  const testSingleNodeDelay = useAppStore((s) => s.testSingleNodeDelay);
  const testAllNodesDelay = useAppStore((s) => s.testAllNodesDelay);
  const pushToast = useAppStore((s) => s.pushToast);
  const brutalDownMbps = useAppStore((s) => s.brutalDownMbps);
  const brutalUpMbps = useAppStore((s) => s.brutalUpMbps);
  const hy2BbrProfile = useAppStore((s) => s.hy2BbrProfile);

  const [showSubDrawer, setShowSubDrawer] = useState(false);
  const [showManualModal, setShowManualModal] = useState(false);
  const [subName, setSubName] = useState("");
  const [subUrl, setSubUrl] = useState("");
  const [subLoading, setSubLoading] = useState(false);
  const [manualText, setManualText] = useState("");
  const [searchQuery, setSearchQuery] = useState("");
  const [confirmClear, setConfirmClear] = useState(false);
  const [manualImporting, setManualImporting] = useState(false);

  const [editingNode, setEditingNode] = useState<ProxyNode | null>(null);
  const [editName, setEditName] = useState("");
  const [editDownMbps, setEditDownMbps] = useState("");
  const [editUpMbps, setEditUpMbps] = useState("");
  const [editMport, setEditMport] = useState("");

  useEffect(() => {
    if (!confirmClear) return;
    const timer = setTimeout(() => setConfirmClear(false), 3000);
    return () => clearTimeout(timer);
  }, [confirmClear]);

  useEffect(() => {
    if (!pendingOutboundSwitch) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") cancelPendingOutboundSwitch();
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [pendingOutboundSwitch, cancelPendingOutboundSwitch]);

  const handleSelectNode = useCallback(
    (id: string) => {
      void requestOutboundSwitch(id);
    },
    [requestOutboundSwitch],
  );

  const handleTestDelay = useCallback(
    (id: string) => {
      void testSingleNodeDelay(id);
    },
    [testSingleNodeDelay],
  );

  const openEditModal = useCallback((node: ProxyNode) => {
    setEditingNode(node);
    setEditName(node.name);
    setEditDownMbps(
      node.hysteria2?.downMbps ? String(node.hysteria2.downMbps) : "",
    );
    setEditUpMbps(node.hysteria2?.upMbps ? String(node.hysteria2.upMbps) : "");
    setEditMport(formatMportForDisplay(node.hysteria2?.serverPorts));
  }, []);

  const handleCopyUri = useCallback(
    (rawUri: string) => {
      void writeClipboardText(rawUri)
        .then(() => pushToast("success", "已复制链接"))
        .catch(() => pushToast("error", "复制链接失败"));
    },
    [pushToast],
  );

  const handleRemoveNode = useCallback(
    (id: string) => {
      void removeNode(id);
    },
    [removeNode],
  );

  const handleSaveEdit = async () => {
    if (!editingNode) return;
    const downNum = Number(editDownMbps);
    const upNum = Number(editUpMbps);
    const targetId = editingNode.id;
    setEditingNode(null);
    await updateNodeConfig(targetId, {
      name: editName,
      downMbps: Number.isFinite(downNum) && downNum > 0 ? downNum : undefined,
      upMbps: Number.isFinite(upNum) && upNum > 0 ? upNum : undefined,
      mport: editMport,
    });
  };

  const handleAddSub = async () => {
    if (!subUrl.trim() || subLoading) return;
    setSubLoading(true);
    try {
      const ok = await addSubscription(subName, subUrl);
      if (ok) {
        setSubName("");
        setSubUrl("");
      }
    } finally {
      setSubLoading(false);
    }
  };

  const displayMap = useMemo(() => getNodeDisplayMap(nodes), [nodes]);
  const certMap = useMemo(
    () =>
      new Map<string, NodeCertVerification>(
        nodes.map((node) => [node.id, getNodeCertVerification(node)]),
      ),
    [nodes],
  );
  const insecureCount = useMemo(() => {
    let count = 0;
    for (const status of certMap.values()) {
      if (status === "skipped") count += 1;
    }
    return count;
  }, [certMap]);
  const autoWinnerDisplay = useMemo(
    () => resolveNodeDisplayName(nodes, autoWinnerNode, displayMap),
    [nodes, autoWinnerNode, displayMap],
  );
  const filteredNodes = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    if (!q) return nodes;
    return nodes.filter((node) => {
      const label = (displayMap.get(node.id) ?? node.name).toLowerCase();
      return (
        label.includes(q) ||
        node.server.toLowerCase().includes(q) ||
        node.protocol.toLowerCase().includes(q)
      );
    });
  }, [nodes, searchQuery, displayMap]);

  const handleManualImport = async () => {
    if (manualImporting) return;
    setManualImporting(true);
    try {
      const count = await importRawLinks(manualText);
      if (count > 0) {
        pushToast("success", `已导入 ${count} 个节点`);
        setManualText("");
        setShowManualModal(false);
      } else if (count === 0) {
        pushToast("error", "未识别到有效节点（支持链接、Base64 与 Clash YAML）");
      } else if (count === -1) {
        setShowManualModal(false);
      }
    } finally {
      setManualImporting(false);
    }
  };

  return (
    <div className="flex h-full flex-col gap-2.5 overflow-hidden p-3.5 pl-2.5">
      {/* 顶部精简 Liquid Glass 胶囊工具栏 */}
      <div className="flex items-center justify-between gap-2">
        <div className="flex items-center gap-1.5">
          <button
            type="button"
            onClick={() => void importFromClipboard()}
            className="lg-pill-brand flex h-8.5 items-center gap-1.5 rounded-full px-3.5 text-xs font-semibold cursor-pointer"
          >
            <ClipboardPaste className="h-3.5 w-3.5" />
            <span>剪贴板导入</span>
          </button>

          <button
            type="button"
            onClick={() => setShowSubDrawer((v) => !v)}
            className={`flex h-8.5 items-center gap-1.5 rounded-full px-3.5 text-xs font-semibold cursor-pointer ${
              showSubDrawer
                ? "lg-pill-brand"
                : "lg-pill text-slate-700 dark:text-slate-200"
            }`}
          >
            <Link2 className="h-3.5 w-3.5" />
            <span>
              订阅{subscriptions.length > 0 ? ` · ${subscriptions.length}` : ""}
            </span>
          </button>

          <button
            type="button"
            onClick={() => setShowManualModal(true)}
            title="手动粘贴节点链接或 YAML"
            className="lg-pill flex h-8.5 items-center gap-1 rounded-full px-3 text-xs font-medium text-slate-600 dark:text-slate-300 cursor-pointer"
          >
            <Plus className="h-3.5 w-3.5" />
            <span>粘贴</span>
          </button>
        </div>

        <div className="flex items-center gap-1.5">
          {nodes.length > 0 && (
            <div className="relative">
              <Search className="pointer-events-none absolute left-2.5 top-2.5 h-3.5 w-3.5 text-slate-400" />
              <input
                type="text"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="筛选..."
                className="lg-input h-8.5 w-28 rounded-full pl-7.5 pr-6 text-xs text-slate-800 focus:w-36 dark:text-slate-100 select-text"
              />
              {searchQuery && (
                <button
                  type="button"
                  onClick={() => setSearchQuery("")}
                  className="absolute right-2 top-2.5 text-slate-400 hover:text-slate-600 dark:hover:text-slate-200 cursor-pointer"
                >
                  <X className="h-3.5 w-3.5" />
                </button>
              )}
            </div>
          )}

          <button
            type="button"
            disabled={batchTesting || nodes.length === 0 || lockedOutboundId === VPN365}
            onClick={() => void testAllNodesDelay()}
            className="lg-pill flex h-8.5 items-center gap-1.5 rounded-full px-3 text-xs font-semibold text-emerald-600 disabled:opacity-45 dark:text-emerald-400 cursor-pointer"
          >
            {batchTesting ? (
              <Loader2 className="h-3.5 w-3.5 animate-spin" />
            ) : (
              <Gauge className="h-3.5 w-3.5" />
            )}
            <span>测速</span>
          </button>

          {nodes.length > 1 && (
            <button
              type="button"
              onClick={sortNodesByLatency}
              title="按延迟由低到高排序"
              className="lg-pill flex h-8.5 w-8.5 items-center justify-center rounded-full text-slate-500 hover:text-slate-800 dark:text-slate-300 cursor-pointer"
            >
              <ArrowUpDown className="h-3.5 w-3.5" />
            </button>
          )}

          {nodes.length > 0 && (
            <button
              type="button"
              onClick={() => {
                if (!confirmClear) {
                  setConfirmClear(true);
                  return;
                }
                setConfirmClear(false);
                void clearAllNodes();
              }}
              title={
                confirmClear
                  ? "再次点击确认清空全部节点与订阅"
                  : "清空全部节点与订阅"
              }
              className={`flex h-8.5 items-center justify-center rounded-full transition cursor-pointer ${
                confirmClear
                  ? "bg-rose-600 px-3 text-xs font-semibold text-white hover:bg-rose-500"
                  : "lg-pill w-8.5 text-slate-400 hover:text-rose-500"
              }`}
            >
              {confirmClear ? (
                <span>确认清空</span>
              ) : (
                <Trash2 className="h-3.5 w-3.5" />
              )}
            </button>
          )}
        </div>
      </div>

      {/* 订阅抽屉 */}
      {showSubDrawer && (
        <div className="lg-card rounded-[24px] p-3">
          <div className="flex items-center gap-2">
            <input
              type="text"
              value={subName}
              onChange={(e) => setSubName(e.target.value)}
              placeholder="备注"
              className="lg-input h-8 w-24 rounded-full px-3 text-xs text-slate-800 dark:text-slate-100 select-text"
            />
            <input
              type="url"
              value={subUrl}
              onChange={(e) => setSubUrl(e.target.value)}
              placeholder="https:// 订阅链接"
              className="lg-input h-8 flex-1 rounded-full px-3.5 font-mono text-xs text-slate-800 dark:text-slate-100 select-text"
            />
            <button
              type="button"
              disabled={subLoading || !subUrl.trim()}
              onClick={() => void handleAddSub()}
              className="lg-pill-brand flex h-8 items-center gap-1 rounded-full px-3.5 text-xs font-semibold disabled:opacity-45 cursor-pointer"
            >
              {subLoading ? (
                <Loader2 className="h-3.5 w-3.5 animate-spin" />
              ) : (
                <Plus className="h-3.5 w-3.5" />
              )}
              <span>添加</span>
            </button>
            {subscriptions.length > 0 && (
              <button
                type="button"
                onClick={() => void refreshAllSubscriptions(false)}
                title="刷新全部订阅"
                className="lg-pill flex h-8 w-8 items-center justify-center rounded-full text-slate-500 hover:text-slate-800 dark:text-slate-300 cursor-pointer"
              >
                <RefreshCw className="h-3.5 w-3.5" />
              </button>
            )}
          </div>

          {subscriptions.length > 0 && (
            <div className="mt-2 flex max-h-14 flex-wrap gap-1.5 overflow-y-auto">
              {subscriptions.map((sub) => (
                <div
                  key={sub.id}
                  className="lg-stage flex items-center gap-1.5 rounded-full px-3 py-1 text-[11px]"
                >
                  <span className="font-semibold text-slate-700 dark:text-slate-200">
                    {sub.name}
                  </span>
                  <span className="rounded-full bg-[#3291ff]/12 px-1.5 font-mono text-[10px] text-[#2484f6] dark:text-[#66b0ff]">
                    {sub.nodeCount}
                  </span>
                  <span className="text-[10px] text-slate-400">
                    {formatRelativeTime(sub.updatedAt)}
                  </span>
                  {formatSubscriptionQuota(sub) && (
                    <span className="text-[10px] text-slate-400">
                      {formatSubscriptionQuota(sub)}
                    </span>
                  )}
                  <button
                    type="button"
                    onClick={() => void refreshSubscription(sub.id, false)}
                    className="rounded-full p-0.5 text-slate-400 hover:text-[#3291ff] cursor-pointer"
                  >
                    <RefreshCw className="h-3 w-3" />
                  </button>
                  <button
                    type="button"
                    onClick={() => void removeSubscription(sub.id)}
                    className="rounded-full p-0.5 text-slate-400 hover:text-rose-500 cursor-pointer"
                  >
                    <Trash2 className="h-3 w-3" />
                  </button>
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {/* 节点列表 */}
      <div className="min-h-0 flex-1 space-y-2 overflow-y-auto pr-0.5">
        {selectedOutbound === null && (
          <p role="status" className="px-2 text-xs text-amber-700 dark:text-amber-300">
            正在核对内核实际出站，确认前可重新选择节点。
          </p>
        )}
        {insecureCount > 0 && (
          <p
            role="note"
            className="flex items-center gap-1.5 rounded-full bg-rose-500/10 px-3 py-1.5 text-[11px] text-rose-600 dark:text-rose-300"
          >
            <ShieldAlert className="h-3.5 w-3.5 shrink-0" />
            <span className="truncate">
              {insecureCount} 个节点跳过了证书校验，存在中间人风险；建议更换带证书指纹的链接。
            </span>
          </p>
        )}

        {/* 内置选项独立于订阅节点，避免被批量测速、排序或清空。 */}
        <div className="grid grid-cols-2 gap-2">
          {[
            {
              id: "auto", label: "自动选择", Icon: Sparkles,
              detail: autoWinnerDisplay ? `当前命中 · ${autoWinnerDisplay}` : "自动择优最低延迟可用节点",
              title: "从已导入的节点中自动选择",
            },
            {
              id: VPN365, label: "365VPN", Icon: Globe2,
              detail: vpnPort ? `严格隐私 · 本地端口 ${vpnPort}`
                : vpnPort === null ? "严格隐私 · 等待本地代理" : "严格隐私 · 检测中…",
              title: "自动开启 LayTun、严格隐私、出口锁定和断网保护。365VPN 请选择全局线路并关闭其 TUN。",
            },
          ].map(({ id, label, Icon, detail, title }) => {
            const selected = selectedOutbound === id;
            return (
              <button
                key={id}
                type="button"
                aria-pressed={selected}
                onClick={() => void requestOutboundSwitch(id)}
                title={title}
                className={`lg-card-interactive flex min-w-0 cursor-pointer items-center gap-3 rounded-[22px] px-4 py-2.5 text-left ${
                  selected ? "!border-[#3291ff] ring-1 ring-[#3291ff]/45" : ""
                }`}
              >
                <span className={`flex h-8.5 w-8.5 shrink-0 items-center justify-center rounded-full ${
                  selected ? "lg-pill-brand" : "lg-stage text-slate-500 dark:text-slate-400"
                }`}>
                  <Icon className="h-4 w-4" />
                </span>
                <span className="min-w-0 flex-1">
                  <span className="flex items-center gap-1.5 text-xs font-bold text-slate-900 dark:text-white">
                    {label}
                    {exitLock && lockedOutboundId === id && (
                      <span className="rounded-full bg-amber-500/15 px-1.5 py-0.5 text-[10px] text-amber-600 dark:text-amber-300">锁定</span>
                    )}
                  </span>
                  <span className="block truncate text-[11px] text-slate-400">{detail}</span>
                </span>
                {selected && (
                  <span className="lg-pill-brand flex h-5.5 w-5.5 shrink-0 items-center justify-center rounded-full">
                    <Check className="h-3 w-3" strokeWidth={2.5} />
                  </span>
                )}
              </button>
            );
          })}
        </div>
        {selectedOutbound === VPN365 && (
          <div className="flex items-center justify-between gap-3 px-2 text-[11px] leading-relaxed text-slate-500 dark:text-slate-400">
            <span>仅严格隐私例外直连，其余公网流量走 365VPN。请使用全局线路并关闭 365VPN 的 TUN。</span>
            <button type="button" onClick={() => setShowPrivacy(true)}
              className="shrink-0 cursor-pointer font-semibold text-blue-600 dark:text-blue-400">编辑直连例外</button>
          </div>
        )}

        {nodes.length === 0 ? (
          <div className="lg-card flex h-60 flex-col items-center justify-center rounded-[26px] text-center">
            <div className="lg-stage flex h-11 w-11 items-center justify-center rounded-full text-slate-400">
              <ClipboardPaste className="h-5 w-5" />
            </div>
            <p className="mt-3 text-xs font-semibold text-slate-700 dark:text-slate-200">
              暂无导入节点
            </p>
            <p className="mt-1 text-[11px] text-slate-400">
              复制分享链接或订阅后点击左上角「剪贴板导入」
            </p>
          </div>
        ) : filteredNodes.length === 0 ? (
          <div className="lg-card flex h-40 flex-col items-center justify-center rounded-[26px] text-center">
            <p className="text-xs font-medium text-slate-500 dark:text-slate-400">
              未找到匹配「{searchQuery}」的节点
            </p>
          </div>
        ) : (
          <div className="grid grid-cols-2 gap-2">
            {filteredNodes.map((node) => (
              <NodeCard
                key={node.id}
                node={node}
                displayName={displayMap.get(node.id) ?? node.name}
                isSelected={selectedOutbound === node.id}
                exitLocked={exitLock && node.id === lockedOutboundId}
                certStatus={certMap.get(node.id) ?? "none"}
                brutalDownMbps={brutalDownMbps}
                brutalUpMbps={brutalUpMbps}
                hy2BbrProfile={hy2BbrProfile}
                onSelect={handleSelectNode}
                onTestDelay={lockedOutboundId === VPN365 ? undefined : handleTestDelay}
                onEdit={openEditModal}
                onCopyUri={handleCopyUri}
                onRemove={handleRemoveNode}
              />
            ))}
          </div>
        )}
      </div>

      {showPrivacy && <PrivacyDialog onClose={() => setShowPrivacy(false)} />}
      {/* 手动粘贴弹窗 */}
      {showManualModal && (
        <div
          onClick={() => setShowManualModal(false)}
          className="lg-modal-backdrop fixed inset-0 z-40 flex items-center justify-center"
        >
          <div
            onClick={(e) => e.stopPropagation()}
            className="lg-modal w-[440px] rounded-[30px] p-5"
          >
            <h3 className="text-sm font-bold text-slate-900 dark:text-white">
              粘贴节点或订阅内容
            </h3>
            <textarea
              value={manualText}
              onChange={(e) => setManualText(e.target.value)}
              rows={6}
              spellCheck={false}
              placeholder={
                "vless://...\nhy2://...\nss://...\ntrojan://...\n或 Base64 / Clash YAML 订阅"
              }
              className="lg-input mt-3 w-full rounded-[20px] p-3 font-mono text-xs text-slate-800 dark:text-slate-200 select-text"
            />
            <div className="mt-4 flex justify-end gap-2">
              <button
                type="button"
                onClick={() => setShowManualModal(false)}
                className="lg-pill rounded-full px-4 py-2 text-xs font-medium text-slate-600 dark:text-slate-300 cursor-pointer"
              >
                取消
              </button>
              <button
                type="button"
                disabled={manualImporting}
                onClick={() => void handleManualImport()}
                className="lg-pill-brand rounded-full px-4 py-2 text-xs font-semibold disabled:opacity-50 cursor-pointer"
              >
                {manualImporting ? "导入中..." : "导入"}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* 节点编辑弹窗 */}
      {editingNode && (
        <div
          onClick={() => setEditingNode(null)}
          className="lg-modal-backdrop fixed inset-0 z-40 flex items-center justify-center"
        >
          <div
            onClick={(e) => e.stopPropagation()}
            className="lg-modal w-[380px] rounded-[30px] p-5"
          >
            <div className="flex items-center justify-between">
              <h3 className="text-sm font-bold text-slate-900 dark:text-white">
                编辑节点
              </h3>
              <button
                type="button"
                onClick={() => setEditingNode(null)}
                className="flex h-8 w-8 items-center justify-center rounded-full text-slate-400 hover:bg-black/[0.05] dark:hover:bg-white/[0.08] cursor-pointer"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <div className="mt-3.5 space-y-3">
              <div>
                <label className="mb-1 block px-1 text-[11px] font-medium text-slate-500 dark:text-slate-400">
                  备注名称
                </label>
                <input
                  type="text"
                  value={editName}
                  onChange={(e) => setEditName(e.target.value)}
                  className="lg-input w-full rounded-full px-3.5 py-2 text-xs text-slate-800 dark:text-slate-100 select-text"
                />
              </div>

              {editingNode.protocol === "hysteria2" && (
                <>
                  <div className="grid grid-cols-2 gap-2.5">
                    <div>
                      <label className="mb-1 block px-1 text-[11px] font-medium text-slate-500 dark:text-slate-400">
                        下行限速 (Mbps)
                      </label>
                      <input
                        type="number"
                        min={0}
                        placeholder="留空用全局"
                        value={editDownMbps}
                        onChange={(e) => setEditDownMbps(e.target.value)}
                        className="lg-input w-full rounded-full px-3.5 py-2 font-mono text-xs text-slate-800 dark:text-slate-100 select-text"
                      />
                    </div>
                    <div>
                      <label className="mb-1 block px-1 text-[11px] font-medium text-slate-500 dark:text-slate-400">
                        上行限速 (Mbps)
                      </label>
                      <input
                        type="number"
                        min={0}
                        placeholder="留空用全局"
                        value={editUpMbps}
                        onChange={(e) => setEditUpMbps(e.target.value)}
                        className="lg-input w-full rounded-full px-3.5 py-2 font-mono text-xs text-slate-800 dark:text-slate-100 select-text"
                      />
                    </div>
                  </div>

                  <div>
                    <label className="mb-1 block px-1 text-[11px] font-medium text-slate-500 dark:text-slate-400">
                      端口跳跃 (mport，如 20000-50000)
                    </label>
                    <input
                      type="text"
                      placeholder="留空使用单端口"
                      value={editMport}
                      onChange={(e) => setEditMport(e.target.value)}
                      className="lg-input w-full rounded-full px-3.5 py-2 font-mono text-xs text-slate-800 dark:text-slate-100 select-text"
                    />
                  </div>
                </>
              )}
            </div>

            <div className="mt-5 flex justify-end gap-2">
              <button
                type="button"
                onClick={() => setEditingNode(null)}
                className="lg-pill rounded-full px-4 py-2 text-xs font-medium text-slate-600 dark:text-slate-300 cursor-pointer"
              >
                取消
              </button>
              <button
                type="button"
                onClick={() => void handleSaveEdit()}
                className="lg-pill-brand flex items-center gap-1 rounded-full px-4 py-2 text-xs font-semibold cursor-pointer"
              >
                <Check className="h-3.5 w-3.5" />
                <span>保存</span>
              </button>
            </div>
          </div>
        </div>
      )}

      {/* 长连接切换确认弹窗 */}
      {pendingOutboundSwitch && (
        <div
          onClick={() => cancelPendingOutboundSwitch()}
          className="lg-modal-backdrop fixed inset-0 z-40 flex items-center justify-center"
        >
          <div
            onClick={(e) => e.stopPropagation()}
            className="lg-modal w-[410px] rounded-[30px] p-5"
          >
            <div className="flex items-center justify-between">
              <h3 className="text-sm font-bold text-slate-900 dark:text-white">
                切换节点确认
              </h3>
              <button
                type="button"
                onClick={() => cancelPendingOutboundSwitch()}
                className="flex h-8 w-8 items-center justify-center rounded-full text-slate-400 hover:bg-black/[0.05] dark:hover:bg-white/[0.08] cursor-pointer"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <div className="mt-3 space-y-2 text-xs text-slate-600 dark:text-slate-300">
              <p>
                即将切换至{" "}
                <span className="font-semibold text-slate-900 dark:text-white">
                  {pendingOutboundSwitch.targetDisplayName}
                </span>
                。
              </p>

              <div className="lg-stage space-y-1.5 rounded-[18px] p-3 text-[11px]">
                {!pendingOutboundSwitch.analysis.snapshotAvailable ? (
                  <p className="font-medium text-amber-600 dark:text-amber-400">
                    {pendingOutboundSwitch.analysis.reason}
                  </p>
                ) : (
                  <>
                    <div className="flex items-center justify-between">
                      <span className="text-slate-400">将中断的代理连接</span>
                      <span className="font-mono font-semibold text-slate-800 dark:text-slate-100">
                        {pendingOutboundSwitch.analysis.affectedCount} 条
                      </span>
                    </div>
                    <div className="flex items-center justify-between">
                      <span className="text-slate-400">最长存续时长</span>
                      <span className="font-mono font-semibold text-slate-800 dark:text-slate-100">
                        {formatConnectionDuration(
                          pendingOutboundSwitch.analysis.longestDurationSec,
                        )}
                      </span>
                    </div>
                    {pendingOutboundSwitch.analysis.undeterminedCount > 0 && (
                      <div className="flex items-center justify-between text-amber-600 dark:text-amber-400">
                        <span>未判定归属连接</span>
                        <span className="font-mono font-semibold">
                          {pendingOutboundSwitch.analysis.undeterminedCount} 条
                        </span>
                      </div>
                    )}
                  </>
                )}
              </div>

              <p className="text-[11px] leading-relaxed text-slate-400">
                {pendingOutboundSwitch.targetSelection === VPN365 || lockedOutboundId === VPN365
                  ? "将开启 LayTun、严格隐私、出口锁定和断网保护，关闭指向 365VPN 的系统代理。现有连接会中断。"
                  : "切换出站会立即重置现有代理长连接，直连流量不受影响。"}
              </p>
            </div>

            <div className="mt-4 flex justify-end gap-2">
              <button
                type="button"
                disabled={switchingOutbound}
                onClick={() => cancelPendingOutboundSwitch()}
                className="lg-pill rounded-full px-4 py-2 text-xs font-medium text-slate-600 disabled:opacity-45 dark:text-slate-300 cursor-pointer"
              >
                取消
              </button>
              <button
                type="button"
                disabled={switchingOutbound}
                onClick={() => void confirmPendingOutboundSwitch()}
                className="lg-pill-brand flex items-center gap-1.5 rounded-full px-4 py-2 text-xs font-semibold disabled:opacity-45 cursor-pointer"
              >
                {switchingOutbound && (
                  <Loader2 className="h-3.5 w-3.5 animate-spin" />
                )}
                <span>确认切换</span>
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
