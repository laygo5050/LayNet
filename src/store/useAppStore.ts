import { create, type StateCreator, type StoreApi, type UseBoundStore } from "zustand";
import { type StateStorage } from "zustand/middleware";
import {
  ClashTelemetrySession,
  ClashUnauthorizedError,
  clashApiAllowedOrigins,
  closeAllClashConnections,
  fetchConnectionsSnapshot,
  fetchCurrentRoutingMode,
  generateClashApiSecret,
  isValidClashApiSecret,
  measureNodeHttp204Delay,
  patchClashRoutingMode,
  queryAutoWinnerNode,
  queryClashSelectorNow,
  setClashApiSecret,
  switchClashOutbound,
} from "../lib/clashApi";
import { describeCoreFailure } from "../lib/coreConnectFailure";
import { VPN365, VPN365_UNAVAILABLE, vpn365Warning, type Vpn365Endpoint } from "../lib/vpn365";
import { parsePrivacyExceptions, readPrivacySettings, type PrivacySettings } from "../lib/strictPrivacy";
import {
  countAiSuiteActiveConnections,
  autostartAfterToggle,
  exitLockApplyRefusal,
  exitLockDeleteRefusal,
  exitLockDirectRefusal,
  exitLockEnableRefusal,
  exitLockSwitchRefusal,
  protectionSessionKey,
  retainLockedSubscriptionNode,
  EXIT_LOCK_DELETE_MESSAGE,
} from "../lib/egressGuard";
import {
  buildSingBoxConfig,
  hasValidProtocolConfig,
  resolveSelectedOutboundTag,
} from "../lib/configBuilder";
import { extractEffectivePolicySummary } from "../lib/dnsDiagnostics";
import { crossCheckExitCountry as crossCheckExitCountryImpl } from "../lib/envCheck";
import {
  analyzeAffectedProxyConnections,
  runSelectorRequest,
  shouldPromptSwitch,
  type OutboundSwitchImpactAnalysis,
} from "../lib/outboundSwitchGuard";
import { analyzeRoutingRuleConflicts } from "../lib/ruleConflicts";
import {
  applyLayNetCoreConfig,
  buildTerminalProxyCommand,
  checkAdminPrivilege,
  elevateForTun,
  fetchProxyProbe,
  fetchSubscriptionText,
  getAutostartState,
  getLaunchContext,
  reconcileAutostart,
  setAutostartEnabled,
  getLeakGuardStatus,
  getSysProxyState,
  getVpn365Endpoint,
  readClipboardText,
  releaseLeakGuard,
  releaseWindowToTray,
  setLeakGuardEnabled,
  showMainWindow,
  settleCachedCoreConfig,
  setWindowsSystemProxy,
  stopLayNetCore,
  subscribeTauriEvent,
  syncTrayState,
  writeClipboardText,
} from "../lib/tauriBridge";
import {
  normalizeSubscriptionFetch,
  parseSubscriptionUserinfo,
  type SubscriptionFetchResult,
} from "../lib/subscriptionInfo";
import {
  ensureUniqueTags,
  extractValidHysteria2CertPin,
  formatCertPinSkipSummary,
  formatSkipSummary,
  getNodeDisplayMap,
  makeNodeId,
  makeStableOutboundTag,
  matchSubscriptionNodeIds,
  normalizeBbrProfile,
  normalizeMportToSingBox,
  omitUnsupportedCertPinNodes,
  parseShareBatch,
  rebuildHysteria2RawUri,
  RESERVED_OUTBOUND_TAGS,
  resolveNodeDisplayName,
  shareUriRequiresUnsupportedCertPin,
  type CertPinSkipEffect,
  type SkippedShareLink,
} from "../lib/uriParser";
import type {
  ClashConnection,
  ConfigMutationStatus,
  CoreApplyRequest,
  CoreApplyResult,
  CoreLogEntry,
  EffectivePolicySummary,
  Hy2BbrProfile,
  LaunchContext,
  NavTab,
  ProxyNode,
  RoutingMode,
  SubscriptionItem,
  SystemEnvBackup,
  ThemeMode,
  ToastItem,
} from "../types/proxy";
import {
  createTelemetryStore,
  useTelemetryStore,
  type TelemetryState,
} from "./useTelemetryStore";

export const PERSIST_STORAGE_KEY = "laynet-storage-v1";
export const PERSIST_SCHEMA_VERSION = 4;

export interface PersistedAppState {
  nodes: ProxyNode[];
  subscriptions: SubscriptionItem[];
  selectedOutbound: string;
  routingMode: RoutingMode;
  sysProxy: boolean;
  sysProxyBeforeTun: boolean;
  tunMode: boolean;
  forceProxyText: string;
  forceDirectText: string;
  aiSuiteProxyEnabled: boolean;
  dnsLeakProtection: boolean;
  fakeIpEnabled: boolean;
  adBlockEnabled: boolean;
  theme: ThemeMode;
  terminalShell: "powershell" | "cmd";
  /** 未声明带宽的 HY2 节点使用的默认下行 Mbps；0 = BBR */
  brutalDownMbps: number;
  /** 未声明带宽的 HY2 节点使用的默认上行 Mbps；0 = BBR */
  brutalUpMbps: number;
  /** 未声明配置的 HY2 节点在 BBR 模式下的拥塞控制档位 */
  hy2BbrProfile: Hy2BbrProfile;
  autoRestoreConnect: boolean;
  autoRefreshSubs: boolean;
  lastConnected: boolean;
  selectionMigrated: boolean;
  certPinNotice: string | null;
  systemEnvBackup: SystemEnvBackup | null;
  /** 安装级 Clash API secret，64 位小写十六进制。明文存在本地，只挡住其他来源和本机其他用户。 */
  clashApiSecret: string;
  /** 静默启动时看不到 Toast，留到下次打开窗口再提示。 */
  deferredNotice: string | null;
  /** 未确认的分流草稿。正式规则仍是 forceProxyText / forceDirectText / aiSuiteProxyEnabled。 */
  rulesDraft: RulesDraft | null;
  /** 断网保护偏好。默认关闭。只在 TUN 模式武装。 */
  leakGuard: boolean;
  /** 锁定当前具体节点。默认关闭。 */
  exitLock: boolean;
  privacy: PrivacySettings;
}

const STRICT_DEFAULTS = {
  routingMode: "global",
  exitLock: true,
  leakGuard: true,
  dnsLeakProtection: true,
  fakeIpEnabled: true,
} as const;
const PRIVACY_LOCKED = "请先在首页关闭严格隐私模式";

function vpn365Policy(state: PersistedAppState, privacy = state.privacy) {
  return {
    ...STRICT_DEFAULTS,
    selectedOutbound: VPN365,
    privacy: { ...privacy, enabled: true },
    tunMode: true,
    sysProxy: false,
    sysProxyBeforeTun: state.tunMode ? state.sysProxyBeforeTun : state.sysProxy,
  };
}

export interface RulesDraft {
  forceProxyText: string;
  forceDirectText: string;
  aiSuiteProxyEnabled: boolean;
}

export interface RulesSaveConfirmation extends RulesDraft {
  routingMode: RoutingMode;
  selectedOutbound: string;
  tunMode: boolean;
}

export function rulesDraftEqual(a: RulesDraft, b: RulesDraft): boolean {
  return (
    a.forceProxyText === b.forceProxyText &&
    a.forceDirectText === b.forceDirectText &&
    a.aiSuiteProxyEnabled === b.aiSuiteProxyEnabled
  );
}

export function visibleRulesDraft(state: {
  rulesDraft: RulesDraft | null;
  forceProxyText: string;
  forceDirectText: string;
  aiSuiteProxyEnabled: boolean;
}): RulesDraft {
  return (
    state.rulesDraft ?? {
      forceProxyText: state.forceProxyText,
      forceDirectText: state.forceDirectText,
      aiSuiteProxyEnabled: state.aiSuiteProxyEnabled,
    }
  );
}

export function confirmedRulesDraft(state: {
  forceProxyText: string;
  forceDirectText: string;
  aiSuiteProxyEnabled: boolean;
}): RulesDraft {
  return {
    forceProxyText: state.forceProxyText,
    forceDirectText: state.forceDirectText,
    aiSuiteProxyEnabled: state.aiSuiteProxyEnabled,
  };
}

function parseStoredRulesDraft(raw: unknown): RulesDraft | null {
  if (!raw || typeof raw !== "object") return null;
  const draft = raw as Record<string, unknown>;
  if (typeof draft.forceProxyText !== "string") return null;
  if (typeof draft.forceDirectText !== "string") return null;
  if (typeof draft.aiSuiteProxyEnabled !== "boolean") return null;
  return {
    forceProxyText: draft.forceProxyText,
    forceDirectText: draft.forceDirectText,
    aiSuiteProxyEnabled: draft.aiSuiteProxyEnabled,
  };
}

const PERSISTED_KEYS: (keyof PersistedAppState)[] = [
  "nodes",
  "subscriptions",
  "selectedOutbound",
  "routingMode",
  "sysProxy",
  "sysProxyBeforeTun",
  "tunMode",
  "forceProxyText",
  "forceDirectText",
  "aiSuiteProxyEnabled",
  "dnsLeakProtection",
  "fakeIpEnabled",
  "adBlockEnabled",
  "theme",
  "terminalShell",
  "brutalDownMbps",
  "brutalUpMbps",
  "hy2BbrProfile",
  "autoRestoreConnect",
  "autoRefreshSubs",
  "lastConnected",
  "selectionMigrated",
  "certPinNotice",
  "systemEnvBackup",
  "clashApiSecret",
  "deferredNotice",
  "rulesDraft",
  "leakGuard",
  "exitLock",
  "privacy",
];

interface EffectiveRuntimeSnapshot {
  privacy: PrivacySettings;
  nodes: ProxyNode[];
  subscriptions: SubscriptionItem[];
  selectedOutbound: string;
  routingMode: RoutingMode;
  sysProxy: boolean;
  sysProxyBeforeTun: boolean;
  tunMode: boolean;
  forceProxyText: string;
  forceDirectText: string;
  aiSuiteProxyEnabled: boolean;
  dnsLeakProtection: boolean;
  fakeIpEnabled: boolean;
  adBlockEnabled: boolean;
  brutalDownMbps: number;
  brutalUpMbps: number;
  hy2BbrProfile: Hy2BbrProfile;
  exitLock: boolean;
}

export interface TelemetrySessionLike {
  configure: (opts: {
    traffic: boolean;
    connections: boolean;
    logs: boolean;
  }) => void;
  stop: () => void;
  /** 重建当前已启用的遥测流。假会话可以不实现。 */
  reconnect?: () => void;
}

export interface TelemetryCallbacks {
  onTraffic: (up: number, down: number) => void;
  onConnections: (
    connections: ClashConnection[],
    uploadTotal: number,
    downloadTotal: number,
  ) => void;
  onLog: (entry: CoreLogEntry) => void;
}

export type ReloadOutcomeStatus =
  | "applied"
  | "rolled_back"
  | "failed"
  | "cancelled"
  | "superseded";

export interface AppStoreDependencies {
  getVpn365Endpoint?: typeof getVpn365Endpoint;
  storage?: StateStorage | null;
  telemetryStore?: UseBoundStore<StoreApi<TelemetryState>>;
  onPartialize?: (persisted: PersistedAppState) => void;
  createTelemetrySession?: (
    callbacks: TelemetryCallbacks,
  ) => TelemetrySessionLike;
  getLaunchContext?: () => Promise<LaunchContext>;
  getAutostartState?: () => Promise<{
    enabled: boolean;
    scheduledTask: boolean;
    portable: boolean;
  }>;
  reconcileAutostart?: (tunEnabled: boolean) => Promise<{
    enabled: boolean;
    scheduledTask: boolean;
    portable: boolean;
  }>;
  setAutostartEnabled?: (
    enabled: boolean,
    tunEnabled: boolean,
  ) => Promise<{
    enabled: boolean;
    scheduledTask: boolean;
    portable: boolean;
  }>;
  releaseWindowToTray?: () => Promise<void>;
  applyLayNetCoreConfig?: (request: CoreApplyRequest) => Promise<CoreApplyResult>;
  stopLayNetCore?: (options?: { releaseGuard?: boolean }) => Promise<void>;
  getLeakGuardStatus?: () => Promise<{ armed: boolean; intercepting: boolean }>;
  setLeakGuardEnabled?: (
    enabled: boolean,
  ) => Promise<{ armed: boolean; intercepting: boolean }>;
  releaseLeakGuard?: () => Promise<{ armed: boolean; intercepting: boolean }>;
  showMainWindow?: () => Promise<void>;
  crossCheckExitCountry?: (
    isCurrent: () => boolean,
  ) => Promise<GeoCrossCheckView>;
  setWindowsSystemProxy?: (enable: boolean, port?: number) => Promise<void>;
  getSysProxyState?: () => Promise<{ enabled: boolean; server: string }>;
  checkAdminPrivilege?: () => Promise<boolean>;
  elevateForTun?: (options?: { enableTun?: boolean }) => Promise<void>;
  syncTrayState?: (payload: {
    connected: boolean;
    sysProxy: boolean;
    tunMode: boolean;
    routingMode: RoutingMode;
    activeNode?: string;
    selectedOutboundTag?: string | null;
    terminalShell?: "powershell" | "cmd";
    leakGuard?: boolean;
    exitLock?: boolean;
    strictPrivacy?: boolean;
  }) => Promise<void>;
  fetchSubscriptionText?: (
    url: string,
  ) => Promise<string | SubscriptionFetchResult>;
  readClipboardText?: () => Promise<string>;
  writeClipboardText?: (text: string) => Promise<void>;
  subscribeTauriEvent?: <T>(
    eventName: string,
    handler: (payload: T) => void,
  ) => Promise<() => void>;
  fetchCurrentRoutingMode?: () => Promise<RoutingMode | null>;
  fetchConnectionsSnapshot?: () => Promise<{
    connections: ClashConnection[];
    uploadTotal: number;
    downloadTotal: number;
  } | null>;
  queryAutoWinnerNode?: () => Promise<string | null>;
  switchClashOutbound?: typeof switchClashOutbound;
  queryClashSelectorNow?: typeof queryClashSelectorNow;
  outboundSwitchTimeoutMs?: number;
  patchClashRoutingMode?: (mode: RoutingMode) => Promise<void>;
  measureNodeHttp204Delay?: (
    nodeTag: string,
    timeout?: number,
  ) => Promise<number>;
  /** 巡检与睡眠唤醒判断用的时钟。默认 `Date.now`，测试可单独拨动而不推动定时器。 */
  now?: () => number;
  closeAllClashConnections?: () => Promise<void>;
  settleCachedCoreConfig?: (discardSaved: boolean, expectedConfig?: string) => Promise<void>;
  connectionsSnapshotTimeoutMs?: number;
}

export interface PendingOutboundSwitch {
  targetSelection: string;
  targetTag: string;
  targetDisplayName: string;
  sessionEpoch: number;
  analysis: OutboundSwitchImpactAnalysis;
}

export type RequestOutboundSwitchOutcome =
  | "switched"
  | "prompted"
  | "noop"
  | "cancelled"
  | "busy"
  | "failed"
  | "unconfirmed"
  | "locked";

export interface PendingProtection {
  kind: "disconnect" | "disable-tun" | "direct" | "switch-to-sysproxy";
  armed: boolean;
  aiHits: number;
  key: string;
}

export interface GeoCrossCheckView {
  status: "consistent" | "conflict" | "insufficient" | "discarded";
  successCount: number;
  countryCodes: string[];
}

export interface AppState extends PersistedAppState {
  // 运行时瞬态（非遥测控制态）
  activeTab: NavTab;
  settingsSubTab: "connections" | "logs";
  windowVisible: boolean;
  connected: boolean;
  connecting: boolean;
  rulesDirty: boolean;
  autoWinnerNode: string | null;
  isAdmin: boolean;
  autostartEnabled: boolean;
  autostartBusy: boolean;
  showTunPrivilegeModal: boolean;
  elevationModalMode: "tun" | "admin-only" | "vpn365";
  /** 已核实的管理员权限残留内核无法结束，界面提供提权重启。 */
  elevatedOrphanBlocked: boolean;
  proxyHijackedBy: string | null;
  vpn365Warning: string | null;
  /** 内核仍连接，但当前出站探测失败。仅运行时，不写入持久化。 */
  egressUnreachable: boolean;
  batchTesting: boolean;
  toasts: ToastItem[];
  certPinPurged: boolean;
  effectivePolicy: EffectivePolicySummary | null;
  effectiveConfigVersion: number;
  pendingOutboundSwitch: PendingOutboundSwitch | null;
  checkingOutboundSwitch: boolean;
  switchingOutbound: boolean;
  outboundUnconfirmed: boolean;
  leakGuardArmed: boolean;
  leakGuardIntercepting: boolean;
  pendingProtection: PendingProtection | null;
  autostartScheduledTask: boolean;
  portableBuild: boolean;
  geoCrossCheck: GeoCrossCheckView | null;

  setLeakGuard: (enabled: boolean) => Promise<void>;
  setExitLock: (enabled: boolean) => Promise<void>;
  savePrivacy: (settings: PrivacySettings) => Promise<boolean>;
  releaseLeakGuard: () => Promise<void>;
  requestWindowDisconnect: () => Promise<void>;
  confirmProtection: (choice?: "keep" | "release") => Promise<void>;
  cancelProtection: () => void;
  runGeoCrossCheck: () => Promise<void>;

  // Actions
  setActiveTab: (tab: NavTab) => void;
  setSettingsSubTab: (sub: "connections" | "logs") => void;
  setWindowVisible: (visible: boolean) => void;
  setTheme: (theme: ThemeMode) => void;
  setTerminalShell: (shell: "powershell" | "cmd") => void;
  pushToast: (type: ToastItem["type"], message: string) => void;
  dismissToast: (id: string) => void;
  setShowTunPrivilegeModal: (show: boolean) => void;
  openElevationModal: (mode?: "tun" | "admin-only" | "vpn365") => void;

  initializeApp: () => Promise<void>;
  connectCore: () => Promise<void>;
  disconnectCore: (options?: { releaseGuard?: boolean }) => Promise<void>;
  toggleConnection: (source?: "window" | "tray" | "internal") => Promise<void>;
  reloadCoreConfig: (
    silentToast?: boolean,
    allowRollback?: boolean,
    privacyUpdate?: PrivacySettings,
    switchSelection?: string,
  ) => Promise<ReloadOutcomeStatus>;

  toggleSysProxy: (source?: "window" | "tray" | "internal") => Promise<void>;
  reclaimSystemProxy: () => Promise<void>;
  toggleTunMode: (source?: "window" | "tray" | "internal") => Promise<void>;
  confirmElevateForTun: () => Promise<void>;
  relaunchForElevatedOrphan: () => Promise<void>;
  copyTerminalProxy: () => Promise<void>;

  setRoutingMode: (
    mode: RoutingMode,
    source?: "window" | "tray" | "internal",
  ) => Promise<void>;
  selectOutbound: (idOrBuiltin: string) => Promise<void>;
  requestOutboundSwitch: (
    idOrBuiltin: string,
  ) => Promise<RequestOutboundSwitchOutcome>;
  confirmPendingOutboundSwitch: () => Promise<RequestOutboundSwitchOutcome>;
  cancelPendingOutboundSwitch: () => void;
  setForceProxyText: (val: string) => void;
  setForceDirectText: (val: string) => void;
  setAiSuiteProxyEnabled: (val: boolean) => void;
  applyCustomRules: (
    confirmation?: RulesSaveConfirmation,
  ) => Promise<ConfigMutationStatus>;

  importFromClipboard: () => Promise<void>;
  importRawLinks: (text: string) => Promise<number>;
  updateNodeConfig: (
    id: string,
    patch: {
      name: string;
      downMbps?: number;
      upMbps?: number;
      mport?: string;
    },
  ) => Promise<void>;
  sortNodesByLatency: () => void;
  removeNode: (id: string) => Promise<void>;
  clearAllNodes: (keepSubscriptions?: boolean) => Promise<void>;

  addSubscription: (name: string, url: string) => Promise<boolean>;
  refreshSubscription: (id: string, silent?: boolean) => Promise<void>;
  refreshAllSubscriptions: (silent?: boolean) => Promise<void>;
  removeSubscription: (id: string) => Promise<void>;

  testSingleNodeDelay: (idOrTag: string) => Promise<void>;
  testAllNodesDelay: () => Promise<void>;

  toggleAutostart: () => Promise<void>;
  /** 设置未声明带宽的 HY2 节点的默认带宽与 BBR 档位；任一为 0 即走 BBR */
  setBrutalBandwidth: (
    downMbps: number,
    upMbps: number,
    bbrProfile?: Hy2BbrProfile,
  ) => Promise<void>;
  setDnsLeakProtection: (
    val: boolean,
    silentToast?: boolean,
  ) => Promise<ConfigMutationStatus>;
  setFakeIpEnabled: (val: boolean) => Promise<void>;
  refreshStaleSubscriptions: () => Promise<void>;
  setAdBlockEnabled: (val: boolean) => Promise<void>;
  setSystemEnvBackup: (backup: SystemEnvBackup | null) => void;
  setAutoRestoreConnect: (val: boolean) => void;
  setAutoRefreshSubs: (val: boolean) => void;
  closeAllConnections: () => Promise<void>;
  clearLogs: () => void;
}

/** 带宽输入归一化：非法 / 负数 → 0（BBR），上限 10000 Mbps，取整 */
function sanitizeMbps(v: unknown): number {
  const n = typeof v === "number" ? v : Number(v);
  if (!Number.isFinite(n) || n <= 0) return 0;
  return Math.min(10000, Math.round(n));
}

/** 旧版本只存了下行档位：800/1000 → 上行 100，300 → 上行 60，0 → BBR */
function legacyBrutalUpFor(down: number): number {
  if (down <= 0) return 0;
  if (down >= 800) return 100;
  if (down >= 300) return 60;
  return Math.max(1, Math.round(down * 0.6));
}

/**
 * 保留原始 tag，仅规范化节点 ID 唯一性（用于旧版本持久化数据在重排 tag 前精确查找原节点）
 */
function normalizeNodeIdsPreserveTags(rawNodes: ProxyNode[]): ProxyNode[] {
  const seen = new Set<string>(RESERVED_OUTBOUND_TAGS);
  return rawNodes.map((node) => {
    let id = typeof node?.id === "string" ? node.id.trim() : "";
    if (!id || seen.has(id)) {
      do {
        id = makeNodeId();
      } while (seen.has(id));
    }
    seen.add(id);
    return {
      ...node,
      id,
    };
  });
}

function normalizeRoutingMode(
  raw: unknown,
  fallback: RoutingMode = "rule",
): RoutingMode {
  const val = typeof raw === "string" ? raw.toLowerCase() : "";
  if (val === "rule" || val === "global" || val === "direct") {
    return val;
  }
  return fallback;
}

/**
 * 幂等的持久化数据迁移：
 * - 旧版（version < 2 且未标记 selectionMigrated）在重排 tag 之前，用原 `selectedOutbound` 匹配唯一原节点并保留其稳定 ID；
 * - 若旧标签缺失或匹配到多个同名同 tag 节点导致含义不唯一，回退到 `"auto"`；
 * - 保留内置 `"auto"` / `"direct"` 选择及全部用户设置；重复加载已迁移数据保证产生完全一致的选择。
 */
export interface MigratePersistedResult extends Partial<PersistedAppState> {
  certPinPurged: boolean;
}

export function migratePersistedState(
  rawState: unknown,
  persistedVersion?: number,
): MigratePersistedResult {
  if (!rawState || typeof rawState !== "object") {
    return { certPinPurged: false };
  }

  const raw = rawState as Record<string, unknown>;
  const rawNodes = Array.isArray(raw.nodes) ? (raw.nodes as ProxyNode[]) : [];
  const idNodes = normalizeNodeIdsPreserveTags(rawNodes);
  const skippedPinNodes = idNodes.filter((node) =>
    shareUriRequiresUnsupportedCertPin(node.rawUri),
  );
  const keptNodes = idNodes.filter(
    (node) => !shareUriRequiresUnsupportedCertPin(node.rawUri),
  );
  const certPinPurged = skippedPinNodes.length > 0;

  const needsLegacyTagMigration =
    (typeof persistedVersion !== "number" ||
      persistedVersion < PERSIST_SCHEMA_VERSION) &&
    raw.selectionMigrated !== true;

  const oldSelected =
    typeof raw.selectedOutbound === "string" ? raw.selectedOutbound : "auto";

  let nextSelected = "auto";
  if (oldSelected === "auto" || oldSelected === "direct" || oldSelected === VPN365) {
    nextSelected = oldSelected;
  } else if (needsLegacyTagMigration) {
    const matches = keptNodes.filter(
      (n) => typeof n.tag === "string" && n.tag === oldSelected,
    );
    if (matches.length === 1 && matches[0]) {
      nextSelected = matches[0].id;
    } else {
      nextSelected = "auto";
    }
  } else {
    nextSelected = keptNodes.some((n) => n.id === oldSelected)
      ? oldSelected
      : "auto";
  }

  const normalizedNodes = ensureUniqueTags(
    keptNodes.map((n) => {
      if (
        n.protocol === "hysteria2" &&
        n.hysteria2 &&
        !n.hysteria2.certificateSha256
      ) {
        const hydratedPin = extractValidHysteria2CertPin(n.rawUri);
        if (hydratedPin) {
          return {
            ...n,
            testing: false,
            hysteria2: { ...n.hysteria2, certificateSha256: hydratedPin },
          };
        }
      }
      return { ...n, testing: false };
    }),
  );

  const privacy = readPrivacySettings(raw.privacy);
  if (nextSelected === VPN365) privacy.enabled = true;
  const exitLocked = raw.exitLock === true || privacy.enabled;
  if (exitLocked && oldSelected !== "auto" && oldSelected !== "direct") {
    nextSelected = oldSelected;
  } else if (!isSelectionValid(normalizedNodes, nextSelected)) {
    nextSelected = "auto";
  }

  const migrated: Partial<PersistedAppState> = {
    nodes: normalizedNodes,
    selectedOutbound: nextSelected,
    selectionMigrated: true,
    leakGuard: raw.leakGuard === true,
    exitLock: raw.exitLock === true,
    privacy,
  };

  if (Array.isArray(raw.subscriptions)) {
    migrated.subscriptions = raw.subscriptions as SubscriptionItem[];
  }
  if (raw.routingMode !== undefined) {
    migrated.routingMode = normalizeRoutingMode(raw.routingMode);
  }
  if (typeof raw.sysProxy === "boolean") migrated.sysProxy = raw.sysProxy;
  if (typeof raw.sysProxyBeforeTun === "boolean") {
    migrated.sysProxyBeforeTun = raw.sysProxyBeforeTun;
  }
  if (typeof raw.tunMode === "boolean") migrated.tunMode = raw.tunMode;
  if (typeof raw.forceProxyText === "string") {
    migrated.forceProxyText = raw.forceProxyText;
  }
  if (typeof raw.forceDirectText === "string") {
    migrated.forceDirectText = raw.forceDirectText;
  }
  if (typeof raw.aiSuiteProxyEnabled === "boolean") {
    migrated.aiSuiteProxyEnabled = raw.aiSuiteProxyEnabled;
  }
  if (typeof raw.dnsLeakProtection === "boolean") {
    migrated.dnsLeakProtection = raw.dnsLeakProtection;
  }
  if (typeof raw.fakeIpEnabled === "boolean") {
    migrated.fakeIpEnabled = raw.fakeIpEnabled;
  }
  if (privacy.enabled) {
    Object.assign(migrated, STRICT_DEFAULTS, { tunMode: true, sysProxy: false });
  }
  if (typeof raw.adBlockEnabled === "boolean") {
    migrated.adBlockEnabled = raw.adBlockEnabled;
  }
  if (raw.theme === "system" || raw.theme === "light" || raw.theme === "dark") {
    migrated.theme = raw.theme;
  }
  if (raw.terminalShell === "powershell" || raw.terminalShell === "cmd") {
    migrated.terminalShell = raw.terminalShell;
  }
  if (typeof raw.brutalDownMbps === "number") {
    migrated.brutalDownMbps = sanitizeMbps(raw.brutalDownMbps);
  }
  if (typeof raw.brutalUpMbps === "number") {
    migrated.brutalUpMbps = sanitizeMbps(raw.brutalUpMbps);
  } else if (typeof raw.brutalDownMbps === "number") {
    // 旧版本只存下行档位，上行由档位推导
    migrated.brutalUpMbps = legacyBrutalUpFor(sanitizeMbps(raw.brutalDownMbps));
  }
  const migratedBbr = normalizeBbrProfile(raw.hy2BbrProfile);
  if (migratedBbr) {
    migrated.hy2BbrProfile = migratedBbr;
  }
  if (typeof raw.autoRestoreConnect === "boolean") {
    migrated.autoRestoreConnect = raw.autoRestoreConnect;
  }
  if (typeof raw.autoRefreshSubs === "boolean") {
    migrated.autoRefreshSubs = raw.autoRefreshSubs;
  }
  if (certPinPurged && normalizedNodes.length === 0) {
    migrated.lastConnected = false;
  } else if (typeof raw.lastConnected === "boolean") {
    migrated.lastConnected = raw.lastConnected;
  }

  if (raw.systemEnvBackup && typeof raw.systemEnvBackup === "object") {
    const b = raw.systemEnvBackup as Record<string, unknown>;
    const tz =
      typeof b.windowsTimezone === "string" ? b.windowsTimezone.trim() : "";
    const langs = Array.isArray(b.languages)
      ? b.languages.filter(
          (item): item is string =>
            typeof item === "string" && item.trim().length > 0,
        )
      : [];
    if (tz && langs.length > 0) {
      const geoId =
        typeof b.geoId === "number" &&
        Number.isInteger(b.geoId) &&
        b.geoId > 0
          ? b.geoId
          : b.geoId === null
            ? null
            : undefined;
      const geoCountryCode =
        typeof b.geoCountryCode === "string" && b.geoCountryCode.trim()
          ? b.geoCountryCode.trim().toUpperCase()
          : b.geoCountryCode === null
            ? null
            : undefined;
      const localeName =
        typeof b.localeName === "string" && b.localeName.trim()
          ? b.localeName.trim()
          : b.localeName === null
            ? null
            : undefined;
      migrated.systemEnvBackup = {
        windowsTimezone: tz,
        languages: langs,
        ...(geoId !== undefined ? { geoId } : {}),
        ...(geoCountryCode !== undefined ? { geoCountryCode } : {}),
        ...(localeName !== undefined ? { localeName } : {}),
        savedAt:
          typeof b.savedAt === "number" && Number.isFinite(b.savedAt)
            ? b.savedAt
            : Date.now(),
      };
    }
  } else if (raw.systemEnvBackup === null) {
    migrated.systemEnvBackup = null;
  }

  const savedNotice =
    typeof raw.certPinNotice === "string" && raw.certPinNotice.trim()
      ? raw.certPinNotice
      : null;
  if (certPinPurged) {
    const stayedDisconnected = normalizedNodes.length === 0;
    const selectedWasSkipped = skippedPinNodes.some(
      (node) => node.id === oldSelected || node.tag === oldSelected,
    );
    const effect: CertPinSkipEffect | undefined = stayedDisconnected
      ? "stay-disconnected"
      : selectedWasSkipped && oldSelected !== "auto" && oldSelected !== "direct"
        ? "fallback-auto"
        : undefined;
    migrated.certPinNotice = formatCertPinSkipSummary(
      skippedPinNodes.length,
      effect,
    );
  } else {
    migrated.certPinNotice = savedNotice;
  }

  const savedSecret =
    typeof raw.clashApiSecret === "string" ? raw.clashApiSecret : "";
  migrated.clashApiSecret = isValidClashApiSecret(savedSecret)
    ? savedSecret
    : generateClashApiSecret();

  if (typeof raw.deferredNotice === "string" && raw.deferredNotice.trim()) {
    migrated.deferredNotice = raw.deferredNotice;
  } else if (raw.deferredNotice === null) {
    migrated.deferredNotice = null;
  }

  const storedDraft = parseStoredRulesDraft(raw.rulesDraft);
  if (storedDraft) {
    const confirmed = confirmedRulesDraft({
      forceProxyText:
        typeof migrated.forceProxyText === "string"
          ? migrated.forceProxyText
          : typeof raw.forceProxyText === "string"
            ? raw.forceProxyText
            : "",
      forceDirectText:
        typeof migrated.forceDirectText === "string"
          ? migrated.forceDirectText
          : typeof raw.forceDirectText === "string"
            ? raw.forceDirectText
            : "",
      aiSuiteProxyEnabled:
        typeof migrated.aiSuiteProxyEnabled === "boolean"
          ? migrated.aiSuiteProxyEnabled
          : raw.aiSuiteProxyEnabled !== false,
    });
    migrated.rulesDraft = rulesDraftEqual(storedDraft, confirmed)
      ? null
      : storedDraft;
  } else if (raw.rulesDraft === null) {
    migrated.rulesDraft = null;
  }

  return { ...migrated, certPinPurged };
}

export function extractPersistedAppState(state: AppState): PersistedAppState {
  return {
    nodes: state.nodes,
    subscriptions: state.subscriptions,
    selectedOutbound: state.selectedOutbound,
    routingMode: state.routingMode,
    sysProxy: state.sysProxy,
    sysProxyBeforeTun: state.sysProxyBeforeTun,
    tunMode: state.tunMode,
    forceProxyText: state.forceProxyText,
    forceDirectText: state.forceDirectText,
    aiSuiteProxyEnabled: state.aiSuiteProxyEnabled,
    dnsLeakProtection: state.dnsLeakProtection,
    fakeIpEnabled: state.fakeIpEnabled,
    adBlockEnabled: state.adBlockEnabled,
    theme: state.theme,
    terminalShell: state.terminalShell,
    brutalDownMbps: state.brutalDownMbps,
    brutalUpMbps: state.brutalUpMbps,
    hy2BbrProfile: state.hy2BbrProfile,
    autoRestoreConnect: state.autoRestoreConnect,
    autoRefreshSubs: state.autoRefreshSubs,
    lastConnected: state.lastConnected,
    selectionMigrated: state.selectionMigrated,
    certPinNotice: state.certPinNotice,
    systemEnvBackup: state.systemEnvBackup,
    clashApiSecret: state.clashApiSecret,
    deferredNotice: state.deferredNotice,
    rulesDraft: state.rulesDraft,
    leakGuard: state.leakGuard,
    exitLock: state.exitLock,
    privacy: state.privacy,
  };
}

function defaultBrowserStorage(): StateStorage | null {
  try {
    if (typeof window !== "undefined" && window.localStorage) {
      return window.localStorage;
    }
  } catch {
    // ignore
  }
  return null;
}

function hasPersistedChanges(
  prev: Partial<PersistedAppState> | null,
  next: AppState,
): boolean {
  if (!prev) return true;
  for (const key of PERSISTED_KEYS) {
    if (!Object.is(prev[key], next[key])) {
      return true;
    }
  }
  return false;
}

function capturePersistedRefs(state: AppState): PersistedAppState {
  return extractPersistedAppState(state);
}

function captureEffectiveSnapshot(state: AppState): EffectiveRuntimeSnapshot {
  return {
    nodes: state.nodes,
    subscriptions: state.subscriptions,
    selectedOutbound: state.selectedOutbound,
    routingMode: state.routingMode,
    sysProxy: state.sysProxy,
    sysProxyBeforeTun: state.sysProxyBeforeTun,
    tunMode: state.tunMode,
    forceProxyText: state.forceProxyText,
    forceDirectText: state.forceDirectText,
    aiSuiteProxyEnabled: state.aiSuiteProxyEnabled,
    dnsLeakProtection: state.dnsLeakProtection,
    fakeIpEnabled: state.fakeIpEnabled,
    adBlockEnabled: state.adBlockEnabled,
    brutalDownMbps: state.brutalDownMbps,
    brutalUpMbps: state.brutalUpMbps,
    hy2BbrProfile: state.hy2BbrProfile,
    exitLock: state.exitLock,
    privacy: state.privacy,
  };
}

function isSelectionValid(nodes: ProxyNode[], selectedOutbound: string): boolean {
  if (selectedOutbound === "auto" || selectedOutbound === "direct" || selectedOutbound === VPN365) return true;
  return nodes.some((n) => n.id === selectedOutbound);
}

function hasOutbound(state: Pick<AppState, "nodes" | "selectedOutbound">): boolean {
  return state.nodes.length > 0 || state.selectedOutbound === VPN365;
}

function isSameEffectiveNodesAndTags(nodes: ProxyNode[]): boolean {
  const seen = new Set<string>(RESERVED_OUTBOUND_TAGS);
  for (const n of nodes) {
    if (n.testing) return false;
    if (!n.id || seen.has(n.id)) return false;
    seen.add(n.id);
    if (n.tag !== makeStableOutboundTag(n.id)) return false;
  }
  return true;
}

/**
 * 带字段级引用变更检测的持久化中间件：
 * 仅当 PERSISTED_KEYS 中任一持久化字段实际发生变更时，才调用 partialize + JSON.stringify + storage.setItem；
 * 所有运行态/遥测字段更新 0 序列化、0 写盘。
 */
function createSelectivePersist(
  creator: StateCreator<AppState>,
  options: {
    name: string;
    version: number;
    storage: StateStorage | null;
    partialize: (state: AppState) => PersistedAppState;
  },
): StateCreator<AppState> {
  return (set, get, api) => {
    let lastPersisted: PersistedAppState | null = null;
    let hydrated = false;

    const writeIfPersistedChanged = (
      force = false,
      stateOverride?: AppState,
    ) => {
      if (!options.storage) return;
      const current = stateOverride ?? get();
      if (!current) return;
      if (!force && !hasPersistedChanges(lastPersisted, current)) {
        return;
      }
      const persisted = options.partialize(current);
      lastPersisted = persisted;
      const serialized = JSON.stringify({
        state: persisted,
        version: options.version,
      });
      void Promise.resolve(options.storage.setItem(options.name, serialized));
    };

    const guardedSet: typeof set = (partial, replace) => {
      if (replace === true) {
        set(partial as AppState, true);
      } else {
        set(partial as Parameters<typeof set>[0]);
      }
      writeIfPersistedChanged(false);
    };

    const rawSetState = api.setState;
    api.setState = ((partial, replace) => {
      if (replace === true) {
        rawSetState(partial as AppState, true);
      } else {
        rawSetState(partial as Parameters<typeof rawSetState>[0]);
      }
      writeIfPersistedChanged(false);
    }) as typeof api.setState;

    const initialState = creator(guardedSet, get, api);
    let syncHydratedState = initialState;

    const applyHydratedRaw = (rawStr: string | null) => {
      hydrated = true;
      if (!rawStr) {
        lastPersisted = capturePersistedRefs(get() ?? initialState);
        return;
      }
      try {
        const parsed = JSON.parse(rawStr) as {
          state?: unknown;
          version?: number;
        };
        const rawVersion =
          typeof parsed?.version === "number" ? parsed.version : undefined;
        const rawInner =
          parsed && typeof parsed === "object" && "state" in parsed
            ? parsed.state
            : parsed;
        const migrated = migratePersistedState(rawInner, rawVersion);
        const cur = get() ?? initialState;
        const merged = { ...cur, ...migrated };
        const confirmed = confirmedRulesDraft(merged);
        const draftPending =
          merged.rulesDraft != null &&
          !rulesDraftEqual(merged.rulesDraft, confirmed);
        merged.rulesDirty = draftPending;
        if (!draftPending) merged.rulesDraft = null;
        syncHydratedState = merged;
        if (get()) {
          rawSetState(merged, true);
        }
        lastPersisted = capturePersistedRefs(merged);

        const rawObj =
          rawInner && typeof rawInner === "object"
            ? (rawInner as Record<string, unknown>)
            : {};
        const rawSecret =
          typeof rawObj.clashApiSecret === "string" ? rawObj.clashApiSecret : "";
        if (
          rawVersion !== options.version ||
          rawObj.selectionMigrated !== true ||
          migrated.certPinPurged ||
          !isValidClashApiSecret(rawSecret)
        ) {
          writeIfPersistedChanged(true, merged);
        }
      } catch {
        lastPersisted = capturePersistedRefs(get() ?? initialState);
      }
    };

    if (options.storage) {
      const maybePromise = options.storage.getItem(options.name);
      if (
        maybePromise &&
        typeof (maybePromise as Promise<string | null>).then === "function"
      ) {
        void (maybePromise as Promise<string | null>).then(applyHydratedRaw);
      } else {
        applyHydratedRaw(maybePromise as string | null);
      }
    } else {
      hydrated = true;
      lastPersisted = capturePersistedRefs(initialState);
    }

    (api as StoreApi<AppState> & { hasHydrated?: () => boolean }).hasHydrated =
      () => hydrated;

    return syncHydratedState;
  };
}

export interface CreatedAppStore {
  useStore: UseBoundStore<StoreApi<AppState>>;
  telemetryStore: UseBoundStore<StoreApi<TelemetryState>>;
  dispose: () => void;
}

interface PreparedSubscriptionUpdate {
  id: string;
  name: string;
  status: "ready" | "failed" | "empty" | "dropped";
  error?: string;
  parsedNodes: ProxyNode[];
  skipped: SkippedShareLink[];
  subscriptionUserinfo: string | null;
}

/**
 * 用订阅的新节点替换原订阅节点，并保持其余节点与仍存在节点的显示顺序。
 * 新节点插在该订阅原有节点块的末尾。
 */
function mergeSubscriptionNodes(
  nodes: ProxyNode[],
  updates: Map<string, ProxyNode[]>,
): ProxyNode[] {
  const incomingById = new Map<string, Map<string, ProxyNode>>();
  const previousIds = new Map<string, Set<string>>();
  for (const [subscriptionId, list] of updates) {
    incomingById.set(
      subscriptionId,
      new Map(list.map((node) => [node.id, node])),
    );
  }
  for (const node of nodes) {
    if (!node.subscriptionId || !updates.has(node.subscriptionId)) continue;
    const known = previousIds.get(node.subscriptionId) ?? new Set<string>();
    known.add(node.id);
    previousIds.set(node.subscriptionId, known);
  }

  const next: ProxyNode[] = [];
  const appended = new Set<string>();
  for (let index = 0; index < nodes.length; index++) {
    const node = nodes[index];
    if (!node) continue;
    const subscriptionId = node.subscriptionId;
    const incoming = subscriptionId
      ? incomingById.get(subscriptionId)
      : undefined;
    if (!incoming || !subscriptionId) {
      next.push(node);
      continue;
    }
    const updated = incoming.get(node.id);
    if (updated) next.push(updated);
    const isLastOfSubscription = !nodes
      .slice(index + 1)
      .some((candidate) => candidate.subscriptionId === subscriptionId);
    if (isLastOfSubscription && !appended.has(subscriptionId)) {
      const known = previousIds.get(subscriptionId) ?? new Set<string>();
      const fresh = (updates.get(subscriptionId) ?? []).filter(
        (candidate) => !known.has(candidate.id),
      );
      next.push(...fresh);
      appended.add(subscriptionId);
    }
  }
  for (const [subscriptionId, list] of updates) {
    if (!appended.has(subscriptionId)) next.push(...list);
  }
  return next;
}

export function createAppStore(deps: AppStoreDependencies = {}): CreatedAppStore {
  const storage =
    deps.storage !== undefined ? deps.storage : defaultBrowserStorage();
  const telemetryStore = deps.telemetryStore ?? createTelemetryStore();

  const resolveDeps = {
    createTelemetrySession:
      deps.createTelemetrySession ??
      ((cb: TelemetryCallbacks) => new ClashTelemetrySession(cb)),
    getLaunchContext: deps.getLaunchContext ?? getLaunchContext,
    getAutostartState: deps.getAutostartState ?? getAutostartState,
    reconcileAutostart: deps.reconcileAutostart ?? reconcileAutostart,
    setAutostartEnabled: deps.setAutostartEnabled ?? setAutostartEnabled,
    releaseWindowToTray: deps.releaseWindowToTray ?? releaseWindowToTray,
    applyLayNetCoreConfig:
      deps.applyLayNetCoreConfig ?? applyLayNetCoreConfig,
    stopLayNetCore: deps.stopLayNetCore ?? stopLayNetCore,
    getLeakGuardStatus: deps.getLeakGuardStatus ?? getLeakGuardStatus,
    setLeakGuardEnabled: deps.setLeakGuardEnabled ?? setLeakGuardEnabled,
    releaseLeakGuard: deps.releaseLeakGuard ?? releaseLeakGuard,
    showMainWindow: deps.showMainWindow ?? showMainWindow,
    crossCheckExitCountry:
      deps.crossCheckExitCountry ??
      ((isCurrent) => crossCheckExitCountryImpl(fetchProxyProbe, isCurrent)),
    setWindowsSystemProxy: deps.setWindowsSystemProxy ?? setWindowsSystemProxy,
    getSysProxyState: deps.getSysProxyState ?? getSysProxyState,
    getVpn365Endpoint: deps.getVpn365Endpoint ?? getVpn365Endpoint,
    checkAdminPrivilege: deps.checkAdminPrivilege ?? checkAdminPrivilege,
    elevateForTun: deps.elevateForTun ?? elevateForTun,
    syncTrayState: deps.syncTrayState ?? syncTrayState,
    fetchSubscriptionText: deps.fetchSubscriptionText ?? fetchSubscriptionText,
    readClipboardText: deps.readClipboardText ?? readClipboardText,
    writeClipboardText: deps.writeClipboardText ?? writeClipboardText,
    subscribeTauriEvent: deps.subscribeTauriEvent ?? subscribeTauriEvent,
    fetchCurrentRoutingMode:
      deps.fetchCurrentRoutingMode ?? fetchCurrentRoutingMode,
    fetchConnectionsSnapshot:
      deps.fetchConnectionsSnapshot ?? fetchConnectionsSnapshot,
    queryAutoWinnerNode: deps.queryAutoWinnerNode ?? queryAutoWinnerNode,
    switchClashOutbound: deps.switchClashOutbound ?? switchClashOutbound,
    queryClashSelectorNow: deps.queryClashSelectorNow ?? queryClashSelectorNow,
    outboundSwitchTimeoutMs: deps.outboundSwitchTimeoutMs ?? 8000,
    patchClashRoutingMode:
      deps.patchClashRoutingMode ?? patchClashRoutingMode,
    measureNodeHttp204Delay:
      deps.measureNodeHttp204Delay ?? measureNodeHttp204Delay,
    closeAllClashConnections:
      deps.closeAllClashConnections ?? closeAllClashConnections,
    settleCachedCoreConfig:
      deps.settleCachedCoreConfig ?? settleCachedCoreConfig,
    connectionsSnapshotTimeoutMs: deps.connectionsSnapshotTimeoutMs ?? 1500,
    now: deps.now ?? (() => Date.now()),
  };

  let telemetrySession: TelemetrySessionLike | null = null;
  let autoWinnerTimer: ReturnType<typeof setInterval> | null = null;
  let staleTimer: ReturnType<typeof setInterval> | null = null;
  let initializedOnce = false;
  let initCompleted = false;
  let lifecycleEpoch = 0;
  let egressGeneration = 0;
  let egressProbeRunning = false;
  let egressBackoff: {
    timer: ReturnType<typeof setTimeout>;
    finish: (stillCurrent: boolean) => void;
  } | null = null;
  let lastPatrolAt: number | null = null;
  let egressRoundEndedAt: number | null = null;
  let readNow = () => Date.now();

  const finishEgressBackoff = (stillCurrent: boolean) => {
    if (!egressBackoff) return;
    clearTimeout(egressBackoff.timer);
    const finish = egressBackoff.finish;
    egressBackoff = null;
    finish(stillCurrent);
  };

  const invalidateEgressRound = () => {
    egressGeneration += 1;
    egressProbeRunning = false;
    finishEgressBackoff(false);
    egressRoundEndedAt = readNow();
  };
  let geoCrossCheckEpoch = 0;
  let switchCheckSeq = 0;
  let activeSwitchCheckTarget: string | null = null;
  let outboundWriteSeq = 0;
  let activeOutboundWrite: number | null = null;
  let elevatedOrphanFromConnectAttempt = false;
  let selectorSession = new AbortController();
  let batchTestController: AbortController | null = null;
  let selectorReadSeq = 0;
  let watchSelector = false;
  let reconcilePending = false;
  let reloadRulesOverride: RulesDraft | undefined;
  let refreshChain: Promise<unknown> = Promise.resolve();
  let lastEffectiveSnapshot: EffectiveRuntimeSnapshot | null = null;
  let activeVpn365Port: number | null = null;
  const unlistenFns: (() => void)[] = [];

  function stopTelemetryAndTimers() {
    if (batchTestController) {
      batchTestController.abort();
      batchTestController = null;
    }
    if (telemetrySession) {
      telemetrySession.stop();
      telemetrySession = null;
    }
    if (autoWinnerTimer) {
      clearInterval(autoWinnerTimer);
      autoWinnerTimer = null;
    }
  }

  const creator: StateCreator<AppState> = (set, get) => {
    const commitEffectiveSnapshot = (
      snap: EffectiveRuntimeSnapshot,
      bumpVersion = true,
    ) => {
      lastEffectiveSnapshot = snap;
      const nextVersion = bumpVersion
        ? get().effectiveConfigVersion + 1
        : get().effectiveConfigVersion;
      set({
        effectiveConfigVersion: nextVersion,
        effectivePolicy: extractEffectivePolicySummary(snap, nextVersion),
      });
    };

    const refreshEffectivePolicySummary = (bumpVersion = true) => {
      if (!lastEffectiveSnapshot) return;
      commitEffectiveSnapshot(lastEffectiveSnapshot, bumpVersion);
    };

    const clearEffectiveSnapshot = () => {
      lastEffectiveSnapshot = null;
      const nextVersion = get().effectiveConfigVersion + 1;
      set({
        effectivePolicy: null,
        effectiveConfigVersion: nextVersion,
      });
    };

    const clearPendingOutboundSwitch = () => {
      switchCheckSeq += 1;
      activeSwitchCheckTarget = null;
      if (get().pendingOutboundSwitch !== null || get().checkingOutboundSwitch) {
        set({ pendingOutboundSwitch: null, checkingOutboundSwitch: false });
      }
    };

    const resetOutboundSession = (reloading = false) => {
      clearPendingOutboundSwitch();
      selectorSession.abort();
      selectorSession = new AbortController();
      // 预检失败可能保留原内核，仍需核对已发出的切换。
      watchSelector = reloading && (watchSelector || activeOutboundWrite !== null);
      reconcilePending = false;
      activeOutboundWrite = null;
      if (get().switchingOutbound || get().outboundUnconfirmed) {
        set({ switchingOutbound: false, outboundUnconfirmed: reloading });
      }
    };

    const syncTray = () => {
      const s = get();
      const displayMap = getNodeDisplayMap(s.nodes);
      const displayNode =
        s.selectedOutbound === "auto"
          ? s.autoWinnerNode
            ? `auto → ${resolveNodeDisplayName(s.nodes, s.autoWinnerNode, displayMap) ?? s.autoWinnerNode}`
            : "auto"
          : s.selectedOutbound === "direct"
            ? "direct"
            : s.selectedOutbound === VPN365 ? "365VPN" : (displayMap.get(s.selectedOutbound) ?? "auto");

      const selectedOutboundTag = resolveSelectedOutboundTag(
        s.nodes,
        s.selectedOutbound,
      );

      void resolveDeps.syncTrayState({
        connected: s.connected,
        sysProxy: s.sysProxy,
        tunMode: s.tunMode,
        routingMode: s.routingMode,
        activeNode: s.outboundUnconfirmed ? "出站待确认" : displayNode,
        selectedOutboundTag,
        terminalShell: s.terminalShell,
        leakGuard: s.leakGuard,
        exitLock: s.exitLock,
        strictPrivacy: s.privacy.enabled,
      });
    };

    const refreshLeakGuardStatus = async () => {
      try {
        const status = await resolveDeps.getLeakGuardStatus();
        set({
          leakGuardArmed: status.armed,
          leakGuardIntercepting: status.intercepting,
        });
      } catch {
        // 测试或非 Tauri 环境下忽略读取异常
      }
    };

    const currentProtectionKey = () =>
      protectionSessionKey({
        connected: get().connected,
        connecting: get().connecting,
        selectedOutbound: get().selectedOutbound,
        routingMode: get().routingMode,
        tunMode: get().tunMode,
        epoch: lifecycleEpoch,
      });

    const readAiHits = async () => {
      const timeout = resolveDeps.connectionsSnapshotTimeoutMs;
      try {
        const result = await Promise.race([
          resolveDeps.fetchConnectionsSnapshot(),
          new Promise<null>((resolve) => setTimeout(() => resolve(null), timeout)),
        ]);
        return countAiSuiteActiveConnections(result?.connections);
      } catch {
        return 0;
      }
    };

    const invalidateGeoCrossCheck = () => {
      geoCrossCheckEpoch += 1;
      if (get().geoCrossCheck) set({ geoCrossCheck: null });
    };

    const promptBeforeLowering = async (
      kind: PendingProtection["kind"],
    ): Promise<boolean> => {
      const initial = get();
      if (!initial.connected && !(kind === "disconnect" && initial.leakGuardArmed)) {
        return false;
      }
      const hits = await readAiHits();
      const state = get();
      const armed = state.leakGuardArmed;
      if (!state.connected && !(kind === "disconnect" && armed)) {
        return false;
      }
      const mustAsk =
        (kind === "disconnect" && armed) ||
        ((kind === "disable-tun" || kind === "switch-to-sysproxy") && armed) ||
        (kind === "direct" && armed) ||
        (!armed && hits > 0);
      if (!mustAsk) return false;
      set({
        pendingProtection: {
          kind,
          armed,
          aiHits: hits,
          key: currentProtectionKey(),
        },
      });
      return true;
    };

    const isConnectionsViewActive = (st = get()) =>
      st.connected &&
      st.windowVisible &&
      st.activeTab === "settings" &&
      st.settingsSubTab === "connections";

    const syncTelemetryStreams = () => {
      const s = get();
      const wantsConnections = isConnectionsViewActive(s);
      if (!wantsConnections) {
        telemetryStore.getState().releaseInactiveConnections();
      }
      if (!telemetrySession) return;
      if (!s.connected || !s.windowVisible) {
        telemetrySession.configure({
          traffic: false,
          connections: false,
          logs: false,
        });
        return;
      }
      telemetrySession.configure({
        traffic: true,
        connections: wantsConnections,
        logs: s.activeTab === "settings" && s.settingsSubTab === "logs",
      });
    };

    readNow = () => resolveDeps.now();

    const EGRESS_PROBE_TAG = "proxy";
    const EGRESS_PROBE_ATTEMPTS = 3;
    const EGRESS_PROBE_TIMEOUT_MS = 5000;
    const EGRESS_BACKOFF_MS = [3_000, 8_000];
    const EGRESS_RECHECK_MS = 30_000;
    const WAKE_GAP_MS = 30_000;

    const clearEgressUnreachable = () => {
      if (get().egressUnreachable) set({ egressUnreachable: false });
    };

    const waitEgressBackoff = (ms: number, generation: number, epoch: number) =>
      new Promise<boolean>((resolve) => {
        const timer = setTimeout(() => {
          egressBackoff = null;
          resolve(generation === egressGeneration && epoch === lifecycleEpoch);
        }, ms);
        egressBackoff = {
          timer,
          finish: (stillCurrent) => resolve(stillCurrent),
        };
      });

    function beginEgressProbe() {
      const state = get();
      if (!state.connected || state.connecting || !state.windowVisible) return;
      if (state.routingMode === "direct") {
        invalidateEgressRound();
        clearEgressUnreachable();
        return;
      }
      if (egressProbeRunning) return;
      const generation = ++egressGeneration;
      const epoch = lifecycleEpoch;
      egressProbeRunning = true;
      void (async () => {
        try {
          for (let attempt = 0; attempt < EGRESS_PROBE_ATTEMPTS; attempt += 1) {
            if (generation !== egressGeneration || epoch !== lifecycleEpoch) return;
            const live = get();
            if (!live.connected || live.connecting || !live.windowVisible) return;
            if (live.routingMode === "direct") {
              clearEgressUnreachable();
              return;
            }
            let delay = -1;
            try {
              delay = await resolveDeps.measureNodeHttp204Delay(
                EGRESS_PROBE_TAG,
                EGRESS_PROBE_TIMEOUT_MS,
              );
            } catch {
              delay = -1;
            }
            if (generation !== egressGeneration || epoch !== lifecycleEpoch) return;
            const after = get();
            if (!after.connected || !after.windowVisible) return;
            if (after.routingMode === "direct") {
              clearEgressUnreachable();
              return;
            }
            if (delay > 0) {
              clearEgressUnreachable();
              return;
            }
            if (attempt < EGRESS_PROBE_ATTEMPTS - 1) {
              const stillCurrent = await waitEgressBackoff(
                EGRESS_BACKOFF_MS[attempt] ?? 0,
                generation,
                epoch,
              );
              if (!stillCurrent) return;
            }
          }
          if (generation !== egressGeneration || epoch !== lifecycleEpoch) return;
          const done = get();
          if (!done.connected || !done.windowVisible || done.routingMode === "direct") {
            if (done.routingMode === "direct") clearEgressUnreachable();
            return;
          }
          set({ egressUnreachable: true });
        } finally {
          if (generation === egressGeneration) {
            egressProbeRunning = false;
            egressRoundEndedAt = resolveDeps.now();
          }
        }
      })();
    }

    const startTelemetry = () => {
      // 新会话的第一次巡检不能继承上一轮连接的时间基准。
      lastPatrolAt = null;
      stopTelemetryAndTimers();
      telemetrySession = resolveDeps.createTelemetrySession({
        onTraffic: (up, down) => {
          const st = get();
          const liveConnStream =
            st.activeTab === "settings" && st.settingsSubTab === "connections";
          telemetryStore.getState().pushTrafficTick(up, down, liveConnStream);
        },
        onConnections: (connections, uploadTotal, downloadTotal) => {
          telemetryStore
            .getState()
            .applyConnectionsSnapshot(connections, uploadTotal, downloadTotal);
        },
        onLog: (entry) => {
          telemetryStore.getState().appendLogEntry(entry);
        },
      });
      syncTelemetryStreams();

      void resolveDeps.fetchConnectionsSnapshot().then((snap) => {
        if (!snap || !get().connected) return;
        if (isConnectionsViewActive()) {
          telemetryStore
            .getState()
            .applyConnectionsSnapshot(
              snap.connections,
              snap.uploadTotal,
              snap.downloadTotal,
            );
        } else {
          telemetryStore
            .getState()
            .applyConnectionsSummary(
              snap.connections.length,
              snap.uploadTotal,
              snap.downloadTotal,
            );
        }
      });

      let winnerGuardInFlight = false;
      const refreshWinnerAndGuard = async (periodicTick = false) => {
        if (winnerGuardInFlight) return;
        winnerGuardInFlight = true;
        try {
          const st = get();
          if (!st.connected) return;
          const polledAt = resolveDeps.now();
          const previousPatrolAt = lastPatrolAt;
          lastPatrolAt = polledAt;
          // 隐藏时定时器会被节流到分钟级，不能把这种间隔当成睡眠唤醒。
          if (
            st.windowVisible &&
            previousPatrolAt !== null &&
            polledAt - previousPatrolAt >= WAKE_GAP_MS
          ) {
            telemetrySession?.reconnect?.();
            beginEgressProbe();
          }
          if (
            st.windowVisible &&
            st.egressUnreachable &&
            st.routingMode !== "direct" &&
            !egressProbeRunning &&
            egressRoundEndedAt !== null &&
            polledAt - egressRoundEndedAt >= EGRESS_RECHECK_MS
          ) {
            beginEgressProbe();
          }
          if (watchSelector && !st.connecting) void reconcileSelector();
          if (!st.windowVisible) return;

          const winner = st.selectedOutbound === VPN365 ? null : await resolveDeps.queryAutoWinnerNode();
          if (winner && winner !== get().autoWinnerNode) {
            const prevWinner = get().autoWinnerNode;
            set({ autoWinnerNode: winner });
            if (prevWinner !== null) {
              telemetryStore.getState().appendNetworkEvent({
                type: "auto_winner_changed",
                reasonCode: "auto_winner_updated",
                summary: "自动优选节点发生变化",
              });
            }
            syncTray();
          }

          // 在控制台可见且未常开 /connections WS 时，按 4s 节拍同步一次活跃连接快照，避免控制台连接数冻结为 0
          if (periodicTick) {
            const cur = get();
            const liveConnWs =
              cur.activeTab === "settings" && cur.settingsSubTab === "connections";
            if (cur.connected && cur.windowVisible && !liveConnWs && cur.activeTab === "dashboard") {
              const snap = await resolveDeps.fetchConnectionsSnapshot();
              if (snap && get().connected) {
                telemetryStore
                  .getState()
                  .applyConnectionsSummary(
                    snap.connections.length,
                    snap.uploadTotal,
                    snap.downloadTotal,
                  );
              }
            }
          }

          const latest = get();
          if (latest.selectedOutbound === VPN365 && !latest.connecting) {
            const epoch = lifecycleEpoch;
            const [ep, reg] = await Promise.all([
              resolveDeps.getVpn365Endpoint().catch(() => null),
              latest.tunMode ? resolveDeps.getSysProxyState() : null,
            ]);
            if (epoch !== lifecycleEpoch || !get().connected) return;
            const warning = vpn365Warning(activeVpn365Port, ep, latest.tunMode, !!reg?.enabled);
            if (warning !== get().vpn365Warning) set({ vpn365Warning: warning });
          }
          if (latest.sysProxy && !latest.tunMode) {
            const reg = await resolveDeps.getSysProxyState();
            let hijacked: string | null = null;
            if (!reg.enabled) {
              hijacked = "已关闭";
            } else if (reg.server.trim().toLowerCase() !== "127.0.0.1:7890") {
              hijacked = reg.server.trim() || "未知端口";
            }
            if (hijacked !== get().proxyHijackedBy) {
              set({ proxyHijackedBy: hijacked });
            }
          } else if (get().proxyHijackedBy !== null) {
            set({ proxyHijackedBy: null });
          }
        } finally {
          winnerGuardInFlight = false;
        }
      };

      void refreshWinnerAndGuard(false);
      autoWinnerTimer = setInterval(() => {
        void refreshWinnerAndGuard(true);
      }, 4000);
    };

    const buildConfigPayload = (state: AppState, rulesOverride?: RulesDraft, vpn365?: Vpn365Endpoint) => {
      const rulesUsed = rulesOverride ?? confirmedRulesDraft(state);
      const usableNodes = omitUnsupportedCertPinNodes(state.nodes);
      const normalizedNodes = isSameEffectiveNodesAndTags(usableNodes)
        ? usableNodes
        : ensureUniqueTags(usableNodes);
      const validSelection = state.exitLock
        ? state.selectedOutbound
        : isSelectionValid(normalizedNodes, state.selectedOutbound)
          ? state.selectedOutbound
          : "auto";
      const brutalDown = state.brutalDownMbps ?? 0;
      const brutalUp = state.brutalUpMbps ?? legacyBrutalUpFor(brutalDown);
      const hy2BbrProfile = state.hy2BbrProfile ?? "aggressive";
      let clashApiSecret = state.clashApiSecret;
      if (!isValidClashApiSecret(clashApiSecret)) {
        clashApiSecret = generateClashApiSecret();
        set({ clashApiSecret });
      }
      setClashApiSecret(clashApiSecret);
      if (state.privacy.enabled && (!state.leakGuard || state.sysProxy)) {
        throw new Error("严格隐私模式需要启用断网保护并由 TUN 接管");
      }
      const configObj = buildSingBoxConfig({
        nodes: normalizedNodes,
        selectedOutbound: validSelection,
        vpn365,
        routingMode: state.routingMode,
        tunMode: state.tunMode,
        forceProxyText: rulesUsed.forceProxyText,
        forceDirectText: rulesUsed.forceDirectText,
        aiSuiteProxyEnabled: rulesUsed.aiSuiteProxyEnabled,
        dnsLeakProtection: state.dnsLeakProtection,
        fakeIpEnabled: state.fakeIpEnabled,
        adBlockEnabled: state.adBlockEnabled,
        brutalDownMbps: brutalDown,
        brutalUpMbps: brutalUp,
        hy2BbrProfile,
        clashApiSecret,
        clashApiAllowedOrigins: clashApiAllowedOrigins(),
        exitLock: state.exitLock,
        privacy: state.privacy,
      });
      const displayMap = getNodeDisplayMap(normalizedNodes);
      const activeNodeDisplay =
        validSelection === "auto"
          ? get().autoWinnerNode
            ? `auto → ${resolveNodeDisplayName(normalizedNodes, get().autoWinnerNode, displayMap) ?? get().autoWinnerNode}`
            : "auto"
          : validSelection === "direct"
            ? "direct"
            : validSelection === VPN365 ? "365VPN" : (displayMap.get(validSelection) ?? "auto");

      const selectedOutboundTag = resolveSelectedOutboundTag(
        normalizedNodes,
        validSelection,
      );

      return {
        normalizedNodes,
        validSelection,
        selectedOutboundTag,
        configJson: JSON.stringify(configObj, null, 2),
        activeNodeDisplay,
        rulesUsed,
      };
    };

    // 365VPN 独占代理出站，修改其他订阅不改变这份运行配置。
    const nodeConfigKey = (state: AppState) => state.selectedOutbound === VPN365
      ? VPN365
      : buildConfigPayload(state).configJson;

    const snapshotForSentConfig = (
      state: AppState,
      payload: {
        normalizedNodes: ProxyNode[];
        validSelection: string;
        rulesUsed: RulesDraft;
      },
    ): EffectiveRuntimeSnapshot =>
      captureEffectiveSnapshot({
        ...state,
        nodes: payload.normalizedNodes,
        selectedOutbound: payload.validSelection,
        forceProxyText: payload.rulesUsed.forceProxyText,
        forceDirectText: payload.rulesUsed.forceDirectText,
        aiSuiteProxyEnabled: payload.rulesUsed.aiSuiteProxyEnabled,
      });

    const promoteSentRules = (sent: RulesDraft) => {
      // 保存期间改回旧值会使 rulesDraft 归零。旧值仍是用户此刻看到的编辑内容。
      const draft = visibleRulesDraft(get());
      const draftPending = !rulesDraftEqual(draft, sent);
      return {
        forceProxyText: sent.forceProxyText,
        forceDirectText: sent.forceDirectText,
        aiSuiteProxyEnabled: sent.aiSuiteProxyEnabled,
        rulesDraft: draftPending ? draft : null,
        rulesDirty: draftPending,
      };
    };

    const revertUncommittedConfigFields = () => {
      if (!lastEffectiveSnapshot) return;
      const snap = lastEffectiveSnapshot;
      set((cur) => {
        const draftPending =
          cur.rulesDraft != null &&
          !rulesDraftEqual(cur.rulesDraft, confirmedRulesDraft(snap));
        return {
          nodes: snap.nodes,
          subscriptions: snap.subscriptions,
          selectedOutbound: snap.selectedOutbound,
          routingMode: snap.routingMode,
          sysProxy: snap.sysProxy,
          sysProxyBeforeTun: snap.sysProxyBeforeTun,
          tunMode: snap.tunMode,
          dnsLeakProtection: snap.dnsLeakProtection,
          fakeIpEnabled: snap.fakeIpEnabled,
          adBlockEnabled: snap.adBlockEnabled,
          brutalDownMbps: snap.brutalDownMbps,
          brutalUpMbps: snap.brutalUpMbps,
          hy2BbrProfile: snap.hy2BbrProfile,
          exitLock: snap.exitLock,
          rulesDirty: draftPending,
        };
      });
    };

    // 仅在调用方确认仍拥有当前生命周期后执行。已被新操作接管的响应不能清理新会话。
    const settleInterruptedApply = (runningAfter: boolean, restoreFields = true) => {
      if (restoreFields) revertUncommittedConfigFields();
      if (runningAfter) {
        set({ connected: true, connecting: false, lastConnected: true });
        refreshEffectivePolicySummary();
        startTelemetry();
      } else {
        stopTelemetryAndTimers();
        telemetryStore.getState().resetSessionTelemetry();
        clearEffectiveSnapshot();
        set({
          connected: false,
          connecting: false,
          outboundUnconfirmed: false,
          lastConnected: false,
          autoWinnerNode: null,
          proxyHijackedBy: null,
          egressUnreachable: false,
        });
      }
      syncTray();
      void refreshLeakGuardStatus();
    };

    const dropUnsupportedCertPinNodes = (announce: boolean): boolean => {
      const current = get().nodes;
      const lockedKeep = get().exitLock ? get().selectedOutbound : "";
      const skipped = current.filter(
        (node) =>
          shareUriRequiresUnsupportedCertPin(node.rawUri) && node.id !== lockedKeep,
      );
      if (skipped.length === 0) return hasOutbound(get());
      const lockedId = get().exitLock ? get().selectedOutbound : "";
      const usable = current.filter(
        (node) =>
          !shareUriRequiresUnsupportedCertPin(node.rawUri) || node.id === lockedId,
      );
      const previous = get().selectedOutbound;
      const nextSelected = get().exitLock
        ? previous
        : isSelectionValid(usable, previous)
          ? previous
          : "auto";
      const stayedDisconnected = usable.length === 0 && nextSelected !== VPN365;
      const effect: CertPinSkipEffect | undefined = stayedDisconnected
        ? "stay-disconnected"
        : nextSelected === "auto" &&
            previous !== "auto" &&
            previous !== "direct"
          ? "fallback-auto"
          : undefined;
      set({
        nodes: ensureUniqueTags(usable),
        selectedOutbound: nextSelected,
        ...(stayedDisconnected ? { lastConnected: false } : {}),
      });
      if (announce) {
        get().pushToast(
          "error",
          formatCertPinSkipSummary(skipped.length, effect),
        );
      }
      return !stayedDisconnected;
    };

    const enqueueRefresh = <T>(task: () => Promise<T>): Promise<T> => {
      const run = refreshChain.then(task, task);
      refreshChain = run.then(
        () => undefined,
        () => undefined,
      );
      return run;
    };

    const pullSubscriptionUpdate = async (
      sub: SubscriptionItem,
    ): Promise<PreparedSubscriptionUpdate> => {
      const blank = (
        status: PreparedSubscriptionUpdate["status"],
        extra: Partial<PreparedSubscriptionUpdate> = {},
      ): PreparedSubscriptionUpdate => ({
        id: sub.id,
        name: sub.name,
        status,
        parsedNodes: [],
        skipped: [],
        subscriptionUserinfo: null,
        ...extra,
      });
      const stillThere = () =>
        get().subscriptions.some((item) => item.id === sub.id);
      if (!stillThere()) return blank("dropped");
      try {
        const fetched = normalizeSubscriptionFetch(
          await resolveDeps.fetchSubscriptionText(sub.url),
        );
        if (!stillThere()) return blank("dropped");
        const batch = parseShareBatch(fetched.body, sub.id);
        if (!stillThere()) {
          return blank("dropped", { skipped: batch.skipped });
        }
        if (batch.nodes.length === 0 && batch.skipped.length === 0) {
          return blank("empty");
        }
        return {
          id: sub.id,
          name: sub.name,
          status: "ready",
          parsedNodes: batch.nodes,
          skipped: batch.skipped,
          subscriptionUserinfo: fetched.subscriptionUserinfo,
        };
      } catch (err) {
        if (!stillThere()) return blank("dropped");
        return blank("failed", {
          error: err instanceof Error ? err.message : String(err),
        });
      }
    };

    const commitSubscriptionUpdates = async (
      results: PreparedSubscriptionUpdate[],
      silent: boolean,
    ) => {
      const liveIds = new Set(get().subscriptions.map((item) => item.id));
      const applicable = results.filter(
        (result) => result.status === "ready" && liveIds.has(result.id),
      );
      const updates = new Map<string, ProxyNode[]>();
      for (const result of applicable) {
        const existing = get().nodes.filter(
          (node) => node.subscriptionId === result.id,
        );
        updates.set(
          result.id,
          matchSubscriptionNodeIds(existing, result.parsedNodes),
        );
      }

      const reportRefreshProblems = () => {
        if (silent) return;
        for (const result of results) {
          if (!liveIds.has(result.id)) continue;
          if (result.status === "empty") {
            get().pushToast("error", `订阅「${result.name}」返回节点为空`);
          } else if (result.status === "failed") {
            get().pushToast(
              "error",
              `刷新「${result.name}」失败${result.error ? `: ${result.error}` : ""}`,
            );
          }
        }
      };

      if (updates.size === 0) {
        reportRefreshProblems();
        return;
      }

      const beforeIds = get().nodes.map((node) => node.id);
      const beforeSelected = get().selectedOutbound;
      const wasConnected = get().connected;
      const beforeJson = nodeConfigKey(get());
      const retained = retainLockedSubscriptionNode(
        get().nodes,
        ensureUniqueTags(mergeSubscriptionNodes(get().nodes, updates)),
        beforeSelected,
        get().exitLock,
      );
      const merged = retained.nodes;
      const nextSelected = get().exitLock
        ? beforeSelected
        : isSelectionValid(merged, beforeSelected)
          ? beforeSelected
          : "auto";
      const updatedAt = Date.now();
      const nextSubscriptions = get().subscriptions.map((item) => {
        const update = updates.get(item.id);
        if (!update) return item;
        const info = parseSubscriptionUserinfo(
          applicable.find((result) => result.id === item.id)?.subscriptionUserinfo,
        );
        return {
          ...item,
          updatedAt,
          nodeCount: update.length,
          upload: info?.upload,
          download: info?.download,
          total: info?.total,
          expire: info?.expire,
        };
      });
      set({
        nodes: merged,
        selectedOutbound: nextSelected,
        subscriptions: nextSubscriptions,
      });

      const afterIds = new Set(get().nodes.map((node) => node.id));
      const removedCount = beforeIds.filter((id) => !afterIds.has(id)).length;
      const skippedLinks = results.flatMap((result) => result.skipped);
      const pinSkipped = skippedLinks.length;
      const pinDropped = pinSkipped > 0 && removedCount > 0;
      const stayedDisconnected = !hasOutbound(get());
      const fellBack =
        nextSelected === "auto" &&
        beforeSelected !== "auto" &&
        beforeSelected !== "direct";
      if (pinSkipped > 0) {
        const effect: CertPinSkipEffect | undefined = stayedDisconnected
          ? "stay-disconnected"
          : fellBack
            ? "fallback-auto"
            : undefined;
        get().pushToast("error", formatSkipSummary(skippedLinks, effect));
      }

      const configChanged =
        nodeConfigKey(get()) !== beforeJson;
      if (pinDropped && !wasConnected && get().connecting) {
        await get().disconnectCore();
      }
      if (pinDropped || (configChanged && !wasConnected && !get().connecting)) {
        await resolveDeps.settleCachedCoreConfig(true);
      }

      if (wasConnected && configChanged) {
        if (!hasOutbound(get())) {
          await get().disconnectCore();
        } else {
          const status = await get().reloadCoreConfig(true, !pinDropped);
          if (status !== "applied") {
            if (pinDropped && status !== "cancelled" && status !== "superseded") {
              set({
                nodes: merged,
                selectedOutbound: nextSelected,
                subscriptions: nextSubscriptions,
                lastConnected: false,
              });
              if (get().connected) await get().disconnectCore();
              await resolveDeps.settleCachedCoreConfig(true);
            }
            reportRefreshProblems();
            return;
          }
        }
      } else if (wasConnected && lastEffectiveSnapshot) {
        const current = get();
        lastEffectiveSnapshot.nodes = current.nodes;
        lastEffectiveSnapshot.subscriptions = current.subscriptions;
        lastEffectiveSnapshot.selectedOutbound = current.selectedOutbound;
        syncTray();
      } else {
        syncTray();
      }

      if (retained.retained) {
        const notice = "订阅里已经没有锁定的节点，已把它保留为独立节点，出口不变";
        if (silent) set({ deferredNotice: notice });
        else get().pushToast("info", notice);
      }
      if (!silent && !(pinDropped && stayedDisconnected)) {
        if (results.length === 1 && applicable.length === 1) {
          const only = applicable[0];
          if (only) {
            get().pushToast(
              "success",
              `已更新「${only.name}」(${updates.get(only.id)?.length ?? 0} 节点)`,
            );
          }
        } else if (applicable.length > 0) {
          get().pushToast("success", `已更新 ${applicable.length} 个订阅`);
        }
      }
      reportRefreshProblems();
    };

    const updateRulesDraft = (patch: Partial<RulesDraft>) => {
      const cur = get();
      const next = { ...visibleRulesDraft(cur), ...patch };
      const dirty = !rulesDraftEqual(next, confirmedRulesDraft(cur));
      set({
        rulesDraft: dirty ? next : null,
        rulesDirty: dirty,
      });
    };

    const commitOutboundSelection = (selection: string, manual: boolean) => {
      const previous = get().selectedOutbound;
      invalidateGeoCrossCheck();
      set({ selectedOutbound: selection, outboundUnconfirmed: false });
      if (lastEffectiveSnapshot) {
        lastEffectiveSnapshot.selectedOutbound = selection;
        refreshEffectivePolicySummary(true);
      }
      if (manual && selection !== previous) {
        telemetryStore.getState().appendNetworkEvent({
          type: "manual_switch",
          reasonCode: "outbound_switched",
          summary: "手动切换代理出站成功",
        });
      }
      syncTray();
      void refreshLeakGuardStatus();
    };

    const readSelector = () =>
      runSelectorRequest(
        selectorSession.signal,
        Math.min(resolveDeps.outboundSwitchTimeoutMs, 1500),
        (signal) => resolveDeps.queryClashSelectorNow("proxy", signal),
      ).catch(() => null);

    // 客户端取消不能保证内核没有执行 PUT。只读回实际值，不重放会中断连接的写入。
    const reconcileSelector = async () => {
      if (!get().connected || get().connecting) return;
      if (activeOutboundWrite !== null) {
        reconcilePending = true;
        return;
      }
      const session = selectorSession.signal;
      const readId = ++selectorReadSeq;
      const tag = await readSelector();
      if (session.aborted || readId !== selectorReadSeq || !get().connected || !tag) return;
      const current = get();
      const selection = tag === "auto" || tag === "direct" || tag === VPN365
        ? tag
        : current.nodes.find((node) => node.tag === tag)?.id;
      if (!selection) {
        if (!current.outboundUnconfirmed) {
          set({ outboundUnconfirmed: true });
          syncTray();
        }
        return;
      }
      if (selection === current.selectedOutbound && !current.outboundUnconfirmed) {
        watchSelector = false;
        return;
      }
      if (current.exitLock && selection !== current.selectedOutbound) {
        watchSelector = false;
        return;
      }
      watchSelector = false;
      commitOutboundSelection(selection, false);
      if (selection !== current.selectedOutbound) {
        get().pushToast("info", "已按内核实际出站更新当前节点");
      }
    };

    const performOutboundWrite = async (input: {
      selection: string;
      expectedTag: string;
      sessionEpoch: number;
    }): Promise<RequestOutboundSwitchOutcome> => {
      if (activeOutboundWrite !== null || get().switchingOutbound || get().connecting) {
        return "busy";
      }
      const cur = get();
      if (input.sessionEpoch !== lifecycleEpoch || !cur.connected) {
        return "cancelled";
      }
      const lockRefusal = exitLockSwitchRefusal(cur, input.selection);
      if (lockRefusal) {
        get().pushToast("error", lockRefusal);
        return "locked";
      }
      const exists = isSelectionValid(cur.nodes, input.selection);
      const tagNow = resolveSelectedOutboundTag(cur.nodes, input.selection);
      if (!exists || tagNow !== input.expectedTag) {
        get().pushToast("error", "目标节点已被移除或变更，已取消切换");
        return "cancelled";
      }

      // 切换到 365VPN 会同步启用严格隐私规则，成功提交前保留旧选择。
      if (input.selection === VPN365) {
        const status = await cur.reloadCoreConfig(true, true, undefined, input.selection);
        if (status !== "applied") return status === "cancelled" ? "cancelled" : "failed";
        invalidateGeoCrossCheck();
        telemetryStore.getState().appendNetworkEvent({
          type: "manual_switch", reasonCode: "outbound_switched", summary: "手动切换代理出站成功",
        });
        return "switched";
      }

      const writeId = ++outboundWriteSeq;
      activeOutboundWrite = writeId;
      selectorReadSeq++;
      set({ switchingOutbound: true, pendingOutboundSwitch: null });

      const stillCurrent = () =>
        activeOutboundWrite === writeId &&
        input.sessionEpoch === lifecycleEpoch &&
        get().connected;

      try {
        const result = await runSelectorRequest(
          selectorSession.signal,
          resolveDeps.outboundSwitchTimeoutMs,
          (signal) => resolveDeps.switchClashOutbound(input.expectedTag, "proxy", signal),
          () => void reconcileSelector(),
        );
        if (!stillCurrent()) return "cancelled";
        if (result === null) {
          watchSelector = true;
          const nowTag = await readSelector();
          if (!stillCurrent()) return "cancelled";
          if (nowTag !== input.expectedTag) {
            set({ outboundUnconfirmed: true });
            syncTray();
            get().pushToast("info", "切换结果未确认，将继续核对内核出站");
            return "unconfirmed";
          }
        }
        commitOutboundSelection(input.selection, true);
        return "switched";
      } catch (err) {
        if (!stillCurrent()) return "cancelled";
        const msg = err instanceof Error ? err.message : String(err);
        get().pushToast("error", msg);
        return "failed";
      } finally {
        if (activeOutboundWrite === writeId) {
          activeOutboundWrite = null;
          set({ switchingOutbound: false });
          if (reconcilePending) {
            reconcilePending = false;
            void reconcileSelector();
          }
        }
      }
    };

    const toastPendingExit = (raw: string, prefixStopped: boolean) => {
      const described = describeCoreFailure(raw);
      if (described.offerElevate) {
        set({ elevatedOrphanBlocked: true });
        get().pushToast("error", described.message);
        return;
      }
      get().pushToast(
        "error",
        prefixStopped ? `内核已停止: ${raw}` : described.message,
      );
    };

    return {
      nodes: [],
      subscriptions: [],
      selectedOutbound: "auto",
      routingMode: "rule",
      sysProxy: true,
      sysProxyBeforeTun: true,
      tunMode: false,
      forceProxyText: "",
      forceDirectText: "",
      aiSuiteProxyEnabled: true,
      dnsLeakProtection: true,
      fakeIpEnabled: false,
      adBlockEnabled: true,
      theme: "system",
      terminalShell: "powershell",
      brutalDownMbps: 0,
      brutalUpMbps: 0,
      hy2BbrProfile: "aggressive",
      autoRestoreConnect: true,
      autoRefreshSubs: true,
      lastConnected: false,
      selectionMigrated: true,
      certPinNotice: null,
      systemEnvBackup: null,
      clashApiSecret: generateClashApiSecret(),
      deferredNotice: null,
      leakGuard: false,
      exitLock: false,
      privacy: readPrivacySettings(),
      rulesDraft: null,

      activeTab: "dashboard",
      settingsSubTab: "connections",
      windowVisible: true,
      connected: false,
      connecting: false,
      rulesDirty: false,
      autoWinnerNode: null,
      isAdmin: false,
      autostartEnabled: false,
      autostartBusy: false,
      showTunPrivilegeModal: false,
      elevationModalMode: "tun",
      elevatedOrphanBlocked: false,
      proxyHijackedBy: null,
      vpn365Warning: null,
      egressUnreachable: false,
      batchTesting: false,
      toasts: [],
      certPinPurged: false,
      effectivePolicy: null,
      effectiveConfigVersion: 0,
      pendingOutboundSwitch: null,
      checkingOutboundSwitch: false,
      switchingOutbound: false,
      outboundUnconfirmed: false,
      leakGuardArmed: false,
      leakGuardIntercepting: false,
      pendingProtection: null,
      autostartScheduledTask: false,
      portableBuild: false,
      geoCrossCheck: null,

      setActiveTab: (tab) => {
        set({ activeTab: tab });
        syncTelemetryStreams();
      },
      setSettingsSubTab: (sub) => {
        set({ settingsSubTab: sub });
        syncTelemetryStreams();
      },
      setWindowVisible: (visible) => {
        set({ windowVisible: visible });
        syncTelemetryStreams();
        lastPatrolAt = resolveDeps.now();
        if (!visible) {
          invalidateEgressRound();
          telemetryStore.getState().clearInstantTraffic();
          return;
        }
        if (initCompleted && !get().connecting) {
          void get().refreshStaleSubscriptions();
        }
        if (get().connected && !get().connecting) {
          beginEgressProbe();
        }
      },
      setTheme: (theme) => set({ theme }),
      setTerminalShell: (terminalShell) => {
        set({ terminalShell });
        syncTray();
      },

      pushToast: (type, message) => {
        const id = `${Date.now()}-${Math.random().toString(36).slice(2, 7)}`;
        set((s) => ({
          toasts: [...s.toasts.slice(-3), { id, type, message }],
        }));
        setTimeout(() => {
          get().dismissToast(id);
        }, 3200);
      },

      dismissToast: (id) =>
        set((s) => ({ toasts: s.toasts.filter((t) => t.id !== id) })),

      setShowTunPrivilegeModal: (show) =>
        set(show ? { showTunPrivilegeModal: true } : { showTunPrivilegeModal: false, elevationModalMode: "tun" }),
      openElevationModal: (mode = "tun") =>
        set({ showTunPrivilegeModal: true, elevationModalMode: mode }),

      initializeApp: async () => {
        if (initializedOnce) return;
        initializedOnce = true;
        try {

        const curState = get();
        if (
          !curState.exitLock &&
          (!isSameEffectiveNodesAndTags(curState.nodes) ||
            !isSelectionValid(curState.nodes, curState.selectedOutbound))
        ) {
          const normalized = ensureUniqueTags(
            curState.nodes.map((n) => (n.testing ? { ...n, testing: false } : n)),
          );
          set({
            nodes: normalized,
            selectedOutbound: isSelectionValid(
              normalized,
              curState.selectedOutbound,
            )
              ? curState.selectedOutbound
              : "auto",
          });
        }

        const [ctx, autostart] = await Promise.all([
          resolveDeps.getLaunchContext(),
          (async () => {
            try {
              return await resolveDeps.reconcileAutostart(get().tunMode);
            } catch {
              try {
                return await resolveDeps.getAutostartState();
              } catch {
                return null;
              }
            }
          })(),
        ]);

        activeVpn365Port = ctx.vpn365Port ?? null;
        const purgedCertPins = get().certPinPurged;
        try {
          await resolveDeps.settleCachedCoreConfig(
            purgedCertPins,
            get().selectedOutbound === VPN365 ? undefined : buildConfigPayload(get()).configJson,
          );
        } catch {
          // 缓存结算失败时不阻断启动；无策略标记的旧文件仍不能被托盘重连复用
        }
        if (purgedCertPins) {
          set({ certPinPurged: false });
        }
        const pinNotice = get().certPinNotice;
        if (pinNotice) {
          get().pushToast("error", pinNotice);
          if (!ctx.silent) {
            set({ certPinNotice: null });
          }
        }
        const deferredNotice = get().deferredNotice;
        if (deferredNotice) {
          get().pushToast("info", deferredNotice);
          if (!ctx.silent) {
            set({ deferredNotice: null });
          }
        }
        if (!staleTimer) {
          staleTimer = setInterval(() => {
            void get().refreshStaleSubscriptions();
          }, 60 * 60 * 1000);
        }
        const coldBlockedEarly = Boolean(
          ctx.isColdStart &&
            ctx.pendingExitError &&
            describeCoreFailure(ctx.pendingExitError).offerElevate,
        );
        const willAutoConnect =
          ctx.isColdStart &&
          !coldBlockedEarly &&
          ((ctx.relaunchTun && ctx.isAdmin && hasOutbound(get())) ||
            ((ctx.silent || get().autoRestoreConnect) &&
              get().lastConnected &&
              hasOutbound(get())));
        const deferSubRefresh = (get().leakGuard && willAutoConnect) ||
          (get().privacy.enabled && !ctx.coreRunning);
        const coldFullRefresh =
          ctx.isColdStart &&
          get().autoRefreshSubs &&
          get().subscriptions.length > 0 &&
          !deferSubRefresh;
        const refreshStaleAfterAttach =
          ctx.coreRunning && !coldFullRefresh && !deferSubRefresh;
        if (!coldFullRefresh && !deferSubRefresh && !ctx.coreRunning) {
          void get().refreshStaleSubscriptions();
        }

        const guardStatus = await resolveDeps.getLeakGuardStatus().catch(() => ({
          armed: false,
          intercepting: false,
        }));
        set({
          isAdmin: ctx.isAdmin,
          ...(autostart
            ? {
                autostartEnabled: autostart.enabled,
                autostartScheduledTask: autostart.scheduledTask,
                portableBuild: autostart.portable,
              }
            : {}),
          leakGuardArmed: guardStatus.armed,
          leakGuardIntercepting: guardStatus.intercepting,
        });

        const unlistenTray = await resolveDeps.subscribeTauriEvent<string>(
          "tray-action",
          (action) => {
            const st = get();
            if (action === "toggle-connect") void st.toggleConnection("tray");
            else if (action === "toggle-sysproxy") void st.toggleSysProxy("tray");
            else if (action === "toggle-tun") void st.toggleTunMode("tray");
            else if (action === "mode-rule") void st.setRoutingMode("rule", "tray");
            else if (action === "mode-global") void st.setRoutingMode("global", "tray");
            else if (action === "mode-direct") void st.setRoutingMode("direct", "tray");
            else if (action === "copied-terminal-proxy") {
              st.pushToast("success", "已复制终端代理环境变量命令");
            }
          },
        );
        unlistenFns.push(unlistenTray);

        // Rust 层已完成进程归属判断、句柄清理、LayNet 代理释放与托盘同步；前端只需同步显示与遥测并保留代理偏好
        let attachingToCore = ctx.coreRunning;
        const unlistenExited = await resolveDeps.subscribeTauriEvent<string>(
          "core-exited",
          (reason) => {
            if (get().connecting) return;
            if (!attachingToCore && !get().connected) return;
            attachingToCore = false;
            lifecycleEpoch++;
            invalidateEgressRound();
            stopTelemetryAndTimers();
            clearEffectiveSnapshot();
            resetOutboundSession();
            telemetryStore.getState().resetSessionTelemetry();
            telemetryStore.getState().appendNetworkEvent({
              type: "core_exited",
              reasonCode: "core_unexpected_exit",
              summary: "内核异常停止",
            });
            const intercepting = get().leakGuardArmed;
            set({
              connected: false,
              connecting: false,
              lastConnected: false,
              autoWinnerNode: null,
              proxyHijackedBy: null,
              egressUnreachable: false,
              leakGuardIntercepting: intercepting,
            });
            void refreshLeakGuardStatus();
            syncTray();
            get().pushToast(
              "error",
              intercepting
                ? "内核已停止，断网保护仍在拦截"
                : `内核已停止: ${reason}`,
            );
          },
        );
        unlistenFns.push(unlistenExited);

        const unlistenLeakGuard = await resolveDeps.subscribeTauriEvent<{
          armed?: boolean;
          intercepting?: boolean;
        }>("leak-guard-status", (status) => {
          if (!status || typeof status !== "object") return;
          set({
            leakGuardArmed: Boolean(status.armed),
            leakGuardIntercepting: Boolean(status.intercepting),
          });
        });
        unlistenFns.push(unlistenLeakGuard);

        const unlistenStdio = await resolveDeps.subscribeTauriEvent<string>(
          "core-stdio",
          (line) => {
            const lower = line.toLowerCase();
            const isFatal = lower.includes("fatal");
            const st = get();
            const liveLogWs =
              st.connected &&
              st.windowVisible &&
              st.activeTab === "settings" &&
              st.settingsSubTab === "logs";
            // 当 /logs WebSocket 已激活时，跳过非致命 stdio 行，防止同一条内核日志重复渲染两遍
            if (liveLogWs && !isFatal) return;

            const now = new Date().toTimeString().slice(0, 8);
            const type: CoreLogEntry["type"] =
              lower.includes("error") || isFatal
                ? "error"
                : lower.includes("warn")
                  ? "warning"
                  : "info";
            telemetryStore.getState().appendLogEntry({
              id: Date.now() + Math.random(),
              time: now,
              type,
              payload: line,
            });
          },
        );
        unlistenFns.push(unlistenStdio);

        // 场景 0: 从托盘重新唤醒销毁后的 WebView2 窗口且内核仍在运行
        if (ctx.coreRunning) {
          let modeResult: { mode: RoutingMode | null; unauthorized: boolean } = {
            mode: null,
            unauthorized: false,
          };
          let snap: Awaited<ReturnType<typeof resolveDeps.fetchConnectionsSnapshot>> =
            null;
          let winner: string | null = null;
          for (let attempt = 0; attempt < 3; attempt += 1) {
            if (!attachingToCore) return;
            const read = await Promise.all([
              resolveDeps.fetchCurrentRoutingMode().then(
                (mode) => ({ mode, unauthorized: false }),
                (err: unknown) => ({
                  mode: null as RoutingMode | null,
                  unauthorized: err instanceof ClashUnauthorizedError,
                }),
              ),
              resolveDeps.fetchConnectionsSnapshot(),
              resolveDeps.queryAutoWinnerNode(),
            ]);
            if (!attachingToCore) return;
            modeResult = read[0];
            snap = read[1];
            winner = read[2];
            if (modeResult.unauthorized) break;
            if (modeResult.mode !== null || snap !== null) break;
            if (attempt < 2) {
              await new Promise<void>((resolve) => setTimeout(resolve, 500));
              if (!attachingToCore) return;
            }
          }
          if (!attachingToCore) return;
          const apiUnreachable =
            !modeResult.unauthorized && modeResult.mode === null && snap === null;
          if (modeResult.unauthorized || apiUnreachable) {
            attachingToCore = false;
            await get().connectCore();
            if (refreshStaleAfterAttach && get().connected) {
              void get().refreshStaleSubscriptions();
            }
            return;
          }
          attachingToCore = false;
          const liveMode = modeResult.mode;
          const nextMode =
            liveMode ?? normalizeRoutingMode(ctx.routingMode, get().routingMode);
          const nextSysProxy = ctx.isColdStart
            ? get().sysProxy
            : ctx.preferredSysProxy;
          set({
            connected: true,
            connecting: false,
            lastConnected: true,
            sysProxy: nextSysProxy,
            tunMode: ctx.tunMode,
            routingMode: nextMode,
            autoWinnerNode: winner,
            egressUnreachable: false,
          });
          commitEffectiveSnapshot(captureEffectiveSnapshot(get()));
          if (snap) {
            if (isConnectionsViewActive()) {
              telemetryStore
                .getState()
                .applyConnectionsSnapshot(
                  snap.connections,
                  snap.uploadTotal,
                  snap.downloadTotal,
                );
            } else {
              telemetryStore
                .getState()
                .applyConnectionsSummary(
                  snap.connections.length,
                  snap.uploadTotal,
                  snap.downloadTotal,
                );
            }
          }
          startTelemetry();
          if (nextMode !== "direct") beginEgressProbe();
          syncTray();
          if (ctx.pendingExitError) {
            toastPendingExit(ctx.pendingExitError, false);
          }
          if (refreshStaleAfterAttach) void get().refreshStaleSubscriptions();
          return;
        }

        if (ctx.reconnectRequested) {
          await get().connectCore();
          return;
        }

        // 场景 0b: 非冷启动（从托盘重新打开窗口），且内核在后台已断开或异常退出 -> 保持与托盘一致的断开态，不意外重连
        if (!ctx.isColdStart) {
          set({
            connected: false,
            connecting: false,
            lastConnected: false,
            sysProxy: ctx.preferredSysProxy,
            tunMode: ctx.tunMode,
            routingMode: normalizeRoutingMode(ctx.routingMode, get().routingMode),
            ...(get().selectedOutbound === VPN365 ? vpn365Policy(get()) : {}),
            autoWinnerNode: null,
            proxyHijackedBy: null,
          });
          telemetryStore.getState().resetSessionTelemetry();
          syncTray();
          if (ctx.pendingExitError) {
            toastPendingExit(ctx.pendingExitError, true);
          }
          return;
        }

        // 真正冷启动流程。管理员残留内核在用户点连接之前就要能看见。
        syncTray();
        let coldStartBlockedByElevatedOrphan = false;
        if (ctx.pendingExitError) {
          coldStartBlockedByElevatedOrphan = describeCoreFailure(
            ctx.pendingExitError,
          ).offerElevate;
          toastPendingExit(ctx.pendingExitError, false);
        }

        const startupRefresh =
          !deferSubRefresh &&
          get().autoRefreshSubs &&
          get().subscriptions.length > 0
            ? get().refreshAllSubscriptions(true)
            : undefined;

        if (ctx.relaunchTun && ctx.isAdmin) {
          await startupRefresh;
          set({
            sysProxyBeforeTun: get().sysProxy || get().sysProxyBeforeTun,
            tunMode: true,
            sysProxy: false,
          });
          if (hasOutbound(get())) {
            await get().connectCore();
            if (deferSubRefresh && get().connected) {
              await (get().autoRefreshSubs
                ? get().refreshAllSubscriptions(true)
                : get().refreshStaleSubscriptions());
            }
          } else {
            get().pushToast(
              "success",
              "已获取管理员权限，导入节点后即可使用 TUN 模式",
            );
          }
          return;
        }

        if (
          !coldStartBlockedByElevatedOrphan &&
          (ctx.silent || get().autoRestoreConnect) &&
          get().lastConnected &&
          hasOutbound(get())
        ) {
          if (get().tunMode && !ctx.isAdmin) {
            if (get().leakGuard) {
              const message = "需要管理员权限才能恢复 TUN 与断网保护";
              get().pushToast("info", message);
              if (ctx.silent) set({ deferredNotice: message });
              set({ showTunPrivilegeModal: true });
            } else if (get().sysProxyBeforeTun) {
              set({ tunMode: false, sysProxy: true });
              const message = "未取得管理员权限，已改用系统代理";
              get().pushToast("info", message);
              if (ctx.silent) set({ deferredNotice: message });
              await get().connectCore();
            } else {
              const message = "未取得管理员权限，已保留 TUN 偏好并保持未连接";
              get().pushToast("info", message);
              if (ctx.silent) set({ deferredNotice: message });
            }
          } else {
            await get().connectCore();
            if (deferSubRefresh && get().connected) {
              await (get().autoRefreshSubs
                ? get().refreshAllSubscriptions(true)
                : get().refreshStaleSubscriptions());
            }
          }
        }

        if (ctx.silent) {
          if (!deferSubRefresh) await startupRefresh;
          const holdForAdmin =
            get().leakGuard &&
            get().tunMode &&
            !ctx.isAdmin &&
            get().lastConnected;
          if (holdForAdmin) await resolveDeps.showMainWindow();
          else await resolveDeps.releaseWindowToTray();
        }
        } finally {
          initCompleted = true;
        }
      },

      connectCore: async () => {
        const state = get();
        if (state.connected || state.connecting) return;
        const locked = exitLockApplyRefusal(
          state,
          (node) =>
            !hasValidProtocolConfig(node) ||
            shareUriRequiresUnsupportedCertPin(node.rawUri),
        );
        if (locked) {
          state.pushToast("error", locked);
          return;
        }

        const hadNodes = hasOutbound(state);
        if (!dropUnsupportedCertPinNodes(true)) {
          set({ activeTab: "nodes" });
          if (!hadNodes) {
            state.pushToast("info", "请先选择 365VPN、导入节点或添加订阅");
          } else {
            await resolveDeps.settleCachedCoreConfig(true);
          }
          return;
        }

        if (state.tunMode) {
          const adminNow = await resolveDeps.checkAdminPrivilege();
          set({ isAdmin: adminNow });
          if (!adminNow) {
            set({ showTunPrivilegeModal: true });
            return;
          }
        }

        const myEpoch = ++lifecycleEpoch;
        invalidateEgressRound();
        resetOutboundSession();
        set({ connecting: true });

        try {
          let res: CoreApplyResult;
          while (true) {
            const current = get();
            const vpn365 = current.selectedOutbound === VPN365
              ? await resolveDeps.getVpn365Endpoint().catch(() => null) : null;
            if (myEpoch !== lifecycleEpoch) return;
            if (current.selectedOutbound === VPN365 && !vpn365) {
              set({ connecting: false });
              get().pushToast("error", VPN365_UNAVAILABLE);
              return;
            }
            const payload = buildConfigPayload(current, undefined, vpn365 ?? undefined);
            if (!payload.normalizedNodes.length && payload.validSelection !== VPN365) {
              await get().disconnectCore();
              return;
            }

            res = await resolveDeps.applyLayNetCoreConfig({
              configJson: payload.configJson,
              vpn365Port: vpn365?.port,
              sysProxy: current.sysProxy,
              tunMode: current.tunMode,
              routingMode: current.routingMode,
              activeNode: payload.activeNodeDisplay,
              selectedOutboundTag: payload.selectedOutboundTag,
              allowRollback: false,
              leakGuard: current.leakGuard,
              exitLock: current.exitLock,
              strictPrivacy: current.privacy.enabled,
            });

            if (myEpoch !== lifecycleEpoch) return;
            if (res.status === "cancelled" || res.status === "superseded") {
              settleInterruptedApply(res.runningAfter);
              return;
            }

            const latest = get();
            if (latest.selectedOutbound !== current.selectedOutbound) continue;
            const latestPayload = buildConfigPayload(latest, undefined, vpn365 ?? undefined);
            if (
              latestPayload.configJson !== payload.configJson ||
              latest.sysProxy !== current.sysProxy ||
              latest.leakGuard !== current.leakGuard ||
              latest.exitLock !== current.exitLock
            ) {
              continue;
            }
            if (res.status !== "applied") break;

            const sent = snapshotForSentConfig(current, payload);
            activeVpn365Port = vpn365?.port ?? null;
            set({
              vpn365Warning: null,
              nodes: payload.normalizedNodes,
              selectedOutbound: payload.validSelection,
              ...promoteSentRules(payload.rulesUsed),
              connected: true,
              connecting: false,
              lastConnected: true,
              elevatedOrphanBlocked: false,
            });
            elevatedOrphanFromConnectAttempt = false;
            commitEffectiveSnapshot(sent);
            telemetryStore.getState().appendNetworkEvent({
              type: "reconnected",
              reasonCode: "core_connected",
              summary: "代理核心已连接",
            });
            startTelemetry();
            await refreshLeakGuardStatus();
            syncTray();
            latest.pushToast(
              "success",
              latest.tunMode
                ? "LayNet 已连接 · LayTun 全局三层接管生效"
                : latest.sysProxy
                  ? "LayNet 已连接 · 系统代理 (127.0.0.1:7890) 已接管"
                  : "LayNet 内核已启动 (本地端口 127.0.0.1:7890)",
            );
            return;
          }

          if (res.runningAfter) {
            await resolveDeps.stopLayNetCore();
            if (myEpoch !== lifecycleEpoch) return;
          }
          stopTelemetryAndTimers();
          clearEffectiveSnapshot();
          telemetryStore.getState().resetSessionTelemetry();
          const described = describeCoreFailure(res.error || "连接失败");
          elevatedOrphanFromConnectAttempt = described.offerElevate;
          set({
            connected: false,
            connecting: false,
            lastConnected: false,
            elevatedOrphanBlocked: described.offerElevate,
          });
          await refreshLeakGuardStatus();
          syncTray();
          get().pushToast("error", described.message);
        } catch (err) {
          if (myEpoch !== lifecycleEpoch) return;
          stopTelemetryAndTimers();
          clearEffectiveSnapshot();
          await resolveDeps.stopLayNetCore();
          telemetryStore.getState().resetSessionTelemetry();
          const described = describeCoreFailure(
            err instanceof Error ? err.message : String(err),
          );
          elevatedOrphanFromConnectAttempt = described.offerElevate;
          set({
            connected: false,
            connecting: false,
            lastConnected: false,
            elevatedOrphanBlocked: described.offerElevate,
          });
          await refreshLeakGuardStatus();
          syncTray();
          get().pushToast("error", described.message);
        }
      },

      disconnectCore: async (options) => {
        const wasConnectedOrConnecting = get().connected || get().connecting;
        lifecycleEpoch++;
        invalidateEgressRound();
        stopTelemetryAndTimers();
        clearEffectiveSnapshot();
        resetOutboundSession();
        const releaseGuard = options?.releaseGuard ?? false;
        invalidateGeoCrossCheck();
        try {
          await resolveDeps.stopLayNetCore({ releaseGuard });
        } finally {
          elevatedOrphanFromConnectAttempt = false;
          telemetryStore.getState().resetSessionTelemetry();
          if (wasConnectedOrConnecting) {
            telemetryStore.getState().appendNetworkEvent({
              type: "manual_disconnect",
              reasonCode: "user_disconnect",
              summary: "用户主动断开连接",
            });
          }
          set({
            connected: false,
            connecting: false,
            lastConnected: false,
            autoWinnerNode: null,
            proxyHijackedBy: null,
            egressUnreachable: false,
          });
          syncTray();
          const status = await resolveDeps.getLeakGuardStatus().catch(() => ({
            armed: false,
            intercepting: false,
          }));
          set({
            leakGuardArmed: status.armed,
            leakGuardIntercepting: status.intercepting,
          });
          get().pushToast(
            "info",
            status.intercepting
              ? "已断开连接，断网保护仍在拦截"
              : "已断开连接并复位系统网络代理",
          );
        }
      },

      toggleConnection: async (source = "internal") => {
        if (get().connected) {
          if (source === "window") await get().requestWindowDisconnect();
          else await get().disconnectCore();
        } else {
          await get().connectCore();
        }
      },

      reloadCoreConfig: async (silentToast = false, allowRollback = true, privacyUpdate, switchSelection) => {
        const rulesOverride = reloadRulesOverride;
        reloadRulesOverride = undefined;
        if (!get().connected) return "failed";
        if (switchSelection !== undefined && exitLockSwitchRefusal(get(), switchSelection)) {
          return "failed";
        }
        // 严格模式及其例外只在内核确认提交后写入偏好。失败继续沿用原策略。
        const selected = switchSelection ?? get().selectedOutbound;
        if (selected === VPN365 && privacyUpdate?.enabled === false) {
          get().pushToast("error", "365VPN 必须保持严格隐私模式，请先断开 LayNet");
          return "failed";
        }
        const privacyPatch = selected === VPN365
          ? vpn365Policy(get(), privacyUpdate)
          : privacyUpdate
            ? { ...(privacyUpdate.enabled ? STRICT_DEFAULTS : {}), privacy: privacyUpdate }
            : {};
        const locked = exitLockApplyRefusal(
          { ...get(), ...privacyPatch },
          (node) =>
            !hasValidProtocolConfig(node) ||
            shareUriRequiresUnsupportedCertPin(node.rawUri),
        );
        if (locked) {
          get().pushToast("error", locked);
          return "failed";
        }
        if (!dropUnsupportedCertPinNodes(true)) {
          await resolveDeps.settleCachedCoreConfig(true);
          await get().disconnectCore();
          return "failed";
        }

        const s = { ...get(), ...privacyPatch, selectedOutbound: selected };
        const wasUnreachable = s.egressUnreachable;
        const myEpoch = ++lifecycleEpoch;
        invalidateEgressRound();
        resetOutboundSession(true);
        set({ connecting: true });

        try {
          const vpn365 = s.selectedOutbound === VPN365
            ? await resolveDeps.getVpn365Endpoint().catch(() => null) : null;
          if (myEpoch !== lifecycleEpoch) return "cancelled";
          if (s.selectedOutbound === VPN365 && !vpn365) {
            settleInterruptedApply(true, allowRollback);
            get().pushToast("error", VPN365_UNAVAILABLE);
            return "failed";
          }
          if (vpn365) {
            const admin = await resolveDeps.checkAdminPrivilege().catch(() => false);
            if (myEpoch !== lifecycleEpoch) return "cancelled";
            if (!admin) {
              settleInterruptedApply(true, allowRollback);
              get().openElevationModal("vpn365");
              return "failed";
            }
            set({ isAdmin: true });
          }
          const {
            normalizedNodes,
            validSelection,
            selectedOutboundTag,
            configJson,
            activeNodeDisplay,
            rulesUsed,
          } = buildConfigPayload(s, rulesOverride, vpn365 ?? undefined);

          const res = await resolveDeps.applyLayNetCoreConfig({
            configJson,
            vpn365Port: vpn365?.port,
            sysProxy: s.sysProxy,
            tunMode: s.tunMode,
            routingMode: s.routingMode,
            activeNode: activeNodeDisplay,
            selectedOutboundTag,
            allowRollback,
            leakGuard: s.leakGuard,
            exitLock: s.exitLock,
            strictPrivacy: s.privacy.enabled,
          });

          if (myEpoch !== lifecycleEpoch) {
            return "cancelled";
          }
          if (res.status === "cancelled" || res.status === "superseded") {
            settleInterruptedApply(res.runningAfter, allowRollback);
            return res.status;
          }

          if (res.status === "applied") {
            watchSelector = false;
            const sent = snapshotForSentConfig(
              { ...s, ...rulesUsed },
              {
                normalizedNodes,
                validSelection,
                rulesUsed,
              },
            );
            activeVpn365Port = vpn365?.port ?? null;
            set({
              vpn365Warning: null,
              ...privacyPatch,
              nodes: normalizedNodes,
              selectedOutbound: validSelection,
              outboundUnconfirmed: false,
              ...promoteSentRules(rulesUsed),
              connected: true,
              connecting: false,
              proxyHijackedBy: null,
            });
            commitEffectiveSnapshot(sent);
            startTelemetry();
            if (
              wasUnreachable &&
              get().connected &&
              get().windowVisible &&
              get().routingMode !== "direct"
            ) {
              beginEgressProbe();
            }
            await refreshLeakGuardStatus();
            syncTray();
            if (!silentToast) {
              get().pushToast("success", "运行配置已热重载生效");
            }
            return "applied";
          }

          if (res.runningAfter) {
            if (allowRollback) revertUncommittedConfigFields();
            // 真正回滚时配置内容相同，运行内核却已更换，必须废弃上一轮诊断采样。
            if (res.status === "rolled_back" && res.failureStage !== "precheck") {
              refreshEffectivePolicySummary();
            }
            set({
              connected: true,
              connecting: false,
              proxyHijackedBy: null,
            });
            if (res.failureStage !== "precheck" || !telemetrySession) {
              startTelemetry();
            }
            await refreshLeakGuardStatus();
            syncTray();
            const detail = res.error || "未知错误";
            telemetryStore.getState().appendNetworkEvent({
              type: "config_rollback",
              reasonCode: res.failureStage
                ? `reload_rollback_${res.failureStage}`
                : "reload_rollback",
              summary:
                res.status === "rolled_back"
                  ? "配置重载失败并回滚至上一生效配置"
                  : "配置应用失败，原配置继续运行",
            });
            get().pushToast("error", res.status === "rolled_back"
              ? `新配置切换失败（${detail}），已回滚至上一生效配置`
              : `新配置应用失败（${detail}），原连接仍在运行`);
            return res.status;
          }

          // 候选与回滚均失败：转断开并释放 LayNet 代理
          settleInterruptedApply(false, allowRollback);
          const detail = [res.error, res.rollbackError]
            .filter(Boolean)
            .join("；");
          get().pushToast(
            "error",
            detail || "重载配置失败且回滚失败，已断开连接",
          );
          return "failed";
        } catch (err) {
          if (myEpoch !== lifecycleEpoch) return "cancelled";
          settleInterruptedApply(false, allowRollback);
          const msg = err instanceof Error ? err.message : String(err);
          get().pushToast("error", `重载配置失败: ${msg}`);
          return "failed";
        }
      },

      toggleSysProxy: async (source = "internal") => {
        if (get().privacy.enabled) return get().pushToast("info", PRIVACY_LOCKED);
        if (get().connecting) {
          get().pushToast("info", "正在应用配置，请稍后再试");
          return;
        }
        const cur = get();
        // TUN 模式激活时开启系统代理：自动关闭 TUN 并切回系统代理模式，杜绝双栈套娃与托盘状态冲突
        if (cur.tunMode) {
          if (cur.connected && source === "window") {
            const prompted = await promptBeforeLowering("switch-to-sysproxy");
            if (prompted) return;
          }
          set({
            tunMode: false,
            sysProxy: true,
            sysProxyBeforeTun: true,
            proxyHijackedBy: null,
          });
          if (get().connected) {
            const status = await get().reloadCoreConfig(true);
            if (status === "applied") {
              get().pushToast(
                "success",
                "已关闭 TUN 并切换为系统代理 (127.0.0.1:7890)",
              );
            }
          } else {
            syncTray();
          }
          return;
        }

        const next = !cur.sysProxy;
        set({
          sysProxy: next,
          sysProxyBeforeTun: next,
          proxyHijackedBy: null,
        });
        if (get().connected) {
          try {
            await resolveDeps.setWindowsSystemProxy(next, 7890);
            if (lastEffectiveSnapshot) {
              lastEffectiveSnapshot.sysProxy = next;
              lastEffectiveSnapshot.sysProxyBeforeTun = next;
              refreshEffectivePolicySummary(true);
            }
            syncTray();
            get().pushToast(
              "success",
              next ? "系统代理已开启 (127.0.0.1:7890)" : "系统代理已关闭",
            );
          } catch (err) {
            set({ sysProxy: !next, sysProxyBeforeTun: !next });
            const msg = err instanceof Error ? err.message : String(err);
            get().pushToast("error", msg);
          }
        } else {
          syncTray();
        }
      },

      reclaimSystemProxy: async () => {
        if (get().privacy.enabled) return get().pushToast("info", PRIVACY_LOCKED);
        try {
          await resolveDeps.setWindowsSystemProxy(true, 7890);
          set({ sysProxy: true, proxyHijackedBy: null });
          if (lastEffectiveSnapshot) {
            lastEffectiveSnapshot.sysProxy = true;
            refreshEffectivePolicySummary(true);
          }
          syncTray();
          get().pushToast("success", "已重新接管系统代理 (127.0.0.1:7890)");
        } catch (err) {
          const msg = err instanceof Error ? err.message : String(err);
          get().pushToast("error", `恢复系统代理失败: ${msg}`);
        }
      },

      toggleTunMode: async (source = "internal") => {
        if (get().privacy.enabled) return get().pushToast("info", PRIVACY_LOCKED);
        if (get().connecting) return;
        const next = !get().tunMode;
        if (!next && source === "window") {
          const prompted = await promptBeforeLowering("disable-tun");
          if (prompted) return;
        }
        if (next) {
          const adminNow = await resolveDeps.checkAdminPrivilege();
          set({ isAdmin: adminNow });
          if (!adminNow) {
            set({ showTunPrivilegeModal: true });
            return;
          }
          set({
            sysProxyBeforeTun: get().sysProxy,
            tunMode: true,
            sysProxy: false,
            proxyHijackedBy: null,
          });
        } else {
          const restoreSys = get().sysProxyBeforeTun;
          set({
            tunMode: false,
            sysProxy: restoreSys,
            proxyHijackedBy: null,
          });
        }

        if (get().connected) {
          const status = await get().reloadCoreConfig(true);
          if (status === "applied") {
            get().pushToast(
              "success",
              next
                ? "TUN 模式已开启 · 已自动暂停系统代理并防 QUIC 套娃"
                : get().sysProxy
                  ? "TUN 模式已关闭 · 已自动恢复系统代理"
                  : "TUN 模式已关闭",
            );
          }
        } else {
          syncTray();
        }
      },

      confirmElevateForTun: async () => {
        const modalMode = get().elevationModalMode;
        set({ showTunPrivilegeModal: false, elevationModalMode: "tun" });
        if (modalMode === "admin-only") {
          try {
            await resolveDeps.elevateForTun({ enableTun: false });
          } catch (err) {
            const msg = err instanceof Error ? err.message : String(err);
            get().pushToast("error", msg);
          }
          return;
        }
        const previous = get();
        if (modalMode === "vpn365" && exitLockSwitchRefusal(previous, VPN365)) return;
        const prev = {
          selectedOutbound: previous.selectedOutbound,
          routingMode: previous.routingMode,
          exitLock: previous.exitLock,
          leakGuard: previous.leakGuard,
          dnsLeakProtection: previous.dnsLeakProtection,
          fakeIpEnabled: previous.fakeIpEnabled,
          privacy: previous.privacy,
          sysProxyBeforeTun: get().sysProxyBeforeTun,
          tunMode: get().tunMode,
          sysProxy: get().sysProxy,
          lastConnected: get().lastConnected,
        };
        try {
          set({
            sysProxyBeforeTun: previous.tunMode ? previous.sysProxyBeforeTun : previous.sysProxy,
            tunMode: true,
            sysProxy: false,
            lastConnected: true,
            ...(modalMode === "vpn365" ? vpn365Policy(previous) : {}),
          });
          await resolveDeps.elevateForTun({ enableTun: true });
        } catch (err) {
          set(prev);
          const msg = err instanceof Error ? err.message : String(err);
          get().pushToast("error", msg);
        }
      },

      relaunchForElevatedOrphan: async () => {
        const prevLastConnected = get().lastConnected;
        const shouldReconnectAfterElevate =
          prevLastConnected || elevatedOrphanFromConnectAttempt;
        try {
          if (shouldReconnectAfterElevate && !prevLastConnected) {
            set({ lastConnected: true });
          }
          await resolveDeps.elevateForTun({ enableTun: false });
        } catch (err) {
          set({ lastConnected: prevLastConnected });
          const msg = err instanceof Error ? err.message : String(err);
          get().pushToast("error", msg);
        }
      },

      copyTerminalProxy: async () => {
        const shell = get().terminalShell;
        const cmd = buildTerminalProxyCommand(shell);
        try {
          await resolveDeps.writeClipboardText(cmd);
          get().pushToast(
            "success",
            `已复制 ${shell === "powershell" ? "PowerShell" : "CMD"} 终端代理命令`,
          );
        } catch {
          get().pushToast("error", "写入系统剪贴板失败");
        }
      },

      setRoutingMode: async (mode, source = "internal") => {
        if (get().privacy.enabled) return get().pushToast("info", PRIVACY_LOCKED);
        if (get().connecting) {
          get().pushToast("info", "正在应用配置，请稍后再试");
          return;
        }
        const prev = get().routingMode;
        const connected = get().connected;
        if (mode === "direct") {
          const refusal = exitLockDirectRefusal(get());
          if (refusal) {
            get().pushToast("error", refusal);
            return;
          }
          if (source === "window" && prev !== mode) {
            const prompted = await promptBeforeLowering("direct");
            if (prompted) return;
          }
        }
        if (!connected && prev === mode) return;
        if (prev !== mode) {
          invalidateGeoCrossCheck();
          set({ routingMode: mode });
        }
        const clearDirectEgress = () => {
          if (get().routingMode !== "direct") return;
          invalidateEgressRound();
          clearEgressUnreachable();
        };
        if (connected) {
          try {
            await resolveDeps.patchClashRoutingMode(mode);
            clearDirectEgress();
            if (lastEffectiveSnapshot) {
              lastEffectiveSnapshot.routingMode = mode;
              refreshEffectivePolicySummary(true);
            }
            syncTray();
            if (prev !== mode) {
              const label =
                mode === "rule"
                  ? "规则分流 (Rule)"
                  : mode === "global"
                    ? "全局代理 (Global)"
                    : "全局直连 (Direct)";
              get().pushToast("success", `已无感切换至 ${label}`);
            }
          } catch (err) {
            if (prev !== mode) {
              set({ routingMode: prev });
            }
            const msg = err instanceof Error ? err.message : String(err);
            get().pushToast("error", msg);
          }
        } else {
          clearDirectEgress();
          syncTray();
        }
      },

      selectOutbound: async (idOrBuiltin) => {
        const nodes = get().nodes;
        const resolvedSelection =
          idOrBuiltin === "auto" || idOrBuiltin === "direct" || idOrBuiltin === VPN365
            ? idOrBuiltin
            : (nodes.find((n) => n.id === idOrBuiltin || n.tag === idOrBuiltin)
                ?.id ?? "auto");
        const refusal = exitLockSwitchRefusal(get(), resolvedSelection);
        if (refusal) {
          get().pushToast("error", refusal);
          return;
        }
        if (!get().connected) {
          clearPendingOutboundSwitch();
          set(resolvedSelection === VPN365 ? vpn365Policy(get()) : { selectedOutbound: resolvedSelection });
          syncTray();
          return;
        }
        const targetTag = resolveSelectedOutboundTag(nodes, resolvedSelection);
        await performOutboundWrite({
          selection: resolvedSelection,
          expectedTag: targetTag,
          sessionEpoch: lifecycleEpoch,
        });
      },

      requestOutboundSwitch: async (idOrBuiltin) => {
        const state = get();
        const resolvedSelection =
          idOrBuiltin === "auto" || idOrBuiltin === "direct" || idOrBuiltin === VPN365
            ? idOrBuiltin
            : state.nodes.find(
                (n) => n.id === idOrBuiltin || n.tag === idOrBuiltin,
              )?.id;

        if (!resolvedSelection) {
          return "noop";
        }
        const refusal = exitLockSwitchRefusal(state, resolvedSelection);
        if (refusal) {
          state.pushToast("error", refusal);
          return "locked";
        }
        if (resolvedSelection === state.selectedOutbound && !state.outboundUnconfirmed) {
          return "noop";
        }

        if (activeOutboundWrite !== null || state.switchingOutbound || state.connecting) {
          return "busy";
        }

        if (!state.connected) {
          clearPendingOutboundSwitch();
          set(resolvedSelection === VPN365 ? vpn365Policy(state) : { selectedOutbound: resolvedSelection });
          syncTray();
          return "switched";
        }
        if (
          state.checkingOutboundSwitch &&
          activeSwitchCheckTarget === resolvedSelection
        ) {
          return "noop";
        }

        const targetTag = resolveSelectedOutboundTag(
          state.nodes,
          resolvedSelection,
        );
        const displayMap = getNodeDisplayMap(state.nodes);
        const targetDisplayName =
          resolvedSelection === "auto"
            ? "自动选择"
            : resolvedSelection === "direct"
              ? "直连模式"
              : resolvedSelection === VPN365 ? "365VPN" : (displayMap.get(resolvedSelection) ?? targetTag);

        const mySeq = ++switchCheckSeq;
        const sessionEpoch = lifecycleEpoch;
        activeSwitchCheckTarget = resolvedSelection;
        set({
          checkingOutboundSwitch: true,
          pendingOutboundSwitch: null,
        });

        let timedOut = false;
        let timerId: ReturnType<typeof setTimeout> | null = null;
        let snap: Awaited<ReturnType<typeof resolveDeps.fetchConnectionsSnapshot>> =
          null;
        try {
          const timeoutPromise = new Promise<null>((resolve) => {
            timerId = setTimeout(() => {
              timedOut = true;
              resolve(null);
            }, resolveDeps.connectionsSnapshotTimeoutMs);
          });
          snap = await Promise.race([
            resolveDeps.fetchConnectionsSnapshot().catch(() => null),
            timeoutPromise,
          ]);
        } finally {
          if (timerId !== null) clearTimeout(timerId);
        }

        if (
          mySeq !== switchCheckSeq ||
          sessionEpoch !== lifecycleEpoch ||
          !get().connected
        ) {
          if (mySeq === switchCheckSeq) {
            activeSwitchCheckTarget = null;
            set({ checkingOutboundSwitch: false });
          }
          return "cancelled";
        }

        const currentState = get();
        const postRefusal = exitLockSwitchRefusal(currentState, resolvedSelection);
        if (postRefusal) {
          activeSwitchCheckTarget = null;
          set({ checkingOutboundSwitch: false });
          currentState.pushToast("error", postRefusal);
          return "locked";
        }
        const currentNodes = currentState.nodes;
        const stillExists = isSelectionValid(currentNodes, resolvedSelection);
        if (!stillExists) {
          activeSwitchCheckTarget = null;
          set({ checkingOutboundSwitch: false });
          get().pushToast("error", "目标节点已不存在，已取消切换");
          return "cancelled";
        }

        if (get().selectedOutbound === resolvedSelection && !get().outboundUnconfirmed) {
          activeSwitchCheckTarget = null;
          set({ checkingOutboundSwitch: false });
          return "noop";
        }

        const analysis = analyzeAffectedProxyConnections(snap, {
          selectorGroup: "proxy",
          timedOut,
        });

        activeSwitchCheckTarget = null;
        set({ checkingOutboundSwitch: false });

        const reloadsCore = resolvedSelection === VPN365 || state.selectedOutbound === VPN365;
        if (!shouldPromptSwitch(analysis) && !(reloadsCore && snap?.connections.length)) {
          return performOutboundWrite({
            selection: resolvedSelection,
            expectedTag: targetTag,
            sessionEpoch,
          });
        }

        set({
          pendingOutboundSwitch: {
            targetSelection: resolvedSelection,
            targetTag,
            targetDisplayName,
            sessionEpoch,
            analysis,
          },
        });
        return "prompted";
      },

      confirmPendingOutboundSwitch: async () => {
        if (activeOutboundWrite !== null || get().switchingOutbound || get().connecting) {
          return "busy";
        }
        const pending = get().pendingOutboundSwitch;
        if (!pending) {
          return "cancelled";
        }
        const refusal = exitLockSwitchRefusal(get(), pending.targetSelection);
        if (refusal) {
          clearPendingOutboundSwitch();
          get().pushToast("error", refusal);
          return "locked";
        }
        if (!get().connected || pending.sessionEpoch !== lifecycleEpoch) {
          clearPendingOutboundSwitch();
          get().pushToast("info", "连接会话已变化，已取消本次切换");
          return "cancelled";
        }
        return performOutboundWrite({
          selection: pending.targetSelection,
          expectedTag: pending.targetTag,
          sessionEpoch: pending.sessionEpoch,
        });
      },

      cancelPendingOutboundSwitch: () => {
        clearPendingOutboundSwitch();
      },

      setForceProxyText: (val) => updateRulesDraft({ forceProxyText: val }),

      setForceDirectText: (val) => updateRulesDraft({ forceDirectText: val }),

      setAiSuiteProxyEnabled: (val) =>
        updateRulesDraft({ aiSuiteProxyEnabled: val }),

      applyCustomRules: async (confirmation) => {
        const cur = get();
        const draft = visibleRulesDraft(cur);
        const confirmed = confirmedRulesDraft(cur);
        if (rulesDraftEqual(draft, confirmed)) {
          if (cur.connected) {
            get().pushToast("info", "分流规则未发生变更");
          }
          return "unchanged";
        }
        const analysis = analyzeRoutingRuleConflicts({
          forceProxyText: draft.forceProxyText,
          forceDirectText: draft.forceDirectText,
          aiSuiteProxyEnabled: draft.aiSuiteProxyEnabled,
          routingMode: cur.routingMode,
          selectedOutbound: cur.selectedOutbound,
          tunMode: cur.tunMode,
        });
        const confirmedThisDraft =
          confirmation != null &&
          rulesDraftEqual(confirmation, draft) &&
          confirmation.routingMode === cur.routingMode &&
          confirmation.selectedOutbound === cur.selectedOutbound &&
          confirmation.tunMode === cur.tunMode;
        if (analysis.hasIssues && !confirmedThisDraft) {
          return "needs_confirmation";
        }

        if (!cur.connected) {
          set({
            forceProxyText: draft.forceProxyText,
            forceDirectText: draft.forceDirectText,
            aiSuiteProxyEnabled: draft.aiSuiteProxyEnabled,
            rulesDraft: null,
            rulesDirty: false,
          });
          get().pushToast(
            "success",
            "自定义分流规则已保存，下次连接生效",
          );
          return "saved_offline";
        }

        reloadRulesOverride = draft;
        const status = await get().reloadCoreConfig(true);
        if (status === "applied") {
          if (get().rulesDirty) {
            get().pushToast(
              "info",
              "已提交的规则已生效，之后的修改仍待应用",
            );
          } else {
            get().pushToast("success", "自定义黑白名单规则已置顶注入并生效");
          }
          return "applied";
        }
        if (
          status === "rolled_back" ||
          status === "failed" ||
          status === "cancelled" ||
          status === "superseded"
        ) {
          return status;
        }
        return "failed";
      },

      importRawLinks: async (text) => {
        const batch = parseShareBatch(text);
        if (batch.nodes.length === 0) {
          if (batch.skipped.length > 0) {
            get().pushToast("error", formatSkipSummary(batch.skipped));
            return -2;
          }
          return 0;
        }

        // 同一批里重复的链接也只导入一次
        const seenUris = new Set(get().nodes.map((n) => n.rawUri));
        const fresh = batch.nodes.filter((n) => {
          if (seenUris.has(n.rawUri)) return false;
          seenUris.add(n.rawUri);
          return true;
        });
        if (fresh.length > 0) {
          set({ nodes: ensureUniqueTags([...get().nodes, ...fresh]) });
          if (get().connected) {
            const status = await get().reloadCoreConfig(true);
            if (status !== "applied") return -1;
          }
        }
        if (batch.skipped.length > 0) {
          get().pushToast("error", formatSkipSummary(batch.skipped));
        }
        return fresh.length > 0 ? fresh.length : batch.nodes.length;
      },

      importFromClipboard: async () => {
        try {
          const text = await resolveDeps.readClipboardText();
          if (!text || !text.trim()) {
            get().pushToast(
              "info",
              "剪贴板为空，请先复制分享链接、Base64 或 Clash 订阅",
            );
            return;
          }
          const trimmed = text.trim();
          if (/^https?:\/\/\S+$/i.test(trimmed) && !trimmed.includes("\n")) {
            const hostName = (() => {
              try {
                return new URL(trimmed).hostname;
              } catch {
                return "远程订阅";
              }
            })();
            await get().addSubscription(hostName, trimmed);
            return;
          }

          const count = await get().importRawLinks(trimmed);
          if (count === -2 || count === -1) return;
          if (count === 0) {
            get().pushToast(
              "error",
              "未识别到有效节点（支持 vless / vmess / hy2 / hysteria2 / ss / trojan、Base64 及 Clash YAML）",
            );
          } else if (count > 0) {
            get().pushToast("success", `成功导入 ${count} 个节点`);
          }
        } catch (err) {
          const msg = err instanceof Error ? err.message : String(err);
          get().pushToast("error", `读取剪贴板失败: ${msg}`);
        }
      },

      updateNodeConfig: async (id, patch) => {
        const prevTarget = get().nodes.find((n) => n.id === id);
        if (!prevTarget) return;

        const wasConnected = get().connected;
        const beforeConfigJson = wasConnected
          ? nodeConfigKey(get())
          : "";

        const cleanName = patch.name.trim() || prevTarget.name;
        const updatedList = get().nodes.map((node) => {
          if (node.id !== id) return node;
          const nextNode = { ...node, name: cleanName };

          if (node.protocol === "hysteria2" && node.hysteria2) {
            const serverPorts =
              patch.mport && patch.mport.trim()
                ? normalizeMportToSingBox(patch.mport)
                : undefined;
            const downMbps =
              patch.downMbps && patch.downMbps > 0 ? patch.downMbps : undefined;
            const upMbps =
              patch.upMbps && patch.upMbps > 0 ? patch.upMbps : undefined;

            nextNode.hysteria2 = {
              ...node.hysteria2,
              downMbps,
              upMbps,
              serverPorts:
                serverPorts && serverPorts.length > 0 ? serverPorts : undefined,
            };
            nextNode.rawUri = rebuildHysteria2RawUri(node, {
              name: cleanName,
              mport: patch.mport,
              downMbps,
              upMbps,
            });
          } else {
            const hashIdx = nextNode.rawUri.indexOf("#");
            const baseUri =
              hashIdx === -1 ? nextNode.rawUri : nextNode.rawUri.slice(0, hashIdx);
            nextNode.rawUri = `${baseUri}#${encodeURIComponent(cleanName)}`;
          }

          return nextNode;
        });

        const normalized = ensureUniqueTags(updatedList);
        set({ nodes: normalized });
        if (wasConnected) {
          const afterConfigJson = nodeConfigKey(get());
          // 仅修改节点显示名称时，底层 outbound 配置零变化，无需杀进程重启内核断流
          if (afterConfigJson === beforeConfigJson) {
            if (lastEffectiveSnapshot) {
              lastEffectiveSnapshot.nodes = normalized;
            }
            syncTray();
            get().pushToast("success", "节点名称已更新");
            return;
          }
          const status = await get().reloadCoreConfig(true);
          if (status === "applied") {
            get().pushToast("success", "节点参数已保存并重载生效");
          }
        } else {
          syncTray();
          get().pushToast("success", "节点参数已保存");
        }
      },

      sortNodesByLatency: () => {
        const sorted = [...get().nodes].sort((a, b) => {
          const rank = (lat?: number) => {
            if (lat !== undefined && lat > 0) return lat;
            if (lat === undefined) return 999_998;
            return 999_999;
          };
          return rank(a.latency) - rank(b.latency);
        });
        set({ nodes: sorted });
        if (lastEffectiveSnapshot && !get().connecting) {
          lastEffectiveSnapshot.nodes = sorted;
        }
        get().pushToast("success", "已按延迟由低到高排序");
      },

      removeNode: async (id) => {
        const refusal = exitLockDeleteRefusal(get(), [id]);
        if (refusal) {
          get().pushToast("error", refusal);
          return;
        }
        clearPendingOutboundSwitch();
        const remaining = ensureUniqueTags(
          get().nodes.filter((n) => n.id !== id),
        );
        const nextSelected =
          get().selectedOutbound === id ? "auto" : get().selectedOutbound;
        set({ nodes: remaining, selectedOutbound: nextSelected });
        if (get().connected) {
          if (!hasOutbound(get())) {
            await get().disconnectCore();
          } else {
            await get().reloadCoreConfig(true);
          }
        } else {
          syncTray();
        }
      },

      clearAllNodes: async (keepSubscriptions = false) => {
        if (get().exitLock) {
          get().pushToast("error", EXIT_LOCK_DELETE_MESSAGE);
          return;
        }
        clearPendingOutboundSwitch();
        if (keepSubscriptions) {
          const subNodeIds = new Set(
            get()
              .nodes.filter((n) => Boolean(n.subscriptionId))
              .map((n) => n.id),
          );
          const remaining = ensureUniqueTags(
            get().nodes.filter((n) => subNodeIds.has(n.id)),
          );
          const nextSelected = isSelectionValid(
            remaining,
            get().selectedOutbound,
          )
            ? get().selectedOutbound
            : "auto";
          set({ nodes: remaining, selectedOutbound: nextSelected });
          if (get().connected) {
            if (!hasOutbound(get())) {
              await get().disconnectCore();
            } else {
              await get().reloadCoreConfig(true);
            }
          } else {
            syncTray();
          }
          get().pushToast("info", "已清空手动导入节点（订阅已保留）");
          return;
        }
        const keep365 = get().selectedOutbound === VPN365;
        set({ nodes: [], subscriptions: [], selectedOutbound: keep365 ? VPN365 : "auto" });
        if (get().connected && keep365) {
          await get().reloadCoreConfig(true);
        } else if (get().connected) {
          await get().disconnectCore();
        } else {
          syncTray();
          get().pushToast("info", "已清空全部节点与订阅");
        }
      },

      addSubscription: async (name, url) => {
        const cleanUrl = url.trim();
        if (!/^https?:\/\//i.test(cleanUrl)) {
          get().pushToast("error", "请输入合法的 http:// 或 https:// 订阅地址");
          return false;
        }
        const subId = `sub-${makeNodeId()}`;
        const label =
          name.trim() ||
          (() => {
            try {
              return new URL(cleanUrl).hostname;
            } catch {
              return "远程订阅";
            }
          })();

        try {
          const fetched = normalizeSubscriptionFetch(
            await resolveDeps.fetchSubscriptionText(cleanUrl),
          );
          const batch = parseShareBatch(fetched.body, subId);
          const info = parseSubscriptionUserinfo(fetched.subscriptionUserinfo);
          if (batch.nodes.length === 0) {
            get().pushToast(
              "error",
              batch.skipped.length > 0
                ? formatSkipSummary(batch.skipped)
                : "订阅拉取成功，但未解析出任何受支持的节点",
            );
            return false;
          }
          const merged = ensureUniqueTags([...get().nodes, ...batch.nodes]);
          const newSub: SubscriptionItem = {
            id: subId,
            name: label,
            url: cleanUrl,
            updatedAt: Date.now(),
            nodeCount: batch.nodes.length,
            upload: info?.upload,
            download: info?.download,
            total: info?.total,
            expire: info?.expire,
          };
          set((s) => ({
            subscriptions: [...s.subscriptions, newSub],
            nodes: merged,
          }));
          if (get().connected) {
            const status = await get().reloadCoreConfig(true);
            if (status !== "applied") {
              return false;
            }
          }
          const skipNote =
            batch.skipped.length > 0
              ? `。${formatSkipSummary(batch.skipped)}`
              : "";
          get().pushToast(
            "success",
            `订阅「${label}」拉取成功，共 ${batch.nodes.length} 个节点${skipNote}`,
          );
          return true;
        } catch (err) {
          const msg = err instanceof Error ? err.message : String(err);
          get().pushToast("error", `拉取订阅失败: ${msg}`);
          return false;
        }
      },

      refreshSubscription: async (id, silent = false) => {
        await enqueueRefresh(async () => {
          const sub = get().subscriptions.find((item) => item.id === id);
          if (!sub) return;
          const result = await pullSubscriptionUpdate(sub);
          await commitSubscriptionUpdates([result], silent);
        });
      },

      refreshAllSubscriptions: async (silent = false) => {
        await enqueueRefresh(async () => {
          const subs = get().subscriptions.slice();
          const results = await Promise.all(
            subs.map((sub) => pullSubscriptionUpdate(sub)),
          );
          await commitSubscriptionUpdates(results, silent);
        });
      },

      removeSubscription: async (id) => {
        const removedIds = get()
          .nodes.filter((node) => node.subscriptionId === id)
          .map((node) => node.id);
        const refusal = exitLockDeleteRefusal(get(), removedIds);
        if (refusal) {
          get().pushToast("error", refusal);
          return;
        }
        clearPendingOutboundSwitch();
        const remainingNodes = ensureUniqueTags(
          get().nodes.filter((n) => n.subscriptionId !== id),
        );
        set((s) => ({
          subscriptions: s.subscriptions.filter((sub) => sub.id !== id),
          nodes: remainingNodes,
          selectedOutbound: isSelectionValid(remainingNodes, s.selectedOutbound)
            ? s.selectedOutbound
            : "auto",
        }));
        if (get().connected) {
          if (!hasOutbound(get())) {
            await get().disconnectCore();
          } else {
            await get().reloadCoreConfig(true);
          }
        } else {
          syncTray();
        }
      },

      testSingleNodeDelay: async (idOrTag) => {
        if (get().selectedOutbound === VPN365) return;
        if (!get().connected) {
          await get().connectCore();
          if (!get().connected) return;
        }
        const target = get().nodes.find(
          (n) => n.id === idOrTag || n.tag === idOrTag,
        );
        if (!target) return;

        set((s) => ({
          nodes: s.nodes.map((n) =>
            n.id === target.id ? { ...n, testing: true } : n,
          ),
        }));
        let delay = -1;
        try {
          delay = await resolveDeps.measureNodeHttp204Delay(target.tag, 5000);
        } catch {
          delay = -1;
        }
        set((s) => ({
          nodes: s.nodes.map((n) =>
            n.id === target.id ? { ...n, latency: delay, testing: false } : n,
          ),
        }));
        if (lastEffectiveSnapshot && !get().connecting) {
          lastEffectiveSnapshot.nodes = get().nodes;
        }
      },

      testAllNodesDelay: async () => {
        if (get().selectedOutbound === VPN365) return;
        if (get().batchTesting) return;
        if (get().nodes.length === 0) {
          get().pushToast("info", "暂无可测速节点");
          return;
        }
        if (!get().connected) {
          await get().connectCore();
          if (!get().connected) return;
        }

        batchTestController?.abort();
        const ctrl = new AbortController();
        batchTestController = ctrl;
        const myEpoch = lifecycleEpoch;

        set((s) => ({
          batchTesting: true,
          nodes: s.nodes.map((n) => ({ ...n, testing: true })),
        }));

        const targets = get().nodes.map((n) => ({ id: n.id, tag: n.tag }));
        const concurrency = 6;
        let cursor = 0;

        const worker = async () => {
          while (cursor < targets.length) {
            if (ctrl.signal.aborted || !get().connected || myEpoch !== lifecycleEpoch) {
              break;
            }
            const idx = cursor++;
            const item = targets[idx];
            if (!item) continue;
            let delay = -1;
            try {
              delay = await resolveDeps.measureNodeHttp204Delay(
                item.tag,
                5000,
                ctrl.signal,
              );
            } catch {
              delay = -1;
            }
            if (ctrl.signal.aborted || !get().connected || myEpoch !== lifecycleEpoch) {
              break;
            }
            set((s) => ({
              nodes: s.nodes.map((n) =>
                n.id === item.id ? { ...n, latency: delay, testing: false } : n,
              ),
            }));
          }
        };

        try {
          await Promise.all(
            Array.from({ length: Math.min(concurrency, targets.length) }, () =>
              worker(),
            ),
          );

          if (ctrl.signal.aborted || !get().connected || myEpoch !== lifecycleEpoch) {
            set((s) => ({
              batchTesting: false,
              nodes: s.nodes.map((n) => (n.testing ? { ...n, testing: false } : n)),
            }));
            return;
          }

          const winner = await resolveDeps.queryAutoWinnerNode();
          set({
            batchTesting: false,
            autoWinnerNode: winner ?? get().autoWinnerNode,
          });
          if (lastEffectiveSnapshot && !get().connecting) {
            lastEffectiveSnapshot.nodes = get().nodes;
          }
          syncTray();
          get().pushToast("success", "HTTP 204 真连接延迟测速完成");
        } finally {
          if (batchTestController === ctrl) {
            batchTestController = null;
          }
        }
      },

      toggleAutostart: async () => {
        if (get().autostartBusy) return;
        const previous = {
          enabled: get().autostartEnabled,
          scheduledTask: get().autostartScheduledTask,
        };
        const nextEnabled = !previous.enabled;
        set({ autostartBusy: true });
        try {
          const state = await resolveDeps.setAutostartEnabled(
            nextEnabled,
            get().tunMode,
          );
          const next = autostartAfterToggle(previous, { ok: true, ...state });
          set({
            autostartEnabled: next.enabled,
            autostartScheduledTask: next.scheduledTask,
            portableBuild: state.portable,
          });
          get().pushToast(
            "success",
            next.enabled ? "已开启开机静默自启 (--silent)" : "已关闭开机自启",
          );
        } catch (err) {
          const next = autostartAfterToggle(previous, { ok: false });
          set({
            autostartEnabled: next.enabled,
            autostartScheduledTask: next.scheduledTask,
          });
          const msg = err instanceof Error ? err.message : String(err);
          get().pushToast("error", msg || "修改开机自启失败");
        } finally {
          set({ autostartBusy: false });
        }
      },

      setBrutalBandwidth: async (downMbps, upMbps, bbrProfile) => {
        const down = sanitizeMbps(downMbps);
        const up = sanitizeMbps(upMbps);
        const useBbr = down <= 0 || up <= 0;
        const nextBbr = bbrProfile ?? get().hy2BbrProfile;
        set({
          brutalDownMbps: useBbr ? 0 : down,
          brutalUpMbps: useBbr ? 0 : up,
          hy2BbrProfile: nextBbr,
        });
        if (get().connected) {
          const status = await get().reloadCoreConfig(true);
          if (status === "applied") {
            get().pushToast(
              "success",
              useBbr
                ? `未声明带宽的 HY2 节点改用 ${nextBbr === "aggressive" ? "BBR+ 激进模式" : "BBR 标准模式"}`
                : `未声明带宽的 HY2 节点默认 Brutal ↓${down} / ↑${up} Mbps`,
            );
          }
        }
      },

      setFakeIpEnabled: async (val) => {
        if (!val && get().privacy.enabled) return get().pushToast("info", PRIVACY_LOCKED);
        if (get().fakeIpEnabled === val) return;
        set({ fakeIpEnabled: val });
        if (get().connected && get().tunMode) {
          const status = await get().reloadCoreConfig(true);
          if (status === "applied") {
            get().pushToast(
              "success",
              val
                ? "FakeIP 已开启（仅 TUN 模式，海外域名免去等待解析）"
                : "FakeIP 已关闭",
            );
          }
          return;
        }
        get().pushToast(
          "success",
          val ? "FakeIP 已开启，TUN 连接时生效" : "FakeIP 已关闭",
        );
      },

      refreshStaleSubscriptions: async () => {
        if (get().leakGuard && !get().connected) return;
        const cutoff = Date.now() - 12 * 60 * 60 * 1000;
        const staleIds = get()
          .subscriptions.filter((sub) => !sub.updatedAt || sub.updatedAt <= cutoff)
          .map((sub) => sub.id);
        for (const id of staleIds) {
          await get().refreshSubscription(id, true);
        }
      },

      setDnsLeakProtection: async (val, silentToast = false) => {
        if (!val && get().privacy.enabled) {
          get().pushToast("info", PRIVACY_LOCKED);
          return "failed";
        }
        if (get().dnsLeakProtection === val) return "unchanged";
        set({ dnsLeakProtection: val });
        if (!get().connected) {
          if (!silentToast) {
            get().pushToast(
              "success",
              val
                ? "DNS 防泄露已保存，下次连接生效"
                : "DNS 防泄露关闭已保存，下次连接生效",
            );
          }
          return "saved_offline";
        }
        const status = await get().reloadCoreConfig(true);
        if (status === "applied") {
          if (!silentToast) {
            get().pushToast(
              "success",
              val
                ? "DNS 防泄露已开启（未知域名仅经代理解析）"
                : "DNS 防泄露已关闭（恢复未知域名国内探测）",
            );
          }
          return "applied";
        }
        if (
          status === "rolled_back" ||
          status === "failed" ||
          status === "cancelled" ||
          status === "superseded"
        ) {
          return status;
        }
        return "failed";
      },

      setAdBlockEnabled: async (val) => {
        if (get().adBlockEnabled === val) return;
        set({ adBlockEnabled: val });
        if (get().connected) {
          const status = await get().reloadCoreConfig(true);
          if (status === "applied") {
            get().pushToast(
              "success",
              val
                ? "去广告防追踪已开启（秋风 + DustinWin 双规则）"
                : "去广告防追踪已关闭",
            );
          }
        } else {
          get().pushToast(
            "success",
            val ? "去广告防追踪已开启，连接时生效" : "去广告防追踪已关闭",
          );
        }
      },

      setSystemEnvBackup: (backup) => set({ systemEnvBackup: backup }),

      setAutoRestoreConnect: (val) => set({ autoRestoreConnect: val }),
      setAutoRefreshSubs: (val) => set({ autoRefreshSubs: val }),

      savePrivacy: async (settings) => {
        const cur = get();
        if (cur.connecting || cur.switchingOutbound || cur.outboundUnconfirmed) {
          cur.pushToast("info", "请等待配置和节点切换完成");
          return false;
        }
        const parsed = parsePrivacyExceptions(settings.exceptions);
        if (parsed.errors.length) {
          cur.pushToast("error", parsed.errors[0]!);
          return false;
        }
        const privacy = readPrivacySettings({ ...settings, exceptions: parsed.text });
        const leave365 = cur.selectedOutbound === VPN365 && !privacy.enabled;
        if (leave365 && cur.connected) {
          cur.pushToast("info", "请先断开 LayNet，再退出 365VPN 严格隐私模式");
          return false;
        }
        if (!privacy.enabled && !cur.privacy.enabled) {
          set({ privacy });
          cur.pushToast("success", "已保存例外，开启严格隐私模式后生效");
          return true;
        }
        if (privacy.enabled) {
          const refusal = exitLockEnableRefusal(cur);
          if (refusal || !cur.tunMode || cur.sysProxy) {
            cur.pushToast("error", refusal || "请先开启 TUN 模式");
            return false;
          }
        }
        clearPendingOutboundSwitch();
        if (!cur.connected) {
          // 禁止无窗口托盘在离线改动后复用上一次的直连例外。
          try {
            await resolveDeps.settleCachedCoreConfig(false);
          } catch {
            cur.pushToast("error", "无法停用旧的托盘配置，未保存更改");
            return false;
          }
          if (get().connected || get().connecting || get().selectedOutbound !== cur.selectedOutbound ||
              get().tunMode !== cur.tunMode || get().privacy !== cur.privacy) return false;
          set({
            ...(privacy.enabled ? STRICT_DEFAULTS : {}),
            ...(leave365 ? { selectedOutbound: "auto", exitLock: false, lastConnected: false } : {}),
            privacy,
          });
          syncTray();
          cur.pushToast("success", leave365 ? "已退出 365VPN，保持断开并保留断网保护" : "隐私设置已保存，下次连接生效");
          return true;
        }
        if ((await cur.reloadCoreConfig(true, true, privacy)) !== "applied") return false;
        cur.pushToast("success", privacy.enabled ? "严格隐私模式和直连例外已生效" : "已恢复普通分流策略");
        return true;
      },

      setLeakGuard: async (enabled) => {
        if (get().connecting) return;
        if (!enabled && get().privacy.enabled) return get().pushToast("info", PRIVACY_LOCKED);
        const prev = get().leakGuard;
        set({ leakGuard: enabled });
        try {
          const status = await resolveDeps.setLeakGuardEnabled(enabled);
          set({
            leakGuardArmed: status.armed,
            leakGuardIntercepting: status.intercepting,
          });
        } catch (err) {
          set({ leakGuard: prev });
          await refreshLeakGuardStatus();
          const raw = err instanceof Error ? err.message : String(err);
          const message = raw.includes("leak_guard_access_denied")
            ? "开启或解除断网保护需要管理员权限"
            : raw.includes("leak_guard_bfe_unavailable")
              ? "Windows Base Filtering Engine (BFE) 服务未运行，无法武装断网保护"
              : raw.includes("leak_guard_no_tun")
                ? "当前配置未启用 TUN 入站，无法武装断网保护"
                : raw || "断网保护切换失败";
          get().pushToast("error", message);
        }
        syncTray();
      },

      setExitLock: async (enabled) => {
        if (!enabled && get().privacy.enabled) return get().pushToast("info", PRIVACY_LOCKED);
        if (get().exitLock === enabled) return;
        if (get().connecting) {
          get().pushToast("info", "正在应用配置，请稍后再试");
          return;
        }
        if (enabled) {
          if (get().switchingOutbound || get().outboundUnconfirmed) {
            get().pushToast("error", "当前节点切换尚未确认，请稍后再锁定出口");
            return;
          }
          const refusal = exitLockEnableRefusal(get());
          if (refusal) {
            get().pushToast("error", refusal);
            return;
          }
          if (get().connected) {
            const applyRefusal = exitLockApplyRefusal(
              { ...get(), exitLock: true },
              (node) =>
                !hasValidProtocolConfig(node) ||
                shareUriRequiresUnsupportedCertPin(node.rawUri),
            );
            if (applyRefusal) {
              get().pushToast("error", applyRefusal);
              return;
            }
          }
          clearPendingOutboundSwitch();
        }
        const prev = get().exitLock;
        set({ exitLock: enabled });
        if (!get().connected) {
          syncTray();
          get().pushToast(
            enabled ? "success" : "info",
            enabled ? "已锁定当前出口" : "已解除出口锁定",
          );
          return;
        }
        const status = await get().reloadCoreConfig(true);
        if (status === "applied") {
          get().pushToast(
            enabled ? "success" : "info",
            enabled ? "已锁定当前出口" : "已解除出口锁定",
          );
          return;
        }
        if (
          (status === "failed" || status === "rolled_back") &&
          !lastEffectiveSnapshot &&
          get().exitLock !== prev
        ) {
          set({ exitLock: prev });
          syncTray();
        }
      },

      releaseLeakGuard: async () => {
        try {
          const status = await resolveDeps.releaseLeakGuard();
          set({
            leakGuardArmed: status.armed,
            leakGuardIntercepting: status.intercepting,
          });
          get().pushToast("info", "已解除断网保护，本机恢复直连");
        } catch (err) {
          const message = err instanceof Error ? err.message : String(err);
          get().pushToast("error", message || "解除断网保护失败");
        }
      },

      requestWindowDisconnect: async () => {
        if (!get().connected && !get().connecting) return;
        const prompted = await promptBeforeLowering("disconnect");
        if (!prompted) await get().disconnectCore();
      },

      confirmProtection: async (choice) => {
        const pending = get().pendingProtection;
        if (!pending) return;
        if (pending.key !== currentProtectionKey()) {
          set({ pendingProtection: null });
          return;
        }
        set({ pendingProtection: null });
        if (pending.kind === "disconnect") {
          await get().disconnectCore({
            releaseGuard: Boolean(pending.armed && choice === "release"),
          });
          return;
        }
        if (pending.kind === "disable-tun") {
          await get().toggleTunMode("internal");
          return;
        }
        if (pending.kind === "switch-to-sysproxy") {
          await get().toggleSysProxy("internal");
          return;
        }
        await get().setRoutingMode("direct", "internal");
      },

      cancelProtection: () => set({ pendingProtection: null }),

      runGeoCrossCheck: async () => {
        if (!resolveDeps.crossCheckExitCountry) return;
        const epoch = ++geoCrossCheckEpoch;
        const result = await resolveDeps.crossCheckExitCountry(
          () => epoch === geoCrossCheckEpoch && get().connected,
        );
        if (epoch !== geoCrossCheckEpoch) {
          set({ geoCrossCheck: null });
          return;
        }
        set({ geoCrossCheck: result.status === "discarded" ? null : result });
      },

      closeAllConnections: async () => {
        await resolveDeps.closeAllClashConnections();
        get().pushToast("info", "已清理当前全部活跃连接");
      },

      clearLogs: () => telemetryStore.getState().clearLogs(),
    };
  };

  const useStore = create<AppState>()(
    createSelectivePersist(creator, {
      name: PERSIST_STORAGE_KEY,
      version: PERSIST_SCHEMA_VERSION,
      storage,
      partialize: (state) => {
        const persisted = extractPersistedAppState(state);
        deps.onPartialize?.(persisted);
        return persisted;
      },
    }),
  );

  const dispose = () => {
    lifecycleEpoch++;
    invalidateEgressRound();
    lastPatrolAt = null;
    selectorSession.abort();
    if (staleTimer) {
      clearInterval(staleTimer);
      staleTimer = null;
    }
    stopTelemetryAndTimers();
    while (unlistenFns.length > 0) {
      const fn = unlistenFns.pop();
      fn?.();
    }
  };

  return { useStore, telemetryStore, dispose };
}

const defaultCreated = createAppStore({
  telemetryStore: useTelemetryStore,
});

export const useAppStore = defaultCreated.useStore;
