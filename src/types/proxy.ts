export type ProxyProtocol = "vless" | "hysteria2" | "shadowsocks" | "trojan" | "vmess";

export type Hy2BbrProfile = "conservative" | "standard" | "aggressive";

export type RoutingMode = "rule" | "global" | "direct";

export type ThemeMode = "system" | "light" | "dark";

export type NavTab = "dashboard" | "nodes" | "env" | "settings";

export interface NodeTransportConfig {
  type: "ws" | "grpc" | "http" | "httpupgrade";
  path?: string;
  host?: string;
  serviceName?: string;
  maxEarlyData?: number;
  earlyDataHeaderName?: string;
}

export interface VlessOptions {
  uuid: string;
  flow?: string;
  packetEncoding?: string;
  tlsEnabled: boolean;
  serverName?: string;
  insecure?: boolean;
  alpn?: string[];
  fingerprint?: string;
  certificateSha256?: string;
  reality?: {
    publicKey: string;
    shortId: string;
  };
  transport?: NodeTransportConfig;
}

export interface Hysteria2Options {
  password: string;
  serverPorts?: string[]; // sing-box 冒号格式，如 ["20000:40000"]
  hopInterval?: string;
  hopIntervalMax?: string;
  bbrProfile?: Hy2BbrProfile;
  sni?: string;
  insecure?: boolean;
  alpn?: string[];
  certificateSha256?: string;
  obfsPassword?: string;
  upMbps?: number;
  downMbps?: number;
}

export interface ShadowsocksOptions {
  method: string;
  password: string;
  plugin?: string;
  pluginOpts?: string;
}

export interface VmessOptions {
  uuid: string;
  /** sing-box `security`：auto / aes-128-gcm / chacha20-poly1305 / none / zero */
  security: string;
  alterId: number;
  tlsEnabled: boolean;
  serverName?: string;
  insecure?: boolean;
  alpn?: string[];
  fingerprint?: string;
  certificateSha256?: string;
  transport?: NodeTransportConfig;
}

export interface TrojanOptions {
  password: string;
  sni?: string;
  insecure?: boolean;
  alpn?: string[];
  fingerprint?: string;
  certificateSha256?: string;
  transport?: NodeTransportConfig;
}

export interface ProxyNode {
  id: string;
  tag: string;
  name: string;
  protocol: ProxyProtocol;
  server: string;
  serverPort: number;
  rawUri: string;
  subscriptionId?: string;
  latency?: number; // undefined: 未测速, -1: 超时/失败, >0: HTTP 204 毫秒延迟
  testing?: boolean;
  vless?: VlessOptions;
  hysteria2?: Hysteria2Options;
  shadowsocks?: ShadowsocksOptions;
  trojan?: TrojanOptions;
  vmess?: VmessOptions;
}

export interface SubscriptionItem {
  id: string;
  name: string;
  url: string;
  updatedAt: number;
  nodeCount: number;
  /** 订阅响应头 `subscription-userinfo`，单位字节；缺失则不显示 */
  upload?: number;
  download?: number;
  total?: number;
  /** Unix 秒。0 或缺失表示没有到期时间。 */
  expire?: number;
}

export interface TrafficStats {
  up: number;
  down: number;
  upTotal: number;
  downTotal: number;
}

export interface ClashConnectionMetadata {
  network: string;
  type: string;
  sourceIP: string;
  destinationIP: string;
  sourcePort: string;
  destinationPort: string;
  host: string;
  dnsMode?: string;
  processPath?: string;
  process?: string;
}

export interface ClashConnection {
  id: string;
  metadata: ClashConnectionMetadata;
  upload: number;
  download: number;
  start: string;
  chains: string[];
  rule: string;
  rulePayload: string;
}

export interface CoreLogEntry {
  id: number;
  time: string;
  type: "debug" | "info" | "warning" | "error";
  payload: string;
}

export interface ToastItem {
  id: string;
  type: "success" | "error" | "info";
  message: string;
}

export interface LaunchContext {
  vpn365Port?: number | null;
  silent: boolean;
  relaunchTun: boolean;
  isAdmin: boolean;
  sysProxyEnabled: boolean;
  preferredSysProxy: boolean;
  coreRunning: boolean;
  routingMode: string;
  tunMode: boolean;
  isColdStart: boolean;
  reconnectRequested?: boolean;
  pendingExitError?: string | null;
}

export interface CoreApplyRequest {
  vpn365Port?: number;
  configJson: string;
  sysProxy: boolean;
  tunMode: boolean;
  routingMode: RoutingMode;
  activeNode?: string | null;
  selectedOutboundTag?: string | null;
  allowRollback: boolean;
  /** 断网保护偏好。缺省视为关闭。 */
  leakGuard?: boolean;
  /** 锁定出口。缺省视为关闭。 */
  exitLock?: boolean;
  strictPrivacy?: boolean;
}

export interface CoreApplyResult {
  status: "applied" | "rolled_back" | "failed" | "cancelled" | "superseded";
  configPath?: string | null;
  failureStage?:
    | "precheck"
    | "startup"
    | "readiness"
    | "proxy"
    | "rollback"
    | "leak_guard"
    | "exit_lock"
    | null;
  error?: string | null;
  rollbackError?: string | null;
  runningAfter: boolean;
}

export interface SystemEnvInfo {
  windowsTimezone: string;
  languages: string[];
  geoId?: number | null;
  geoCountryCode?: string | null;
  localeName?: string | null;
  detectedBrowser: string | null;
  /** Windows 显示语言。读不到则为空，页面标为未知。 */
  displayLanguages?: string[];
  systemLocaleName?: string | null;
  ansiCodePage?: number | null;
  locationConsent?: "allow" | "deny" | "unknown";
  autoTimezone?: "enabled" | "disabled" | "unknown";
  /** 物理网卡是否有公网 IPv6。不含地址。 */
  physicalIpv6?: "present" | "absent" | "unknown";
  /** 仅界面展示。诊断报告不得带出别名。 */
  physicalIpv6Aliases?: string[];
}

export interface SystemEnvBackup {
  windowsTimezone: string;
  languages: string[];
  geoId?: number | null;
  geoCountryCode?: string | null;
  localeName?: string | null;
  savedAt: number;
}

export type PolicyStatus = "enabled" | "disabled" | "pending_apply";

/** 配置写入的明确结果。页面和设置项共用，避免把回滚或取消说成已生效。 */
export type ConfigMutationStatus =
  | "applied"
  | "saved_offline"
  | "unchanged"
  | "rolled_back"
  | "failed"
  | "cancelled"
  | "superseded"
  | "needs_confirmation";

export type EvidenceStatus =
  | "unverified"
  | "checking"
  | "matched"
  | "mismatched"
  | "failed"
  | "not_applicable";

export type ClockCheckStatus = "matched" | "mismatched" | "unverified";

export type SelectedOutboundKind = "auto" | "direct" | "node";

/**
 * 运行中已确认配置的只读脱敏摘要（严禁包含 rawConfig、secret、节点服务器地址/凭证或原始规则文本）。
 */
export interface EffectivePolicySummary {
  strictPrivacy?: boolean;
  configVersion: number;
  capturedAt: number;
  routingMode: RoutingMode;
  tunMode: boolean;
  sysProxy: boolean;
  dnsLeakProtection: boolean;
  fakeIpConfigured: boolean;
  fakeIpActive: boolean;
  adBlockEnabled: boolean;
  aiSuiteProxyEnabled: boolean;
  selectedOutboundKind: SelectedOutboundKind;
  hasForceProxyRules: boolean;
  hasForceDirectRules: boolean;
}

export interface ProxyGeoInfo {
  ip: string;
  countryCode: string;
  countryName: string;
  region?: string;
  city?: string;
  isp?: string;
  ianaTimezone: string;
  serverUtcMs?: number;
  sampledAt?: number;
  provider: string;
}

export interface EnvCheckReport {
  proxyGeo: ProxyGeoInfo;
  localEnv: SystemEnvInfo;
  sampledAt: number | null;
  effectiveIanaTimezone: string;
  targetWindowsTimezone: string | null;
  timezoneMatch: boolean;
  targetGeoId: number | null;
  targetCountryCode: string;
  geoMatch: boolean;
  recommendedLocale: string;
  localeMatch: boolean;
  recommendedLanguage: string;
  recommendedLanguageLabel: string;
  acceptedLanguages: string[];
  localPrimaryLanguage: string;
  /** null 表示语言列表为空或首项无效，不把它算成不匹配，也不触发修改语言建议。 */
  languageMatch: boolean | null;
  /** null 表示显示语言未知，不把它算成不匹配。 */
  displayLanguageMatch: boolean | null;
  displayLanguage?: string;
  autoTimezoneWarning: boolean;
  systemLocaleName?: string | null;
  ansiCodePage?: number | null;
  locationConsent?: "allow" | "deny" | "unknown";
  clockOffsetSec: number | null;
  clockStatus: ClockCheckStatus;
  /** null 表示缺少/非法服务端时间而未校验，严禁将 null 当作已匹配或需要校时 */
  clockMatch: boolean | null;
  clockSampledAt: number | null;
  clockReason: string;
  dnsPolicyStatus: PolicyStatus;
  dnsEvidenceStatus: EvidenceStatus;
  dnsEvidenceReason: string;
  dnsLeakProtectionEnabled: boolean;
}
