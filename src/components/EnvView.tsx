import {
  Activity,
  CalendarClock,
  Clock,
  Copy,
  ExternalLink,
  FileJson,
  Gauge,
  Globe,
  Languages,
  Loader2,
  MapPin,
  Network,
  RefreshCw,
  RotateCcw,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Trash2,
  Wrench,
} from "lucide-react";
import {
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from "react";
import { resolveSelectedOutboundTag } from "../lib/configBuilder";
import { buildSanitizedDiagnosticReport } from "../lib/diagnosticReport";
import { SystemDiagnosticsPanel } from "./SystemDiagnosticsPanel";
import type { DiagnosticCompareContext } from "../lib/systemDiagnostics";
import { describeDnsPolicy } from "../lib/dnsDiagnostics";
import {
  probeClockCrossCheck,
  probeDualStackViaProxy,
  type ClockCrossCheckResult,
  type DualStackProbeResult,
} from "../lib/dualStackClock";
import { buildProtectionChecklist } from "../lib/egressGuard";
import {
  createEnvProbeCoordinator,
  createSystemEnvBackup,
  describeDnsMutationToast,
  evaluateEnvConsistency,
  getApplicableManualFixes,
  getCountryTimezoneChoices,
  probeProxyGeo,
  summarizeEnvFixToast,
  type EnvFixMode,
} from "../lib/envCheck";
import {
  runSerialQualityTest,
  type NetworkQualitySummary,
  type QualityProbeSample,
} from "../lib/networkQuality";
import {
  getSystemEnvInfo,
  isTauriRuntime,
  launchLocalizedBrowser,
  setSystemGeoId,
  setSystemLanguages,
  setSystemLocale,
  setSystemTimezone,
  syncSystemClock,
  writeClipboardText,
} from "../lib/tauriBridge";
import { useAppStore } from "../store/useAppStore";
import { useTelemetryStore } from "../store/useTelemetryStore";
import type {
  EnvCheckReport,
  EvidenceStatus,
  PolicyStatus,
  ProxyGeoInfo,
  SystemEnvInfo,
} from "../types/proxy";

type BusyAction = null | EnvFixMode | "restore" | "browser";
type EnvSubTab = "align" | "diagnostics" | "events";

const TEST_SITE_OPTIONS = [
  { id: "whoer", label: "whoer", url: "https://whoer.net/" },
  {
    id: "browserleaks",
    label: "WebRTC",
    url: "https://browserleaks.com/webrtc",
  },
  { id: "ipcheck", label: "IPCheck", url: "https://ipcheck.ing/" },
] as const;

function formatSampleTime(ts: number | null | undefined): string {
  if (!ts || !Number.isFinite(ts)) return "未采样";
  return new Date(ts).toTimeString().slice(0, 8);
}

function policyStatusText(status: PolicyStatus): string {
  if (status === "enabled") return "已开启";
  if (status === "pending_apply") return "待应用";
  return "已关闭";
}

function evidenceBadgeClass(status: EvidenceStatus): string {
  switch (status) {
    case "matched":
      return "bg-emerald-500/12 text-emerald-600 dark:text-emerald-400";
    case "mismatched":
    case "failed":
      return "bg-amber-500/12 text-amber-600 dark:text-amber-400";
    case "checking":
      return "bg-[#3291ff]/12 text-[#2484f6] dark:text-[#66b0ff]";
    default:
      return "lg-stage text-slate-500 dark:text-slate-400";
  }
}

export function EnvView() {
  const connected = useAppStore((s) => s.connected);
  const leakGuard = useAppStore((s) => s.leakGuard);
  const leakGuardArmed = useAppStore((s) => s.leakGuardArmed);
  const leakGuardIntercepting = useAppStore((s) => s.leakGuardIntercepting);
  const exitLock = useAppStore((s) => s.exitLock);
  const privacy = useAppStore((s) => s.privacy);
  const autostartEnabled = useAppStore((s) => s.autostartEnabled);
  const autostartScheduledTask = useAppStore((s) => s.autostartScheduledTask);
  const portableBuild = useAppStore((s) => s.portableBuild);
  const geoCrossCheck = useAppStore((s) => s.geoCrossCheck);
  const runGeoCrossCheck = useAppStore((s) => s.runGeoCrossCheck);
  const nodes = useAppStore((s) => s.nodes);
  const routingMode = useAppStore((s) => s.routingMode);
  const tunMode = useAppStore((s) => s.tunMode);
  const sysProxy = useAppStore((s) => s.sysProxy);
  const selectedOutbound = useAppStore((s) => s.selectedOutbound);
  const outboundUnconfirmed = useAppStore((s) => s.outboundUnconfirmed);
  const autoWinnerNode = useAppStore((s) => s.autoWinnerNode);
  const dnsLeakProtection = useAppStore((s) => s.dnsLeakProtection);
  const fakeIpEnabled = useAppStore((s) => s.fakeIpEnabled);
  const adBlockEnabled = useAppStore((s) => s.adBlockEnabled);
  const aiSuiteProxyEnabled = useAppStore((s) => s.aiSuiteProxyEnabled);
  const forceProxyText = useAppStore((s) => s.forceProxyText);
  const forceDirectText = useAppStore((s) => s.forceDirectText);
  const rulesDirty = useAppStore((s) => s.rulesDirty);
  const effectivePolicy = useAppStore((s) => s.effectivePolicy);
  const effectiveConfigVersion = useAppStore((s) => s.effectiveConfigVersion);
  const setDnsLeakProtection = useAppStore((s) => s.setDnsLeakProtection);
  const isAdmin = useAppStore((s) => s.isAdmin);
  const openElevationModal = useAppStore((s) => s.openElevationModal);
  const setActiveTab = useAppStore((s) => s.setActiveTab);
  const systemEnvBackup = useAppStore((s) => s.systemEnvBackup);
  const setSystemEnvBackup = useAppStore((s) => s.setSystemEnvBackup);
  const pushToast = useAppStore((s) => s.pushToast);

  const monitoringStartedAt = useTelemetryStore((s) => s.monitoringStartedAt);
  const networkEvents = useTelemetryStore((s) => s.networkEvents);
  const eventCounts = useTelemetryStore((s) => s.eventCounts);
  const clearNetworkEvents = useTelemetryStore((s) => s.clearNetworkEvents);

  const [subTab, setSubTab] = useState<EnvSubTab>("align");
  const [showReportPreview, setShowReportPreview] = useState(false);

  const probeContextKey = useMemo(
    () =>
      [
        connected ? "1" : "0",
        effectivePolicy?.routingMode ?? routingMode,
        effectivePolicy?.tunMode
          ? "tun"
          : effectivePolicy?.sysProxy
            ? "sys"
            : "direct",
        outboundUnconfirmed ? "?unconfirmed" : selectedOutbound,
        autoWinnerNode ?? "",
        String(effectiveConfigVersion),
      ].join("|"),
    [
      connected,
      effectivePolicy,
      routingMode,
      selectedOutbound,
      outboundUnconfirmed,
      autoWinnerNode,
      effectiveConfigVersion,
    ],
  );

  const coordinatorRef = useRef(createEnvProbeCoordinator());
  const diagContextCoordRef = useRef(createEnvProbeCoordinator());
  const [diagInvalidationToken, setDiagInvalidationToken] = useState(0);
  const mountedRef = useRef(true);

  const [checking, setChecking] = useState(false);
  const [busyAction, setBusyAction] = useState<BusyAction>(null);
  const [localEnv, setLocalEnv] = useState<SystemEnvInfo | null>(null);
  const [localEnvSampledAt, setLocalEnvSampledAt] = useState<number | null>(
    null,
  );
  const [proxyGeo, setProxyGeo] = useState<ProxyGeoInfo | null>(null);
  const [overrideIanaTz, setOverrideIanaTz] = useState<string>("");
  const [selectedTestSite, setSelectedTestSite] = useState<string>(
    TEST_SITE_OPTIONS[0].url,
  );
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [needsElevationHint, setNeedsElevationHint] = useState(false);

  const qualityAbortRef = useRef<AbortController | null>(null);
  const qualityContextRef = useRef(probeContextKey);
  qualityContextRef.current = probeContextKey;
  const [qualityTesting, setQualityTesting] = useState(false);
  const [qualitySamples, setQualitySamples] = useState<QualityProbeSample[]>(
    [],
  );
  const [qualitySummary, setQualitySummary] =
    useState<NetworkQualitySummary | null>(null);

  const dualStackSeqRef = useRef(0);
  const [dualStackLoading, setDualStackLoading] = useState(false);
  const [dualStackResult, setDualStackResult] =
    useState<DualStackProbeResult | null>(null);
  const [clockCrossLoading, setClockCrossLoading] = useState(false);
  const [clockCrossResult, setClockCrossResult] =
    useState<ClockCrossCheckResult | null>(null);
  const [geoCrossChecking, setGeoCrossChecking] = useState(false);

  useEffect(() => {
    mountedRef.current = true;
    const coordinator = coordinatorRef.current;
    return () => {
      mountedRef.current = false;
      coordinator.invalidate();
      qualityAbortRef.current?.abort();
    };
  }, []);

  const dnsPolicyDesc = useMemo(
    () =>
      describeDnsPolicy({
        connected,
        effectivePolicy,
        draftPolicy: {
          privacy,
          routingMode,
          tunMode,
          sysProxy,
          dnsLeakProtection,
          fakeIpEnabled,
          adBlockEnabled,
          aiSuiteProxyEnabled,
          selectedOutbound,
          forceProxyText,
          forceDirectText,
          rulesDirty,
        },
      }),
    [
      connected,
      effectivePolicy,
      privacy,
      routingMode,
      tunMode,
      sysProxy,
      dnsLeakProtection,
      fakeIpEnabled,
      adBlockEnabled,
      aiSuiteProxyEnabled,
      selectedOutbound,
      forceProxyText,
      forceDirectText,
      rulesDirty,
    ],
  );

  const dnsPolicyStatus: PolicyStatus = dnsPolicyDesc.policyStatus;
  const dnsEvidenceStatus: EvidenceStatus = "unverified";
  const dnsEvidenceReason = connected
    ? dnsPolicyDesc.observabilityGapReason
    : "未连接代理，无法验证运行态解析路径";

  const report: EnvCheckReport | null = useMemo(() => {
    if (!proxyGeo || !localEnv) return null;
    return evaluateEnvConsistency(proxyGeo, localEnv, {
      overrideIanaTimezone: overrideIanaTz || null,
      dnsLeakProtectionEnabled: dnsLeakProtection,
      dnsPolicyStatus,
      dnsEvidenceStatus,
      dnsEvidenceReason,
    });
  }, [
    proxyGeo,
    localEnv,
    overrideIanaTz,
    dnsLeakProtection,
    dnsPolicyStatus,
    dnsEvidenceStatus,
    dnsEvidenceReason,
  ]);

  const diagnosticsCompareContext = useMemo<DiagnosticCompareContext>(
    () => ({
      connected,
      effectiveConfigConfirmed:
        connected && effectivePolicy !== null && !outboundUnconfirmed,
      outboundUnconfirmed,
      effectiveSysProxy: effectivePolicy ? effectivePolicy.sysProxy : null,
      effectiveTunMode: effectivePolicy ? effectivePolicy.tunMode : null,
      httpDateClock: clockCrossResult
        ? {
            status: clockCrossResult.status,
            offsetSec: clockCrossResult.offsetSec,
            reason: clockCrossResult.reason,
          }
        : report
          ? {
              status: report.clockStatus,
              offsetSec: report.clockOffsetSec,
              reason: report.clockReason,
            }
          : null,
    }),
    [connected, effectivePolicy, outboundUnconfirmed, clockCrossResult, report],
  );

  const timezoneChoices = useMemo(() => {
    if (!proxyGeo) return [];
    return getCountryTimezoneChoices(
      proxyGeo.countryCode,
      proxyGeo.ianaTimezone,
    );
  }, [proxyGeo]);

  const runCheck = useCallback(async () => {
    const seq = coordinatorRef.current.begin(probeContextKey);
    setChecking(true);
    setErrorMsg(null);
    setNeedsElevationHint(false);
    setProxyGeo(null);
    setOverrideIanaTz("");

    try {
      const env = await getSystemEnvInfo();
      if (
        !mountedRef.current ||
        !coordinatorRef.current.canCommit(seq, probeContextKey)
      ) {
        return;
      }
      setLocalEnv(env);
      setLocalEnvSampledAt(Date.now());

      if (!connected) return;

      const geo = await probeProxyGeo();
      if (
        !mountedRef.current ||
        !coordinatorRef.current.canCommit(seq, probeContextKey)
      ) {
        return;
      }
      setProxyGeo(geo);
      setOverrideIanaTz("");
    } catch (err) {
      if (
        !mountedRef.current ||
        !coordinatorRef.current.canCommit(seq, probeContextKey)
      ) {
        return;
      }
      setProxyGeo(null);
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      if (
        mountedRef.current &&
        coordinatorRef.current.canCommit(seq, probeContextKey)
      ) {
        setChecking(false);
      }
    }
  }, [connected, probeContextKey]);

  useEffect(() => {
    coordinatorRef.current.invalidate();
    qualityAbortRef.current?.abort();
    qualityAbortRef.current = null;
    dualStackSeqRef.current += 1;
    setDualStackLoading(false);
    setClockCrossLoading(false);
    setQualityTesting(false);
    setQualitySamples([]);
    setQualitySummary(null);
    setDualStackResult(null);
    setClockCrossResult(null);
    setProxyGeo(null);
    setErrorMsg(null);
    setOverrideIanaTz("");
    setChecking(false);
    void runCheck();
  }, [runCheck]);

  const activeQualityTag = useMemo(() => {
    if (outboundUnconfirmed) return null;
    const tag = resolveSelectedOutboundTag(nodes, selectedOutbound);
    if (tag === "auto") return autoWinnerNode || "auto";
    return tag;
  }, [nodes, selectedOutbound, outboundUnconfirmed, autoWinnerNode]);

  const handleStartQualityTest = async () => {
    if (
      !connected ||
      activeQualityTag === null ||
      activeQualityTag === "direct"
    ) {
      return;
    }
    if (qualityTesting) {
      qualityAbortRef.current?.abort();
      return;
    }

    const ctrl = new AbortController();
    qualityAbortRef.current = ctrl;
    const boundContext = probeContextKey;
    setQualityTesting(true);
    setQualitySamples([]);
    setQualitySummary(null);

    try {
      const result = await runSerialQualityTest({
        nodeTag: activeQualityTag,
        count: 5,
        timeoutMs: 5000,
        signal: ctrl.signal,
        isStale: () =>
          !mountedRef.current || qualityContextRef.current !== boundContext,
        onProgress: (samples, summary) => {
          if (
            !mountedRef.current ||
            qualityContextRef.current !== boundContext
          ) {
            return;
          }
          setQualitySamples(samples);
          setQualitySummary(summary);
        },
      });
      if (mountedRef.current && qualityContextRef.current === boundContext) {
        setQualitySamples(result.samples);
        setQualitySummary(result.summary);
      }
    } finally {
      if (qualityAbortRef.current === ctrl) {
        qualityAbortRef.current = null;
      }
      if (mountedRef.current && qualityContextRef.current === boundContext) {
        setQualityTesting(false);
      }
    }
  };

  const handleRunDualStackAndClock = async () => {
    if (!connected || dualStackLoading || clockCrossLoading) return;
    const boundContext = probeContextKey;
    const seq = ++dualStackSeqRef.current;
    setDualStackLoading(true);
    setClockCrossLoading(true);
    try {
      const [ds, clk] = await Promise.all([
        probeDualStackViaProxy({
          connected,
          tunMode,
          sysProxy,
          ingress: !isTauriRuntime() ? "browser_fetch" : "local_http_proxy",
          isStale: () => qualityContextRef.current !== boundContext,
        }),
        probeClockCrossCheck({ connected }),
      ]);
      if (
        mountedRef.current &&
        seq === dualStackSeqRef.current &&
        qualityContextRef.current === boundContext &&
        !ds.discarded
      ) {
        setDualStackResult(ds);
        setClockCrossResult(clk);
      }
    } finally {
      if (mountedRef.current && seq === dualStackSeqRef.current) {
        setDualStackLoading(false);
        setClockCrossLoading(false);
      }
    }
  };

  const protectionChecklist = useMemo(
    () =>
      buildProtectionChecklist({
        connected,
        tunMode,
        sysProxy,
        leakGuardEnabled: leakGuard,
        leakGuardArmed,
        leakGuardIntercepting,
        exitLock,
        selectedOutbound,
        nodes,
        autostartEnabled,
        autostartScheduledTask,
        portable: portableBuild,
      }),
    [
      connected,
      tunMode,
      sysProxy,
      leakGuard,
      leakGuardArmed,
      leakGuardIntercepting,
      exitLock,
      selectedOutbound,
      nodes,
      autostartEnabled,
      autostartScheduledTask,
      portableBuild,
    ],
  );

  const buildReportJsonNow = useCallback(() => {
    const displayLanguage =
      report?.displayLanguageMatch === true
        ? "matched"
        : report?.displayLanguageMatch === false
          ? "mismatched"
          : "unknown";
    const physicalIpv6 =
      connected && tunMode
        ? "tun_intercepted"
        : (localEnv?.physicalIpv6 ?? "unknown");
    const geoCrossStatus =
      geoCrossCheck?.status === "consistent" ||
      geoCrossCheck?.status === "conflict" ||
      geoCrossCheck?.status === "insufficient"
        ? geoCrossCheck.status
        : "not_run";
    const rep = buildSanitizedDiagnosticReport({
      connected,
      effectivePolicy,
      draftRoutingMode: routingMode,
      draftTunMode: tunMode,
      draftSysProxy: sysProxy,
      draftDnsLeakProtection: dnsLeakProtection,
      draftFakeIpEnabled: fakeIpEnabled,
      draftAdBlockEnabled: adBlockEnabled,
      draftAiSuiteProxyEnabled: aiSuiteProxyEnabled,
      hasPendingDraftChanges: dnsPolicyDesc.draftDiff.hasPendingChanges,
      dnsPathStatus: dnsEvidenceStatus,
      dnsPathReasonCode: connected
        ? "dns_observability_insufficient"
        : "proxy_disconnected",
      clockCrossCheck: clockCrossResult,
      fallbackClockStatus: report?.clockStatus,
      fallbackClockOffsetSec: report?.clockOffsetSec ?? null,
      qualitySummary,
      dualStackResult,
      monitoringStartedAt,
      eventCounts,
      networkEvents,
      posture: {
        leakGuard: protectionChecklist.leakGuard,
        exitLock: protectionChecklist.exitLock,
        intercepting: Boolean(leakGuardIntercepting),
        displayLanguage,
        autoTimezone: localEnv?.autoTimezone ?? "unknown",
        locationConsent: localEnv?.locationConsent ?? "unknown",
        physicalIpv6,
        geoCrossCheck: geoCrossStatus,
        geoCrossCheckSources: geoCrossCheck?.successCount ?? 0,
        startupRecovery: protectionChecklist.startupRecovery,
      },
    });
    return JSON.stringify(rep, null, 2);
  }, [
    report,
    connected,
    tunMode,
    localEnv,
    geoCrossCheck,
    effectivePolicy,
    routingMode,
    sysProxy,
    dnsLeakProtection,
    fakeIpEnabled,
    adBlockEnabled,
    aiSuiteProxyEnabled,
    dnsPolicyDesc.draftDiff.hasPendingChanges,
    dnsEvidenceStatus,
    clockCrossResult,
    qualitySummary,
    dualStackResult,
    monitoringStartedAt,
    eventCounts,
    networkEvents,
    protectionChecklist,
    leakGuardIntercepting,
  ]);

  const previewJson = useMemo(
    () => (subTab === "events" && showReportPreview ? buildReportJsonNow() : ""),
    [subTab, showReportPreview, buildReportJsonNow],
  );

  const ensureBackup = (baseline: SystemEnvInfo) => {
    if (!useAppStore.getState().systemEnvBackup) {
      setSystemEnvBackup(createSystemEnvBackup(baseline));
    }
  };

  const formatErrorMessage = (err: unknown): string =>
    err instanceof Error ? err.message : String(err);

  const isPermissionError = (msg: string): boolean =>
    msg.includes("管理员权限") ||
    msg.toLowerCase().includes("privilege") ||
    msg.toLowerCase().includes("denied");

  const applyFix = async (mode: EnvFixMode) => {
    const dnsEnabledNow = useAppStore.getState().dnsLeakProtection;
    const {
      needTz,
      needGeo,
      needLocale,
      needLang,
      needClock,
      needDns,
      hasAny,
    } = getApplicableManualFixes(report, mode, {
      dnsLeakProtectionEnabled: dnsEnabledNow,
    });

    if (mode !== "fix-dns" && !report && !needDns) return;
    if (!hasAny) {
      pushToast("info", "当前无可执行的变更项");
      return;
    }

    setBusyAction(mode);
    setNeedsElevationHint(false);
    try {
      const baseline = localEnv ?? (await getSystemEnvInfo());
      let systemMutated = false;
      const successes: string[] = [];
      const failures: string[] = [];

      if (report && needTz && report.targetWindowsTimezone) {
        try {
          await setSystemTimezone(report.targetWindowsTimezone);
          systemMutated = true;
          successes.push("时区");
        } catch (err) {
          const msg = formatErrorMessage(err);
          if (isPermissionError(msg)) setNeedsElevationHint(true);
          failures.push(`时区：${msg}`);
        }
      }

      if (report && needGeo && report.targetGeoId !== null) {
        try {
          await setSystemGeoId(report.targetGeoId);
          systemMutated = true;
          successes.push("国家/地区");
        } catch (err) {
          failures.push(`国家/地区：${formatErrorMessage(err)}`);
        }
      }

      if (report && needLocale) {
        try {
          await setSystemLocale(report.recommendedLocale);
          systemMutated = true;
          successes.push("区域格式");
        } catch (err) {
          failures.push(`区域格式：${formatErrorMessage(err)}`);
        }
      }

      if (report && needLang) {
        try {
          await setSystemLanguages([report.recommendedLanguage], false);
          systemMutated = true;
          successes.push("首选语言");
        } catch (err) {
          failures.push(`首选语言：${formatErrorMessage(err)}`);
        }
      }

      if (needClock) {
        try {
          await syncSystemClock();
          successes.push("系统时钟");
        } catch (err) {
          const msg = formatErrorMessage(err);
          if (isPermissionError(msg)) setNeedsElevationHint(true);
          failures.push(`系统时钟：${msg}`);
        }
      }

      if (needDns) {
        const dnsStatus = await setDnsLeakProtection(true, true);
        const dnsToast = describeDnsMutationToast(dnsStatus, true);
        if (dnsStatus === "applied" || dnsStatus === "saved_offline") {
          successes.push(dnsToast.message);
        } else if (dnsStatus !== "unchanged") {
          failures.push(dnsToast.message);
        }
      }

      if (systemMutated) ensureBackup(baseline);
      setDiagInvalidationToken((v) => v + 1);

      const updatedLocal = await getSystemEnvInfo();
      setDiagInvalidationToken((v) => v + 1);
      if (mountedRef.current) {
        setLocalEnv(updatedLocal);
        setLocalEnvSampledAt(Date.now());
      }
      if (needClock && successes.length > 0 && connected) {
        const seq = coordinatorRef.current.begin(probeContextKey);
        try {
          const refreshedGeo = await probeProxyGeo();
          if (
            mountedRef.current &&
            coordinatorRef.current.canCommit(seq, probeContextKey)
          ) {
            setProxyGeo(refreshedGeo);
          }
        } catch {
          // 保留既有地理快照
        }
      }

      const fallbackSuccess =
        report == null
          ? successes.join("、")
          : ({
              "fix-all": "已按出口参考同步系统偏好与策略",
              "fix-tz": `时区已切换为 ${report.targetWindowsTimezone}`,
              "fix-geo": `国家/地区已切换为 ${report.targetCountryCode}`,
              "fix-locale": `区域格式已切换为 ${report.recommendedLocale}`,
              "fix-lang": `首选语言已设为 ${report.recommendedLanguage}`,
              "fix-clock": "系统网络时钟已校准",
              "fix-dns": successes[0] ?? "已启用 DNS 防泄露",
            } satisfies Record<EnvFixMode, string>)[mode];
      const toast = summarizeEnvFixToast({
        mode,
        successes,
        failures,
        fallbackSuccess,
      });
      pushToast(toast.type, toast.message);
    } catch (err) {
      pushToast("error", formatErrorMessage(err));
    } finally {
      if (mountedRef.current) setBusyAction(null);
    }
  };

  const handleRestore = async () => {
    if (!systemEnvBackup) return;
    setBusyAction("restore");
    setNeedsElevationHint(false);
    try {
      const errors: string[] = [];
      const current = localEnv ?? (await getSystemEnvInfo());

      if (
        current.windowsTimezone.trim().toLowerCase() !==
        systemEnvBackup.windowsTimezone.trim().toLowerCase()
      ) {
        try {
          await setSystemTimezone(systemEnvBackup.windowsTimezone);
        } catch (err) {
          const msg = formatErrorMessage(err);
          if (isPermissionError(msg)) setNeedsElevationHint(true);
          errors.push(`时区：${msg}`);
        }
      }

      if (
        typeof systemEnvBackup.geoId === "number" &&
        systemEnvBackup.geoId > 0 &&
        current.geoId !== systemEnvBackup.geoId
      ) {
        try {
          await setSystemGeoId(systemEnvBackup.geoId);
        } catch (err) {
          errors.push(`国家/地区：${formatErrorMessage(err)}`);
        }
      }

      if (
        systemEnvBackup.localeName &&
        current.localeName?.toLowerCase() !==
          systemEnvBackup.localeName.toLowerCase()
      ) {
        try {
          await setSystemLocale(systemEnvBackup.localeName);
        } catch (err) {
          errors.push(`区域格式：${formatErrorMessage(err)}`);
        }
      }

      if (systemEnvBackup.languages.length > 0) {
        try {
          await setSystemLanguages(systemEnvBackup.languages, true);
        } catch (err) {
          errors.push(`首选语言：${formatErrorMessage(err)}`);
        }
      }

      const updatedLocal = await getSystemEnvInfo();
      setDiagInvalidationToken((v) => v + 1);
      if (mountedRef.current) {
        setLocalEnv(updatedLocal);
        setLocalEnvSampledAt(Date.now());
      }

      if (errors.length === 0) {
        setSystemEnvBackup(null);
        pushToast("success", "已还原修改前的 Windows 环境设置");
      } else {
        pushToast("error", `部分未还原：${errors.join("；")}`);
      }
    } catch (err) {
      pushToast("error", formatErrorMessage(err));
    } finally {
      if (mountedRef.current) setBusyAction(null);
    }
  };

  const handleLaunchBrowser = async () => {
    if (!report) return;
    setBusyAction("browser");
    try {
      const browserName = await launchLocalizedBrowser(
        report.recommendedLanguage,
        selectedTestSite,
      );
      pushToast(
        "success",
        `已启动 ${report.recommendedLanguage} 隔离 ${browserName} 窗口`,
      );
    } catch (err) {
      pushToast("error", formatErrorMessage(err));
    } finally {
      if (mountedRef.current) setBusyAction(null);
    }
  };

  const canFixAny = useMemo(
    () =>
      getApplicableManualFixes(report, "fix-all", {
        dnsLeakProtectionEnabled: dnsLeakProtection,
      }).hasAny,
    [report, dnsLeakProtection],
  );

  const browserLabel = localEnv?.detectedBrowser ?? "浏览器";
  const locationText = report
    ? [
        report.proxyGeo.countryName,
        report.proxyGeo.region,
        report.proxyGeo.city,
      ]
        .filter((part, idx, arr) => Boolean(part) && arr.indexOf(part) === idx)
        .join(" · ")
    : "";

  const formatOffsetText = (rep: EnvCheckReport | null) => {
    if (!rep) return "—";
    if (rep.clockStatus === "unverified" || rep.clockOffsetSec === null) {
      return "未校验";
    }
    if (Math.abs(rep.clockOffsetSec) <= 2) {
      return `误差 ${rep.clockOffsetSec}s`;
    }
    return `${rep.clockOffsetSec > 0 ? "快" : "慢"} ${Math.abs(rep.clockOffsetSec)}s`;
  };

  return (
    <div className="flex h-full flex-col gap-2.5 overflow-hidden p-3.5 pl-2.5">
      {/* 顶部单行分段导航 + 核心操作（把原先 7 屏长文收敛为 3 个一屏即见的专注视图） */}
      <div className="flex items-center justify-between gap-2">
        <div className="lg-track flex items-center gap-0.5 rounded-full p-0.5">
          {(
            [
              { id: "align", label: "环境对齐" },
              { id: "diagnostics", label: "连通与策略" },
              { id: "events", label: "事件与报告" },
            ] as const
          ).map((tab) => (
            <button
              key={tab.id}
              type="button"
              onClick={() => setSubTab(tab.id)}
              className={`rounded-full px-3.5 py-1 text-xs font-semibold transition cursor-pointer ${
                subTab === tab.id
                  ? "lg-lens text-slate-900 dark:text-white"
                  : "text-slate-500 hover:text-slate-800 dark:text-slate-400"
              }`}
            >
              {tab.label}
            </button>
          ))}
        </div>

        <div className="flex items-center gap-1.5">
          {!isAdmin && (
            <button
              type="button"
              onClick={() => openElevationModal("admin-only")}
              title="修改时区或校准时钟需管理员权限"
              className={`flex h-8 items-center gap-1 rounded-full px-2.5 text-[11px] font-semibold transition cursor-pointer ${
                needsElevationHint
                  ? "bg-amber-500 text-white"
                  : "bg-amber-500/12 text-amber-700 hover:bg-amber-500/20 dark:text-amber-300"
              }`}
            >
              <ShieldAlert className="h-3.5 w-3.5" />
              <span>{needsElevationHint ? "需提权" : "提权"}</span>
            </button>
          )}

          <button
            type="button"
            disabled={checking || busyAction !== null}
            onClick={() => void runCheck()}
            className="lg-pill flex h-8 items-center gap-1.5 rounded-full px-3 text-xs font-semibold text-slate-700 disabled:opacity-45 dark:text-slate-200 cursor-pointer"
          >
            <RefreshCw
              className={`h-3.5 w-3.5 ${checking ? "animate-spin" : ""}`}
            />
            <span>{checking ? "检测中" : "刷新"}</span>
          </button>

          {systemEnvBackup && (
            <button
              type="button"
              disabled={busyAction !== null}
              onClick={() => void handleRestore()}
              title={`还原至：${systemEnvBackup.windowsTimezone} / ${systemEnvBackup.localeName ?? "-"}`}
              className="flex h-8 items-center gap-1 rounded-full bg-amber-500/14 px-3 text-xs font-semibold text-amber-700 hover:bg-amber-500/22 disabled:opacity-45 dark:text-amber-300 cursor-pointer"
            >
              {busyAction === "restore" ? (
                <Loader2 className="h-3.5 w-3.5 animate-spin" />
              ) : (
                <RotateCcw className="h-3.5 w-3.5" />
              )}
              <span>还原</span>
            </button>
          )}

          <button
            type="button"
            disabled={!canFixAny || busyAction !== null || checking}
            onClick={() => void applyFix("fix-all")}
            className="lg-pill-brand flex h-8 items-center gap-1.5 rounded-full px-3.5 text-xs font-semibold disabled:opacity-40 cursor-pointer"
          >
            {busyAction === "fix-all" ? (
              <Loader2 className="h-3.5 w-3.5 animate-spin" />
            ) : (
              <Wrench className="h-3.5 w-3.5" />
            )}
            <span>一键对齐</span>
          </button>
        </div>
      </div>

      {/* 主内容滚动区 */}
      <div className="min-h-0 flex-1 space-y-2.5 overflow-y-auto pr-0.5">
        {subTab === "align" && (
          <>
            {/* 1. 代理出口摘要条 */}
            {!connected ? (
              <div className="lg-card flex items-center justify-between gap-3 rounded-[22px] px-4 py-3">
                <div className="flex items-center gap-3">
                  <div className="lg-stage flex h-9 w-9 shrink-0 items-center justify-center rounded-full text-slate-400">
                    <Globe className="h-4.5 w-4.5" />
                  </div>
                  <div>
                    <div className="text-xs font-semibold text-slate-800 dark:text-slate-100">
                      未连接代理出口
                    </div>
                    <div className="text-[11px] text-slate-400">
                      已读取本机偏好；连接节点后可探测出口地区并对齐本机环境
                    </div>
                  </div>
                </div>
                <button
                  type="button"
                  onClick={() => setActiveTab("dashboard")}
                  className="lg-pill-brand shrink-0 rounded-full px-3.5 py-1.5 text-xs font-semibold cursor-pointer"
                >
                  去连接
                </button>
              </div>
            ) : checking && !proxyGeo ? (
              <div className="lg-card flex items-center gap-2.5 rounded-[22px] px-4 py-3 text-xs text-slate-600 dark:text-slate-300">
                <Loader2 className="h-4 w-4 shrink-0 animate-spin text-[#3291ff]" />
                <span>正在经本地代理探测出口 IP、地区与服务端时间...</span>
              </div>
            ) : errorMsg ? (
              <div className="flex items-center justify-between gap-2 rounded-[22px] bg-rose-500/10 px-4 py-2.5 text-xs text-rose-700 ring-1 ring-rose-500/20 dark:text-rose-300">
                <span className="truncate">出口探测失败：{errorMsg}</span>
                <button
                  type="button"
                  onClick={() => void runCheck()}
                  className="shrink-0 rounded-full bg-rose-600 px-3 py-1 text-[11px] font-semibold text-white cursor-pointer"
                >
                  重试
                </button>
              </div>
            ) : report ? (
              <div className="lg-card flex flex-wrap items-center justify-between gap-2 rounded-[22px] px-4 py-2.5">
                <div className="flex min-w-0 items-center gap-3">
                  <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-full bg-[#3291ff]/12 text-[#3291ff]">
                    <Globe className="h-4.5 w-4.5" />
                  </div>
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="font-mono text-sm font-bold text-slate-900 dark:text-white select-text">
                        {report.proxyGeo.ip}
                      </span>
                      <span className="lg-stage rounded-full px-2 py-0.5 font-mono text-[10px] font-semibold text-slate-700 dark:text-slate-200">
                        {report.proxyGeo.countryCode}
                      </span>
                      {report.proxyGeo.isp && (
                        <span className="max-w-[180px] truncate rounded-full bg-[#3291ff]/10 px-2 py-0.5 text-[10px] font-medium text-[#2484f6] dark:text-[#66b0ff]">
                          {report.proxyGeo.isp}
                        </span>
                      )}
                      <button
                        type="button"
                        disabled={geoCrossChecking}
                        onClick={async () => {
                          if (geoCrossChecking) return;
                          setGeoCrossChecking(true);
                          try {
                            await runGeoCrossCheck();
                          } finally {
                            if (mountedRef.current) setGeoCrossChecking(false);
                          }
                        }}
                        title="多数据源交叉核对出口国家"
                        className="lg-pill rounded-full px-2 py-0.5 text-[10px] font-semibold text-slate-600 dark:text-slate-300 cursor-pointer"
                      >
                        {geoCrossChecking
                          ? "核对中..."
                          : geoCrossCheck?.status === "consistent"
                            ? `多源一致 (${geoCrossCheck.successCount})`
                            : geoCrossCheck?.status === "conflict"
                              ? "多源冲突"
                              : "交叉核对"}
                      </button>
                    </div>
                    <div className="mt-0.5 truncate text-[11px] text-slate-400">
                      {locationText || "未知地区"} · 采样{" "}
                      {formatSampleTime(report.sampledAt)}
                    </div>
                  </div>
                </div>

                {timezoneChoices.length > 1 && (
                  <label className="lg-stage flex items-center gap-1.5 rounded-full px-3 py-1 text-[11px] text-slate-500 dark:text-slate-400">
                    <span className="shrink-0">时区</span>
                    <select
                      value={overrideIanaTz || report.proxyGeo.ianaTimezone}
                      onChange={(e) =>
                        setOverrideIanaTz(
                          e.target.value === report.proxyGeo.ianaTimezone
                            ? ""
                            : e.target.value,
                        )
                      }
                      className="bg-transparent font-mono text-[11px] font-semibold text-slate-800 focus:outline-none dark:text-slate-100 cursor-pointer"
                    >
                      {timezoneChoices.map((tz) => (
                        <option
                          key={tz}
                          value={tz}
                          className="bg-white text-slate-900 dark:bg-[#161922] dark:text-slate-100"
                        >
                          {tz}
                        </option>
                      ))}
                    </select>
                  </label>
                )}
              </div>
            ) : null}

            {/* 2. 四宫格本机环境对照矩阵 */}
            <div className="grid grid-cols-2 gap-2.5">
              <EnvAlignCard
                icon={<Clock className="h-3.5 w-3.5 text-[#3291ff]" />}
                title="系统时区"
                matched={report?.timezoneMatch}
                current={localEnv?.windowsTimezone ?? "读取中..."}
                target={
                  report
                    ? (report.targetWindowsTimezone ??
                      report.effectiveIanaTimezone)
                    : "—"
                }
                canFix={Boolean(
                  report &&
                    !report.timezoneMatch &&
                    report.targetWindowsTimezone,
                )}
                loading={busyAction === "fix-tz"}
                disabled={busyAction !== null}
                onFix={() => void applyFix("fix-tz")}
              />

              <EnvAlignCard
                icon={<MapPin className="h-3.5 w-3.5 text-emerald-500" />}
                title="国家 / 地区"
                matched={report?.geoMatch}
                current={
                  localEnv
                    ? `${localEnv.geoCountryCode ?? "未知"}${localEnv.geoId ? ` (${localEnv.geoId})` : ""}`
                    : "读取中..."
                }
                target={
                  report
                    ? `${report.targetCountryCode}${report.targetGeoId ? ` (${report.targetGeoId})` : ""}`
                    : "—"
                }
                canFix={Boolean(
                  report && !report.geoMatch && report.targetGeoId !== null,
                )}
                loading={busyAction === "fix-geo"}
                disabled={busyAction !== null}
                onFix={() => void applyFix("fix-geo")}
              />

              <EnvAlignCard
                icon={<CalendarClock className="h-3.5 w-3.5 text-amber-500" />}
                title="区域格式"
                matched={report?.localeMatch}
                current={localEnv?.localeName ?? "读取中..."}
                target={report ? report.recommendedLocale : "—"}
                canFix={Boolean(report && !report.localeMatch)}
                loading={busyAction === "fix-locale"}
                disabled={busyAction !== null}
                onFix={() => void applyFix("fix-locale")}
              />

              <EnvAlignCard
                icon={<Languages className="h-3.5 w-3.5 text-violet-500" />}
                title="首选语言"
                matched={report?.languageMatch}
                current={
                  localEnv
                    ? (localEnv.languages[0]?.trim() || "未设置")
                    : "读取中..."
                }
                target={
                  report
                    ? `${report.recommendedLanguage} (${report.recommendedLanguageLabel})`
                    : "—"
                }
                extraRows={
                  localEnv
                    ? [
                        {
                          label: "语言顺序",
                          value:
                            localEnv.languages.length > 0
                              ? localEnv.languages.join(" → ")
                              : "空列表（未设置）",
                        },
                        {
                          label: "显示语言",
                          value: localEnv.displayLanguages?.[0] ?? "未知",
                        },
                      ]
                    : undefined
                }
                canFix={Boolean(report && report.languageMatch === false)}
                loading={busyAction === "fix-lang"}
                disabled={busyAction !== null}
                onFix={() => void applyFix("fix-lang")}
              />
            </div>

            {/* 3. 单行隔离浏览器快捷栏 */}
            <div className="lg-card flex flex-wrap items-center justify-between gap-2 rounded-[22px] px-4 py-2.5">
              <div className="flex items-center gap-2.5">
                <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-full bg-emerald-500/12 text-emerald-500">
                  <ShieldCheck className="h-4 w-4" />
                </div>
                <div>
                  <div className="text-xs font-semibold text-slate-900 dark:text-white">
                    隔离浏览器验证
                  </div>
                  <div className="text-[10.5px] text-slate-400">
                    独立配置 · 禁裸 WebRTC UDP · 禁定位 · 绑定 7890
                  </div>
                </div>
              </div>

              <div className="flex items-center gap-2">
                <div className="lg-track flex rounded-full p-0.5 text-[11px] font-semibold">
                  {TEST_SITE_OPTIONS.map((site) => (
                    <button
                      key={site.id}
                      type="button"
                      onClick={() => setSelectedTestSite(site.url)}
                      className={`rounded-full px-2.5 py-0.5 transition cursor-pointer ${
                        selectedTestSite === site.url
                          ? "lg-lens text-slate-900 dark:text-white"
                          : "text-slate-500 hover:text-slate-800 dark:text-slate-400"
                      }`}
                    >
                      {site.label}
                    </button>
                  ))}
                </div>

                <button
                  type="button"
                  disabled={!report || busyAction !== null}
                  onClick={() => void handleLaunchBrowser()}
                  className="lg-pill-brand flex h-8 items-center gap-1.5 rounded-full px-3.5 text-xs font-semibold disabled:opacity-40 cursor-pointer"
                >
                  {busyAction === "browser" ? (
                    <Loader2 className="h-3.5 w-3.5 animate-spin" />
                  ) : (
                    <ExternalLink className="h-3.5 w-3.5" />
                  )}
                  <span>启动 {browserLabel}</span>
                </button>
              </div>
            </div>
          </>
        )}

        {subTab === "diagnostics" && (
          <>
            {/* 1. 四格防护姿态胶囊带 + 按需展开的底层系统属性 */}
            <div className="lg-card rounded-[22px] p-3">
              <div className="grid grid-cols-4 gap-2 text-[11px]">
                <PostureCell
                  label="流量接管"
                  value={
                    protectionChecklist.takeover === "tun"
                      ? "TUN 全局"
                      : protectionChecklist.takeover === "system_proxy"
                        ? "系统代理"
                        : protectionChecklist.takeover === "local_only"
                          ? "仅 7890"
                          : "未连接"
                  }
                />
                <PostureCell
                  label="断网保护"
                  value={
                    protectionChecklist.leakGuard === "armed"
                      ? "已武装"
                      : protectionChecklist.leakGuard === "intercepting"
                        ? "拦截中"
                        : protectionChecklist.leakGuard === "enabled_inactive"
                          ? "待开 TUN"
                          : "关闭"
                  }
                />
                <PostureCell
                  label="出口锁定"
                  value={
                    protectionChecklist.exitLock === "locked"
                      ? "已锁定"
                      : protectionChecklist.exitLock === "missing"
                        ? "节点缺失"
                        : "未锁定"
                  }
                />
                <PostureCell
                  label="开机恢复"
                  value={
                    protectionChecklist.startupRecovery === "elevated_ready"
                      ? "提权任务"
                      : protectionChecklist.startupRecovery === "standard"
                        ? "普通自启"
                        : "未开启"
                  }
                />
              </div>

              <details className="mt-2 text-[11px] text-slate-500 dark:text-slate-400">
                <summary className="cursor-pointer select-none px-1 text-[10.5px] font-medium text-slate-400 hover:text-slate-600 dark:hover:text-slate-200">
                  查看本机底层网络与系统属性（采样{" "}
                  {formatSampleTime(localEnvSampledAt)}）
                </summary>
                <div className="lg-stage mt-2 grid grid-cols-2 gap-x-4 gap-y-1 rounded-[16px] p-2.5 text-[10.5px]">
                  <InfoRow
                    label="显示语言"
                    value={localEnv?.displayLanguages?.[0] ?? "未知"}
                  />
                  <InfoRow
                    label="系统区域 / 代码页"
                    value={`${localEnv?.systemLocaleName ?? "未知"} / ${localEnv?.ansiCodePage ?? "-"}`}
                  />
                  <InfoRow
                    label="定位权限"
                    value={localEnv?.locationConsent ?? "未知"}
                  />
                  <InfoRow
                    label="自动时区"
                    value={localEnv?.autoTimezone ?? "未知"}
                  />
                  <InfoRow
                    label="物理公网 IPv6"
                    value={
                      connected && tunMode
                        ? "已由 TUN 接管"
                        : localEnv?.physicalIpv6 === "present"
                          ? "存在"
                          : localEnv?.physicalIpv6 === "absent"
                            ? "无"
                            : "未知"
                    }
                  />
                </div>
              </details>
            </div>

            {/* 2. 主动连通性双卡：5 次质量短测 + 双栈与多源时钟 */}
            <SystemDiagnosticsPanel
              contextKey={probeContextKey}
              compareContext={diagnosticsCompareContext}
              contextCoordinator={diagContextCoordRef.current}
              invalidationToken={diagInvalidationToken}
            />

            <div className="grid grid-cols-2 gap-2.5">
              <div className="lg-card flex flex-col justify-between rounded-[22px] p-3.5">
                <div>
                  <div className="mb-2 flex items-center justify-between">
                    <div className="flex items-center gap-1.5 text-xs font-semibold text-slate-800 dark:text-slate-100">
                      <Gauge className="h-3.5 w-3.5 text-[#3291ff]" />
                      <span>节点质量短测</span>
                    </div>
                    {qualitySummary && (
                      <span className="lg-stage rounded-full px-2 py-0.5 text-[10px] font-semibold text-slate-600 dark:text-slate-300">
                        {qualitySummary.statusLabel}
                      </span>
                    )}
                  </div>
                  <div className="space-y-1.5 text-[11px]">
                    <InfoRow
                      label="成功率"
                      value={
                        qualitySummary
                          ? `${qualitySummary.successRatePct ?? 0}% (${qualitySummary.sampleCount} 次)`
                          : "未检测"
                      }
                    />
                    <InfoRow
                      label="中位数延迟"
                      value={
                        qualitySummary?.medianMs != null
                          ? `${qualitySummary.medianMs} ms`
                          : "—"
                      }
                    />
                    <InfoRow
                      label="抖动均值"
                      value={
                        qualitySummary?.jitterMeanAbsDiffMs != null
                          ? `${qualitySummary.jitterMeanAbsDiffMs} ms`
                          : "—"
                      }
                      muted
                    />
                    {qualitySamples.length > 0 && (
                      <InfoRow
                        label="序列"
                        value={qualitySamples
                          .map((s) =>
                            s.status === "ok" ? `${s.delayMs}ms` : "超时",
                          )
                          .join(" · ")}
                        muted
                      />
                    )}
                  </div>
                </div>
                <button
                  type="button"
                  disabled={
                    !connected ||
                    activeQualityTag === null ||
                    activeQualityTag === "direct"
                  }
                  onClick={() => void handleStartQualityTest()}
                  className="lg-pill mt-3 flex h-8 w-full items-center justify-center gap-1.5 rounded-full text-[11px] font-semibold text-slate-700 disabled:opacity-45 dark:text-slate-200 cursor-pointer"
                >
                  {qualityTesting && (
                    <Loader2 className="h-3 w-3 animate-spin" />
                  )}
                  <span>
                    {!connected
                      ? "连接后可用"
                      : activeQualityTag === "direct"
                        ? "直连不适用"
                        : qualityTesting
                          ? "取消短测"
                          : "发起 5 次 HTTP 204"}
                  </span>
                </button>
              </div>

              <div className="lg-card flex flex-col justify-between rounded-[22px] p-3.5">
                <div>
                  <div className="mb-2 flex items-center justify-between">
                    <div className="flex items-center gap-1.5 text-xs font-semibold text-slate-800 dark:text-slate-100">
                      <Network className="h-3.5 w-3.5 text-emerald-500" />
                      <span>双栈与时钟校验</span>
                    </div>
                    {clockCrossResult && (
                      <span
                        className={`rounded-full px-2 py-0.5 text-[10px] font-semibold ${evidenceBadgeClass(
                          clockCrossResult.status === "matched"
                            ? "matched"
                            : clockCrossResult.status === "mismatched"
                              ? "mismatched"
                              : "unverified",
                        )}`}
                      >
                        {clockCrossResult.status === "matched"
                          ? "时钟一致"
                          : clockCrossResult.status === "mismatched"
                            ? "偏差过大"
                            : "待定"}
                      </span>
                    )}
                  </div>
                  <div className="space-y-1.5 text-[11px]">
                    <InfoRow
                      label="代理 IPv4"
                      value={
                        dualStackResult
                          ? dualStackResult.ipv4.status === "reachable"
                            ? `可达 (${dualStackResult.ipv4.latencyMs}ms)`
                            : "不可达"
                          : "未检测"
                      }
                    />
                    <InfoRow
                      label="代理 IPv6"
                      value={
                        dualStackResult
                          ? dualStackResult.ipv6.status === "reachable"
                            ? `可达 (${dualStackResult.ipv6.latencyMs}ms)`
                            : "不可达"
                          : "未检测"
                      }
                    />
                    <InfoRow
                      label="采样时差"
                      value={
                        clockCrossResult
                          ? clockCrossResult.reason
                          : formatOffsetText(report)
                      }
                      muted
                    />
                  </div>
                </div>
                <div className="mt-3 flex gap-1.5">
                  <button
                    type="button"
                    disabled={
                      !connected || dualStackLoading || clockCrossLoading
                    }
                    onClick={() => void handleRunDualStackAndClock()}
                    className="lg-pill flex h-8 flex-1 items-center justify-center gap-1.5 rounded-full text-[11px] font-semibold text-slate-700 disabled:opacity-45 dark:text-slate-200 cursor-pointer"
                  >
                    {(dualStackLoading || clockCrossLoading) && (
                      <Loader2 className="h-3 w-3 animate-spin" />
                    )}
                    <span>
                      {dualStackLoading || clockCrossLoading
                        ? "探测中..."
                        : "执行双栈与时钟校验"}
                    </span>
                  </button>
                  {report?.clockStatus === "mismatched" && (
                    <button
                      type="button"
                      disabled={busyAction !== null}
                      onClick={() => void applyFix("fix-clock")}
                      className="lg-pill-brand h-8 shrink-0 rounded-full px-3 text-[11px] font-semibold disabled:opacity-45 cursor-pointer"
                    >
                      校准时钟
                    </button>
                  )}
                </div>
              </div>
            </div>

            {/* 3. DNS 策略摘要卡（详细规则分支折叠） */}
            <div className="lg-card rounded-[22px] p-3.5">
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-1.5 text-xs font-semibold text-slate-800 dark:text-slate-100">
                  <Shield className="h-3.5 w-3.5 text-indigo-500" />
                  <span>DNS 解析策略</span>
                  <span
                    className={`ml-1 rounded-full px-2 py-0.5 text-[10px] font-semibold ${
                      dnsPolicyStatus === "enabled"
                        ? "bg-[#3291ff]/12 text-[#2484f6] dark:text-[#66b0ff]"
                        : "bg-amber-500/12 text-amber-600 dark:text-amber-400"
                    }`}
                  >
                    {policyStatusText(dnsPolicyStatus)}
                  </span>
                </div>

                {!dnsLeakProtection && (
                  <button
                    type="button"
                    disabled={busyAction !== null}
                    onClick={() => void applyFix("fix-dns")}
                    className="lg-pill-brand rounded-full px-3 py-1 text-[11px] font-semibold disabled:opacity-45 cursor-pointer"
                  >
                    开启防泄露
                  </button>
                )}
              </div>

              <div className="mt-2 grid grid-cols-2 gap-x-4 gap-y-1 text-[11px]">
                <InfoRow
                  label="未知公网域名"
                  value={dnsPolicyDesc.unknownPublicA}
                />
                <InfoRow
                  label="生效来源"
                  value={
                    dnsPolicyDesc.policySource === "effective"
                      ? `运行配置 v${effectiveConfigVersion}`
                      : "离线保存设置"
                  }
                />
                <InfoRow
                  label="强制直连域名"
                  value={dnsPolicyDesc.forceDirectDomainDns}
                  muted
                />
                <InfoRow
                  label="私有后缀"
                  value={dnsPolicyDesc.privateDomainDns}
                  muted
                />
              </div>

              {dnsPolicyDesc.draftDiff.hasPendingChanges && (
                <div className="mt-1.5 text-[10.5px] text-amber-600 dark:text-amber-400">
                  待应用草稿：{dnsPolicyDesc.draftDiff.pendingItems.join("；")}
                </div>
              )}

              <details className="mt-2 text-[11px]">
                <summary className="cursor-pointer select-none text-[10.5px] font-medium text-slate-400 hover:text-slate-600 dark:hover:text-slate-200">
                  展开完整 DNS 分流链路与观测说明
                </summary>
                <div className="lg-stage mt-2 space-y-1 rounded-[16px] p-2.5 text-[10.5px]">
                  <InfoRow
                    label="覆盖范围"
                    value={dnsPolicyDesc.coverageScope}
                    muted
                  />
                  <InfoRow
                    label="公网 AAAA"
                    value={dnsPolicyDesc.tunPublicAaaa}
                    muted
                  />
                  {dnsPolicyDesc.branches.map((branch) => (
                    <InfoRow
                      key={branch.id}
                      label={branch.title}
                      value={`${branch.resolver} · ${branch.condition}`}
                      muted
                    />
                  ))}
                  <InfoRow label="观测边界" value={dnsEvidenceReason} muted />
                </div>
              </details>
            </div>
          </>
        )}

        {subTab === "events" && (
          <>
            {/* 1. 纯内存网络事件 */}
            <div className="lg-card rounded-[22px] p-3.5">
              <div className="mb-2.5 flex items-center justify-between gap-2">
                <div className="flex items-center gap-1.5 text-xs font-semibold text-slate-800 dark:text-slate-100">
                  <Activity className="h-3.5 w-3.5 text-violet-500" />
                  <span>
                    运行态网络事件（起点 {formatSampleTime(monitoringStartedAt)}）
                  </span>
                </div>
                {networkEvents.length > 0 && (
                  <button
                    type="button"
                    onClick={() => clearNetworkEvents()}
                    title="清空事件"
                    className="lg-pill flex h-7 w-7 items-center justify-center rounded-full text-slate-400 hover:text-rose-500 cursor-pointer"
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                  </button>
                )}
              </div>

              <div className="mb-2.5 grid grid-cols-6 gap-1.5 text-center text-[10.5px]">
                {[
                  { label: "连接", count: eventCounts.reconnected },
                  { label: "断开", count: eventCounts.manual_disconnect },
                  { label: "异常退出", count: eventCounts.core_exited },
                  { label: "回滚", count: eventCounts.config_rollback },
                  { label: "手切", count: eventCounts.manual_switch },
                  { label: "优选变更", count: eventCounts.auto_winner_changed },
                ].map((item) => (
                  <div
                    key={item.label}
                    className="lg-stage rounded-[14px] py-1.5"
                  >
                    <div className="font-mono text-xs font-bold text-slate-800 dark:text-slate-100">
                      {item.count}
                    </div>
                    <div className="text-[10px] text-slate-400">
                      {item.label}
                    </div>
                  </div>
                ))}
              </div>

              {networkEvents.length === 0 ? (
                <div className="py-3 text-center text-[11px] text-slate-400">
                  当前窗口观察期内暂无状态切换事件
                </div>
              ) : (
                <div className="max-h-36 space-y-1 overflow-y-auto pr-1 text-[11px]">
                  {[...networkEvents]
                    .reverse()
                    .slice(0, 20)
                    .map((ev) => (
                      <div
                        key={ev.id}
                        className="lg-stage flex items-center justify-between gap-2 rounded-full px-3 py-1"
                      >
                        <div className="flex min-w-0 items-center gap-2">
                          <span className="shrink-0 font-mono text-[10px] text-slate-400">
                            {formatSampleTime(ev.ts)}
                          </span>
                          <span className="truncate font-medium text-slate-700 dark:text-slate-200">
                            {ev.summary}
                          </span>
                        </div>
                        <span className="shrink-0 font-mono text-[10px] text-slate-400">
                          {ev.reasonCode}
                          {ev.count > 1 ? ` ×${ev.count}` : ""}
                        </span>
                      </div>
                    ))}
                </div>
              )}
            </div>

            {/* 2. 脱敏诊断报告导出（按需序列化，平时零开销） */}
            <div className="lg-card rounded-[22px] p-3.5">
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-full bg-[#3291ff]/12 text-[#3291ff]">
                    <FileJson className="h-4 w-4" />
                  </div>
                  <div>
                    <div className="text-xs font-semibold text-slate-900 dark:text-white">
                      白名单脱敏诊断报告
                    </div>
                    <div className="text-[10.5px] text-slate-400">
                      不含 IP、域名、节点名、订阅链接、密钥与日志原文
                    </div>
                  </div>
                </div>

                <div className="flex items-center gap-1.5">
                  <button
                    type="button"
                    onClick={() => setShowReportPreview((v) => !v)}
                    className="lg-pill rounded-full px-3 py-1.5 text-xs font-medium text-slate-600 dark:text-slate-300 cursor-pointer"
                  >
                    {showReportPreview ? "收起预览" : "预览 JSON"}
                  </button>
                  <button
                    type="button"
                    onClick={() =>
                      void writeClipboardText(buildReportJsonNow())
                        .then(() =>
                          pushToast("success", "已复制脱敏诊断报告 JSON"),
                        )
                        .catch(() => pushToast("error", "复制报告失败"))
                    }
                    className="lg-pill-brand flex items-center gap-1.5 rounded-full px-3.5 py-1.5 text-xs font-semibold cursor-pointer"
                  >
                    <Copy className="h-3.5 w-3.5" />
                    <span>复制 JSON</span>
                  </button>
                </div>
              </div>

              {showReportPreview && (
                <pre className="lg-stage mt-3 max-h-44 overflow-auto rounded-[16px] p-3 font-mono text-[10.5px] leading-relaxed text-slate-700 dark:text-slate-200 select-text">
                  {previewJson}
                </pre>
              )}
            </div>
          </>
        )}
      </div>
    </div>
  );
}

function EnvAlignCard({
  icon,
  title,
  matched,
  current,
  target,
  extraRows,
  canFix,
  loading,
  disabled,
  onFix,
}: {
  icon: ReactNode;
  title: string;
  matched?: boolean | null;
  current: string;
  target: string;
  extraRows?: Array<{ label: string; value: string }>;
  canFix: boolean;
  loading: boolean;
  disabled: boolean;
  onFix: () => void;
}) {
  return (
    <div className="lg-card flex flex-col justify-between rounded-[22px] p-3">
      <div>
        <div className="mb-2 flex items-center justify-between gap-2">
          <div className="flex items-center gap-1.5 text-xs font-semibold text-slate-800 dark:text-slate-100">
            {icon}
            <span>{title}</span>
          </div>

          <div className="flex items-center gap-1.5">
            {matched !== undefined && (
              <span
                className={`rounded-full px-2 py-0.5 text-[10px] font-semibold ${
                  matched === true
                    ? "bg-emerald-500/12 text-emerald-600 dark:text-emerald-400"
                    : matched === null
                      ? "bg-slate-500/12 text-slate-500 dark:text-slate-400"
                      : "lg-stage text-slate-500 dark:text-slate-400"
                }`}
              >
                {matched === true
                  ? "已一致"
                  : matched === null
                    ? "未知"
                    : "有差异"}
              </span>
            )}
            {canFix && (
              <button
                type="button"
                disabled={disabled}
                onClick={onFix}
                className="lg-pill flex items-center gap-1 rounded-full px-2.5 py-0.5 text-[10.5px] font-semibold text-[#2484f6] disabled:opacity-45 dark:text-[#66b0ff] cursor-pointer"
              >
                {loading && <Loader2 className="h-3 w-3 animate-spin" />}
                <span>同步</span>
              </button>
            )}
          </div>
        </div>

        <div className="space-y-1 text-[11px]">
          <InfoRow label="本机当前" value={current} />
          <InfoRow label="出口参考" value={target} muted />
          {extraRows?.map((row) => (
            <div
              key={row.label}
              className="flex items-start justify-between gap-2 text-[10.5px]"
            >
              <span className="shrink-0 text-slate-400">{row.label}</span>
              <span
                title={row.value}
                className="min-w-0 break-words text-right font-mono text-slate-500 dark:text-slate-400"
              >
                {row.value}
              </span>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}

function PostureCell({ label, value }: { label: string; value: string }) {
  return (
    <div className="lg-stage rounded-[14px] px-2.5 py-2">
      <div className="text-[10px] text-slate-400">{label}</div>
      <div className="mt-0.5 truncate font-semibold text-slate-800 dark:text-slate-100">
        {value}
      </div>
    </div>
  );
}

function InfoRow({
  label,
  value,
  muted = false,
}: {
  label: string;
  value: string;
  muted?: boolean;
}) {
  return (
    <div className="flex items-center justify-between gap-2">
      <span className="shrink-0 text-slate-400">{label}</span>
      <span
        title={value}
        className={`truncate font-mono ${
          muted
            ? "text-[10.5px] text-slate-400"
            : "font-medium text-slate-700 dark:text-slate-200"
        }`}
      >
        {value}
      </span>
    </div>
  );
}
