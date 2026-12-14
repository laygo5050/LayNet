import {
  Activity,
  CalendarClock,
  Clock,
  Compass,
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
  Timer,
  Trash2,
  Wrench,
  X,
} from "lucide-react";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { resolveSelectedOutboundTag } from "../lib/configBuilder";
import { describeDnsPolicy } from "../lib/dnsDiagnostics";
import { buildSanitizedDiagnosticReport } from "../lib/diagnosticReport";
import {
  probeClockCrossCheck,
  probeDualStackViaProxy,
  type ClockCrossCheckResult,
  type DualStackProbeResult,
} from "../lib/dualStackClock";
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
import { buildProtectionChecklist } from "../lib/egressGuard";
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

const TEST_SITE_OPTIONS = [
  { id: "whoer", label: "whoer.net", url: "https://whoer.net/" },
  {
    id: "browserleaks",
    label: "BrowserLeaks WebRTC",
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

function evidenceStatusText(status: EvidenceStatus): string {
  switch (status) {
    case "checking":
      return "检测中";
    case "matched":
      return "本次符合预期";
    case "mismatched":
      return "本次与预期不符";
    case "failed":
      return "检测失败";
    case "not_applicable":
      return "不适用";
    default:
      return "未验证";
  }
}

function evidenceBadgeClass(status: EvidenceStatus): string {
  switch (status) {
    case "matched":
      return "bg-emerald-500/12 text-emerald-600 dark:text-emerald-400";
    case "mismatched":
    case "failed":
      return "bg-amber-500/12 text-amber-600 dark:text-amber-400";
    case "checking":
      return "bg-blue-500/12 text-blue-600 dark:text-blue-400";
    default:
      return "bg-slate-100 text-slate-600 dark:bg-white/[0.08] dark:text-slate-300";
  }
}

export function EnvView() {
  const connected = useAppStore((s) => s.connected);
  const leakGuard = useAppStore((s) => s.leakGuard);
  const leakGuardArmed = useAppStore((s) => s.leakGuardArmed);
  const leakGuardIntercepting = useAppStore((s) => s.leakGuardIntercepting);
  const exitLock = useAppStore((s) => s.exitLock);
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

  const probeContextKey = useMemo(
    () =>
      [
        connected ? "1" : "0",
        effectivePolicy?.routingMode ?? routingMode,
        effectivePolicy?.tunMode ? "tun" : effectivePolicy?.sysProxy ? "sys" : "direct",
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

  // P1-1 网络质量短测状态
  const qualityAbortRef = useRef<AbortController | null>(null);
  const qualityContextRef = useRef(probeContextKey);
  qualityContextRef.current = probeContextKey;
  const [qualityTesting, setQualityTesting] = useState(false);
  const [qualitySamples, setQualitySamples] = useState<QualityProbeSample[]>(
    [],
  );
  const [qualitySummary, setQualitySummary] =
    useState<NetworkQualitySummary | null>(null);

  // P1-2 双栈与多源时钟交叉校验状态
  const dualStackSeqRef = useRef(0);
  const [dualStackLoading, setDualStackLoading] = useState(false);
  const [dualStackResult, setDualStackResult] =
    useState<DualStackProbeResult | null>(null);
  const [clockCrossLoading, setClockCrossLoading] = useState(false);
  const [clockCrossResult, setClockCrossResult] =
    useState<ClockCrossCheckResult | null>(null);
  const [geoCrossChecking, setGeoCrossChecking] = useState(false);

  // P1-4 脱敏诊断报告预览弹窗
  const [showReportModal, setShowReportModal] = useState(false);

  useEffect(() => {
    mountedRef.current = true;
    const coordinator = coordinatorRef.current;
    return () => {
      mountedRef.current = false;
      coordinator.invalidate();
      qualityAbortRef.current?.abort();
    };
  }, []);

  useEffect(() => {
    if (!showReportModal) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") setShowReportModal(false);
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [showReportModal]);

  const dnsPolicyDesc = useMemo(
    () =>
      describeDnsPolicy({
        connected,
        effectivePolicy,
        draftPolicy: {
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
    : "当前未连接代理，无法对运行态解析路径进行验证";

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

      if (!connected) {
        return;
      }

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
    if (tag === "auto") {
      return autoWinnerNode || "auto";
    }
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

  const sanitizedReportJson = useMemo(() => {
    if (!showReportModal) return "";
    const checklist = buildProtectionChecklist({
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
    });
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
        leakGuard: checklist.leakGuard,
        exitLock: checklist.exitLock,
        intercepting: Boolean(leakGuardIntercepting),
        displayLanguage,
        autoTimezone: localEnv?.autoTimezone ?? "unknown",
        locationConsent: localEnv?.locationConsent ?? "unknown",
        physicalIpv6,
        geoCrossCheck: geoCrossStatus,
        geoCrossCheckSources: geoCrossCheck?.successCount ?? 0,
        startupRecovery: checklist.startupRecovery,
      },
    });
    return JSON.stringify(rep, null, 2);
  }, [
    showReportModal,
    connected,
    effectivePolicy,
    routingMode,
    tunMode,
    sysProxy,
    dnsLeakProtection,
    fakeIpEnabled,
    adBlockEnabled,
    aiSuiteProxyEnabled,
    dnsPolicyDesc.draftDiff.hasPendingChanges,
    dnsEvidenceStatus,
    clockCrossResult,
    report,
    qualitySummary,
    dualStackResult,
    monitoringStartedAt,
    eventCounts,
    networkEvents,
    leakGuard,
    leakGuardArmed,
    leakGuardIntercepting,
    exitLock,
    selectedOutbound,
    nodes,
    autostartEnabled,
    autostartScheduledTask,
    portableBuild,
    localEnv,
    geoCrossCheck,
  ]);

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
      pushToast("info", "当前无可执行的变更项，或相关项尚未完成校验");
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

      if (systemMutated) {
        ensureBackup(baseline);
      }

      const updatedLocal = await getSystemEnvInfo();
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
          // 保留现有地理信息，避免短暂网络波动清空页面
        }
      }

      const fallbackSuccess =
        report == null
          ? successes.join("、")
          : ({
              "fix-all": "已按参考值执行可操作的系统偏好与策略更新",
              "fix-tz": `系统时区已切换为 ${report.targetWindowsTimezone}`,
              "fix-geo": `系统国家/地区已切换为 ${report.targetCountryCode} (GeoID ${report.targetGeoId})`,
              "fix-locale": `系统区域格式已切换为 ${report.recommendedLocale}`,
              "fix-lang": `系统首选语言已设为 ${report.recommendedLanguage}`,
              "fix-clock": "系统网络时钟已强制校准",
              "fix-dns": successes[0] ?? "已启用 DNS 防泄露保护",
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
      if (mountedRef.current) {
        setBusyAction(null);
      }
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
      if (mountedRef.current) {
        setLocalEnv(updatedLocal);
        setLocalEnvSampledAt(Date.now());
      }

      if (errors.length === 0) {
        setSystemEnvBackup(null);
        pushToast("success", "已还原修改前的全部 Windows 环境设置");
      } else {
        pushToast("error", `还原未完全成功：${errors.join("；")}`);
      }
    } catch (err) {
      pushToast("error", formatErrorMessage(err));
    } finally {
      if (mountedRef.current) {
        setBusyAction(null);
      }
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
      if (mountedRef.current) {
        setBusyAction(null);
      }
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
      return "未校验（缺服务端 HTTP Date）";
    }
    if (Math.abs(rep.clockOffsetSec) <= 2) {
      return `误差 ${rep.clockOffsetSec}s`;
    }
    return `${rep.clockOffsetSec > 0 ? "快" : "慢"} ${Math.abs(rep.clockOffsetSec)}s`;
  };

  const geoEvidenceStatus: EvidenceStatus = !connected
    ? "unverified"
    : checking && !proxyGeo
      ? "checking"
      : errorMsg
        ? "failed"
        : proxyGeo
          ? "matched"
          : "unverified";

  const clockEvidenceStatus: EvidenceStatus = !connected
    ? "unverified"
    : checking && !report
      ? "checking"
      : !report
        ? "unverified"
        : report.clockStatus === "matched"
          ? "matched"
          : report.clockStatus === "mismatched"
            ? "mismatched"
            : "unverified";

  return (
    <div className="flex h-full flex-col gap-3 overflow-y-auto p-4 pl-3">
      {/* 1. 顶部栏 */}
      <div className="flex flex-wrap items-center justify-between gap-2 rounded-[26px] bg-white px-4 py-3 shadow-[0_2px_16px_rgba(15,23,42,0.03)] ring-1 ring-black/[0.04] dark:bg-[#14171F] dark:ring-white/[0.06]">
        <div className="flex items-center gap-2.5">
          <div className="flex h-9 w-9 items-center justify-center rounded-full bg-blue-600/12 text-blue-600 dark:text-blue-400">
            <Compass className="h-4.5 w-4.5" />
          </div>
          <div>
            <div className="flex items-center gap-2">
              <h2 className="text-sm font-bold text-slate-900 dark:text-white">
                网络诊断与本机环境
              </h2>
              <span className="rounded-full bg-slate-100 px-2 py-0.5 text-[10px] font-medium text-slate-500 dark:bg-white/[0.06] dark:text-slate-400">
                仅展示配置与单次观测，非风控评估
              </span>
            </div>
            <p className="text-[11px] text-slate-400">
              分项展示只读网络策略与实测证据；本机时区、地区与语言仅作系统偏好参考
            </p>
          </div>
        </div>

        <div className="flex items-center gap-2">
          <button
            type="button"
            disabled={checking || busyAction !== null}
            onClick={() => void runCheck()}
            className="flex items-center gap-1.5 rounded-full bg-slate-100 px-3.5 py-1.5 text-xs font-semibold text-slate-600 transition hover:bg-slate-200/80 disabled:opacity-45 dark:bg-white/[0.06] dark:text-slate-300 cursor-pointer"
          >
            <RefreshCw
              className={`h-3.5 w-3.5 ${checking ? "animate-spin" : ""}`}
            />
            <span>{checking ? "检测中" : "重新检测"}</span>
          </button>

          {systemEnvBackup && (
            <button
              type="button"
              disabled={busyAction !== null}
              onClick={() => void handleRestore()}
              title={`还原至：${systemEnvBackup.windowsTimezone} / ${systemEnvBackup.geoCountryCode ?? systemEnvBackup.geoId ?? "-"} / ${systemEnvBackup.localeName ?? "-"} / ${systemEnvBackup.languages.join(", ")}`}
              className="flex items-center gap-1.5 rounded-full bg-amber-500/12 px-3.5 py-1.5 text-xs font-semibold text-amber-700 transition hover:bg-amber-500/20 disabled:opacity-45 dark:text-amber-300 cursor-pointer"
            >
              {busyAction === "restore" ? (
                <Loader2 className="h-3.5 w-3.5 animate-spin" />
              ) : (
                <RotateCcw className="h-3.5 w-3.5" />
              )}
              <span>一键还原</span>
            </button>
          )}

          <button
            type="button"
            disabled={!canFixAny || busyAction !== null || checking}
            onClick={() => void applyFix("fix-all")}
            className="flex items-center gap-1.5 rounded-full bg-blue-600 px-4 py-1.5 text-xs font-semibold text-white shadow-sm shadow-blue-600/25 transition hover:bg-blue-500 active:scale-95 disabled:opacity-40 cursor-pointer"
          >
            {busyAction === "fix-all" ? (
              <Loader2 className="h-3.5 w-3.5 animate-spin" />
            ) : (
              <Wrench className="h-3.5 w-3.5" />
            )}
            <span>{canFixAny ? "手动全量对齐" : "暂无可对齐项"}</span>
          </button>

          <button
            type="button"
            onClick={() => setShowReportModal(true)}
            className="flex items-center gap-1.5 rounded-full bg-slate-100 px-3.5 py-1.5 text-xs font-semibold text-slate-700 transition hover:bg-slate-200/80 dark:bg-white/[0.06] dark:text-slate-200 cursor-pointer"
          >
            <FileJson className="h-3.5 w-3.5" />
            <span>脱敏报告</span>
          </button>
        </div>
      </div>

      {/* 权限不足提示条 */}
      {(needsElevationHint || !isAdmin) && (
        <div className="flex items-center justify-between gap-2 rounded-[20px] bg-amber-50 px-4 py-2 text-xs text-amber-800 ring-1 ring-amber-400/35 dark:bg-amber-950/35 dark:text-amber-200 dark:ring-amber-500/25">
          <div className="flex items-center gap-2">
            <ShieldAlert className="h-4 w-4 shrink-0 text-amber-500" />
            <span>
              {needsElevationHint
                ? "修改系统时区或同步系统时钟需要管理员权限，提权后即可执行。"
                : "当前为普通用户权限：可修改国家地区、区域格式、首选语言与 DNS 策略；修改系统时区与同步时钟需管理员权限。"}
            </span>
          </div>
          <button
            type="button"
            onClick={() => openElevationModal("admin-only")}
            className="shrink-0 rounded-full bg-amber-500 px-3 py-1 text-[11px] font-semibold text-white transition hover:bg-amber-600 cursor-pointer"
          >
            去提权
          </button>
        </div>
      )}

      {/* 2. 分区一：网络诊断 */}
      <div className="space-y-2.5">
        <div className="flex items-center justify-between px-1">
          <span className="text-xs font-bold text-slate-700 dark:text-slate-200">
            网络诊断（策略与实测分离）
          </span>
          <span className="text-[11px] text-slate-400">
            模式：{connected ? (tunMode ? "TUN 接管" : sysProxy ? "系统代理" : "仅本地入站") : "未连接"}
          </span>
        </div>

        {/* 出口探测卡 */}
        {!connected ? (
          <div className="flex items-center justify-between gap-3 rounded-[24px] bg-white px-4 py-3.5 shadow-[0_2px_16px_rgba(15,23,42,0.03)] ring-1 ring-black/[0.04] dark:bg-[#14171F] dark:ring-white/[0.06]">
            <div className="flex items-center gap-3">
              <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-full bg-slate-100 text-slate-400 dark:bg-white/[0.06]">
                <Globe className="h-4.5 w-4.5" />
              </div>
              <div>
                <div className="flex items-center gap-2">
                  <span className="text-xs font-semibold text-slate-800 dark:text-slate-100">
                    代理出口探测
                  </span>
                  <span className="rounded-full bg-slate-100 px-2 py-0.5 text-[10px] font-semibold text-slate-600 dark:bg-white/[0.08] dark:text-slate-300">
                    未验证
                  </span>
                </div>
                <div className="mt-0.5 text-[11px] text-slate-400">
                  已读取本机偏好与保存的策略；连接节点后才可通过本地代理探测出口地区与时钟。
                </div>
              </div>
            </div>
            <button
              type="button"
              onClick={() => setActiveTab("dashboard")}
              className="shrink-0 rounded-full bg-blue-600 px-3.5 py-1.5 text-xs font-semibold text-white transition hover:bg-blue-500 cursor-pointer"
            >
              前往控制台连接
            </button>
          </div>
        ) : checking && !proxyGeo ? (
          <div className="flex items-center gap-2.5 rounded-[24px] bg-white px-4 py-3.5 text-xs text-slate-600 shadow-[0_2px_16px_rgba(15,23,42,0.03)] ring-1 ring-black/[0.04] dark:bg-[#14171F] dark:text-slate-300 dark:ring-white/[0.06]">
            <Loader2 className="h-4 w-4 shrink-0 animate-spin text-blue-500" />
            <span>正在经由本地代理探测出口 IP 归属地、ISP 与服务端 UTC 时钟...</span>
          </div>
        ) : errorMsg ? (
          <div className="flex items-center justify-between gap-2 rounded-[24px] bg-rose-50 px-4 py-3 text-xs text-rose-700 ring-1 ring-rose-500/20 dark:bg-rose-950/30 dark:text-rose-300">
            <div className="min-w-0">
              <div className="flex items-center gap-2">
                <span className="rounded-full bg-rose-500/15 px-2 py-0.5 text-[10px] font-semibold">
                  检测失败
                </span>
                <span className="truncate">{errorMsg}</span>
              </div>
              <div className="mt-0.5 text-[10px] text-rose-600/80 dark:text-rose-300/80">
                地区探测失败不影响下方本机偏好与策略摘要查看
              </div>
            </div>
            <button
              type="button"
              onClick={() => void runCheck()}
              className="shrink-0 rounded-full bg-rose-600 px-3 py-1 text-[11px] font-semibold text-white hover:bg-rose-500 cursor-pointer"
            >
              重试探测
            </button>
          </div>
        ) : report ? (
          <div className="flex flex-wrap items-center justify-between gap-3 rounded-[24px] bg-white px-4 py-3 shadow-[0_2px_16px_rgba(15,23,42,0.03)] ring-1 ring-black/[0.04] dark:bg-[#14171F] dark:ring-white/[0.06]">
            <div className="flex min-w-0 items-center gap-3">
              <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-full bg-blue-600/12 text-blue-600 dark:text-blue-400">
                <Globe className="h-5 w-5" />
              </div>
              <div className="min-w-0">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-mono text-sm font-bold text-slate-900 dark:text-white">
                    {report.proxyGeo.ip}
                  </span>
                  <span className="rounded-full bg-slate-100 px-2 py-0.5 font-mono text-[10px] font-semibold text-slate-700 dark:bg-white/[0.08] dark:text-slate-200">
                    {report.proxyGeo.countryCode}
                  </span>
                  <span
                    className={`rounded-full px-2 py-0.5 text-[10px] font-semibold ${evidenceBadgeClass(geoEvidenceStatus)}`}
                  >
                    {evidenceStatusText(geoEvidenceStatus)}
                  </span>
                  {report.proxyGeo.isp && (
                    <span className="truncate rounded-full bg-blue-500/10 px-2 py-0.5 text-[10px] font-medium text-blue-600 dark:text-blue-300">
                      {report.proxyGeo.isp}
                    </span>
                  )}
                </div>
                <div className="mt-0.5 truncate text-[11px] text-slate-500 dark:text-slate-400">
                  {locationText || "未知地区"} · 数据源 {report.proxyGeo.provider} · 采样 {formatSampleTime(report.sampledAt)}
                </div>
              </div>
            </div>

            {timezoneChoices.length > 1 && (
              <label className="flex items-center gap-1.5 rounded-full bg-[#F6F7FA] px-3 py-1 text-[11px] text-slate-500 dark:bg-white/[0.05] dark:text-slate-400">
                <span className="shrink-0">目标时区微调</span>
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
                      {tz === report.proxyGeo.ianaTimezone ? " (默认)" : ""}
                    </option>
                  ))}
                </select>
              </label>
            )}
          </div>
        ) : null}

        <section className="rounded-[24px] bg-white p-4 text-[11px] leading-relaxed text-slate-600 ring-1 ring-black/[0.04] dark:bg-[#14171F] dark:text-slate-300 dark:ring-white/[0.06]">
          <div className="mb-2 text-xs font-semibold text-slate-800 dark:text-slate-100">防护清单</div>
          {(() => {
            const list = buildProtectionChecklist({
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
            });
            const takeover =
              list.takeover === "tun"
                ? "TUN"
                : list.takeover === "system_proxy"
                  ? "仅系统代理。不读取系统代理的程序和 UDP 不受接管"
                  : list.takeover === "local_only"
                    ? "仅本地入站 (127.0.0.1:7890)。未配置该端口的程序不受接管"
                    : "未连接";
            const guard =
              list.leakGuard === "armed"
                ? "已武装"
                : list.leakGuard === "intercepting"
                  ? "拦截中"
                  : list.leakGuard === "enabled_inactive"
                    ? "已开启未生效"
                    : "关闭";
            const locked =
              list.exitLock === "locked"
                ? "已锁定"
                : list.exitLock === "missing"
                  ? "锁定节点缺失"
                  : "未锁定。自动择优可能更换出口";
            const startup =
              list.startupRecovery === "elevated_ready"
                ? "提权自启就绪"
                : list.startupRecovery === "standard"
                  ? portableBuild
                    ? "普通自启。便携版不创建计划任务，TUN 无法自动恢复"
                    : "普通自启（TUN 无法自动恢复）"
                  : "未开启";
            return (
              <div className="space-y-1">
                <div>接管方式：{takeover}</div>
                <div>断网保护：{guard}</div>
                <div>锁定出口：{locked}</div>
                <div>开机恢复：{startup}</div>
              </div>
            );
          })()}
          <div className="mt-3 space-y-1">
            <div>显示语言：{localEnv?.displayLanguages?.[0] ?? "未知"}。修改路径：设置 → 时间和语言。需要注销后生效。</div>
            <div>系统区域：{localEnv?.systemLocaleName ?? "未知"}。ANSI 代码页：{localEnv?.ansiCodePage ?? "未知"}。仅提示，不计分。</div>
            <div>定位服务：{localEnv?.locationConsent ?? "未知"}。仅提示。</div>
            <div>
              自动设置时区：{localEnv?.autoTimezone ?? "未知"}
              {localEnv?.autoTimezone === "enabled" ? "。手动设置的时区可能被系统改回。" : ""}
            </div>
            <div>
              物理网卡公网 IPv6：
              {connected && tunMode
                ? "由 TUN 拦截"
                : localEnv?.physicalIpv6 === "present"
                  ? `存在（${(localEnv.physicalIpv6Aliases ?? []).join("、") || "未命名网卡"}）`
                  : localEnv?.physicalIpv6 === "absent"
                    ? "未发现"
                    : "未知"}
            </div>
            <div>
              出口交叉核对：
              {geoCrossCheck?.status === "consistent"
                ? `一致（${geoCrossCheck.successCount} 个来源）`
                : geoCrossCheck?.status === "conflict"
                  ? "冲突。下方比对仅供参考。"
                  : geoCrossCheck?.status === "insufficient"
                    ? "不足"
                    : "尚未核对"}
              <button
                type="button"
                disabled={!connected || geoCrossChecking}
                onClick={async () => {
                  if (geoCrossChecking) return;
                  setGeoCrossChecking(true);
                  try {
                    await runGeoCrossCheck();
                  } finally {
                    if (mountedRef.current) setGeoCrossChecking(false);
                  }
                }}
                className="ml-2 rounded-full bg-slate-100 px-2 py-0.5 font-semibold text-slate-600 disabled:opacity-50 dark:bg-white/[0.06] dark:text-slate-300 cursor-pointer"
              >
                {geoCrossChecking ? "核对中..." : "手动核对"}
              </button>
            </div>
          </div>
        </section>

        {/* 网络诊断两项卡片：DNS 策略与时钟校验 */}
        <div className="grid grid-cols-2 gap-3">
          {/* 网络时钟校验 */}
          <div className="flex flex-col justify-between rounded-[22px] bg-white p-3.5 shadow-[0_2px_12px_rgba(15,23,42,0.02)] ring-1 ring-black/[0.04] dark:bg-[#14171F] dark:ring-white/[0.06]">
            <div>
              <div className="mb-2.5 flex items-center justify-between">
                <div className="flex items-center gap-1.5 text-xs font-semibold text-slate-800 dark:text-slate-100">
                  <Timer className="h-3.5 w-3.5 text-cyan-500" />
                  <span>网络时钟校验</span>
                </div>
                <span
                  className={`rounded-full px-2 py-0.5 text-[10px] font-semibold ${evidenceBadgeClass(clockEvidenceStatus)}`}
                >
                  {evidenceStatusText(clockEvidenceStatus)}
                </span>
              </div>
              <div className="space-y-1.5 text-[11px]">
                <InfoRow label="采样偏差" value={formatOffsetText(report)} />
                <InfoRow
                  label="参考阈值"
                  value="±30 秒内（按采样时刻固定计算）"
                  muted
                />
                <InfoRow
                  label="采样时间"
                  value={formatSampleTime(report?.clockSampledAt)}
                  muted
                />
                <InfoRow
                  label="服务端 UTC"
                  value={
                    report?.proxyGeo.serverUtcMs
                      ? new Date(report.proxyGeo.serverUtcMs).toISOString()
                      : "—"
                  }
                  muted
                />
              </div>
            </div>
            {report && report.clockStatus === "mismatched" && (
              <FixButton
                loading={busyAction === "fix-clock"}
                disabled={busyAction !== null}
                onClick={() => void applyFix("fix-clock")}
                label="校准时钟"
              />
            )}
          </div>

          {/* DNS 策略与路径实测 */}
          <div className="flex flex-col justify-between rounded-[22px] bg-white p-3.5 shadow-[0_2px_12px_rgba(15,23,42,0.02)] ring-1 ring-black/[0.04] dark:bg-[#14171F] dark:ring-white/[0.06]">
            <div>
              <div className="mb-2.5 flex items-center justify-between gap-1.5">
                <div className="flex items-center gap-1.5 text-xs font-semibold text-slate-800 dark:text-slate-100">
                  <Shield className="h-3.5 w-3.5 text-indigo-500" />
                  <span>DNS 策略</span>
                </div>
                <div className="flex items-center gap-1">
                  <span
                    className={`rounded-full px-2 py-0.5 text-[10px] font-semibold ${
                      dnsPolicyStatus === "enabled"
                        ? "bg-blue-500/12 text-blue-600 dark:text-blue-400"
                        : "bg-amber-500/12 text-amber-600 dark:text-amber-400"
                    }`}
                  >
                    策略：{policyStatusText(dnsPolicyStatus)}
                  </span>
                  <span
                    className={`rounded-full px-2 py-0.5 text-[10px] font-semibold ${evidenceBadgeClass(dnsEvidenceStatus)}`}
                  >
                    {evidenceStatusText(dnsEvidenceStatus)}
                  </span>
                </div>
              </div>
              <div className="space-y-1.5 text-[11px]">
                <InfoRow
                  label="策略来源"
                  value={
                    dnsPolicyDesc.policySource === "effective"
                      ? `已生效配置 v${effectiveConfigVersion}`
                      : "已保存设置（未连接）"
                  }
                />
                <InfoRow
                  label="覆盖范围"
                  value={dnsPolicyDesc.coverageScope}
                  muted
                />
                <InfoRow
                  label="未知域名分支"
                  value={dnsPolicyDesc.unknownPublicA}
                />
                <InfoRow
                  label="私有域名"
                  value={dnsPolicyDesc.privateDomainDns}
                  muted
                />
                <InfoRow
                  label="强制直连域名"
                  value={dnsPolicyDesc.forceDirectDomainDns}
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
                {dnsPolicyDesc.draftDiff.hasPendingChanges && (
                  <InfoRow
                    label="待应用草稿"
                    value={dnsPolicyDesc.draftDiff.pendingItems.join("；")}
                    muted
                  />
                )}
                <InfoRow label="实测缺口" value={dnsEvidenceReason} muted />
              </div>
            </div>
            {!dnsLeakProtection && (
              <FixButton
                loading={busyAction === "fix-dns"}
                disabled={busyAction !== null}
                onClick={() => void applyFix("fix-dns")}
                label="开启 DNS 防泄露策略"
              />
            )}
          </div>
        </div>

        {/* P1-1 网络质量短测 & P1-2 双栈与时钟交叉校验 */}
        <div className="grid grid-cols-2 gap-3">
          {/* 网络质量短测 */}
          <div className="flex flex-col justify-between rounded-[22px] bg-white p-3.5 shadow-[0_2px_12px_rgba(15,23,42,0.02)] ring-1 ring-black/[0.04] dark:bg-[#14171F] dark:ring-white/[0.06]">
            <div>
              <div className="mb-2 flex items-center justify-between gap-1.5">
                <div className="flex items-center gap-1.5 text-xs font-semibold text-slate-800 dark:text-slate-100">
                  <Gauge className="h-3.5 w-3.5 text-blue-500" />
                  <span>节点质量短测（5 次 HTTP 204）</span>
                </div>
                {qualitySummary && (
                  <span className="rounded-full bg-slate-100 px-2 py-0.5 text-[10px] font-semibold text-slate-600 dark:bg-white/[0.08] dark:text-slate-300">
                    {qualitySummary.statusLabel}
                  </span>
                )}
              </div>
              <div className="space-y-1.5 text-[11px]">
                <InfoRow
                  label="探测目标"
                  value="gstatic.com/generate_204（需手动发起，仅测当前出站）"
                  muted
                />
                <InfoRow
                  label="样本 / 成功率"
                  value={
                    qualitySummary
                      ? `${qualitySummary.sampleCount} 次 · HTTP 204 成功 ${qualitySummary.successRatePct ?? 0}%（失败 ${qualitySummary.httpFailureRatePct ?? 0}%）`
                      : "未执行（取消与 401 不计入失败）"
                  }
                />
                <InfoRow
                  label="延迟中位数"
                  value={
                    qualitySummary
                      ? qualitySummary.medianMs !== null
                        ? `${qualitySummary.medianMs} ms`
                        : qualitySummary.sampleCount > 0 &&
                            qualitySummary.successCount === 0
                          ? "全部失败（无有效样本）"
                          : "数据不足"
                      : "—"
                  }
                />
                <InfoRow
                  label="连续波动均值"
                  value={
                    qualitySummary
                      ? qualitySummary.jitterMeanAbsDiffMs !== null
                        ? `${qualitySummary.jitterMeanAbsDiffMs} ms`
                        : "数据不足"
                      : "—"
                  }
                  muted
                />
                {qualitySamples.length > 0 && (
                  <InfoRow
                    label="样本序列"
                    value={qualitySamples
                      .map((s) =>
                        s.status === "ok"
                          ? `${s.delayMs}ms`
                          : s.status === "timeout"
                            ? "超时"
                            : s.status === "unauthorized"
                              ? "401"
                              : s.status === "cancelled"
                                ? "取消"
                                : "过期",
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
              className="mt-3 flex w-full items-center justify-center gap-1.5 rounded-full bg-[#F4F5F8] py-1.5 text-[11px] font-semibold text-slate-700 ring-1 ring-black/[0.05] transition hover:bg-slate-200/75 disabled:opacity-45 dark:bg-white/[0.08] dark:text-slate-200 dark:ring-white/[0.08] cursor-pointer"
            >
              {qualityTesting && <Loader2 className="h-3 w-3 animate-spin" />}
              <span>
                {!connected
                  ? "连接节点后可短测"
                  : activeQualityTag === null
                    ? "出站待确认，暂不可短测"
                    : activeQualityTag === "direct"
                    ? "直连模式不适用"
                    : qualityTesting
                      ? "取消短测"
                      : "发起质量短测 (5 次)"}
              </span>
            </button>
          </div>

          {/* 双栈与时钟交叉校验 */}
          <div className="flex flex-col justify-between rounded-[22px] bg-white p-3.5 shadow-[0_2px_12px_rgba(15,23,42,0.02)] ring-1 ring-black/[0.04] dark:bg-[#14171F] dark:ring-white/[0.06]">
            <div>
              <div className="mb-2 flex items-center justify-between gap-1.5">
                <div className="flex items-center gap-1.5 text-xs font-semibold text-slate-800 dark:text-slate-100">
                  <Network className="h-3.5 w-3.5 text-emerald-500" />
                  <span>代理双栈与多源时钟校验</span>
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
                      ? "时间一致"
                      : clockCrossResult.status === "mismatched"
                        ? "偏差过大"
                        : "未确定"}
                  </span>
                )}
              </div>
              <div className="space-y-1.5 text-[11px]">
                <InfoRow
                  label="探测目标"
                  value="IPv4 / IPv6 字面量与 gstatic 204（只读可达性，报告不记录地址）"
                  muted
                />
                <InfoRow
                  label="IPv4 可达性"
                  value={
                    dualStackResult
                      ? dualStackResult.ipv4.status === "reachable"
                        ? `可达 (${dualStackResult.ipv4.latencyMs} ms)`
                        : dualStackResult.ipv4.status === "unreachable"
                          ? "不可达"
                          : "未检测"
                      : "未检测"
                  }
                />
                <InfoRow
                  label="IPv6 可达性"
                  value={
                    dualStackResult
                      ? dualStackResult.ipv6.status === "reachable"
                        ? `可达 (${dualStackResult.ipv6.latencyMs} ms)`
                        : dualStackResult.ipv6.status === "unreachable"
                          ? "不可达"
                          : "未检测"
                      : "未检测"
                  }
                />
                <InfoRow
                  label="最终出站"
                  value={
                    dualStackResult ? "最终出站未确认" : "未检测"
                  }
                />
                <InfoRow
                  label="多源时钟"
                  value={
                    clockCrossResult
                      ? clockCrossResult.reason
                      : "未校验（绝不自动改系统时间）"
                  }
                  muted
                />
                <InfoRow
                  label="路径限制"
                  value="代理远端可达不代表本机物理网卡直连双栈可达"
                  muted
                />
              </div>
            </div>
            <button
              type="button"
              disabled={!connected || dualStackLoading || clockCrossLoading}
              onClick={() => void handleRunDualStackAndClock()}
              className="mt-3 flex w-full items-center justify-center gap-1.5 rounded-full bg-[#F4F5F8] py-1.5 text-[11px] font-semibold text-slate-700 ring-1 ring-black/[0.05] transition hover:bg-slate-200/75 disabled:opacity-45 dark:bg-white/[0.08] dark:text-slate-200 dark:ring-white/[0.08] cursor-pointer"
            >
              {(dualStackLoading || clockCrossLoading) && (
                <Loader2 className="h-3 w-3 animate-spin" />
              )}
              <span>
                {!connected
                  ? "连接节点后可检测"
                  : dualStackLoading || clockCrossLoading
                    ? "探测中..."
                    : "主动执行双栈与时钟校验"}
              </span>
            </button>
          </div>
        </div>

        {/* P1-3 纯内存网络事件时间线 */}
        <div className="rounded-[22px] bg-white p-3.5 shadow-[0_2px_12px_rgba(15,23,42,0.02)] ring-1 ring-black/[0.04] dark:bg-[#14171F] dark:ring-white/[0.06]">
          <div className="mb-2 flex items-center justify-between gap-2">
            <div className="flex items-center gap-1.5 text-xs font-semibold text-slate-800 dark:text-slate-100">
              <Activity className="h-3.5 w-3.5 text-violet-500" />
              <span>网络事件（纯内存 · 观察起点 {formatSampleTime(monitoringStartedAt)}）</span>
            </div>
            <div className="flex items-center gap-2">
              <span className="text-[10px] text-slate-400">
                仅记录窗口存活期间，关闭缩入托盘时段不宣称已监测
              </span>
              {networkEvents.length > 0 && (
                <button
                  type="button"
                  onClick={() => clearNetworkEvents()}
                  title="清空内存事件"
                  className="flex h-6 w-6 items-center justify-center rounded-full bg-[#F4F5F8] text-slate-400 hover:text-rose-500 dark:bg-white/[0.06] cursor-pointer"
                >
                  <Trash2 className="h-3 w-3" />
                </button>
              )}
            </div>
          </div>

          <div className="mb-2 flex flex-wrap gap-1.5 text-[10px]">
            <span className="rounded-full bg-[#F4F5F8] px-2 py-0.5 text-slate-600 dark:bg-white/[0.06] dark:text-slate-300">
              连接 {eventCounts.reconnected}
            </span>
            <span className="rounded-full bg-[#F4F5F8] px-2 py-0.5 text-slate-600 dark:bg-white/[0.06] dark:text-slate-300">
              断开 {eventCounts.manual_disconnect}
            </span>
            <span className="rounded-full bg-[#F4F5F8] px-2 py-0.5 text-slate-600 dark:bg-white/[0.06] dark:text-slate-300">
              异常停止 {eventCounts.core_exited}
            </span>
            <span className="rounded-full bg-[#F4F5F8] px-2 py-0.5 text-slate-600 dark:bg-white/[0.06] dark:text-slate-300">
              回滚 {eventCounts.config_rollback}
            </span>
            <span className="rounded-full bg-[#F4F5F8] px-2 py-0.5 text-slate-600 dark:bg-white/[0.06] dark:text-slate-300">
              手动切换 {eventCounts.manual_switch}
            </span>
            <span className="rounded-full bg-[#F4F5F8] px-2 py-0.5 text-slate-600 dark:bg-white/[0.06] dark:text-slate-300">
              优选变化 {eventCounts.auto_winner_changed}
            </span>
          </div>

          {networkEvents.length === 0 ? (
            <div className="text-[11px] text-slate-400">
              本次观察窗口内暂无网络状态事件
            </div>
          ) : (
            <div className="max-h-24 space-y-1 overflow-y-auto pr-1 text-[11px]">
              {[...networkEvents]
                .reverse()
                .slice(0, 12)
                .map((ev) => (
                  <div
                    key={ev.id}
                    className="flex items-center justify-between gap-2 rounded-lg bg-[#F6F7FA] px-2.5 py-1 dark:bg-white/[0.03]"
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
      </div>

      {/* 3. 分区二：本机环境（系统偏好） */}
      <div className="space-y-2.5">
        <div className="flex items-center justify-between px-1">
          <span className="text-xs font-bold text-slate-700 dark:text-slate-200">
            本机环境（Windows 系统偏好）
          </span>
          <span className="text-[11px] text-slate-400">
            采样时间：{formatSampleTime(localEnvSampledAt)} · 仅与出口地区作对照展示
          </span>
        </div>

        <div className="grid grid-cols-2 gap-3">
          {/* 1. 系统时区 */}
          <div className="flex flex-col justify-between rounded-[22px] bg-white p-3.5 shadow-[0_2px_12px_rgba(15,23,42,0.02)] ring-1 ring-black/[0.04] dark:bg-[#14171F] dark:ring-white/[0.06]">
            <div>
              <div className="mb-2.5 flex items-center justify-between">
                <div className="flex items-center gap-1.5 text-xs font-semibold text-slate-800 dark:text-slate-100">
                  <Clock className="h-3.5 w-3.5 text-blue-500" />
                  <span>系统时区</span>
                </div>
                {report && (
                  <PreferenceBadge matched={report.timezoneMatch} />
                )}
              </div>
              <div className="space-y-1.5 text-[11px]">
                <InfoRow
                  label="本机当前"
                  value={localEnv?.windowsTimezone ?? "读取中..."}
                />
                <InfoRow
                  label="参考目标"
                  value={
                    report
                      ? (report.targetWindowsTimezone ??
                        `${report.effectiveIanaTimezone} (未映射)`)
                      : "—"
                  }
                />
                {report && (
                  <InfoRow
                    label="IANA"
                    value={report.effectiveIanaTimezone}
                    muted
                  />
                )}
              </div>
            </div>
            {report && !report.timezoneMatch && report.targetWindowsTimezone && (
              <FixButton
                loading={busyAction === "fix-tz"}
                disabled={busyAction !== null}
                onClick={() => void applyFix("fix-tz")}
                label="切换系统时区"
              />
            )}
          </div>

          {/* 2. 系统国家/地区 (GeoID) */}
          <div className="flex flex-col justify-between rounded-[22px] bg-white p-3.5 shadow-[0_2px_12px_rgba(15,23,42,0.02)] ring-1 ring-black/[0.04] dark:bg-[#14171F] dark:ring-white/[0.06]">
            <div>
              <div className="mb-2.5 flex items-center justify-between">
                <div className="flex items-center gap-1.5 text-xs font-semibold text-slate-800 dark:text-slate-100">
                  <MapPin className="h-3.5 w-3.5 text-emerald-500" />
                  <span>系统国家 / 地区</span>
                </div>
                {report && <PreferenceBadge matched={report.geoMatch} />}
              </div>
              <div className="space-y-1.5 text-[11px]">
                <InfoRow
                  label="本机当前"
                  value={
                    localEnv
                      ? `${localEnv.geoCountryCode ?? "未知"}${localEnv.geoId ? ` (GeoID ${localEnv.geoId})` : ""}`
                      : "读取中..."
                  }
                />
                <InfoRow
                  label="参考目标"
                  value={
                    report
                      ? `${report.targetCountryCode}${report.targetGeoId ? ` (GeoID ${report.targetGeoId})` : ""}`
                      : "—"
                  }
                />
                <InfoRow
                  label="作用域"
                  value="Windows 国家/地区 (GeoID)"
                  muted
                />
              </div>
            </div>
            {report && !report.geoMatch && report.targetGeoId !== null && (
              <FixButton
                loading={busyAction === "fix-geo"}
                disabled={busyAction !== null}
                onClick={() => void applyFix("fix-geo")}
                label="切换国家/地区"
              />
            )}
          </div>

          {/* 3. 系统区域格式 (Locale / Culture) */}
          <div className="flex flex-col justify-between rounded-[22px] bg-white p-3.5 shadow-[0_2px_12px_rgba(15,23,42,0.02)] ring-1 ring-black/[0.04] dark:bg-[#14171F] dark:ring-white/[0.06]">
            <div>
              <div className="mb-2.5 flex items-center justify-between">
                <div className="flex items-center gap-1.5 text-xs font-semibold text-slate-800 dark:text-slate-100">
                  <CalendarClock className="h-3.5 w-3.5 text-amber-500" />
                  <span>系统区域格式</span>
                </div>
                {report && <PreferenceBadge matched={report.localeMatch} />}
              </div>
              <div className="space-y-1.5 text-[11px]">
                <InfoRow
                  label="本机当前"
                  value={localEnv?.localeName ?? "读取中..."}
                />
                <InfoRow
                  label="参考推荐"
                  value={report ? report.recommendedLocale : "—"}
                />
                <InfoRow
                  label="影响范围"
                  value="Intl 日期 / 数字 / 货币格式"
                  muted
                />
              </div>
            </div>
            {report && !report.localeMatch && (
              <FixButton
                loading={busyAction === "fix-locale"}
                disabled={busyAction !== null}
                onClick={() => void applyFix("fix-locale")}
                label="切换区域格式"
              />
            )}
          </div>

          {/* 4. 系统首选语言 */}
          <div className="flex flex-col justify-between rounded-[22px] bg-white p-3.5 shadow-[0_2px_12px_rgba(15,23,42,0.02)] ring-1 ring-black/[0.04] dark:bg-[#14171F] dark:ring-white/[0.06]">
            <div>
              <div className="mb-2.5 flex items-center justify-between">
                <div className="flex items-center gap-1.5 text-xs font-semibold text-slate-800 dark:text-slate-100">
                  <Languages className="h-3.5 w-3.5 text-violet-500" />
                  <span>系统首选语言</span>
                </div>
                {report && <PreferenceBadge matched={report.languageMatch} />}
              </div>
              <div className="space-y-1.5 text-[11px]">
                <InfoRow
                  label="本机首选"
                  value={localEnv?.languages[0] ?? "读取中..."}
                />
                <InfoRow
                  label="参考推荐"
                  value={
                    report
                      ? `${report.recommendedLanguage} (${report.recommendedLanguageLabel})`
                      : "—"
                  }
                />
                {localEnv && localEnv.languages.length > 0 && (
                  <InfoRow
                    label="语言顺序"
                    value={localEnv.languages.join(" › ")}
                    muted
                  />
                )}
              </div>
            </div>
            {report && !report.languageMatch && (
              <FixButton
                loading={busyAction === "fix-lang"}
                disabled={busyAction !== null}
                onClick={() => void applyFix("fix-lang")}
                label="切换首选语言"
              />
            )}
          </div>
        </div>
      </div>

      {/* 4. 隔离浏览器启动器 */}
      <div className="rounded-[24px] bg-white p-4 shadow-[0_2px_16px_rgba(15,23,42,0.03)] ring-1 ring-black/[0.04] dark:bg-[#14171F] dark:ring-white/[0.06]">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <div className="flex items-center gap-2 text-xs font-bold text-slate-900 dark:text-white">
              <ShieldCheck className="h-4 w-4 text-emerald-500" />
              <span>隔离浏览器启动器</span>
            </div>
            <div className="mt-1.5 flex flex-wrap gap-1.5">
              {[
                `语言 ${report?.recommendedLanguage ?? "按出口推荐"}`,
                "WebRTC 禁裸 UDP",
                "禁用定位 API",
                "绑定本地代理 7890",
              ].map((badge) => (
                <span
                  key={badge}
                  className="rounded-full bg-[#F4F5F8] px-2.5 py-0.5 text-[10px] font-semibold text-slate-600 dark:bg-white/[0.06] dark:text-slate-300"
                >
                  {badge}
                </span>
              ))}
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <div className="flex rounded-full bg-[#F4F5F8] p-0.5 text-[11px] font-semibold dark:bg-white/[0.06]">
              {TEST_SITE_OPTIONS.map((site) => (
                <button
                  key={site.id}
                  type="button"
                  onClick={() => setSelectedTestSite(site.url)}
                  className={`rounded-full px-2.5 py-1 transition cursor-pointer ${
                    selectedTestSite === site.url
                      ? "bg-white text-slate-900 shadow-2xs dark:bg-white/15 dark:text-white"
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
              className="flex items-center gap-1.5 rounded-full bg-slate-900 px-3.5 py-1.5 text-xs font-semibold text-white transition hover:bg-slate-800 active:scale-95 disabled:opacity-45 dark:bg-blue-600 dark:hover:bg-blue-500 cursor-pointer"
            >
              {busyAction === "browser" ? (
                <Loader2 className="h-3.5 w-3.5 animate-spin" />
              ) : (
                <ExternalLink className="h-3.5 w-3.5" />
              )}
              <span>
                按 {report?.recommendedLanguage ?? "目标语言"} 启动隔离{" "}
                {browserLabel}
              </span>
            </button>
          </div>
        </div>

        <p className="mt-3 text-[11px] leading-relaxed text-slate-400 dark:text-slate-500">
          提示：调整国家/地区、区域格式与首选语言无需重启；修改系统时区后，已打开的浏览器需完全退出并重启才会读取新时区。系统偏好一致性仅用于本机参数对照，不代表第三方账号风控结论。
        </p>
      </div>

      {/* P1-4 脱敏诊断报告预览弹窗 */}
      {showReportModal && (
        <div
          onClick={() => setShowReportModal(false)}
          className="fixed inset-0 z-40 flex items-center justify-center bg-black/35 backdrop-blur-xs"
        >
          <div
            onClick={(e) => e.stopPropagation()}
            className="flex h-[440px] w-[580px] flex-col rounded-[28px] bg-white p-5 shadow-2xl ring-1 ring-black/[0.05] dark:bg-[#161922] dark:ring-white/[0.08]"
          >
            <div className="mb-3 flex items-center justify-between">
              <div>
                <h3 className="text-sm font-bold text-slate-900 dark:text-white">
                  脱敏诊断报告 (JSON 白名单导出)
                </h3>
                <p className="text-[11px] text-slate-400">
                  已排除 IP、域名、节点名、订阅地址、进程路径、secret、原始配置与日志文本
                </p>
              </div>
              <button
                type="button"
                onClick={() => setShowReportModal(false)}
                className="flex h-8 w-8 items-center justify-center rounded-full text-slate-400 hover:bg-slate-100 hover:text-slate-600 dark:hover:bg-white/[0.06] cursor-pointer"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <pre className="min-h-0 flex-1 overflow-auto rounded-[18px] bg-[#F6F7FA] p-3 font-mono text-[11px] leading-relaxed text-slate-800 dark:bg-white/[0.04] dark:text-slate-200">
              {sanitizedReportJson}
            </pre>

            <div className="mt-3.5 flex items-center justify-end gap-2">
              <button
                type="button"
                onClick={() => setShowReportModal(false)}
                className="rounded-full bg-slate-100 px-4 py-2 text-xs font-medium text-slate-600 transition hover:bg-slate-200/80 active:scale-95 dark:bg-white/[0.06] dark:text-slate-300 cursor-pointer"
              >
                关闭
              </button>
              <button
                type="button"
                onClick={() =>
                  void writeClipboardText(sanitizedReportJson)
                    .then(() => pushToast("success", "已复制脱敏诊断报告 JSON"))
                    .catch(() => pushToast("error", "复制诊断报告失败"))
                }
                className="flex items-center gap-1.5 rounded-full bg-blue-600 px-4 py-2 text-xs font-semibold text-white shadow-sm shadow-blue-600/25 transition hover:bg-blue-500 active:scale-95 cursor-pointer"
              >
                <Copy className="h-3.5 w-3.5" />
                <span>复制 JSON</span>
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

function PreferenceBadge({ matched }: { matched: boolean }) {
  return (
    <span
      className={`rounded-full px-2 py-0.5 text-[10px] font-semibold ${
        matched
          ? "bg-emerald-500/12 text-emerald-600 dark:text-emerald-400"
          : "bg-slate-100 text-slate-600 dark:bg-white/[0.08] dark:text-slate-300"
      }`}
    >
      {matched ? "与参考一致" : "与参考不同"}
    </span>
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
            ? "text-[10px] text-slate-400"
            : "font-medium text-slate-700 dark:text-slate-200"
        }`}
      >
        {value}
      </span>
    </div>
  );
}

function FixButton({
  loading,
  disabled,
  onClick,
  label,
}: {
  loading: boolean;
  disabled: boolean;
  onClick: () => void;
  label: string;
}) {
  return (
    <button
      type="button"
      disabled={disabled}
      onClick={onClick}
      className="mt-3 flex w-full items-center justify-center gap-1 rounded-full bg-[#F4F5F8] py-1.5 text-[11px] font-semibold text-slate-700 ring-1 ring-black/[0.05] transition hover:bg-slate-200/75 disabled:opacity-45 dark:bg-white/[0.08] dark:text-slate-200 dark:ring-white/[0.08] cursor-pointer"
    >
      {loading && <Loader2 className="h-3 w-3 animate-spin" />}
      <span>{label}</span>
    </button>
  );
}
