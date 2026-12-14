import {
  AlertTriangle,
  CalendarClock,
  CheckCircle2,
  Clock,
  Compass,
  ExternalLink,
  Globe,
  Languages,
  Loader2,
  MapPin,
  RefreshCw,
  RotateCcw,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Timer,
  Wrench,
} from "lucide-react";
import { useCallback, useEffect, useMemo, useState } from "react";
import {
  createSystemEnvBackup,
  evaluateEnvConsistency,
  getCountryTimezoneChoices,
  probeProxyGeo,
} from "../lib/envCheck";
import {
  getSystemEnvInfo,
  launchLocalizedBrowser,
  setSystemGeoId,
  setSystemLanguages,
  setSystemLocale,
  setSystemTimezone,
  syncSystemClock,
} from "../lib/tauriBridge";
import { useAppStore } from "../store/useAppStore";
import type {
  EnvCheckReport,
  ProxyGeoInfo,
  SystemEnvInfo,
} from "../types/proxy";

type BusyAction =
  | null
  | "fix-all"
  | "fix-tz"
  | "fix-geo"
  | "fix-locale"
  | "fix-lang"
  | "fix-clock"
  | "fix-dns"
  | "restore"
  | "browser";

const TEST_SITE_OPTIONS = [
  { id: "whoer", label: "whoer.net", url: "https://whoer.net/" },
  {
    id: "browserleaks",
    label: "BrowserLeaks WebRTC",
    url: "https://browserleaks.com/webrtc",
  },
  { id: "ipcheck", label: "IPCheck", url: "https://ipcheck.ing/" },
] as const;

export function EnvView() {
  const connected = useAppStore((s) => s.connected);
  const dnsLeakProtection = useAppStore((s) => s.dnsLeakProtection);
  const setDnsLeakProtection = useAppStore((s) => s.setDnsLeakProtection);
  const isAdmin = useAppStore((s) => s.isAdmin);
  const setShowTunPrivilegeModal = useAppStore(
    (s) => s.setShowTunPrivilegeModal,
  );
  const setActiveTab = useAppStore((s) => s.setActiveTab);
  const systemEnvBackup = useAppStore((s) => s.systemEnvBackup);
  const setSystemEnvBackup = useAppStore((s) => s.setSystemEnvBackup);
  const pushToast = useAppStore((s) => s.pushToast);

  const [checking, setChecking] = useState(false);
  const [busyAction, setBusyAction] = useState<BusyAction>(null);
  const [localEnv, setLocalEnv] = useState<SystemEnvInfo | null>(null);
  const [proxyGeo, setProxyGeo] = useState<ProxyGeoInfo | null>(null);
  const [overrideIanaTz, setOverrideIanaTz] = useState<string>("");
  const [selectedTestSite, setSelectedTestSite] = useState<string>(
    TEST_SITE_OPTIONS[0].url,
  );
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [needsElevationHint, setNeedsElevationHint] = useState(false);

  const report: EnvCheckReport | null = useMemo(() => {
    if (!proxyGeo || !localEnv) return null;
    return evaluateEnvConsistency(proxyGeo, localEnv, {
      overrideIanaTimezone: overrideIanaTz || null,
      dnsLeakProtectionEnabled: dnsLeakProtection,
    });
  }, [proxyGeo, localEnv, overrideIanaTz, dnsLeakProtection]);

  const timezoneChoices = useMemo(() => {
    if (!proxyGeo) return [];
    return getCountryTimezoneChoices(
      proxyGeo.countryCode,
      proxyGeo.ianaTimezone,
    );
  }, [proxyGeo]);

  const runCheck = useCallback(async () => {
    setChecking(true);
    setErrorMsg(null);
    setNeedsElevationHint(false);
    try {
      const env = await getSystemEnvInfo();
      setLocalEnv(env);
      if (!connected) {
        setProxyGeo(null);
        setOverrideIanaTz("");
        return;
      }
      const geo = await probeProxyGeo();
      setProxyGeo(geo);
      setOverrideIanaTz("");
    } catch (err) {
      setProxyGeo(null);
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setChecking(false);
    }
  }, [connected]);

  useEffect(() => {
    void runCheck();
  }, [runCheck]);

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

  const applyFix = async (
    mode:
      | "fix-all"
      | "fix-tz"
      | "fix-geo"
      | "fix-locale"
      | "fix-lang"
      | "fix-clock"
      | "fix-dns",
  ) => {
    if (!report) return;

    const needTz =
      (mode === "fix-all" || mode === "fix-tz") &&
      !report.timezoneMatch &&
      Boolean(report.targetWindowsTimezone);
    const needGeo =
      (mode === "fix-all" || mode === "fix-geo") &&
      !report.geoMatch &&
      report.targetGeoId !== null;
    const needLocale =
      (mode === "fix-all" || mode === "fix-locale") && !report.localeMatch;
    const needLang =
      (mode === "fix-all" || mode === "fix-lang") && !report.languageMatch;
    const needClock =
      (mode === "fix-all" || mode === "fix-clock") && !report.clockMatch;
    const needDns =
      (mode === "fix-all" || mode === "fix-dns") &&
      !report.dnsLeakProtectionEnabled;

    if (
      !needTz &&
      !needGeo &&
      !needLocale &&
      !needLang &&
      !needClock &&
      !needDns
    ) {
      pushToast("info", "当前已与代理地区一致，无需修复");
      return;
    }

    setBusyAction(mode);
    setNeedsElevationHint(false);
    try {
      const baseline = localEnv ?? (await getSystemEnvInfo());
      let systemMutated = false;
      let anySucceeded = false;
      const errors: string[] = [];

      if (needTz && report.targetWindowsTimezone) {
        try {
          await setSystemTimezone(report.targetWindowsTimezone);
          systemMutated = true;
          anySucceeded = true;
        } catch (err) {
          const msg = formatErrorMessage(err);
          if (isPermissionError(msg)) setNeedsElevationHint(true);
          errors.push(`时区：${msg}`);
        }
      }

      if (needGeo && report.targetGeoId !== null) {
        try {
          await setSystemGeoId(report.targetGeoId);
          systemMutated = true;
          anySucceeded = true;
        } catch (err) {
          errors.push(`国家/地区：${formatErrorMessage(err)}`);
        }
      }

      if (needLocale) {
        try {
          await setSystemLocale(report.recommendedLocale);
          systemMutated = true;
          anySucceeded = true;
        } catch (err) {
          errors.push(`区域格式：${formatErrorMessage(err)}`);
        }
      }

      if (needLang) {
        try {
          await setSystemLanguages([report.recommendedLanguage], false);
          systemMutated = true;
          anySucceeded = true;
        } catch (err) {
          errors.push(`首选语言：${formatErrorMessage(err)}`);
        }
      }

      if (needClock) {
        try {
          await syncSystemClock();
          anySucceeded = true;
        } catch (err) {
          const msg = formatErrorMessage(err);
          if (isPermissionError(msg)) setNeedsElevationHint(true);
          errors.push(`系统时钟：${msg}`);
        }
      }

      if (needDns) {
        try {
          await setDnsLeakProtection(true);
          anySucceeded = true;
        } catch (err) {
          errors.push(`DNS 防泄露：${formatErrorMessage(err)}`);
        }
      }

      if (systemMutated) {
        ensureBackup(baseline);
      }

      const updatedLocal = await getSystemEnvInfo();
      setLocalEnv(updatedLocal);
      if (needClock && anySucceeded && connected) {
        try {
          const refreshedGeo = await probeProxyGeo();
          setProxyGeo(refreshedGeo);
        } catch {
          // 保留现有地理信息，避免短暂网络波动清空页面
        }
      }

      if (errors.length === 0) {
        const msgMap: Record<Exclude<BusyAction, null | "restore" | "browser">, string> = {
          "fix-all": "系统环境已全量对齐代理地区",
          "fix-tz": `系统时区已切换为 ${report.targetWindowsTimezone}`,
          "fix-geo": `系统国家/地区已切换为 ${report.targetCountryCode} (GeoID ${report.targetGeoId})`,
          "fix-locale": `系统区域格式已切换为 ${report.recommendedLocale}`,
          "fix-lang": `系统首选语言已设为 ${report.recommendedLanguage}`,
          "fix-clock": "系统网络时钟已强制校准",
          "fix-dns": "已启用 DNS 防泄露保护",
        };
        pushToast("success", msgMap[mode]);
      } else if (anySucceeded) {
        pushToast("error", `部分项目修复成功，但有错误：${errors.join("；")}`);
      } else {
        pushToast("error", errors.join("；"));
      }
    } finally {
      setBusyAction(null);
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
      setLocalEnv(updatedLocal);

      if (errors.length === 0) {
        setSystemEnvBackup(null);
        pushToast("success", "已还原修改前的全部 Windows 环境设置");
      } else {
        pushToast("error", `还原未完全成功：${errors.join("；")}`);
      }
    } finally {
      setBusyAction(null);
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
        `已启动 ${report.recommendedLanguage} 防泄露隔离 ${browserName} 窗口`,
      );
    } catch (err) {
      pushToast("error", formatErrorMessage(err));
    } finally {
      setBusyAction(null);
    }
  };

  const allMatched = Boolean(
    report && report.matchedCount === report.totalCount,
  );
  const canFixAny = Boolean(
    report &&
      ((!report.timezoneMatch && report.targetWindowsTimezone) ||
        (!report.geoMatch && report.targetGeoId !== null) ||
        !report.localeMatch ||
        !report.languageMatch ||
        !report.clockMatch ||
        !report.dnsLeakProtectionEnabled),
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

  const formatOffsetText = (offsetSec: number | null) => {
    if (offsetSec === null) return "未获取服务端时间";
    if (Math.abs(offsetSec) <= 2) return `已同步 (误差 ${offsetSec}s)`;
    return `${offsetSec > 0 ? "快" : "慢"} ${Math.abs(offsetSec)}s`;
  };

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
                代理环境一致性检测
              </h2>
              {report && !checking && (
                <span
                  className={`inline-flex items-center gap-1 rounded-full px-2.5 py-0.5 text-[10px] font-semibold ${
                    allMatched
                      ? "bg-emerald-500/12 text-emerald-600 dark:text-emerald-400"
                      : "bg-amber-500/12 text-amber-600 dark:text-amber-400"
                  }`}
                >
                  {allMatched ? (
                    <CheckCircle2 className="h-3 w-3" />
                  ) : (
                    <AlertTriangle className="h-3 w-3" />
                  )}
                  <span>
                    {allMatched
                      ? "100% 全部一致"
                      : `${report.matchedCount}/${report.totalCount} 项一致 (${report.score}%)`}
                  </span>
                </span>
              )}
            </div>
            <p className="text-[11px] text-slate-400">
              对齐 Windows 时区、国家地区、区域格式、首选语言、网络时钟与 DNS 防泄露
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
            <span>{allMatched ? "已全部对齐" : "一键全量对齐"}</span>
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
                ? "修改系统时区或同步系统时钟需要管理员权限，提权后即可一键完成全量对齐。"
                : "当前为普通用户权限：可修改国家地区、区域格式、首选语言与 DNS 策略；修改系统时区与同步时钟需管理员权限。"}
            </span>
          </div>
          <button
            type="button"
            onClick={() => setShowTunPrivilegeModal(true)}
            className="shrink-0 rounded-full bg-amber-500 px-3 py-1 text-[11px] font-semibold text-white transition hover:bg-amber-600 cursor-pointer"
          >
            去提权
          </button>
        </div>
      )}

      {/* 2. 出口档案 & 一致度 Hero 卡 */}
      {!connected ? (
        <div className="flex items-center justify-between gap-3 rounded-[24px] bg-white px-4 py-3.5 shadow-[0_2px_16px_rgba(15,23,42,0.03)] ring-1 ring-black/[0.04] dark:bg-[#14171F] dark:ring-white/[0.06]">
          <div className="flex items-center gap-3">
            <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-full bg-slate-100 text-slate-400 dark:bg-white/[0.06]">
              <Globe className="h-4.5 w-4.5" />
            </div>
            <div>
              <div className="text-xs font-semibold text-slate-800 dark:text-slate-100">
                当前未连接代理节点
              </div>
              <div className="text-[11px] text-slate-400">
                已读取本机 Windows 当前环境状态；连接节点后即可探测出口 IP 并执行全量环境对齐。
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
      ) : checking && !report ? (
        <div className="flex items-center gap-2.5 rounded-[24px] bg-white px-4 py-3.5 text-xs text-slate-600 shadow-[0_2px_16px_rgba(15,23,42,0.03)] ring-1 ring-black/[0.04] dark:bg-[#14171F] dark:text-slate-300 dark:ring-white/[0.06]">
          <Loader2 className="h-4 w-4 shrink-0 animate-spin text-blue-500" />
          <span>正在经由本地代理探测出口 IP 归属地、ISP 与服务端 UTC 时钟...</span>
        </div>
      ) : errorMsg ? (
        <div className="flex items-center justify-between gap-2 rounded-[24px] bg-rose-50 px-4 py-3 text-xs text-rose-700 ring-1 ring-rose-500/20 dark:bg-rose-950/30 dark:text-rose-300">
          <span className="truncate">{errorMsg}</span>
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
                {report.proxyGeo.isp && (
                  <span className="truncate rounded-full bg-blue-500/10 px-2 py-0.5 text-[10px] font-medium text-blue-600 dark:text-blue-300">
                    {report.proxyGeo.isp}
                  </span>
                )}
              </div>
              <div className="mt-0.5 truncate text-[11px] text-slate-500 dark:text-slate-400">
                {locationText || "未知地区"} · 数据源 {report.proxyGeo.provider}
              </div>
            </div>
          </div>

          <div className="flex items-center gap-2">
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

            <div
              className={`rounded-full px-3 py-1 font-mono text-xs font-bold ${
                allMatched
                  ? "bg-emerald-500/12 text-emerald-600 dark:text-emerald-400"
                  : "bg-amber-500/12 text-amber-600 dark:text-amber-400"
              }`}
            >
              {report.score}%
            </div>
          </div>
        </div>
      ) : null}

      {/* 3. 6 项环境一致性 Bento 网格 */}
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
                <StatusBadge ok={report.timezoneMatch} />
              )}
            </div>
            <div className="space-y-1.5 text-[11px]">
              <InfoRow
                label="本机当前"
                value={localEnv?.windowsTimezone ?? "读取中..."}
              />
              <InfoRow
                label="代理目标"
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
              label="修复时区"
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
              {report && <StatusBadge ok={report.geoMatch} />}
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
                label="代理目标"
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
              label="修复地区"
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
              {report && <StatusBadge ok={report.localeMatch} />}
            </div>
            <div className="space-y-1.5 text-[11px]">
              <InfoRow
                label="本机当前"
                value={localEnv?.localeName ?? "读取中..."}
              />
              <InfoRow
                label="代理推荐"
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
              label="修复格式"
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
              {report && <StatusBadge ok={report.languageMatch} />}
            </div>
            <div className="space-y-1.5 text-[11px]">
              <InfoRow
                label="本机首选"
                value={localEnv?.languages[0] ?? "读取中..."}
              />
              <InfoRow
                label="代理推荐"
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
              label="修复语言"
            />
          )}
        </div>

        {/* 5. 系统网络时钟 */}
        <div className="flex flex-col justify-between rounded-[22px] bg-white p-3.5 shadow-[0_2px_12px_rgba(15,23,42,0.02)] ring-1 ring-black/[0.04] dark:bg-[#14171F] dark:ring-white/[0.06]">
          <div>
            <div className="mb-2.5 flex items-center justify-between">
              <div className="flex items-center gap-1.5 text-xs font-semibold text-slate-800 dark:text-slate-100">
                <Timer className="h-3.5 w-3.5 text-cyan-500" />
                <span>系统网络时钟</span>
              </div>
              {report && (
                <StatusBadge
                  ok={report.clockMatch}
                  okText={report.clockOffsetSec === null ? "未校验" : "已同步"}
                  badText="偏差过大"
                />
              )}
            </div>
            <div className="space-y-1.5 text-[11px]">
              <InfoRow
                label="UTC 偏差"
                value={
                  report ? formatOffsetText(report.clockOffsetSec) : "—"
                }
              />
              <InfoRow
                label="校验阈值"
                value="±30 秒内（防时间漂移扣分）"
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
          {report && !report.clockMatch && (
            <FixButton
              loading={busyAction === "fix-clock"}
              disabled={busyAction !== null}
              onClick={() => void applyFix("fix-clock")}
              label="校准时钟"
            />
          )}
        </div>

        {/* 6. DNS 防泄露策略 */}
        <div className="flex flex-col justify-between rounded-[22px] bg-white p-3.5 shadow-[0_2px_12px_rgba(15,23,42,0.02)] ring-1 ring-black/[0.04] dark:bg-[#14171F] dark:ring-white/[0.06]">
          <div>
            <div className="mb-2.5 flex items-center justify-between">
              <div className="flex items-center gap-1.5 text-xs font-semibold text-slate-800 dark:text-slate-100">
                <Shield className="h-3.5 w-3.5 text-indigo-500" />
                <span>DNS 防泄露策略</span>
              </div>
              <StatusBadge
                ok={dnsLeakProtection}
                okText="已保护"
                badText="有泄露风险"
              />
            </div>
            <div className="space-y-1.5 text-[11px]">
              <InfoRow
                label="当前模式"
                value={
                  dnsLeakProtection
                    ? "未知尾部域名直走远程 DoH"
                    : "启用 500ms 国内探测 (可能泄露)"
                }
              />
              <InfoRow
                label="远程解析"
                value="https://1.1.1.1 (经代理出口)"
                muted
              />
              <InfoRow
                label="TUN IPv6"
                value="公网 AAAA 空响应防双栈泄露"
                muted
              />
            </div>
          </div>
          {!dnsLeakProtection && (
            <FixButton
              loading={busyAction === "fix-dns"}
              disabled={busyAction !== null}
              onClick={() => void applyFix("fix-dns")}
              label="立即开启防泄露"
            />
          )}
        </div>
      </div>

      {/* 4. 隔离防泄露浏览器启动器 */}
      <div className="rounded-[24px] bg-white p-4 shadow-[0_2px_16px_rgba(15,23,42,0.03)] ring-1 ring-black/[0.04] dark:bg-[#14171F] dark:ring-white/[0.06]">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <div className="flex items-center gap-2 text-xs font-bold text-slate-900 dark:text-white">
              <ShieldCheck className="h-4 w-4 text-emerald-500" />
              <span>隔离防泄露浏览器启动器</span>
            </div>
            <div className="mt-1.5 flex flex-wrap gap-1.5">
              {[
                `语言 ${report?.recommendedLanguage ?? "自动对齐"}`,
                "WebRTC 禁裸 UDP",
                "禁止网站定位 API",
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
                按 {report?.recommendedLanguage ?? "目标语言"} 启动防泄露{" "}
                {browserLabel}
              </span>
            </button>
          </div>
        </div>

        <p className="mt-3 text-[11px] leading-relaxed text-slate-400 dark:text-slate-500">
          提示：调整国家/地区、区域格式与首选语言无需重启；修改系统时区后，已打开的浏览器需完全退出并重启，网页 JS 才会刷新为新时区。此外，跨国往返延迟（RTT）与远端 Linux 节点的 TCP 协议栈指纹属于代理服务器固有物理特征，客户端无法伪造；若部分网站（如 whoer）与主流 IP 库的美国城市定位相差 1~2 小时，可使用上方「目标时区微调」切换对应城市时区。
        </p>
      </div>
    </div>
  );
}

function StatusBadge({
  ok,
  okText = "一致",
  badText = "不一致",
}: {
  ok: boolean;
  okText?: string;
  badText?: string;
}) {
  return (
    <span
      className={`rounded-full px-2 py-0.5 text-[10px] font-semibold ${
        ok
          ? "bg-emerald-500/12 text-emerald-600 dark:text-emerald-400"
          : "bg-amber-500/12 text-amber-600 dark:text-amber-400"
      }`}
    >
      {ok ? okText : badText}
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
