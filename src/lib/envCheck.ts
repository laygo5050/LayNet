import type {
  ClockCheckStatus,
  ConfigMutationStatus,
  EnvCheckReport,
  EvidenceStatus,
  PolicyStatus,
  ProxyGeoInfo,
  SystemEnvBackup,
  SystemEnvInfo,
} from "../types/proxy";
import { fetchProxyProbe, type ProxyProbeResult } from "./tauriBridge";

export const IANA_TO_WINDOWS_TZ: Record<string, string> = {
  // UTC / GMT
  UTC: "UTC",
  "Etc/UTC": "UTC",
  "Etc/GMT": "UTC",
  "Atlantic/Reykjavik": "Greenwich Standard Time",

  // Americas — US & Canada
  "America/New_York": "Eastern Standard Time",
  "America/Detroit": "Eastern Standard Time",
  "America/Toronto": "Eastern Standard Time",
  "America/Montreal": "Eastern Standard Time",
  "America/Indiana/Indianapolis": "US Eastern Standard Time",
  "America/Chicago": "Central Standard Time",
  "America/Winnipeg": "Central Standard Time",
  "America/Mexico_City": "Central Standard Time (Mexico)",
  "America/Monterrey": "Central Standard Time (Mexico)",
  "America/Denver": "Mountain Standard Time",
  "America/Edmonton": "Mountain Standard Time",
  "America/Phoenix": "US Mountain Standard Time",
  "America/Los_Angeles": "Pacific Standard Time",
  "America/Vancouver": "Pacific Standard Time",
  "America/Tijuana": "Pacific Standard Time (Mexico)",
  "America/Anchorage": "Alaskan Standard Time",
  "Pacific/Honolulu": "Hawaiian Standard Time",
  "America/Halifax": "Atlantic Standard Time",
  "America/St_Johns": "Newfoundland Standard Time",

  // Americas — Latin America
  "America/Bogota": "SA Pacific Standard Time",
  "America/Lima": "SA Pacific Standard Time",
  "America/Santiago": "Pacific SA Standard Time",
  "America/Argentina/Buenos_Aires": "Argentina Standard Time",
  "America/Sao_Paulo": "E. South America Standard Time",
  "America/Caracas": "Venezuela Standard Time",

  // Europe
  "Europe/London": "GMT Standard Time",
  "Europe/Dublin": "GMT Standard Time",
  "Europe/Lisbon": "GMT Standard Time",
  "Europe/Paris": "Romance Standard Time",
  "Europe/Brussels": "Romance Standard Time",
  "Europe/Madrid": "Romance Standard Time",
  "Europe/Copenhagen": "Romance Standard Time",
  "Europe/Berlin": "W. Europe Standard Time",
  "Europe/Frankfurt": "W. Europe Standard Time",
  "Europe/Amsterdam": "W. Europe Standard Time",
  "Europe/Zurich": "W. Europe Standard Time",
  "Europe/Vienna": "W. Europe Standard Time",
  "Europe/Rome": "W. Europe Standard Time",
  "Europe/Stockholm": "W. Europe Standard Time",
  "Europe/Oslo": "W. Europe Standard Time",
  "Europe/Luxembourg": "W. Europe Standard Time",
  "Europe/Warsaw": "Central European Standard Time",
  "Europe/Prague": "Central Europe Standard Time",
  "Europe/Budapest": "Central Europe Standard Time",
  "Europe/Helsinki": "FLE Standard Time",
  "Europe/Kiev": "FLE Standard Time",
  "Europe/Kyiv": "FLE Standard Time",
  "Europe/Bucharest": "GTB Standard Time",
  "Europe/Athens": "GTB Standard Time",
  "Europe/Sofia": "FLE Standard Time",
  "Europe/Istanbul": "Turkey Standard Time",
  "Europe/Moscow": "Russian Standard Time",

  // Asia — East & Southeast
  "Asia/Shanghai": "China Standard Time",
  "Asia/Chongqing": "China Standard Time",
  "Asia/Harbin": "China Standard Time",
  "Asia/Urumqi": "China Standard Time",
  "Asia/Hong_Kong": "China Standard Time",
  "Asia/Macau": "China Standard Time",
  "Asia/Taipei": "Taipei Standard Time",
  "Asia/Tokyo": "Tokyo Standard Time",
  "Asia/Seoul": "Korea Standard Time",
  "Asia/Singapore": "Singapore Standard Time",
  "Asia/Kuala_Lumpur": "Singapore Standard Time",
  "Asia/Manila": "Singapore Standard Time",
  "Asia/Bangkok": "SE Asia Standard Time",
  "Asia/Ho_Chi_Minh": "SE Asia Standard Time",
  "Asia/Jakarta": "SE Asia Standard Time",
  "Asia/Phnom_Penh": "SE Asia Standard Time",

  // Asia — South & Central & Middle East
  "Asia/Kolkata": "India Standard Time",
  "Asia/Calcutta": "India Standard Time",
  "Asia/Dhaka": "Bangladesh Standard Time",
  "Asia/Karachi": "Pakistan Standard Time",
  "Asia/Almaty": "West Asia Standard Time",
  "Asia/Tashkent": "West Asia Standard Time",
  "Asia/Dubai": "Arabian Standard Time",
  "Asia/Muscat": "Arabian Standard Time",
  "Asia/Riyadh": "Arab Standard Time",
  "Asia/Jerusalem": "Israel Standard Time",
  "Asia/Tel_Aviv": "Israel Standard Time",

  // Oceania & Africa
  "Australia/Sydney": "AUS Eastern Standard Time",
  "Australia/Melbourne": "AUS Eastern Standard Time",
  "Australia/Brisbane": "E. Australia Standard Time",
  "Australia/Adelaide": "Cen. Australia Standard Time",
  "Australia/Perth": "W. Australia Standard Time",
  "Pacific/Auckland": "New Zealand Standard Time",
  "Africa/Johannesburg": "South Africa Standard Time",
  "Africa/Cairo": "Egypt Standard Time",
  "Africa/Lagos": "W. Central Africa Standard Time",
};

export interface CountryEnvProfile {
  primary: string;
  label: string;
  accepted: string[];
  geoId: number | null;
  locale: string;
}

const COUNTRY_ENV_MAP: Record<string, CountryEnvProfile> = {
  US: { primary: "en-US", label: "英语 (美国)", accepted: ["en-US", "en"], geoId: 244, locale: "en-US" },
  GB: { primary: "en-GB", label: "英语 (英国)", accepted: ["en-GB", "en"], geoId: 242, locale: "en-GB" },
  CA: { primary: "en-CA", label: "英语 (加拿大)", accepted: ["en-CA", "fr-CA", "en"], geoId: 39, locale: "en-CA" },
  AU: { primary: "en-AU", label: "英语 (澳大利亚)", accepted: ["en-AU", "en"], geoId: 12, locale: "en-AU" },
  NZ: { primary: "en-NZ", label: "英语 (新西兰)", accepted: ["en-NZ", "en"], geoId: 183, locale: "en-NZ" },
  IE: { primary: "en-IE", label: "英语 (爱尔兰)", accepted: ["en-IE", "en"], geoId: 68, locale: "en-IE" },
  SG: { primary: "en-SG", label: "英语 (新加坡)", accepted: ["en-SG", "zh-SG", "en"], geoId: 215, locale: "en-SG" },
  HK: { primary: "zh-HK", label: "繁体中文 (香港)", accepted: ["zh-HK", "en-HK"], geoId: 104, locale: "zh-HK" },
  MO: { primary: "zh-MO", label: "繁体中文 (澳门)", accepted: ["zh-MO", "pt-MO"], geoId: 151, locale: "zh-MO" },
  TW: { primary: "zh-TW", label: "繁体中文 (台湾)", accepted: ["zh-TW"], geoId: 237, locale: "zh-TW" },
  CN: { primary: "zh-CN", label: "简体中文 (中国)", accepted: ["zh-CN"], geoId: 45, locale: "zh-CN" },
  JP: { primary: "ja-JP", label: "日语 (日本)", accepted: ["ja-JP", "ja"], geoId: 122, locale: "ja-JP" },
  KR: { primary: "ko-KR", label: "韩语 (韩国)", accepted: ["ko-KR", "ko"], geoId: 134, locale: "ko-KR" },
  DE: { primary: "de-DE", label: "德语 (德国)", accepted: ["de-DE", "de"], geoId: 94, locale: "de-DE" },
  AT: { primary: "de-AT", label: "德语 (奥地利)", accepted: ["de-AT", "de"], geoId: 14, locale: "de-AT" },
  CH: { primary: "de-CH", label: "德语 (瑞士)", accepted: ["de-CH", "fr-CH", "it-CH", "de"], geoId: 223, locale: "de-CH" },
  FR: { primary: "fr-FR", label: "法语 (法国)", accepted: ["fr-FR", "fr"], geoId: 84, locale: "fr-FR" },
  NL: { primary: "nl-NL", label: "荷兰语 (荷兰)", accepted: ["nl-NL", "nl"], geoId: 176, locale: "nl-NL" },
  BE: { primary: "nl-BE", label: "荷兰语/法语 (比利时)", accepted: ["nl-BE", "fr-BE", "nl", "fr"], geoId: 21, locale: "nl-BE" },
  ES: { primary: "es-ES", label: "西班牙语 (西班牙)", accepted: ["es-ES", "es"], geoId: 217, locale: "es-ES" },
  IT: { primary: "it-IT", label: "意大利语 (意大利)", accepted: ["it-IT", "it"], geoId: 118, locale: "it-IT" },
  PT: { primary: "pt-PT", label: "葡萄牙语 (葡萄牙)", accepted: ["pt-PT", "pt"], geoId: 193, locale: "pt-PT" },
  BR: { primary: "pt-BR", label: "葡萄牙语 (巴西)", accepted: ["pt-BR", "pt"], geoId: 32, locale: "pt-BR" },
  MX: { primary: "es-MX", label: "西班牙语 (墨西哥)", accepted: ["es-MX", "es"], geoId: 166, locale: "es-MX" },
  AR: { primary: "es-AR", label: "西班牙语 (阿根廷)", accepted: ["es-AR", "es"], geoId: 11, locale: "es-AR" },
  RU: { primary: "ru-RU", label: "俄语 (俄罗斯)", accepted: ["ru-RU", "ru"], geoId: 203, locale: "ru-RU" },
  UA: { primary: "uk-UA", label: "乌克兰语 (乌克兰)", accepted: ["uk-UA", "uk"], geoId: 241, locale: "uk-UA" },
  PL: { primary: "pl-PL", label: "波兰语 (波兰)", accepted: ["pl-PL", "pl"], geoId: 191, locale: "pl-PL" },
  SE: { primary: "sv-SE", label: "瑞典语 (瑞典)", accepted: ["sv-SE", "sv"], geoId: 221, locale: "sv-SE" },
  NO: { primary: "nb-NO", label: "挪威语 (挪威)", accepted: ["nb-NO", "nn-NO", "no"], geoId: 177, locale: "nb-NO" },
  FI: { primary: "fi-FI", label: "芬兰语 (芬兰)", accepted: ["fi-FI", "fi"], geoId: 77, locale: "fi-FI" },
  DK: { primary: "da-DK", label: "丹麦语 (丹麦)", accepted: ["da-DK", "da"], geoId: 61, locale: "da-DK" },
  TR: { primary: "tr-TR", label: "土耳其语 (土耳其)", accepted: ["tr-TR", "tr"], geoId: 235, locale: "tr-TR" },
  IN: { primary: "en-IN", label: "英语 (印度)", accepted: ["en-IN", "hi-IN", "en"], geoId: 113, locale: "en-IN" },
  TH: { primary: "th-TH", label: "泰语 (泰国)", accepted: ["th-TH", "th"], geoId: 227, locale: "th-TH" },
  VN: { primary: "vi-VN", label: "越南语 (越南)", accepted: ["vi-VN", "vi"], geoId: 251, locale: "vi-VN" },
  MY: { primary: "ms-MY", label: "马来语 (马来西亚)", accepted: ["ms-MY", "en-MY"], geoId: 167, locale: "ms-MY" },
  ID: { primary: "id-ID", label: "印尼语 (印度尼西亚)", accepted: ["id-ID", "id"], geoId: 111, locale: "id-ID" },
  PH: { primary: "en-PH", label: "英语 (菲律宾)", accepted: ["en-PH", "fil-PH", "en"], geoId: 201, locale: "en-PH" },
  AE: { primary: "ar-AE", label: "阿拉伯语 (阿联酋)", accepted: ["ar-AE", "ar"], geoId: 224, locale: "ar-AE" },
  IL: { primary: "he-IL", label: "希伯来语 (以色列)", accepted: ["he-IL", "he"], geoId: 117, locale: "he-IL" },
  ZA: { primary: "en-ZA", label: "英语 (南非)", accepted: ["en-ZA", "en"], geoId: 209, locale: "en-ZA" },
};

const DEFAULT_COUNTRY_ENV_PROFILE: CountryEnvProfile = {
  primary: "en-US",
  label: "英语 (美国)",
  accepted: ["en-US", "en"],
  geoId: null,
  locale: "en-US",
};

export const COUNTRY_COMMON_TIMEZONES: Record<string, string[]> = {
  US: [
    "America/Los_Angeles",
    "America/Denver",
    "America/Phoenix",
    "America/Chicago",
    "America/New_York",
    "America/Anchorage",
    "Pacific/Honolulu",
  ],
  CA: [
    "America/Vancouver",
    "America/Edmonton",
    "America/Winnipeg",
    "America/Toronto",
    "America/Montreal",
    "America/Halifax",
    "America/St_Johns",
  ],
  AU: [
    "Australia/Perth",
    "Australia/Adelaide",
    "Australia/Brisbane",
    "Australia/Sydney",
    "Australia/Melbourne",
  ],
  MX: ["America/Tijuana", "America/Monterrey", "America/Mexico_City"],
  BR: ["America/Sao_Paulo"],
  RU: ["Europe/Moscow"],
  ID: ["Asia/Jakarta"],
};

export function getCountryTimezoneChoices(
  countryCode: string,
  detectedIana?: string,
): string[] {
  const code = countryCode.trim().toUpperCase();
  const base = COUNTRY_COMMON_TIMEZONES[code] ?? [];
  const merged: string[] = [];
  if (detectedIana && detectedIana.trim()) {
    merged.push(detectedIana.trim());
  }
  for (const tz of base) {
    if (!merged.includes(tz)) {
      merged.push(tz);
    }
  }
  return merged;
}

export function normalizeLanguageTag(tag: string): string {
  const parts = tag
    .trim()
    .replace(/_/g, "-")
    .split("-")
    .map((p) => p.trim())
    .filter(Boolean);
  if (parts.length === 0) return "";

  const primary = parts[0]!.toLowerCase();
  const second = parts[1];
  const third = parts[2];

  // 合并 Windows 常见 Script 子标签（如 zh-Hans-CN -> zh-CN, zh-Hant-TW -> zh-TW）
  if (
    primary === "zh" &&
    second &&
    (second.toLowerCase() === "hans" || second.toLowerCase() === "hant")
  ) {
    if (third && third.length === 2) {
      return `zh-${third.toUpperCase()}`;
    }
    return second.toLowerCase() === "hant" ? "zh-TW" : "zh-CN";
  }

  return parts
    .map((part, idx) => {
      if (idx === 0) return part.toLowerCase();
      if (part.length === 2) return part.toUpperCase();
      if (part.length === 4) {
        return part[0]!.toUpperCase() + part.slice(1).toLowerCase();
      }
      return part;
    })
    .join("-");
}

export function resolveWindowsTimezoneForIana(ianaTimezone: string): string | null {
  const trimmed = ianaTimezone.trim();
  if (!trimmed) return null;
  if (IANA_TO_WINDOWS_TZ[trimmed]) {
    return IANA_TO_WINDOWS_TZ[trimmed]!;
  }
  const lower = trimmed.toLowerCase();
  for (const [key, val] of Object.entries(IANA_TO_WINDOWS_TZ)) {
    if (key.toLowerCase() === lower) {
      return val;
    }
  }
  return null;
}

export function resolveCountryEnvProfile(countryCode: string): CountryEnvProfile {
  const code = countryCode.trim().toUpperCase();
  return COUNTRY_ENV_MAP[code] ?? DEFAULT_COUNTRY_ENV_PROFILE;
}

export function resolveLanguageProfileForCountry(countryCode: string): {
  primary: string;
  label: string;
  accepted: string[];
} {
  const profile = resolveCountryEnvProfile(countryCode);
  return {
    primary: profile.primary,
    label: profile.label,
    accepted: profile.accepted,
  };
}

export interface EvaluateEnvOptions {
  overrideIanaTimezone?: string | null;
  dnsLeakProtectionEnabled?: boolean;
  dnsPolicyStatus?: PolicyStatus;
  dnsEvidenceStatus?: EvidenceStatus;
  dnsEvidenceReason?: string;
  sampledAtMs?: number;
  nowUtcMs?: number;
}

export type EnvFixMode =
  | "fix-all"
  | "fix-tz"
  | "fix-geo"
  | "fix-locale"
  | "fix-lang"
  | "fix-clock"
  | "fix-dns";

export interface ApplicableManualFixes {
  needTz: boolean;
  needGeo: boolean;
  needLocale: boolean;
  needLang: boolean;
  needClock: boolean;
  needDns: boolean;
  hasAny: boolean;
}

export function getApplicableManualFixes(
  report: EnvCheckReport | null,
  mode: EnvFixMode,
  options?: { dnsLeakProtectionEnabled?: boolean },
): ApplicableManualFixes {
  const dnsOff =
    options?.dnsLeakProtectionEnabled === false ||
    (options?.dnsLeakProtectionEnabled == null &&
      report?.dnsPolicyStatus === "disabled");
  const needDns =
    (mode === "fix-dns" || mode === "fix-all") &&
    dnsOff &&
    (mode === "fix-dns" ||
      report != null ||
      options?.dnsLeakProtectionEnabled === false);
  if (!report) {
    return {
      needTz: false,
      needGeo: false,
      needLocale: false,
      needLang: false,
      needClock: false,
      needDns,
      hasAny: needDns,
    };
  }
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
    (mode === "fix-all" || mode === "fix-lang") &&
    report.languageMatch === false;
  // 只有确认偏差超出 ±30s（mismatched）时才允许校时；unverified (clockMatch === null) 绝不触发校时
  const needClock =
    (mode === "fix-all" || mode === "fix-clock") &&
    report.clockStatus === "mismatched";
  return {
    needTz,
    needGeo,
    needLocale,
    needLang,
    needClock,
    needDns,
    hasAny:
      needTz || needGeo || needLocale || needLang || needClock || needDns,
  };
}

export function describeDnsMutationToast(
  status: ConfigMutationStatus,
  enabling: boolean,
): { type: "success" | "error" | "info"; message: string } {
  switch (status) {
    case "applied":
      return {
        type: "success",
        message: enabling ? "已启用 DNS 防泄露保护" : "已关闭 DNS 防泄露保护",
      };
    case "saved_offline":
      return {
        type: "success",
        message: enabling
          ? "DNS 防泄露已保存，下次连接生效"
          : "DNS 防泄露关闭已保存，下次连接生效",
      };
    case "unchanged":
      return { type: "info", message: "DNS 防泄露策略没有变化" };
    case "rolled_back":
      return {
        type: "error",
        message: "DNS 防泄露未启用：配置已回滚，仍按上一生效策略运行",
      };
    case "failed":
      return { type: "error", message: "DNS 防泄露未能启用" };
    case "cancelled":
      return { type: "info", message: "DNS 防泄露操作已取消" };
    case "superseded":
      return { type: "info", message: "DNS 防泄露操作已被新的配置请求取代" };
    case "needs_confirmation":
      return { type: "info", message: "DNS 防泄露操作未执行" };
  }
}

export function summarizeEnvFixToast(input: {
  mode: EnvFixMode;
  successes: string[];
  failures: string[];
  fallbackSuccess?: string;
}): { type: "success" | "error" | "info"; message: string } {
  if (input.failures.length > 0 && input.successes.length > 0) {
    return {
      type: "error",
      message: `部分操作成功（${input.successes.join("、")}），失败项：${input.failures.join("；")}`,
    };
  }
  if (input.failures.length > 0) {
    return { type: "error", message: input.failures.join("；") };
  }
  if (input.mode === "fix-dns" && input.successes.length === 1) {
    return { type: "success", message: input.successes[0]! };
  }
  if (input.successes.length === 0) {
    return { type: "info", message: "当前无可执行的变更项，或相关项尚未完成校验" };
  }
  return {
    type: "success",
    message: input.fallbackSuccess ?? input.successes.join("、"),
  };
}

export interface EnvProbeCoordinator {
  begin: (contextKey: string) => number;
  canCommit: (seq: number, contextKey: string) => boolean;
  invalidate: () => number;
  currentSeq: () => number;
  currentContextKey: () => string | null;
}

/**
 * 为每轮异步探测分配递增序号并绑定上下文（连接态/模式/节点/自动优选/配置版本），
 * 防止慢请求回写覆盖新请求，或在断开/切换/卸载后写入过期结论。
 */
export function createEnvProbeCoordinator(): EnvProbeCoordinator {
  let activeSeq = 0;
  let activeContextKey: string | null = null;
  let disposed = false;

  return {
    begin(contextKey: string): number {
      disposed = false;
      activeSeq += 1;
      activeContextKey = contextKey;
      return activeSeq;
    },
    canCommit(seq: number, contextKey: string): boolean {
      return !disposed && seq === activeSeq && contextKey === activeContextKey;
    },
    invalidate(): number {
      activeSeq += 1;
      activeContextKey = null;
      return activeSeq;
    },
    currentSeq(): number {
      return activeSeq;
    },
    currentContextKey(): string | null {
      return activeContextKey;
    },
  };
}

export function createSystemEnvBackup(env: SystemEnvInfo): SystemEnvBackup {
  return {
    windowsTimezone: env.windowsTimezone,
    languages: env.languages,
    geoId: env.geoId ?? null,
    geoCountryCode: env.geoCountryCode ?? null,
    localeName: env.localeName ?? null,
    savedAt: Date.now(),
  };
}

export function evaluateEnvConsistency(
  proxyGeo: ProxyGeoInfo,
  localEnv: SystemEnvInfo,
  options: EvaluateEnvOptions = {},
): EnvCheckReport {
  const effectiveIanaTimezone =
    options.overrideIanaTimezone && options.overrideIanaTimezone.trim()
      ? options.overrideIanaTimezone.trim()
      : proxyGeo.ianaTimezone;

  const targetWindowsTimezone = resolveWindowsTimezoneForIana(
    effectiveIanaTimezone,
  );
  const timezoneMatch =
    targetWindowsTimezone !== null &&
    localEnv.windowsTimezone.trim().toLowerCase() ===
      targetWindowsTimezone.trim().toLowerCase();

  const envProfile = resolveCountryEnvProfile(proxyGeo.countryCode);
  const targetCountryCode = proxyGeo.countryCode.trim().toUpperCase();
  const targetGeoId = envProfile.geoId ?? null;
  const geoMatch =
    (targetGeoId !== null && localEnv.geoId === targetGeoId) ||
    (Boolean(localEnv.geoCountryCode) &&
      localEnv.geoCountryCode!.trim().toUpperCase() === targetCountryCode);

  const recommendedLocale = envProfile.locale;
  const localLocaleNormalized = localEnv.localeName
    ? normalizeLanguageTag(localEnv.localeName)
    : "";
  const recommendedLocaleNormalized = normalizeLanguageTag(recommendedLocale);
  const localeMatch =
    localLocaleNormalized !== "" &&
    localLocaleNormalized.toLowerCase() ===
      recommendedLocaleNormalized.toLowerCase();

  const localPrimaryRaw = localEnv.languages[0]?.trim() ?? "";
  const localPrimaryNormalized = localPrimaryRaw
    ? normalizeLanguageTag(localPrimaryRaw)
    : "";
  const acceptedNormalized = envProfile.accepted.map(normalizeLanguageTag);
  const languageMatch: boolean | null =
    localPrimaryNormalized === ""
      ? null
      : acceptedNormalized.some(
          (acc) => acc.toLowerCase() === localPrimaryNormalized.toLowerCase(),
        );

  const displayLanguageRaw = localEnv.displayLanguages?.[0]?.trim() ?? "";
  const displayLanguageNormalized = displayLanguageRaw
    ? normalizeLanguageTag(displayLanguageRaw)
    : "";
  const displayLanguageMatch =
    displayLanguageNormalized === ""
      ? null
      : acceptedNormalized.some(
          (acc) => acc.toLowerCase() === displayLanguageNormalized.toLowerCase(),
        );

  // 优先锁定样本采集时的时间戳，禁止重绘或切换参数时用当前时间重新与旧服务端时间求差
  const sampledAt =
    typeof proxyGeo.sampledAt === "number" && Number.isFinite(proxyGeo.sampledAt)
      ? proxyGeo.sampledAt
      : typeof options.sampledAtMs === "number" &&
          Number.isFinite(options.sampledAtMs)
        ? options.sampledAtMs
        : typeof options.nowUtcMs === "number" &&
            Number.isFinite(options.nowUtcMs)
          ? options.nowUtcMs
          : null;

  let clockOffsetSec: number | null = null;
  let clockStatus: ClockCheckStatus = "unverified";
  let clockMatch: boolean | null = null;
  let clockSampledAt: number | null = sampledAt;
  let clockReason =
    "缺少或无法解析服务端 HTTP Date 响应头，未校验时钟偏差";

  if (
    sampledAt !== null &&
    typeof proxyGeo.serverUtcMs === "number" &&
    Number.isFinite(proxyGeo.serverUtcMs) &&
    proxyGeo.serverUtcMs > 0
  ) {
    const compareNowMs = sampledAt;
    clockSampledAt = compareNowMs;
    clockOffsetSec = Math.round((compareNowMs - proxyGeo.serverUtcMs) / 1000);
    if (Math.abs(clockOffsetSec) <= 30) {
      clockStatus = "matched";
      clockMatch = true;
      clockReason = `采样时刻本地与服务端 UTC 偏差 ${clockOffsetSec}s（在 ±30s 参考阈值内）`;
    } else {
      clockStatus = "mismatched";
      clockMatch = false;
      clockReason = `采样时刻本地与服务端 UTC 偏差 ${clockOffsetSec > 0 ? "+" : ""}${clockOffsetSec}s，超出 ±30s 参考阈值`;
    }
  }

  const dnsLeakProtectionEnabled = options.dnsLeakProtectionEnabled ?? true;
  const dnsPolicyStatus: PolicyStatus =
    options.dnsPolicyStatus ??
    (dnsLeakProtectionEnabled ? "enabled" : "disabled");
  const dnsEvidenceStatus: EvidenceStatus =
    options.dnsEvidenceStatus ?? "unverified";
  const dnsEvidenceReason =
    options.dnsEvidenceReason ??
    "仅已读取策略配置，尚未对实际 DNS 解析器路径完成受控验证";

  return {
    proxyGeo,
    localEnv,
    sampledAt,
    effectiveIanaTimezone,
    targetWindowsTimezone,
    timezoneMatch,
    targetGeoId,
    targetCountryCode,
    geoMatch,
    recommendedLocale,
    localeMatch,
    recommendedLanguage: envProfile.primary,
    recommendedLanguageLabel: envProfile.label,
    acceptedLanguages: envProfile.accepted,
    localPrimaryLanguage: localPrimaryRaw || "未设置",
    languageMatch,
    displayLanguageMatch,
    displayLanguage: displayLanguageRaw || undefined,
    autoTimezoneWarning: localEnv.autoTimezone === "enabled",
    systemLocaleName: localEnv.systemLocaleName ?? null,
    ansiCodePage: localEnv.ansiCodePage ?? null,
    locationConsent: localEnv.locationConsent ?? "unknown",
    clockOffsetSec,
    clockStatus,
    clockMatch,
    clockSampledAt,
    clockReason,
    dnsPolicyStatus,
    dnsEvidenceStatus,
    dnsEvidenceReason,
    dnsLeakProtectionEnabled,
  };
}

export type GeoProviderName = "ipwho.is" | "ipapi.co" | "ipinfo.io";

export function parseGeoProviderResponse(
  provider: GeoProviderName,
  rawJson: string,
): ProxyGeoInfo | null {
  let data: Record<string, unknown>;
  try {
    const parsed = JSON.parse(rawJson);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return null;
    }
    data = parsed as Record<string, unknown>;
  } catch {
    return null;
  }

  if (provider === "ipwho.is") {
    if (data.success === false) return null;
    const ip = typeof data.ip === "string" ? data.ip.trim() : "";
    const countryCode =
      typeof data.country_code === "string" ? data.country_code.trim().toUpperCase() : "";
    const countryName =
      typeof data.country === "string" ? data.country.trim() : countryCode;
    const tzObj =
      data.timezone && typeof data.timezone === "object"
        ? (data.timezone as Record<string, unknown>)
        : null;
    const ianaTimezone =
      tzObj && typeof tzObj.id === "string" ? tzObj.id.trim() : "";
    const connObj =
      data.connection && typeof data.connection === "object"
        ? (data.connection as Record<string, unknown>)
        : null;
    const isp =
      connObj && typeof connObj.isp === "string" && connObj.isp.trim()
        ? connObj.isp.trim()
        : connObj && typeof connObj.org === "string" && connObj.org.trim()
          ? connObj.org.trim()
          : undefined;
    if (!ip || !countryCode || !ianaTimezone) return null;
    return {
      ip,
      countryCode,
      countryName,
      region: typeof data.region === "string" ? data.region.trim() : undefined,
      city: typeof data.city === "string" ? data.city.trim() : undefined,
      ...(isp ? { isp } : {}),
      ianaTimezone,
      provider,
    };
  }

  if (provider === "ipapi.co") {
    if (data.error === true) return null;
    const ip = typeof data.ip === "string" ? data.ip.trim() : "";
    const countryCode =
      typeof data.country_code === "string"
        ? data.country_code.trim().toUpperCase()
        : typeof data.country === "string"
          ? data.country.trim().toUpperCase()
          : "";
    const countryName =
      typeof data.country_name === "string"
        ? data.country_name.trim()
        : countryCode;
    const ianaTimezone =
      typeof data.timezone === "string" ? data.timezone.trim() : "";
    const isp =
      typeof data.org === "string" && data.org.trim()
        ? data.org.trim()
        : undefined;
    if (!ip || !countryCode || !ianaTimezone) return null;
    return {
      ip,
      countryCode,
      countryName,
      region: typeof data.region === "string" ? data.region.trim() : undefined,
      city: typeof data.city === "string" ? data.city.trim() : undefined,
      ...(isp ? { isp } : {}),
      ianaTimezone,
      provider,
    };
  }

  // ipinfo.io
  const ip = typeof data.ip === "string" ? data.ip.trim() : "";
  const countryCode =
    typeof data.country === "string" ? data.country.trim().toUpperCase() : "";
  const ianaTimezone =
    typeof data.timezone === "string" ? data.timezone.trim() : "";
  const isp =
    typeof data.org === "string" && data.org.trim()
      ? data.org.trim()
      : undefined;
  if (!ip || !countryCode || !ianaTimezone) return null;
  return {
    ip,
    countryCode,
    countryName: countryCode,
    region: typeof data.region === "string" ? data.region.trim() : undefined,
    city: typeof data.city === "string" ? data.city.trim() : undefined,
    ...(isp ? { isp } : {}),
    ianaTimezone,
    provider,
  };
}

const GEO_PROVIDERS: ReadonlyArray<{
  name: GeoProviderName;
  url: string;
}> = [
  { name: "ipwho.is", url: "https://ipwho.is/" },
  { name: "ipapi.co", url: "https://ipapi.co/json/" },
  { name: "ipinfo.io", url: "https://ipinfo.io/json" },
];

export function parseCloudflareTraceCountry(body: string): string | null {
  for (const line of body.split(/\r?\n/)) {
    const splitAt = line.indexOf("=");
    if (splitAt <= 0) continue;
    const key = line.slice(0, splitAt).trim();
    const value = line.slice(splitAt + 1).trim().toUpperCase();
    if (key === "loc" && /^[A-Z]{2}$/.test(value) && value !== "XX") return value;
  }
  return null;
}

export interface GeoCrossCheckResult {
  status: "consistent" | "conflict" | "insufficient" | "discarded";
  successCount: number;
  countryCodes: string[];
}

const CLOUDFLARE_TRACE_URL = "https://www.cloudflare.com/cdn-cgi/trace";

/** 手动交叉核对。不改变 probeProxyGeo 的「第一个成功即返回」。 */
export async function crossCheckExitCountry(
  fetcher: GeoProbeFetcher,
  isCurrent: () => boolean = () => true,
): Promise<GeoCrossCheckResult> {
  const jobs = [
    ...GEO_PROVIDERS.map(async (provider) => {
      const raw = await fetcher(provider.url);
      const body = typeof raw === "string" ? raw : raw.body;
      return parseGeoProviderResponse(provider.name, body)?.countryCode ?? null;
    }),
    (async () => {
      const raw = await fetcher(CLOUDFLARE_TRACE_URL);
      const body = typeof raw === "string" ? raw : raw.body;
      return parseCloudflareTraceCountry(body);
    })(),
  ];
  const settled = await Promise.all(
    jobs.map(async (job) => {
      try {
        return await job;
      } catch {
        return null;
      }
    }),
  );
  if (!isCurrent()) {
    return { status: "discarded", successCount: 0, countryCodes: [] };
  }
  const countryCodes = settled.filter((code): code is string => Boolean(code));
  const unique = new Set(countryCodes);
  const status =
    countryCodes.length < 2
      ? "insufficient"
      : unique.size === 1
        ? "consistent"
        : "conflict";
  return { status, successCount: countryCodes.length, countryCodes };
}

export type GeoProbeFetcher = (
  url: string,
) => Promise<string | ProxyProbeResult>;

export async function probeProxyGeo(
  fetcher: GeoProbeFetcher = fetchProxyProbe,
  nowFn: () => number = Date.now,
): Promise<ProxyGeoInfo> {
  const errors: string[] = [];
  for (const p of GEO_PROVIDERS) {
    try {
      const raw = await fetcher(p.url);
      const body = typeof raw === "string" ? raw : raw.body;
      const serverDate = typeof raw === "string" ? null : raw.serverDate;
      const parsed = parseGeoProviderResponse(p.name, body);
      if (parsed) {
        parsed.sampledAt = nowFn();
        if (serverDate && serverDate.trim()) {
          const parsedMs = Date.parse(serverDate);
          if (Number.isFinite(parsedMs) && parsedMs > 0) {
            parsed.serverUtcMs = parsedMs;
          }
        }
        return parsed;
      }
      errors.push(`${p.name}: 返回格式无效`);
    } catch (err) {
      errors.push(`${p.name}: ${err instanceof Error ? err.message : String(err)}`);
    }
  }
  throw new Error(
    `无法通过代理探测出口 IP 地区（${errors.join("；")}）`,
  );
}
