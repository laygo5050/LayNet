import assert from "node:assert/strict";
import test from "node:test";
import {
  createEnvProbeCoordinator,
  createSystemEnvBackup,
  describeDnsMutationToast,
  crossCheckExitCountry,
  evaluateEnvConsistency,
  getApplicableManualFixes,
  summarizeEnvFixToast,
  getCountryTimezoneChoices,
  normalizeLanguageTag,
  parseGeoProviderResponse,
  probeProxyGeo,
  resolveCountryEnvProfile,
  resolveWindowsTimezoneForIana,
} from "../lib/envCheck";
import { migratePersistedState } from "../store/useAppStore";

test("normalizeLanguageTag normalizes Windows script subtags and standard BCP-47 casing", () => {
  assert.equal(normalizeLanguageTag("zh-Hans-CN"), "zh-CN");
  assert.equal(normalizeLanguageTag("zh-Hant-TW"), "zh-TW");
  assert.equal(normalizeLanguageTag("zh-Hant-HK"), "zh-HK");
  assert.equal(normalizeLanguageTag("zh-Hans-SG"), "zh-SG");
  assert.equal(normalizeLanguageTag("en_us"), "en-US");
  assert.equal(normalizeLanguageTag("JA-jp"), "ja-JP");
});

test("parseGeoProviderResponse handles ipwho.is, ipapi.co, ipinfo.io with ISP and rejects malformed payloads", () => {
  const ipwho = parseGeoProviderResponse(
    "ipwho.is",
    JSON.stringify({
      success: true,
      ip: "67.200.126.96",
      country: "United States",
      country_code: "us",
      region: "California",
      city: "Los Angeles",
      connection: { isp: "Wave Broadband" },
      timezone: { id: "America/Los_Angeles" },
    }),
  );
  assert.deepEqual(ipwho, {
    ip: "67.200.126.96",
    countryCode: "US",
    countryName: "United States",
    region: "California",
    city: "Los Angeles",
    isp: "Wave Broadband",
    ianaTimezone: "America/Los_Angeles",
    provider: "ipwho.is",
  });

  assert.equal(
    parseGeoProviderResponse("ipwho.is", JSON.stringify({ success: false })),
    null,
  );

  const ipapi = parseGeoProviderResponse(
    "ipapi.co",
    JSON.stringify({
      ip: "1.2.3.4",
      country_code: "JP",
      country_name: "Japan",
      region: "Tokyo",
      city: "Tokyo",
      org: "AS2516 KDDI",
      timezone: "Asia/Tokyo",
    }),
  );
  assert.equal(ipapi?.countryCode, "JP");
  assert.equal(ipapi?.ianaTimezone, "Asia/Tokyo");
  assert.equal(ipapi?.isp, "AS2516 KDDI");
  assert.equal(ipapi?.provider, "ipapi.co");

  const ipinfo = parseGeoProviderResponse(
    "ipinfo.io",
    JSON.stringify({
      ip: "8.8.8.8",
      country: "SG",
      region: "Singapore",
      city: "Singapore",
      org: "AS15169 Google LLC",
      timezone: "Asia/Singapore",
    }),
  );
  assert.equal(ipinfo?.countryCode, "SG");
  assert.equal(ipinfo?.ianaTimezone, "Asia/Singapore");
  assert.equal(ipinfo?.isp, "AS15169 Google LLC");
  assert.equal(ipinfo?.provider, "ipinfo.io");

  assert.equal(parseGeoProviderResponse("ipinfo.io", "not-json"), null);
});

test("probeProxyGeo falls back to secondary providers and parses serverDate into serverUtcMs", async () => {
  const calls: string[] = [];
  const result = await probeProxyGeo(async (url) => {
    calls.push(url);
    if (url.includes("ipwho.is")) {
      throw new Error("rate limited");
    }
    if (url.includes("ipapi.co")) {
      return {
        body: JSON.stringify({ error: true }),
        serverDate: null,
      };
    }
    return {
      body: JSON.stringify({
        ip: "104.22.194.83",
        country: "US",
        region: "California",
        city: "Los Angeles",
        org: "AS13335 Cloudflare",
        timezone: "America/Los_Angeles",
      }),
      serverDate: "Fri, 11 Dec 2026 08:03:23 GMT",
    };
  });

  assert.equal(calls.length, 3);
  assert.equal(result.provider, "ipinfo.io");
  assert.equal(result.countryCode, "US");
  assert.equal(result.ianaTimezone, "America/Los_Angeles");
  assert.equal(result.isp, "AS13335 Cloudflare");
  assert.equal(result.serverUtcMs, Date.parse("Fri, 11 Dec 2026 08:03:23 GMT"));
});

test("resolveCountryEnvProfile provides verified Windows GeoIDs and locales", () => {
  assert.equal(resolveCountryEnvProfile("US").geoId, 244);
  assert.equal(resolveCountryEnvProfile("US").locale, "en-US");
  assert.equal(resolveCountryEnvProfile("CN").geoId, 45);
  assert.equal(resolveCountryEnvProfile("CN").locale, "zh-CN");
  assert.equal(resolveCountryEnvProfile("JP").geoId, 122);
  assert.equal(resolveCountryEnvProfile("JP").locale, "ja-JP");
  assert.equal(resolveCountryEnvProfile("TW").geoId, 237);
  assert.equal(resolveCountryEnvProfile("TW").locale, "zh-TW");
});

test("evaluateEnvConsistency evaluates timezone, GeoID, locale, language, clock drift, and separates DNS policy from evidence", () => {
  assert.equal(
    resolveWindowsTimezoneForIana("America/Los_Angeles"),
    "Pacific Standard Time",
  );

  const serverUtcMs = Date.parse("2026-12-11T08:00:00Z");
  const usGeo = {
    ip: "67.200.126.96",
    countryCode: "US",
    countryName: "United States",
    city: "Los Angeles",
    ianaTimezone: "America/Los_Angeles",
    serverUtcMs,
    sampledAt: serverUtcMs + 95_000,
    provider: "ipwho.is",
  };

  // China PC vs US proxy + large clock drift + DNS leak protection off
  const mismatchReport = evaluateEnvConsistency(
    usGeo,
    {
      windowsTimezone: "China Standard Time",
      languages: ["zh-Hans-CN", "en-US"],
      geoId: 45,
      geoCountryCode: "CN",
      localeName: "zh-CN",
      detectedBrowser: "Chrome",
    },
    {
      dnsLeakProtectionEnabled: false,
      dnsPolicyStatus: "disabled",
      dnsEvidenceStatus: "unverified",
    },
  );
  assert.equal(mismatchReport.targetWindowsTimezone, "Pacific Standard Time");
  assert.equal(mismatchReport.timezoneMatch, false);
  assert.equal(mismatchReport.targetGeoId, 244);
  assert.equal(mismatchReport.geoMatch, false);
  assert.equal(mismatchReport.recommendedLocale, "en-US");
  assert.equal(mismatchReport.localeMatch, false);
  assert.equal(mismatchReport.recommendedLanguage, "en-US");
  assert.equal(mismatchReport.languageMatch, false);
  assert.equal(mismatchReport.clockOffsetSec, 95);
  assert.equal(mismatchReport.clockStatus, "mismatched");
  assert.equal(mismatchReport.clockMatch, false);
  assert.equal(mismatchReport.dnsLeakProtectionEnabled, false);
  assert.equal(mismatchReport.dnsPolicyStatus, "disabled");
  assert.equal(mismatchReport.dnsEvidenceStatus, "unverified");
  assert.equal("score" in mismatchReport, false);

  // After full alignment & clock within 30s, DNS policy enabled does not fabricate verified evidence
  const matchedReport = evaluateEnvConsistency(
    { ...usGeo, sampledAt: serverUtcMs + 12_000 },
    {
      windowsTimezone: "Pacific Standard Time",
      languages: ["en-US", "zh-Hans-CN"],
      geoId: 244,
      geoCountryCode: "US",
      localeName: "en-US",
      detectedBrowser: "Chrome",
    },
    {
      dnsLeakProtectionEnabled: true,
      dnsPolicyStatus: "enabled",
      dnsEvidenceStatus: "unverified",
    },
  );
  assert.equal(matchedReport.timezoneMatch, true);
  assert.equal(matchedReport.geoMatch, true);
  assert.equal(matchedReport.localeMatch, true);
  assert.equal(matchedReport.languageMatch, true);
  assert.equal(matchedReport.clockOffsetSec, 12);
  assert.equal(matchedReport.clockStatus, "matched");
  assert.equal(matchedReport.clockMatch, true);
  assert.equal(matchedReport.dnsPolicyStatus, "enabled");
  assert.equal(matchedReport.dnsEvidenceStatus, "unverified");

  // Override IANA timezone does not recompute clock offset with Date.now()
  const overrideReport = evaluateEnvConsistency(
    { ...usGeo, sampledAt: serverUtcMs },
    {
      windowsTimezone: "Pacific Standard Time",
      languages: ["en-US"],
      geoId: 244,
      geoCountryCode: "US",
      localeName: "en-US",
      detectedBrowser: "Chrome",
    },
    {
      overrideIanaTimezone: "America/Chicago",
      dnsLeakProtectionEnabled: false,
      nowUtcMs: serverUtcMs + 999_000,
    },
  );
  assert.equal(overrideReport.effectiveIanaTimezone, "America/Chicago");
  assert.equal(overrideReport.targetWindowsTimezone, "Central Standard Time");
  assert.equal(overrideReport.timezoneMatch, false);
  assert.equal(overrideReport.clockOffsetSec, 0);
  assert.equal(overrideReport.clockStatus, "matched");

  // Multi-timezone choices include detected timezone first without duplicates
  const choices = getCountryTimezoneChoices("US", "America/Los_Angeles");
  assert.equal(choices[0], "America/Los_Angeles");
  assert.ok(choices.includes("America/Chicago"));
  assert.equal(new Set(choices).size, choices.length);
});

test("clock drift handles missing/invalid Date as unverified (null) and enforces +/-30s threshold without triggering clock sync", async () => {
  const baseLocal = {
    windowsTimezone: "Pacific Standard Time",
    languages: ["en-US"],
    geoId: 244,
    geoCountryCode: "US",
    localeName: "en-US",
    detectedBrowser: "Chrome",
  };

  // Missing HTTP Date via probeProxyGeo
  const noDateGeo = await probeProxyGeo(
    async () => ({
      body: JSON.stringify({
        success: true,
        ip: "1.2.3.4",
        country: "United States",
        country_code: "US",
        timezone: { id: "America/Los_Angeles" },
      }),
      serverDate: null,
    }),
    () => 1_760_000_000_000,
  );
  assert.equal(noDateGeo.serverUtcMs, undefined);
  assert.equal(noDateGeo.sampledAt, 1_760_000_000_000);
  const noDateReport = evaluateEnvConsistency(noDateGeo, baseLocal);
  assert.equal(noDateReport.clockOffsetSec, null);
  assert.equal(noDateReport.clockStatus, "unverified");
  assert.equal(noDateReport.clockMatch, null);
  assert.equal(getApplicableManualFixes(noDateReport, "fix-all").needClock, false);
  assert.equal(getApplicableManualFixes(noDateReport, "fix-clock").needClock, false);

  // Invalid HTTP Date via probeProxyGeo
  const badDateGeo = await probeProxyGeo(
    async () => ({
      body: JSON.stringify({
        success: true,
        ip: "1.2.3.4",
        country: "United States",
        country_code: "US",
        timezone: { id: "America/Los_Angeles" },
      }),
      serverDate: "not-a-valid-http-date",
    }),
    () => 1_760_000_000_000,
  );
  assert.equal(badDateGeo.serverUtcMs, undefined);
  const badDateReport = evaluateEnvConsistency(badDateGeo, baseLocal);
  assert.equal(badDateReport.clockStatus, "unverified");
  assert.equal(badDateReport.clockMatch, null);
  assert.equal(getApplicableManualFixes(badDateReport, "fix-all").needClock, false);

  // Threshold boundaries: +30s, -30s matched; +31s, -31s mismatched
  const serverUtcMs = Date.parse("2026-12-11T08:00:00Z");
  for (const [offsetSec, expectedStatus] of [
    [30, "matched"],
    [-30, "matched"],
    [31, "mismatched"],
    [-31, "mismatched"],
  ] as const) {
    const rep = evaluateEnvConsistency(
      {
        ...noDateGeo,
        serverUtcMs,
        sampledAt: serverUtcMs + offsetSec * 1000,
      },
      baseLocal,
    );
    assert.equal(rep.clockOffsetSec, offsetSec);
    assert.equal(rep.clockStatus, expectedStatus);
    assert.equal(rep.clockMatch, expectedStatus === "matched");
    assert.equal(
      getApplicableManualFixes(rep, "fix-all").needClock,
      expectedStatus === "mismatched",
    );
  }
});

test("createEnvProbeCoordinator discards late probe A when probe B starts, and invalidates on disconnect/node switch/unmount", async () => {
  const coord = createEnvProbeCoordinator();
  const committed: string[] = [];

  const runProbe = async (
    label: string,
    ctx: string,
    delayMs: number,
  ) => {
    const seq = coord.begin(ctx);
    await new Promise((r) => setTimeout(r, delayMs));
    if (coord.canCommit(seq, ctx)) {
      committed.push(label);
    }
  };

  // Probe A is slower than Probe B on a newer context -> only B commits
  const pA = runProbe("A", "1|rule|sys|node-a||1", 40);
  const pB = runProbe("B", "1|rule|sys|node-b||1", 10);
  await Promise.all([pA, pB]);
  assert.deepEqual(committed, ["B"]);

  // Probe C interrupted by disconnect / reload / unmount (invalidate) -> C never commits
  const pC = runProbe("C", "1|rule|sys|node-b||2", 25);
  coord.invalidate();
  await pC;
  assert.deepEqual(committed, ["B"]);
});

test("createSystemEnvBackup and migratePersistedState handle both legacy and extended env backups", () => {
  const backup = createSystemEnvBackup({
    windowsTimezone: "China Standard Time",
    languages: ["zh-Hans-CN", "en-US"],
    geoId: 45,
    geoCountryCode: "CN",
    localeName: "zh-CN",
    detectedBrowser: "Chrome",
  });
  assert.equal(backup.geoId, 45);
  assert.equal(backup.geoCountryCode, "CN");
  assert.equal(backup.localeName, "zh-CN");

  const legacy = migratePersistedState(
    {
      systemEnvBackup: {
        windowsTimezone: "China Standard Time",
        languages: ["zh-Hans-CN", "en-US"],
        savedAt: 1700000000000,
      },
    },
    2,
  );
  assert.deepEqual(legacy.systemEnvBackup, {
    windowsTimezone: "China Standard Time",
    languages: ["zh-Hans-CN", "en-US"],
    savedAt: 1700000000000,
  });

  const extended = migratePersistedState(
    {
      systemEnvBackup: {
        windowsTimezone: "China Standard Time",
        languages: ["zh-Hans-CN", "en-US"],
        geoId: 45,
        geoCountryCode: "cn",
        localeName: "zh-CN",
        savedAt: 1700000000000,
      },
    },
    3,
  );
  assert.deepEqual(extended.systemEnvBackup, {
    windowsTimezone: "China Standard Time",
    languages: ["zh-Hans-CN", "en-US"],
    geoId: 45,
    geoCountryCode: "CN",
    localeName: "zh-CN",
    savedAt: 1700000000000,
  });

  const invalid = migratePersistedState(
    {
      systemEnvBackup: {
        windowsTimezone: "",
        languages: [],
      },
    },
    3,
  );
  assert.equal(invalid.systemEnvBackup, undefined);
});

test("DNS fix can run without a geo report and toasts follow the mutation result", () => {
  const noReport = getApplicableManualFixes(null, "fix-dns", {
    dnsLeakProtectionEnabled: false,
  });
  assert.equal(noReport.needDns, true);
  assert.equal(noReport.hasAny, true);
  assert.equal(
    getApplicableManualFixes(null, "fix-dns", { dnsLeakProtectionEnabled: true }).needDns,
    false,
  );

  const rolled = describeDnsMutationToast("rolled_back", true);
  assert.equal(rolled.type, "error");
  assert.match(rolled.message, /未启用/);
  assert.doesNotMatch(rolled.message, /已启用 DNS/);

  const saved = describeDnsMutationToast("saved_offline", true);
  assert.match(saved.message, /已保存/);
  assert.doesNotMatch(saved.message, /已启用 DNS/);

  const partial = summarizeEnvFixToast({
    mode: "fix-all",
    successes: ["时区"],
    failures: [describeDnsMutationToast("failed", true).message],
  });
  assert.equal(partial.type, "error");
  assert.match(partial.message, /失败项/);
  assert.match(partial.message, /DNS 防泄露未能启用/);
  assert.doesNotMatch(partial.message, /已按参考值执行/);
});

test("display language is scored like the preferred language and stays unknown when missing", () => {
  const japan = {
    ip: "redacted",
    countryCode: "JP",
    countryName: "Japan",
    ianaTimezone: "Asia/Tokyo",
    provider: "ipwho.is",
  };
  const matched = evaluateEnvConsistency(
    japan,
    {
      windowsTimezone: "Tokyo Standard Time",
      languages: ["ja-JP"],
      displayLanguages: ["ja"],
      geoId: 122,
      geoCountryCode: "JP",
      localeName: "ja-JP",
      detectedBrowser: null,
      autoTimezone: "enabled",
    },
  );
  assert.equal(matched.displayLanguageMatch, true);
  assert.equal(matched.autoTimezoneWarning, true);

  const mismatched = evaluateEnvConsistency(
    {
      ip: "redacted",
      countryCode: "US",
      countryName: "United States",
      ianaTimezone: "America/Los_Angeles",
      provider: "ipwho.is",
    },
    {
    windowsTimezone: "Pacific Standard Time",
    languages: ["en-US"],
    displayLanguages: ["zh-CN"],
    geoId: 244,
    geoCountryCode: "US",
    localeName: "en-US",
    detectedBrowser: null,
    autoTimezone: "disabled",
  });
  assert.equal(mismatched.displayLanguageMatch, false);
  assert.equal(mismatched.autoTimezoneWarning, false);

  const unknown = evaluateEnvConsistency(
    {
      ip: "redacted",
      countryCode: "US",
      countryName: "United States",
      ianaTimezone: "America/Los_Angeles",
      provider: "ipwho.is",
    },
    {
    windowsTimezone: "Pacific Standard Time",
    languages: ["en-US"],
    geoId: 244,
    geoCountryCode: "US",
    localeName: "en-US",
    detectedBrowser: null,
  });
  assert.equal(unknown.displayLanguageMatch, null);
  assert.equal(unknown.autoTimezoneWarning, false);
});

test("A1: empty or blank preferred language list yields languageMatch=null and skips language fix in both modes", () => {
  const usGeo = {
    ip: "198.51.100.10",
    countryCode: "US",
    countryName: "United States",
    ianaTimezone: "America/Los_Angeles",
    provider: "ipwho.is",
  };
  const baseLocal = {
    windowsTimezone: "Pacific Standard Time",
    geoId: 244,
    geoCountryCode: "US",
    localeName: "en-US",
    detectedBrowser: "Chrome",
  };

  for (const languages of [[], ["", "   "]]) {
    const rep = evaluateEnvConsistency(usGeo, { ...baseLocal, languages });
    assert.equal(rep.languageMatch, null);
    assert.equal(rep.localPrimaryLanguage, "未设置");
    assert.equal(getApplicableManualFixes(rep, "fix-lang").needLang, false);
    assert.equal(getApplicableManualFixes(rep, "fix-lang").hasAny, false);
    assert.equal(getApplicableManualFixes(rep, "fix-all").needLang, false);
    assert.equal(getApplicableManualFixes(rep, "fix-all").hasAny, false);
  }

  // Empty languages alongside mismatched timezone: fix-all still fixes timezone, skips language
  const partialMismatch = evaluateEnvConsistency(usGeo, {
    ...baseLocal,
    windowsTimezone: "China Standard Time",
    languages: [],
  });
  assert.equal(partialMismatch.languageMatch, null);
  assert.equal(partialMismatch.timezoneMatch, false);
  const fixes = getApplicableManualFixes(partialMismatch, "fix-all");
  assert.equal(fixes.needTz, true);
  assert.equal(fixes.needLang, false);
  assert.equal(fixes.hasAny, true);

  // Order preservation: en-US first, zh-Hans-CN second -> matched; reversed -> mismatched
  const enFirst = evaluateEnvConsistency(usGeo, {
    ...baseLocal,
    languages: ["en-US", "zh-Hans-CN"],
  });
  assert.equal(enFirst.languageMatch, true);
  assert.deepEqual(enFirst.localEnv.languages, ["en-US", "zh-Hans-CN"]);
  assert.equal(getApplicableManualFixes(enFirst, "fix-lang").needLang, false);

  const zhFirst = evaluateEnvConsistency(usGeo, {
    ...baseLocal,
    languages: ["zh-Hans-CN", "en-US"],
  });
  assert.equal(zhFirst.languageMatch, false);
  assert.deepEqual(zhFirst.localEnv.languages, ["zh-Hans-CN", "en-US"]);
  assert.equal(getApplicableManualFixes(zhFirst, "fix-lang").needLang, true);
  assert.equal(getApplicableManualFixes(zhFirst, "fix-all").needLang, true);
});

test("exit country cross-check reports consistent, conflicting, and insufficient sources", async () => {
  const bodyFor = (url: string, country: string) => {
    if (url.includes("ipapi")) {
      return JSON.stringify({
        ip: "redacted",
        country_code: country,
        country_name: country,
        timezone: "Etc/UTC",
      });
    }
    if (url.includes("ipinfo")) {
      return JSON.stringify({
        ip: "redacted",
        country,
        timezone: "Etc/UTC",
      });
    }
    return JSON.stringify({
      success: true,
      ip: "redacted",
      country_code: country,
      country,
      timezone: { id: "Etc/UTC" },
    });
  };
  const consistent = await crossCheckExitCountry(async (url) => {
    if (url.includes("cloudflare")) return "loc=JP\n";
    return bodyFor(url, "JP");
  });
  assert.equal(consistent.status, "consistent");
  assert.ok(consistent.successCount >= 2);

  const conflict = await crossCheckExitCountry(async (url) => {
    if (url.includes("cloudflare")) return "loc=US\n";
    if (url.includes("ipwho")) return bodyFor(url, "JP");
    return bodyFor(url, "US");
  });
  assert.equal(conflict.status, "conflict");

  const thin = await crossCheckExitCountry(async (url) => {
    if (url.includes("cloudflare")) return "loc=JP\n";
    throw new Error("down");
  });
  assert.equal(thin.status, "insufficient");

  const discarded = await crossCheckExitCountry(
    async (url) => bodyFor(url, "JP"),
    () => false,
  );
  assert.equal(discarded.status, "discarded");
  assert.equal(JSON.stringify(consistent).includes("203.0.113"), false);
});
