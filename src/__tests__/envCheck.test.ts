import assert from "node:assert/strict";
import test from "node:test";
import {
  createSystemEnvBackup,
  evaluateEnvConsistency,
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

test("evaluateEnvConsistency evaluates timezone, GeoID, locale, language, clock drift, and DNS leak protection", () => {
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
    provider: "ipwho.is",
  };

  // China PC vs US proxy + large clock drift + DNS leak protection off -> only 0/6 match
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
      nowUtcMs: serverUtcMs + 95_000,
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
  assert.equal(mismatchReport.clockMatch, false);
  assert.equal(mismatchReport.dnsLeakProtectionEnabled, false);
  assert.equal(mismatchReport.matchedCount, 0);
  assert.equal(mismatchReport.score, 0);

  // After full alignment & clock within 30s -> 6/6 (100%)
  const matchedReport = evaluateEnvConsistency(
    usGeo,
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
      nowUtcMs: serverUtcMs + 12_000,
    },
  );
  assert.equal(matchedReport.timezoneMatch, true);
  assert.equal(matchedReport.geoMatch, true);
  assert.equal(matchedReport.localeMatch, true);
  assert.equal(matchedReport.languageMatch, true);
  assert.equal(matchedReport.clockOffsetSec, 12);
  assert.equal(matchedReport.clockMatch, true);
  assert.equal(matchedReport.matchedCount, 6);
  assert.equal(matchedReport.score, 100);

  // Override IANA timezone (e.g. aligning to America/Chicago for sites with differing GeoIP city)
  const overrideReport = evaluateEnvConsistency(
    usGeo,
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
      dnsLeakProtectionEnabled: true,
      nowUtcMs: serverUtcMs,
    },
  );
  assert.equal(overrideReport.effectiveIanaTimezone, "America/Chicago");
  assert.equal(overrideReport.targetWindowsTimezone, "Central Standard Time");
  assert.equal(overrideReport.timezoneMatch, false);
  assert.equal(overrideReport.matchedCount, 5);

  // Multi-timezone choices include detected timezone first without duplicates
  const choices = getCountryTimezoneChoices("US", "America/Los_Angeles");
  assert.equal(choices[0], "America/Los_Angeles");
  assert.ok(choices.includes("America/Chicago"));
  assert.equal(new Set(choices).size, choices.length);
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
