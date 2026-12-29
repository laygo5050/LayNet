import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import {
  ADBLOCK_RULE_SETS,
  ADBLOCK_SAFE_ALLOWLIST_DOMAINS,
  AI_SUITE_FORCE_PROXY_DOMAINS,
  AI_SUITE_FORCE_PROXY_PROCESSES,
  AI_SUITE_IDE_PROXY_PROCESSES,
  AI_SUITE_STRICT_PROXY_PROCESSES,
  buildProcessPathRegexes,
  buildSingBoxConfig,
  countCustomRules,
  nodeToSingBoxOutbound,
  parseCustomRuleEntries,
  parseCustomRuleLines,
} from "../lib/configBuilder";
import {
  analyzeRoutingRuleConflicts,
  cidrRangesIntersect,
  domainSuffixCovers,
} from "../lib/ruleConflicts";
import { parseSingleShareUri } from "../lib/uriParser";
import {
  createAppStore,
  extractPersistedAppState,
  migratePersistedState,
  type RulesSaveConfirmation,
} from "../store/useAppStore";

test("parseCustomRuleLines parses domains, prefixes, IPv4/IPv6 CIDR, and processes accurately", () => {
  const parsed = parseCustomRuleLines(`
    # comment line
    // another comment
    openai.com
    *.example.org
    full:api.exact.test
    keyword:corp-internal
    8.8.8.8
    10.8.0.0/16
    2606:4700::1
    2606:4700::/32
    http://192.168.1.50:8080/login
    https://[2001:db8::1]/path
    C:\\Program Files\\Cursor\\Cursor.exe
    process:WeChat.exe
    process:wechat.exe
    - DOMAIN-SUFFIX,claude.ai,Proxy
    DOMAIN,exact.clash.test
    DOMAIN-KEYWORD,clash-kw
    IP-CIDR,1.0.0.1/32,no-resolve
    PROCESS-NAME,Telegram.exe
    DST-PORT,443
    # malformed entries should be silently ignored, never turned into domain_suffix
    999.1.1.1/24
    10.8.0.0/33
    2001:::1/64
    bad domain value
    invalid,comma.domain
  `);

  assert.deepEqual(parsed.domains, ["api.exact.test", "exact.clash.test"]);
  assert.deepEqual(parsed.domainSuffixes, ["openai.com", "example.org", "claude.ai"]);
  assert.deepEqual(parsed.domainKeywords, ["corp-internal", "clash-kw"]);
  assert.deepEqual(parsed.ipCidrs, [
    "8.8.8.8/32",
    "10.8.0.0/16",
    "2606:4700::1/128",
    "2606:4700::/32",
    "192.168.1.50/32",
    "2001:db8::1/128",
    "1.0.0.1/32",
  ]);
  assert.deepEqual(parsed.processNames, ["Cursor.exe", "WeChat.exe", "Telegram.exe"]);
  assert.equal(countCustomRules(parsed), 17);
  assert.deepEqual(buildProcessPathRegexes(["WeChat.exe", "wechat.exe"]), [
    "(?i)(^|[\\\\/])WeChat\\.exe$",
  ]);
});

test("AI suite built-in lists exclude generic collision-prone processes and broad visualstudio.com", () => {
  const lowerProcs = AI_SUITE_FORCE_PROXY_PROCESSES.map((p) => p.toLowerCase());
  assert.ok(!lowerProcs.includes("agent.exe"));
  assert.ok(!lowerProcs.includes("inno_updater.exe"));
  assert.ok(!lowerProcs.includes("elevate.exe"));
  assert.ok(!lowerProcs.includes("language_server.exe"));
  assert.ok(lowerProcs.includes("antigravity.exe"));
  assert.ok(lowerProcs.includes("cursor.exe"));

  assert.ok(!AI_SUITE_FORCE_PROXY_DOMAINS.includes("visualstudio.com"));
  assert.ok(!AI_SUITE_FORCE_PROXY_DOMAINS.includes("vsassets.io"));
  assert.ok(AI_SUITE_FORCE_PROXY_DOMAINS.includes("marketplace.visualstudio.com"));
  assert.ok(AI_SUITE_FORCE_PROXY_DOMAINS.includes("gallerycdn.vsassets.io"));
  assert.ok(AI_SUITE_FORCE_PROXY_DOMAINS.includes("grok-sandbox.com"));
  assert.ok(AI_SUITE_FORCE_PROXY_DOMAINS.includes("grokusercontent.com"));
  assert.ok(AI_SUITE_FORCE_PROXY_DOMAINS.includes("githubcopilot.com"));
  assert.ok(AI_SUITE_FORCE_PROXY_DOMAINS.includes("livekit.cloud"));
  assert.ok(AI_SUITE_FORCE_PROXY_DOMAINS.includes("copilot.microsoft.com"));
  assert.ok(AI_SUITE_FORCE_PROXY_DOMAINS.includes("ai.google"));
  for (const domain of [
    "statsig.com",
    "sentry.io",
    "stripe.com",
    "stripe.network",
    "stripecdn.com",
    "intercom.io",
    "intercomcdn.com",
    "claude.gg",
    "anthropic.ai",
    "claudemcpclient.com",
  ]) {
    assert.ok(AI_SUITE_FORCE_PROXY_DOMAINS.includes(domain), `expected AI domain ${domain}`);
  }

  const lowerStrict = AI_SUITE_STRICT_PROXY_PROCESSES.map((p) => p.toLowerCase());
  const lowerIde = AI_SUITE_IDE_PROXY_PROCESSES.map((p) => p.toLowerCase());
  for (const proc of [
    "claude.exe",
    "cowork-svc.exe",
    "claude-ssh-broker.exe",
    "claude-ssh-proxy.exe",
    "chatgpt.exe",
    "codex-computer-use.exe",
    "codex-computer-use-swift.exe",
  ]) {
    assert.ok(lowerStrict.includes(proc), `expected strict AI process ${proc}`);
    assert.ok(lowerProcs.includes(proc), `expected union AI process ${proc}`);
  }
  for (const forbidden of ["agent.exe", "inno_updater.exe", "elevate.exe", "language_server.exe"]) {
    assert.ok(!lowerStrict.includes(forbidden));
    assert.ok(!lowerIde.includes(forbidden));
  }
  assert.ok(lowerIde.includes("antigravity.exe"));
  assert.ok(lowerIde.includes("cursor.exe"));
  assert.ok(lowerIde.includes("cursor-cua-sidecar.exe"));
  assert.ok(lowerIde.includes("codex-code-mode-host.exe"));
});

test("buildSingBoxConfig wires five-stage pipeline, hosts/local DNS, 500ms cn-probe, case-insensitive process regex, BT direct, and AI split", () => {
  const fakeInfoNode = parseSingleShareUri("trojan://info@127.0.0.1:1080#剩余流量100G")!;
  const node = parseSingleShareUri("trojan://demo@node.example:443#Demo");
  assert.ok(node);

  const cfgEnabled = buildSingBoxConfig({
    nodes: [fakeInfoNode, node],
    selectedOutbound: node.id,
    routingMode: "rule",
    tunMode: false,
    forceProxyText: "custom-proxy.test\n10.20.0.0/16\nfull:only.proxy.test\nTelegram.exe",
    forceDirectText: "custom-direct.test\n10.8.0.0/16\nkeyword:intranet\nWeChat.exe",
    aiSuiteProxyEnabled: true,
  });

  // Loopback fake info node is excluded from urltest auto group while real node remains
  const outbounds = cfgEnabled.outbounds as Array<Record<string, unknown>>;
  const autoGroup = outbounds.find((o) => o.tag === "auto")!;
  assert.deepEqual(autoGroup.outbounds, [node.tag]);
  assert.equal(autoGroup.interval, "3m");

  const dns = cfgEnabled.dns as {
    servers: Array<Record<string, unknown>>;
    rules: Array<Record<string, unknown>>;
    final: string;
    optimistic: boolean;
  };
  const route = cfgEnabled.route as {
    default_domain_resolver: string;
    auto_detect_interface: boolean;
    rules: Array<Record<string, unknown>>;
    rule_set: Array<Record<string, unknown>>;
    final: string;
  };

  assert.equal(dns.final, "dns-remote");
  assert.equal(dns.optimistic, true);
  assert.deepEqual(
    dns.servers.map((s) => s.tag),
    ["dns-hosts", "dns-local", "dns-direct", "dns-remote"],
  );
  assert.equal(route.default_domain_resolver, "dns-direct");
  assert.equal(route.auto_detect_interface, true);
  assert.equal(route.final, "proxy");
  assert.equal(route.rules[0]?.action, "sniff");
  assert.equal(route.rules[0]?.timeout, "300ms");

  const isAdBlockRule = (r: Record<string, unknown>) =>
    r.type === "logical" &&
    r.mode === "and" &&
    r.action === "reject" &&
    Array.isArray(r.rules) &&
    r.rules.some(
      (sub) =>
        typeof sub === "object" &&
        sub !== null &&
        Array.isArray((sub as Record<string, unknown>).rule_set) &&
        ADBLOCK_RULE_SETS.every((ruleSet) =>
          ((sub as Record<string, unknown>).rule_set as string[]).includes(ruleSet.tag),
        ),
    ) &&
    r.rules.some(
      (sub) =>
        typeof sub === "object" &&
        sub !== null &&
        (sub as Record<string, unknown>).invert === true &&
        Array.isArray((sub as Record<string, unknown>).domain_suffix) &&
        ((sub as Record<string, unknown>).domain_suffix as string[]).includes(
          ADBLOCK_SAFE_ALLOWLIST_DOMAINS[0]!,
        ),
    );

  // DNS rules: hosts-check -> direct mode -> forceDirect -> forceProxy -> AI domains -> adblock reject -> global -> geosite-cn -> !cn -> AI process -> 500ms cn-probe
  assert.equal(dns.rules[0]?.action, "evaluate");
  assert.equal(dns.rules[0]?.server, "dns-hosts");
  assert.equal(dns.rules[1]?.match_response, "hosts-check");
  assert.equal(dns.rules[1]?.response_rcode, "NOERROR");

  const dnsIdxDirectMode = dns.rules.findIndex((r) => r.clash_mode === "direct");
  const dnsIdxForceDirectProc = dns.rules.findIndex(
    (r) =>
      Array.isArray(r.process_path_regex) &&
      r.process_path_regex.some((p: string) => p.includes("WeChat")),
  );
  const dnsIdxForceProxy = dns.rules.findIndex(
    (r) => Array.isArray(r.domain_suffix) && r.domain_suffix.includes("custom-proxy.test"),
  );
  const dnsIdxAiDomain = dns.rules.findIndex(
    (r) => Array.isArray(r.domain_suffix) && r.domain_suffix.includes("openai.com"),
  );
  const dnsIdxStrictAiProc = dns.rules.findIndex(
    (r) =>
      Array.isArray(r.process_path_regex) &&
      r.process_path_regex.some((p: string) => p.includes("Claude\\.exe")),
  );
  const dnsIdxAdBlock = dns.rules.findIndex(isAdBlockRule);
  const dnsIdxGlobal = dns.rules.findIndex((r) => r.clash_mode === "global");
  const dnsIdxGeositeCn = dns.rules.findIndex((r) => r.rule_set === "geosite-cn");
  const dnsIdxIdeAiProc = dns.rules.findIndex(
    (r) =>
      Array.isArray(r.process_path_regex) &&
      r.process_path_regex.some((p: string) => p.includes("Cursor\\.exe")),
  );
  const cnProbeIdxDefault = dns.rules.findIndex((r) => r.tag === "cn-probe");
  assert.ok(dnsIdxDirectMode > 0);
  assert.ok(dnsIdxForceDirectProc > dnsIdxDirectMode);
  assert.ok(dnsIdxForceProxy > dnsIdxForceDirectProc);
  assert.ok(dnsIdxAiDomain > dnsIdxForceProxy);
  assert.ok(dnsIdxStrictAiProc > dnsIdxAiDomain);
  assert.ok(dnsIdxAdBlock > dnsIdxStrictAiProc);
  assert.ok(dnsIdxGlobal > dnsIdxAdBlock);
  assert.ok(dnsIdxGeositeCn > dnsIdxGlobal);
  assert.ok(dnsIdxIdeAiProc > dnsIdxGeositeCn);
  assert.equal(cnProbeIdxDefault, -1);

  const cfgLeakProbe = buildSingBoxConfig({
    nodes: [fakeInfoNode, node],
    selectedOutbound: node.id,
    routingMode: "rule",
    tunMode: false,
    forceProxyText: "custom-proxy.test\n10.20.0.0/16\nfull:only.proxy.test\nTelegram.exe",
    forceDirectText: "custom-direct.test\n10.8.0.0/16\nkeyword:intranet\nWeChat.exe",
    aiSuiteProxyEnabled: true,
    dnsLeakProtection: false,
  });
  const leakProbeDnsRules = (cfgLeakProbe.dns as { rules: Array<Record<string, unknown>> }).rules;
  const leakProbeGlobalIdx = leakProbeDnsRules.findIndex((r) => r.clash_mode === "global");
  const cnProbeIdx = leakProbeDnsRules.findIndex((r) => r.tag === "cn-probe");
  assert.ok(cnProbeIdx > leakProbeGlobalIdx);
  assert.equal(leakProbeDnsRules[cnProbeIdx]?.server, "dns-direct");
  assert.equal(leakProbeDnsRules[cnProbeIdx]?.timeout, "500ms");
  assert.equal(leakProbeDnsRules[cnProbeIdx + 1]?.match_response, "cn-probe");
  assert.equal(leakProbeDnsRules[cnProbeIdx + 1]?.rule_set, "geoip-cn");

  // Route order: direct mode -> forceDirect -> forceProxy CIDR -> ip_is_private -> forceProxy -> AI domains -> adblock reject -> global -> geosite-cn -> !cn -> geoip-cn -> AI processes -> bittorrent -> resolve -> post-resolve geoip-cn
  const idxDirectMode = route.rules.findIndex((r) => r.clash_mode === "direct");
  const idxForceDirect = route.rules.findIndex(
    (r) => Array.isArray(r.domain_suffix) && r.domain_suffix.includes("custom-direct.test"),
  );
  const idxForceProxyCidr = route.rules.findIndex(
    (r) => Array.isArray(r.ip_cidr) && r.ip_cidr.includes("10.20.0.0/16"),
  );
  const idxFirstPrivate = route.rules.findIndex((r) => r.ip_is_private === true);
  const idxForceProxy = route.rules.findIndex(
    (r) => Array.isArray(r.domain_suffix) && r.domain_suffix.includes("custom-proxy.test"),
  );
  const idxAiDomain = route.rules.findIndex(
    (r) => Array.isArray(r.domain_suffix) && r.domain_suffix.includes("openai.com"),
  );
  const idxStrictAiProc = route.rules.findIndex(
    (r) =>
      Array.isArray(r.process_path_regex) &&
      r.process_path_regex.some((p: string) => p.includes("Claude\\.exe")) &&
      r.outbound === "proxy",
  );
  const idxAdBlockReject = route.rules.findIndex(isAdBlockRule);
  const idxGlobalMode = route.rules.findIndex(
    (r) => r.clash_mode === "global" && r.outbound === "proxy",
  );
  const idxGeositeCn = route.rules.findIndex((r) => r.rule_set === "geosite-cn");
  const idxGeositeNotCn = route.rules.findIndex(
    (r) => r.rule_set === "geosite-geolocation-!cn",
  );
  const idxPreResolveGeoipCn = route.rules.findIndex(
    (r, idx) => idx > idxGeositeNotCn && r.rule_set === "geoip-cn",
  );
  const idxAiProcess = route.rules.findIndex(
    (r) =>
      Array.isArray(r.process_path_regex) &&
      r.process_path_regex.some((p: string) => p.includes("Cursor")),
  );
  const idxBtDirect = route.rules.findIndex(
    (r) => r.protocol === "bittorrent" && r.outbound === "direct",
  );
  const idxTailResolve = route.rules.findIndex(
    (r, idx) => idx > idxGeositeNotCn && r.action === "resolve",
  );
  const idxPostResolveGeoip = route.rules.findIndex(
    (r, idx) => idx > idxTailResolve && r.rule_set === "geoip-cn",
  );

  assert.ok(idxDirectMode > 0);
  assert.ok(idxForceDirect > idxDirectMode);
  assert.ok(idxForceProxyCidr < idxFirstPrivate);
  assert.ok(idxFirstPrivate < idxForceProxy);
  assert.ok(idxForceProxy < idxAiDomain);
  assert.ok(idxAiDomain < idxStrictAiProc);
  assert.ok(idxStrictAiProc < idxAdBlockReject);
  assert.ok(idxAdBlockReject < idxGlobalMode);
  assert.ok(idxGlobalMode < idxGeositeCn);
  assert.ok(idxGeositeCn < idxGeositeNotCn);
  assert.ok(idxGeositeNotCn < idxPreResolveGeoipCn);
  assert.ok(idxPreResolveGeoipCn < idxAiProcess);
  assert.ok(idxAiProcess < idxBtDirect);
  assert.ok(idxBtDirect < idxTailResolve);
  assert.ok(idxTailResolve < idxPostResolveGeoip);

  // Rule sets include geosite-private, both adblock sets (enabled by default), and explicit 3d update_interval
  assert.deepEqual(
    route.rule_set.map((rs) => rs.tag),
    [
      "geosite-private",
      "geosite-cn",
      "geosite-geolocation-!cn",
      "geoip-cn",
      ...ADBLOCK_RULE_SETS.map((ruleSet) => ruleSet.tag),
    ],
  );
  for (const rs of route.rule_set) {
    assert.equal(rs.update_interval, "3d");
    assert.deepEqual(rs.http_client, { detour: "proxy" });
    assert.equal(rs.download_detour, undefined);
  }
  for (const expected of ADBLOCK_RULE_SETS) {
    const adBlockRuleSet = route.rule_set.find((rs) => rs.tag === expected.tag);
    assert.equal(adBlockRuleSet?.format, expected.format);
    assert.equal(adBlockRuleSet?.url, expected.url);
  }

  // Disabling AI suite proxy and adblock removes both AI rules and both adblock rule sets
  const cfgDisabled = buildSingBoxConfig({
    nodes: [node],
    selectedOutbound: node.id,
    routingMode: "rule",
    tunMode: false,
    forceProxyText: "",
    forceDirectText: "",
    aiSuiteProxyEnabled: false,
    adBlockEnabled: false,
  });
  const disabledRoute = cfgDisabled.route as {
    rules: Array<Record<string, unknown>>;
    rule_set: Array<Record<string, unknown>>;
  };
  const disabledRouteRules = disabledRoute.rules;
  const disabledDnsRules = (cfgDisabled.dns as { rules: Array<Record<string, unknown>> }).rules;
  assert.equal(
    disabledRouteRules.some(
      (r) => Array.isArray(r.domain_suffix) && r.domain_suffix.includes("openai.com"),
    ),
    false,
  );
  assert.equal(
    disabledRouteRules.some((r) => Array.isArray(r.process_path_regex)),
    false,
  );
  assert.equal(
    disabledDnsRules.some(
      (r) => Array.isArray(r.domain_suffix) && r.domain_suffix.includes("openai.com"),
    ),
    false,
  );
  assert.equal(
    disabledDnsRules.some((r) => Array.isArray(r.process_path_regex)),
    false,
  );
  assert.equal(disabledRouteRules.some(isAdBlockRule), false);
  assert.equal(disabledDnsRules.some(isAdBlockRule), false);
  assert.equal(
    disabledRoute.rule_set.some((rs) =>
      ADBLOCK_RULE_SETS.some((ruleSet) => ruleSet.tag === rs.tag),
    ),
    false,
  );
});

test("TUN mode QUIC reject stays after direct & forceDirect and skips domestic CN traffic", () => {
  const node = parseSingleShareUri("trojan://demo@node.example:443#Demo");
  assert.ok(node);

  const cfgTun = buildSingBoxConfig({
    nodes: [node],
    selectedOutbound: node.id,
    routingMode: "rule",
    tunMode: true,
    forceProxyText: "",
    forceDirectText: "bilibili.com",
  });
  const inbounds = cfgTun.inbounds as Array<Record<string, unknown>>;
  const tunInbound = inbounds.find((i) => i.type === "tun");
  assert.equal(tunInbound?.mtu, 1480);
  assert.deepEqual(tunInbound?.address, ["198.18.0.1/30"]);

  const tunDns = cfgTun.dns as {
    strategy: string;
    rules: Array<Record<string, unknown>>;
  };
  assert.equal(tunDns.strategy, "ipv4_only");
  const idxPrivateDns = tunDns.rules.findIndex((r) => r.rule_set === "geosite-private");
  const idxAaaaNoError = tunDns.rules.findIndex(
    (r) =>
      Array.isArray(r.query_type) &&
      r.query_type.length === 1 &&
      r.query_type[0] === "AAAA" &&
      r.action === "predefined" &&
      r.rcode === "NOERROR",
  );
  const idxHttpsSvcbNoError = tunDns.rules.findIndex(
    (r) =>
      Array.isArray(r.query_type) &&
      r.query_type.includes("HTTPS") &&
      r.query_type.includes("SVCB") &&
      r.action === "predefined" &&
      r.rcode === "NOERROR",
  );
  const idxDirectDns = tunDns.rules.findIndex((r) => r.clash_mode === "direct");
  assert.ok(idxPrivateDns >= 0);
  assert.ok(idxAaaaNoError > idxPrivateDns);
  assert.ok(idxHttpsSvcbNoError > idxAaaaNoError);
  assert.ok(idxDirectDns > idxHttpsSvcbNoError);

  const cfgSysProxy = buildSingBoxConfig({
    nodes: [node],
    selectedOutbound: node.id,
    routingMode: "rule",
    tunMode: false,
    forceProxyText: "",
    forceDirectText: "",
  });
  const sysDns = cfgSysProxy.dns as {
    strategy: string;
    rules: Array<Record<string, unknown>>;
  };
  assert.equal(sysDns.strategy, "prefer_ipv4");
  assert.equal(
    sysDns.rules.some((r) => r.action === "predefined" && r.rcode === "NOERROR"),
    false,
  );

  const rules = (cfgTun.route as { rules: Array<Record<string, unknown>> }).rules;
  const idxDirectMode = rules.findIndex((r) => r.clash_mode === "direct");
  const idxForceDirect = rules.findIndex(
    (r) => Array.isArray(r.domain_suffix) && r.domain_suffix.includes("bilibili.com"),
  );
  const idxRuleModeQuic = rules.findIndex(
    (r) => r.type === "logical" && r.mode === "and" && r.action === "reject",
  );
  assert.ok(idxDirectMode >= 0);
  assert.ok(idxForceDirect > idxDirectMode);
  assert.ok(idxRuleModeQuic > idxForceDirect);
});

test("migratePersistedState preserves explicit aiSuiteProxyEnabled, dnsLeakProtection, and adBlockEnabled while keeping defaults for legacy data", () => {
  const legacy = migratePersistedState({ routingMode: "rule" }, 2);
  assert.equal(legacy.aiSuiteProxyEnabled, undefined);
  assert.equal(legacy.dnsLeakProtection, undefined);
  assert.equal(legacy.adBlockEnabled, undefined);

  const explicitFalse = migratePersistedState(
    { aiSuiteProxyEnabled: false, dnsLeakProtection: false, adBlockEnabled: false },
    2,
  );
  assert.equal(explicitFalse.aiSuiteProxyEnabled, false);
  assert.equal(explicitFalse.dnsLeakProtection, false);
  assert.equal(explicitFalse.adBlockEnabled, false);

  const explicitTrue = migratePersistedState(
    { dnsLeakProtection: true, adBlockEnabled: true },
    2,
  );
  assert.equal(explicitTrue.dnsLeakProtection, true);
  assert.equal(explicitTrue.adBlockEnabled, true);
});

test("setDnsLeakProtection defaults to true, hot-reloads config when connected, and rolls back on failure", async () => {
  const node = parseSingleShareUri("trojan://demo@node.example:443#Demo");
  assert.ok(node);

  const appliedConfigs: string[] = [];
  let shouldFailReload = false;
  const app = createAppStore({
    storage: null,
    createTelemetrySession: () => ({ configure: () => {}, stop: () => {} }),
    fetchConnectionsSnapshot: async () => null,
    queryAutoWinnerNode: async () => null,
    getSysProxyState: async () => ({ enabled: true, server: "127.0.0.1:7890" }),
    syncTrayState: async () => {},
    applyLayNetCoreConfig: async (req) => {
      appliedConfigs.push(req.configJson);
      if (shouldFailReload) {
        return {
          status: "rolled_back",
          failureStage: "readiness",
          error: "mock readiness failure",
          runningAfter: true,
        };
      }
      return { status: "applied", runningAfter: true };
    },
  });

  try {
    assert.equal(app.useStore.getState().dnsLeakProtection, true);
    app.useStore.setState({ nodes: [node], selectedOutbound: node.id });

    await app.useStore.getState().connectCore();
    assert.equal(app.useStore.getState().connected, true);
    assert.equal(appliedConfigs.length, 1);
    const initialDnsRules = (
      JSON.parse(appliedConfigs[0]!) as { dns: { rules: Array<Record<string, unknown>> } }
    ).dns.rules;
    assert.equal(
      initialDnsRules.some((r) => r.tag === "cn-probe"),
      false,
    );

    await app.useStore.getState().setDnsLeakProtection(false);
    assert.equal(app.useStore.getState().dnsLeakProtection, false);
    assert.equal(appliedConfigs.length, 2);
    const probeDnsRules = (
      JSON.parse(appliedConfigs[1]!) as { dns: { rules: Array<Record<string, unknown>> } }
    ).dns.rules;
    assert.equal(
      probeDnsRules.some((r) => r.tag === "cn-probe"),
      true,
    );

    shouldFailReload = true;
    await app.useStore.getState().setDnsLeakProtection(true);
    assert.equal(app.useStore.getState().dnsLeakProtection, false);
    assert.equal(app.useStore.getState().connected, true);
  } finally {
    app.dispose();
  }
});

test("setAdBlockEnabled defaults to true, hot-reloads config when connected, and rolls back on failure", async () => {
  const node = parseSingleShareUri("trojan://demo@node.example:443#Demo");
  assert.ok(node);

  const appliedConfigs: string[] = [];
  let shouldFailReload = false;
  const app = createAppStore({
    storage: null,
    createTelemetrySession: () => ({ configure: () => {}, stop: () => {} }),
    fetchConnectionsSnapshot: async () => null,
    queryAutoWinnerNode: async () => null,
    getSysProxyState: async () => ({ enabled: true, server: "127.0.0.1:7890" }),
    syncTrayState: async () => {},
    applyLayNetCoreConfig: async (req) => {
      appliedConfigs.push(req.configJson);
      if (shouldFailReload) {
        return {
          status: "rolled_back",
          failureStage: "readiness",
          error: "mock readiness failure",
          runningAfter: true,
        };
      }
      return { status: "applied", runningAfter: true };
    },
  });

  try {
    assert.equal(app.useStore.getState().adBlockEnabled, true);
    app.useStore.setState({ nodes: [node], selectedOutbound: node.id });

    await app.useStore.getState().connectCore();
    assert.equal(app.useStore.getState().connected, true);
    assert.equal(appliedConfigs.length, 1);
    const initialRouteRuleSets = (
      JSON.parse(appliedConfigs[0]!) as { route: { rule_set: Array<Record<string, unknown>> } }
    ).route.rule_set;
    assert.equal(
      ADBLOCK_RULE_SETS.every((ruleSet) =>
        initialRouteRuleSets.some((rs) => rs.tag === ruleSet.tag),
      ),
      true,
    );

    await app.useStore.getState().setAdBlockEnabled(false);
    assert.equal(app.useStore.getState().adBlockEnabled, false);
    assert.equal(appliedConfigs.length, 2);
    const disabledRouteRuleSets = (
      JSON.parse(appliedConfigs[1]!) as { route: { rule_set: Array<Record<string, unknown>> } }
    ).route.rule_set;
    assert.equal(
      disabledRouteRuleSets.some((rs) =>
        ADBLOCK_RULE_SETS.some((ruleSet) => ruleSet.tag === rs.tag),
      ),
      false,
    );

    shouldFailReload = true;
    await app.useStore.getState().setAdBlockEnabled(true);
    assert.equal(app.useStore.getState().adBlockEnabled, false);
    assert.equal(app.useStore.getState().connected, true);
  } finally {
    app.dispose();
  }
});

test("laynet-core check passes with zero errors and warnings for generated System Proxy and TUN configs", () => {
  const coreBin = path.resolve(
    process.cwd(),
    "src-tauri",
    "binaries",
    "laynet-core-x86_64-pc-windows-msvc.exe",
  );
  if (!fs.existsSync(coreBin)) return;

  const node = parseSingleShareUri(
    "hysteria2://secret@hy2.example:443/?sni=hy2.example&mport=20000-40000#HY2",
  );
  const pinnedHy2 = parseSingleShareUri(
    "hysteria2://admin:secret@64.83.30.218:443/?sni=64.83.30.218&obfs=salamander&obfs-password=obfspw&pinSHA256=477b2806de7094b26ae28ab1c072ba75eefb3575632e75377bd434919129e822#HY2-Pin",
  );
  const huNode = parseSingleShareUri(
    "vless://11111111-1111-1111-1111-111111111111@hu.example:443?security=tls&type=httpupgrade&host=hu.example&path=/ws#VLESS-HU",
  );
  assert.ok(node && pinnedHy2 && huNode);

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "laynet-core-check-"));
  try {
    for (const tunMode of [false, true]) {
      for (const aiSuiteProxyEnabled of [true, false]) {
        for (const dnsLeakProtection of [true, false]) {
          for (const adBlockEnabled of [true, false]) {
            const cfg = buildSingBoxConfig({
              nodes: [node, pinnedHy2, huNode],
              selectedOutbound: pinnedHy2.id,
              routingMode: "rule",
              tunMode,
              forceProxyText: "DOMAIN-SUFFIX,openai.com\n1.1.1.1\n10.20.0.0/16\n2606:4700::/32\nfull:api.example.com\ncursor.exe",
              forceDirectText: "qq.com\n10.8.0.0/16\nkeyword:corp\nWeChat.exe",
              aiSuiteProxyEnabled,
              dnsLeakProtection,
              adBlockEnabled,
              hy2BbrProfile: "aggressive",
            });
            const cfgPath = path.join(
              tmpDir,
              `sample-tun-${tunMode}-ai-${aiSuiteProxyEnabled}-dns-${dnsLeakProtection}-ad-${adBlockEnabled}.json`,
            );
            fs.writeFileSync(cfgPath, JSON.stringify(cfg, null, 2));
            const res = spawnSync(coreBin, ["check", "-c", cfgPath, "-D", tmpDir], {
              encoding: "utf8",
              stdio: ["pipe", "pipe", "pipe"],
            });
            assert.equal(res.status, 0, res.stderr || res.stdout);
            assert.equal((res.stdout ?? "").trim(), "");
            assert.equal((res.stderr ?? "").trim(), "");
          }
        }
      }
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

async function getFreeLocalPort(): Promise<number> {
  return await new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.unref();
    srv.on("error", reject);
    srv.listen(0, "127.0.0.1", () => {
      const addr = srv.address();
      if (!addr || typeof addr === "string") {
        srv.close(() => reject(new Error("failed to allocate ephemeral port")));
        return;
      }
      const port = addr.port;
      srv.close((err) => (err ? reject(err) : resolve(port)));
    });
  });
}

test("laynet-core run boots to Clash API ready with zero WARN/ERROR/FATAL on sing-box 1.15", async () => {
  const coreBin = path.resolve(
    process.cwd(),
    "src-tauri",
    "binaries",
    "laynet-core-x86_64-pc-windows-msvc.exe",
  );
  if (!fs.existsSync(coreBin)) return;

  const emptyRuleSet = JSON.stringify({
    version: 3,
    rules: [{ domain: ["example.invalid"] }],
  });
  const ruleServer = http.createServer((_req, res) => {
    res.writeHead(200, {
      "Content-Type": "application/json",
      Connection: "close",
    });
    res.end(emptyRuleSet);
  });
  const proxyServer = http.createServer((_req, res) => {
    res.writeHead(200, {
      "Content-Type": "application/json",
      Connection: "close",
    });
    res.end(emptyRuleSet);
  });
  proxyServer.on("connect", (req, clientSocket) => {
    const [host, portStr] = (req.url ?? "").split(":");
    const targetPort = Number(portStr);
    if (!host || !Number.isFinite(targetPort)) {
      clientSocket.destroy();
      return;
    }
    const upstream = net.connect(targetPort, host, () => {
      clientSocket.write("HTTP/1.1 200 Connection Established\r\n\r\n");
      upstream.pipe(clientSocket);
      clientSocket.pipe(upstream);
    });
    upstream.on("error", () => clientSocket.destroy());
    clientSocket.on("error", () => upstream.destroy());
  });

  await Promise.all([
    new Promise<void>((resolve) => ruleServer.listen(0, "127.0.0.1", resolve)),
    new Promise<void>((resolve) => proxyServer.listen(0, "127.0.0.1", resolve)),
  ]);

  const ruleAddr = ruleServer.address();
  const proxyAddr = proxyServer.address();
  assert.ok(ruleAddr && typeof ruleAddr !== "string");
  assert.ok(proxyAddr && typeof proxyAddr !== "string");

  const [mixedPort, clashApiPort] = await Promise.all([
    getFreeLocalPort(),
    getFreeLocalPort(),
  ]);

  const pinnedHy2 = parseSingleShareUri(
    "hysteria2://admin:secret@64.83.30.218:443/?sni=64.83.30.218&obfs=salamander&obfs-password=obfspw&pinSHA256=477b2806de7094b26ae28ab1c072ba75eefb3575632e75377bd434919129e822#HY2-Pin",
  );
  assert.ok(pinnedHy2);

  const secret = "0".repeat(64);
  const cfg = buildSingBoxConfig({
    nodes: [pinnedHy2],
    selectedOutbound: pinnedHy2.id,
    routingMode: "rule",
    tunMode: false,
    mixedPort,
    clashApiPort,
    clashApiSecret: secret,
    forceProxyText: "openai.com\ncursor.exe",
    forceDirectText: "qq.com\nWeChat.exe",
    aiSuiteProxyEnabled: true,
    dnsLeakProtection: false,
    adBlockEnabled: true,
  });

  const outbounds = cfg.outbounds as Array<Record<string, unknown>>;
  outbounds.push({
    type: "http",
    tag: "mock-proxy",
    server: "127.0.0.1",
    server_port: proxyAddr.port,
  });
  const proxyGroup = outbounds.find((o) => o.tag === "proxy") as {
    outbounds: string[];
    default: string;
  };
  proxyGroup.outbounds.unshift("mock-proxy");
  proxyGroup.default = "mock-proxy";

  const route = cfg.route as { rule_set: Array<Record<string, unknown>> };
  for (const rs of route.rule_set) {
    assert.deepEqual(rs.http_client, { detour: "proxy" });
    rs.format = "source";
    rs.url = `http://127.0.0.1:${ruleAddr.port}/${String(rs.tag)}.json`;
  }

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "laynet-core-run-"));
  const cfgPath = path.join(tmpDir, "running-config.json");
  fs.writeFileSync(cfgPath, JSON.stringify(cfg, null, 2));

  const cleanEnv: NodeJS.ProcessEnv = {};
  for (const [k, v] of Object.entries(process.env)) {
    if (!k.toUpperCase().startsWith("ENABLE_DEPRECATED_")) {
      cleanEnv[k] = v;
    }
  }

  const child = spawn(coreBin, ["run", "-c", cfgPath, "-D", tmpDir], {
    env: cleanEnv,
    stdio: ["ignore", "pipe", "pipe"],
  });
  let stdout = "";
  let stderr = "";
  child.stdout.on("data", (chunk) => {
    stdout += chunk.toString();
  });
  child.stderr.on("data", (chunk) => {
    stderr += chunk.toString();
  });

  try {
    let apiVersion: { version?: string } | null = null;
    for (let i = 0; i < 30; i++) {
      if (child.exitCode !== null) break;
      try {
        const res = await fetch(`http://127.0.0.1:${clashApiPort}/version`, {
          headers: { Authorization: `Bearer ${secret}` },
        });
        if (res.ok) {
          apiVersion = (await res.json()) as { version?: string };
          break;
        }
      } catch {
        // wait for Clash API listener
      }
      await new Promise((r) => setTimeout(r, 200));
    }

    assert.ok(
      apiVersion?.version?.includes("1.15"),
      `Clash API did not become ready. exitCode=${child.exitCode}\nstdout=${stdout}\nstderr=${stderr}`,
    );
    assert.doesNotMatch(stderr, /\b(WARN|ERROR|FATAL)\b/);
    assert.doesNotMatch(stderr, /ENABLE_DEPRECATED/);
    assert.doesNotMatch(stdout, /\b(WARN|ERROR|FATAL)\b/);
  } finally {
    if (child.exitCode === null) {
      child.kill("SIGKILL");
      await new Promise<void>((resolve) => {
        child.once("exit", () => resolve());
        setTimeout(resolve, 1000);
      });
    }
    ruleServer.closeAllConnections?.();
    proxyServer.closeAllConnections?.();
    await Promise.all([
      new Promise<void>((resolve) => ruleServer.close(() => resolve())),
      new Promise<void>((resolve) => proxyServer.close(() => resolve())),
    ]);
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("connectCore, reloadCoreConfig, selectOutbound, and setRoutingMode keep selectedOutboundTag and active Clash mode synced", async () => {
  const node = parseSingleShareUri("trojan://demo@node.example:443#Demo");
  assert.ok(node);

  const applyRequests: Array<{ routingMode: string; selectedOutboundTag?: string | null }> = [];
  const traySyncs: Array<{ routingMode: string; selectedOutboundTag?: string | null }> = [];
  const patchedModes: string[] = [];

  const app = createAppStore({
    storage: null,
    createTelemetrySession: () => ({ configure: () => {}, stop: () => {} }),
    fetchConnectionsSnapshot: async () => null,
    queryAutoWinnerNode: async () => null,
    getSysProxyState: async () => ({ enabled: true, server: "127.0.0.1:7890" }),
    syncTrayState: async (payload) => {
      traySyncs.push({
        routingMode: payload.routingMode,
        selectedOutboundTag: payload.selectedOutboundTag,
      });
    },
    applyLayNetCoreConfig: async (req) => {
      applyRequests.push({
        routingMode: req.routingMode,
        selectedOutboundTag: req.selectedOutboundTag,
      });
      return { status: "applied", runningAfter: true };
    },
    switchClashOutbound: async () => {},
    patchClashRoutingMode: async (mode) => {
      patchedModes.push(mode);
    },
  });

  try {
    app.useStore.setState({
      nodes: [node],
      selectedOutbound: "auto",
      routingMode: "rule",
    });

    // Disconnected: clicking already-active mode is a no-op
    await app.useStore.getState().setRoutingMode("rule");
    assert.deepEqual(patchedModes, []);

    await app.useStore.getState().connectCore();
    assert.equal(applyRequests.length, 1);
    assert.equal(applyRequests[0]?.routingMode, "rule");
    assert.equal(applyRequests[0]?.selectedOutboundTag, "auto");

    await app.useStore.getState().selectOutbound(node.id);
    assert.equal(traySyncs[traySyncs.length - 1]?.selectedOutboundTag, node.tag);

    await app.useStore.getState().reloadCoreConfig(true);
    assert.equal(applyRequests.length, 2);
    assert.equal(applyRequests[1]?.selectedOutboundTag, node.tag);

    // Connected: re-selecting the active mode still resyncs Clash API without pushing duplicate success toast
    const toastCountBefore = app.useStore.getState().toasts.length;
    await app.useStore.getState().setRoutingMode("rule");
    assert.deepEqual(patchedModes, ["rule"]);
    assert.equal(app.useStore.getState().toasts.length, toastCountBefore);

    // Switching to another mode still pushes toast
    await app.useStore.getState().setRoutingMode("global");
    assert.deepEqual(patchedModes, ["rule", "global"]);
    assert.equal(app.useStore.getState().toasts.length, toastCountBefore + 1);
  } finally {
    app.dispose();
  }
});

test("Hysteria2 supports randomized hop intervals and sing-box 1.15 bbr_profile only in BBR mode", () => {
  const defaultHopNode = parseSingleShareUri(
    "hysteria2://secret@hy2.example:443/?sni=www.bing.com&mport=20000-40000#HY2-Default",
  );
  const rangeHopNode = parseSingleShareUri(
    "hy2://secret@hy2.example:443/?sni=www.bing.com&mport=20000-50000&hop=20s-45s&bbr_profile=aggressive#HY2-Range",
  );
  const splitHopBrutalNode = parseSingleShareUri(
    "hy2://secret@hy2.example:443/?sni=www.bing.com&mport=20000-40000&hop=15s&hop_max=40s&downmbps=100&upmbps=50&bbr_profile=aggressive#HY2-Brutal",
  );
  assert.ok(defaultHopNode && rangeHopNode && splitHopBrutalNode);

  assert.equal(rangeHopNode.hysteria2?.hopInterval, "20s");
  assert.equal(rangeHopNode.hysteria2?.hopIntervalMax, "45s");
  assert.equal(rangeHopNode.hysteria2?.bbrProfile, "aggressive");

  assert.equal(splitHopBrutalNode.hysteria2?.hopInterval, "15s");
  assert.equal(splitHopBrutalNode.hysteria2?.hopIntervalMax, "40s");

  const defaultOut = nodeToSingBoxOutbound(defaultHopNode, 0, 0, "aggressive");
  assert.equal(defaultOut.hop_interval, "20s");
  assert.equal(defaultOut.hop_interval_max, "45s");
  assert.equal(defaultOut.bbr_profile, "aggressive");

  const standardOut = nodeToSingBoxOutbound(defaultHopNode, 0, 0, "standard");
  assert.equal("bbr_profile" in standardOut, false);

  const rangeOut = nodeToSingBoxOutbound(rangeHopNode, 100, 50, "standard");
  assert.equal(rangeOut.hop_interval, "20s");
  assert.equal(rangeOut.hop_interval_max, "45s");
  // Node has no down/up, so global Brutal applies and bbr_profile must be omitted
  assert.equal(rangeOut.down_mbps, 100);
  assert.equal(rangeOut.up_mbps, 50);
  assert.equal("bbr_profile" in rangeOut, false);

  const brutalOut = nodeToSingBoxOutbound(splitHopBrutalNode, 0, 0, "aggressive");
  assert.equal(brutalOut.hop_interval, "15s");
  assert.equal(brutalOut.hop_interval_max, "40s");
  assert.equal(brutalOut.down_mbps, 100);
  assert.equal(brutalOut.up_mbps, 50);
  assert.equal("bbr_profile" in brutalOut, false);
});

test("analyzeRoutingRuleConflicts reports definite/possible overlaps with original line numbers without altering config output", () => {
  // 1. 标签边界校验：example.org 覆盖 api.example.org，但不覆盖 badexample.org
  assert.equal(domainSuffixCovers("example.org", "api.example.org"), true);
  assert.equal(domainSuffixCovers("example.org", "badexample.org"), false);

  // 2. CIDR 包含与不相交（IPv4 & IPv6 & 跨族）
  assert.equal(cidrRangesIntersect("10.8.0.0/16", "10.8.1.0/24"), true);
  assert.equal(cidrRangesIntersect("10.8.0.0/24", "10.9.0.0/24"), false);
  assert.equal(cidrRangesIntersect("2001:db8::/32", "2001:db8:1::/48"), true);
  assert.equal(cidrRangesIntersect("2001:db8::/48", "2001:db9::/48"), false);
  assert.equal(cidrRangesIntersect("10.0.0.0/8", "2001:db8::/32"), false);

  // 3. 空行、注释保留原始行号 + 后缀覆盖精确域名 + 进程大小写 + IPv4/IPv6 相交 + 非重叠不误报
  const forceDirectText = [
    "",
    "# direct rules",
    "suffix:example.org",
    "wechat.exe",
    "10.8.0.0/16",
    "2001:db8::/32",
    "keyword:corp",
  ].join("\n");

  const forceProxyText = [
    "// comment 1",
    "",
    "full:api.example.org",
    "badexample.org",
    "WeChat.exe",
    "10.8.5.0/24",
    "10.9.0.0/24",
    "2001:db8:abcd::1",
    "2001:db9::/32",
  ].join("\n");

  const entries = parseCustomRuleEntries(forceDirectText);
  assert.equal(entries[0]?.lineNumber, 3);
  assert.equal(entries[0]?.value, "example.org");
  assert.equal(entries[1]?.lineNumber, 4);

  const node = parseSingleShareUri("trojan://demo@node.example:443#Demo");
  assert.ok(node);

  const cfgBefore = JSON.stringify(
    buildSingBoxConfig({
      nodes: [node],
      selectedOutbound: node.id,
      routingMode: "rule",
      tunMode: true,
      forceProxyText,
      forceDirectText,
      aiSuiteProxyEnabled: false,
    }),
  );

  const analysis = analyzeRoutingRuleConflicts({
    forceProxyText,
    forceDirectText,
    aiSuiteProxyEnabled: false,
    routingMode: "rule",
    selectedOutbound: node.id,
    tunMode: true,
  });

  // 分析前后相同输入生成完全相同的 sing-box 配置
  const cfgAfter = JSON.stringify(
    buildSingBoxConfig({
      nodes: [node],
      selectedOutbound: node.id,
      routingMode: "rule",
      tunMode: true,
      forceProxyText,
      forceDirectText,
      aiSuiteProxyEnabled: false,
    }),
  );
  assert.equal(cfgAfter, cfgBefore);

  assert.equal(analysis.hasIssues, true);
  // suffix:example.org (line 3) vs full:api.example.org (line 3)
  const suffixConflict = analysis.definiteConflicts.find(
    (c) =>
      c.category === "domain_suffix" &&
      c.winner.value === "example.org" &&
      c.overridden.value === "api.example.org",
  );
  assert.ok(suffixConflict);
  assert.equal(suffixConflict.winner.lineNumber, 3);
  assert.equal(suffixConflict.overridden.lineNumber, 3);

  // badexample.org 不应触发冲突
  assert.equal(
    analysis.definiteConflicts.some((c) => c.overridden.value === "badexample.org"),
    false,
  );

  // 进程大小写冲突 wechat.exe (line 4) vs WeChat.exe (line 5)
  const procConflict = analysis.definiteConflicts.find(
    (c) => c.category === "process",
  );
  assert.ok(procConflict);
  assert.equal(procConflict.winner.lineNumber, 4);
  assert.equal(procConflict.overridden.lineNumber, 5);

  // IPv4 相交 (10.8.0.0/16 vs 10.8.5.0/24) 与 IPv6 相交 (2001:db8::/32 vs 2001:db8:abcd::1/128)
  const cidrConflicts = analysis.definiteConflicts.filter(
    (c) => c.category === "ip_cidr",
  );
  assert.equal(cidrConflicts.length, 2);
  assert.ok(cidrConflicts.every((c) => c.dnsImpact.includes("不能直接推断域名的 DNS 解析路径")));

  // 关键词与跨维度提示归入 possibleConflicts
  assert.ok(analysis.possibleConflicts.some((c) => c.category === "keyword"));
  assert.ok(analysis.possibleConflicts.some((c) => c.category === "cross_dimension"));
  assert.ok(analysis.disclaimer.includes("不代表某条特定连接"));

  // 开启内置 AI 规则时，强制直连 openai.com 会与内置 AI 域名冲突；关闭则不会
  const aiEnabledAnalysis = analyzeRoutingRuleConflicts({
    forceProxyText: "",
    forceDirectText: "openai.com",
    aiSuiteProxyEnabled: true,
    routingMode: "rule",
    selectedOutbound: node.id,
  });
  assert.ok(
    aiEnabledAnalysis.definiteConflicts.some(
      (c) => c.overridden.source === "builtinAi" && c.overridden.value === "openai.com",
    ),
  );

  const aiDisabledAnalysis = analyzeRoutingRuleConflicts({
    forceProxyText: "",
    forceDirectText: "openai.com",
    aiSuiteProxyEnabled: false,
    routingMode: "rule",
    selectedOutbound: node.id,
  });
  assert.equal(aiDisabledAnalysis.definiteConflicts.length, 0);

  // 全局直连与选择组指向 direct 单独解释
  const directModeAnalysis = analyzeRoutingRuleConflicts({
    forceProxyText: "example.com",
    forceDirectText: "",
    aiSuiteProxyEnabled: false,
    routingMode: "direct",
    selectedOutbound: "direct",
  });
  assert.equal(directModeAnalysis.modeNotes.length, 2);
  assert.ok(directModeAnalysis.modeNotes[0]!.includes("全局直连"));
  assert.ok(directModeAnalysis.modeNotes[1]!.includes("指向「直连"));
});

test("unconfirmed rule drafts stay out of unrelated reloads until the same content is confirmed", async () => {
  const node = parseSingleShareUri("trojan://demo@node.example:443#Demo");
  assert.ok(node);
  const applied: string[] = [];
  const app = createAppStore({
    storage: null,
    createTelemetrySession: () => ({ configure: () => {}, stop: () => {} }),
    fetchConnectionsSnapshot: async () => null,
    queryAutoWinnerNode: async () => null,
    syncTrayState: async () => {},
    applyLayNetCoreConfig: async (req) => {
      applied.push(req.configJson);
      return { status: "applied", runningAfter: true };
    },
  });

  try {
    app.useStore.setState({ nodes: [node], selectedOutbound: node.id });
    await app.useStore.getState().connectCore();
    const before = applied.length;

    app.useStore.getState().setForceDirectText("suffix:example.org");
    app.useStore.getState().setForceProxyText("full:api.example.org");
    assert.equal(app.useStore.getState().rulesDirty, true);
    assert.equal(app.useStore.getState().forceProxyText, "");
    assert.equal(app.useStore.getState().forceDirectText, "");

    await app.useStore.getState().setAdBlockEnabled(false);
    assert.equal(applied.length, before + 1);
    assert.equal(applied.at(-1)?.includes("example.org"), false);
    assert.equal(app.useStore.getState().rulesDirty, true);
    assert.equal(app.useStore.getState().rulesDraft?.forceProxyText, "full:api.example.org");

    const persisted = extractPersistedAppState(app.useStore.getState());
    assert.equal(persisted.forceProxyText, "");
    assert.equal(persisted.rulesDraft?.forceDirectText, "suffix:example.org");
    const restored = migratePersistedState(persisted, 3);
    assert.equal(restored.forceProxyText, "");
    assert.equal(restored.rulesDraft?.forceProxyText, "full:api.example.org");

    const blocked = await app.useStore.getState().applyCustomRules();
    assert.equal(blocked, "needs_confirmation");
    assert.equal(applied.length, before + 1);

    const stale: RulesSaveConfirmation = {
      forceProxyText: "full:api.example.org",
      forceDirectText: "suffix:example.org",
      aiSuiteProxyEnabled: true,
      routingMode: "rule",
      selectedOutbound: node.id,
      tunMode: false,
    };
    app.useStore.getState().setForceProxyText("full:other.example");
    assert.equal(
      await app.useStore.getState().applyCustomRules(stale),
      "needs_confirmation",
    );
    assert.equal(applied.length, before + 1);

    app.useStore.getState().setForceProxyText("full:api.example.org");
    const current = app.useStore.getState();
    const confirmation: RulesSaveConfirmation = {
      forceProxyText: current.rulesDraft?.forceProxyText ?? "",
      forceDirectText: current.rulesDraft?.forceDirectText ?? "",
      aiSuiteProxyEnabled: current.rulesDraft?.aiSuiteProxyEnabled ?? true,
      routingMode: current.routingMode,
      selectedOutbound: current.selectedOutbound,
      tunMode: current.tunMode,
    };
    const appliedStatus = await app.useStore.getState().applyCustomRules(confirmation);
    assert.equal(appliedStatus, "applied");
    assert.equal(applied.length, before + 2);
    assert.equal(applied.at(-1)?.includes("example.org"), true);
    assert.equal(applied.at(-1)?.includes("api.example.org"), true);
    assert.equal(app.useStore.getState().rulesDirty, false);
    assert.equal(app.useStore.getState().forceProxyText, "full:api.example.org");
    assert.equal(app.useStore.getState().rulesDraft, null);

    await app.useStore.getState().disconnectCore();
    app.useStore.getState().setForceDirectText("suffix:offline.example");
    assert.equal(app.useStore.getState().rulesDirty, true);
    const offlineBlocked = await app.useStore.getState().applyCustomRules();
    assert.equal(offlineBlocked, "needs_confirmation");
    assert.equal(applied.length, before + 2);
    const offline = app.useStore.getState();
    const offlineOk = await app.useStore.getState().applyCustomRules({
      forceProxyText: offline.rulesDraft?.forceProxyText ?? offline.forceProxyText,
      forceDirectText: offline.rulesDraft?.forceDirectText ?? "",
      aiSuiteProxyEnabled: offline.rulesDraft?.aiSuiteProxyEnabled ?? true,
      routingMode: offline.routingMode,
      selectedOutbound: offline.selectedOutbound,
      tunMode: offline.tunMode,
    });
    assert.equal(offlineOk, "saved_offline");
    assert.match(app.useStore.getState().toasts.at(-1)?.message ?? "", /下次连接生效/);
    assert.equal(app.useStore.getState().forceDirectText, "suffix:offline.example");
    assert.equal(applied.length, before + 2);
  } finally {
    app.dispose();
  }
});

test("setDnsLeakProtection reports rollback, offline save, cancel, and precheck without a success toast", async () => {
  const node = parseSingleShareUri("trojan://demo@node.example:443#Demo");
  assert.ok(node);
  let mode: "ok" | "rollback" | "precheck" | "hang" = "ok";
  const hangGate: {
    release: ((status: "applied" | "cancelled") => void) | null;
  } = { release: null };
  const app = createAppStore({
    storage: null,
    createTelemetrySession: () => ({ configure: () => {}, stop: () => {} }),
    fetchConnectionsSnapshot: async () => null,
    queryAutoWinnerNode: async () => null,
    syncTrayState: async () => {},
    applyLayNetCoreConfig: () => {
      if (mode === "hang") {
        return new Promise((resolve) => {
          hangGate.release = (status) =>
            resolve({
              status,
              runningAfter: status === "applied",
              failureStage: null,
              error: null,
              rollbackError: null,
            });
        });
      }
      if (mode === "rollback" || mode === "precheck") {
        return Promise.resolve({
          status: "rolled_back" as const,
          runningAfter: true,
          failureStage: mode === "precheck" ? ("precheck" as const) : ("readiness" as const),
          error: "mock dns failure",
          rollbackError: null,
        });
      }
      return Promise.resolve({
        status: "applied" as const,
        runningAfter: true,
        failureStage: null,
        error: null,
        rollbackError: null,
      });
    },
  });

  try {
    assert.equal(await app.useStore.getState().setDnsLeakProtection(true), "unchanged");
    const offline = await app.useStore.getState().setDnsLeakProtection(false);
    assert.equal(offline, "saved_offline");
    assert.match(app.useStore.getState().toasts.at(-1)?.message ?? "", /已保存/);
    assert.equal(app.useStore.getState().dnsLeakProtection, false);
    assert.equal(app.useStore.getState().effectivePolicy, null);

    app.useStore.setState({ nodes: [node], selectedOutbound: node.id, dnsLeakProtection: true });
    await app.useStore.getState().connectCore();
    const eff = app.useStore.getState().effectivePolicy;
    assert.equal(eff?.dnsLeakProtection, true);

    mode = "rollback";
    const rolled = await app.useStore.getState().setDnsLeakProtection(false);
    assert.equal(rolled, "rolled_back");
    assert.equal(app.useStore.getState().dnsLeakProtection, true);
    assert.equal(app.useStore.getState().effectivePolicy?.dnsLeakProtection, true);
    assert.equal(app.useStore.getState().toasts.at(-1)?.type, "error");
    assert.doesNotMatch(app.useStore.getState().toasts.at(-1)?.message ?? "", /已开启/);

    mode = "precheck";
    const precheck = await app.useStore.getState().setDnsLeakProtection(false);
    assert.equal(precheck, "rolled_back");
    assert.equal(app.useStore.getState().dnsLeakProtection, true);
    assert.equal(app.useStore.getState().effectivePolicy?.dnsLeakProtection, true);

    mode = "ok";
    const applied = await app.useStore.getState().setDnsLeakProtection(false);
    assert.equal(applied, "applied");
    assert.equal(app.useStore.getState().dnsLeakProtection, false);
    assert.equal(app.useStore.getState().effectivePolicy?.dnsLeakProtection, false);
    assert.match(app.useStore.getState().toasts.at(-1)?.message ?? "", /已关闭/);

    mode = "hang";
    const hanging = app.useStore.getState().setDnsLeakProtection(true);
    await app.useStore.getState().disconnectCore();
    hangGate.release?.("applied");
    assert.equal(await hanging, "cancelled");
    assert.equal(app.useStore.getState().connected, false);
    assert.equal(app.useStore.getState().effectivePolicy, null);
    assert.doesNotMatch(
      app.useStore.getState().toasts.map((item) => item.message).join("\n"),
      /DNS 防泄露已开启/,
    );
  } finally {
    app.dispose();
  }
});

test("regression: exitLock config enforcement, direct-local private routing, malformed node filtering, leading-zero IPv4, and overlay CIDR subtraction pass laynet-core check", () => {
  const valid = parseSingleShareUri("trojan://demo@node.example:443#Demo");
  assert.ok(valid);
  const malformed = {
    id: "bad-node",
    tag: "node-bad-node",
    name: "Broken",
    protocol: "vless" as const,
    server: "broken.example",
    serverPort: 443,
    rawUri: "vless://broken",
  };

  const cfg = buildSingBoxConfig({
    nodes: [valid, malformed],
    selectedOutbound: valid.id,
    routingMode: "rule",
    tunMode: true,
    exitLock: true,
    forceProxyText: "10.8.0.0/16\n192.168.001.001",
    forceDirectText: "",
  });

  const outbounds = cfg.outbounds as Array<Record<string, unknown>>;
  const proxySelector = outbounds.find((o) => o.tag === "proxy");
  assert.deepEqual(proxySelector?.outbounds, [valid.tag]);
  assert.equal(outbounds.some((o) => o.tag === "auto"), false);
  assert.equal(outbounds.some((o) => o.tag === malformed.tag), false);
  const directLocal = outbounds.find((o) => o.tag === "direct-local");
  assert.equal(directLocal?.domain_resolver, "dns-local");

  const dnsRules = (cfg.dns as { rules: Array<Record<string, unknown>> }).rules;
  assert.equal(dnsRules.some((r) => r.clash_mode === "direct"), false);

  const routeRules = (cfg.route as { rules: Array<Record<string, unknown>> }).rules;
  assert.equal(routeRules.some((r) => r.clash_mode === "direct"), false);
  assert.equal(
    routeRules.some((r) => r.rule_set === "geosite-private" && r.outbound === "direct-local"),
    true,
  );
  assert.equal(
    routeRules.some((r) => Array.isArray(r.ip_cidr) && r.ip_cidr.includes("192.168.001.001/32")),
    false,
  );

  const tun = (cfg.inbounds as Array<Record<string, unknown>>).find((i) => i.type === "tun");
  const excluded = (tun?.route_exclude_address as string[]) ?? [];
  assert.equal(excluded.includes("10.0.0.0/8"), false);
  assert.equal(excluded.includes("10.8.0.0/16"), false);
  assert.ok(excluded.includes("127.0.0.0/8"));

  const coreBin = path.resolve(
    process.cwd(),
    "src-tauri",
    "binaries",
    "laynet-core-x86_64-pc-windows-msvc.exe",
  );
  if (fs.existsSync(coreBin)) {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "laynet-exitlock-check-"));
    try {
      const cfgPath = path.join(tmpDir, "exitlock-tun.json");
      fs.writeFileSync(cfgPath, JSON.stringify(cfg, null, 2));
      const res = spawnSync(coreBin, ["check", "-c", cfgPath, "-D", tmpDir], {
        encoding: "utf8",
        stdio: ["pipe", "pipe", "pipe"],
      });
      assert.equal(res.status, 0, res.stderr || res.stdout);
      assert.equal((res.stderr ?? "").trim(), "");
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  }
});

test("nodeToSingBoxOutbound sets connect_timeout to 10s for all supported proxy protocols", () => {
  const vmessPayload = Buffer.from(
    JSON.stringify({
      v: "2",
      ps: "vmess-demo",
      add: "vmess.example.com",
      port: 443,
      id: "11111111-1111-1111-1111-111111111111",
      aid: 0,
      net: "ws",
      tls: "tls",
    }),
  ).toString("base64");

  const samples = [
    parseSingleShareUri("vless://11111111-1111-1111-1111-111111111111@vless.example.com:443?security=tls#vless-demo"),
    parseSingleShareUri("hy2://secret@hy2.example.com:443#hy2-demo"),
    parseSingleShareUri("ss://YWVzLTEyOC1nY206cGFzc3dvcmQ=@ss.example.com:8388#ss-demo"),
    parseSingleShareUri(`vmess://${vmessPayload}`),
    parseSingleShareUri("trojan://secret@trojan.example.com:443#trojan-demo"),
  ];

  for (const node of samples) {
    assert.ok(node, "sample URI should parse");
    const outbound = nodeToSingBoxOutbound(node);
    assert.equal(outbound.connect_timeout, "10s", `expected connect_timeout=10s for ${node.protocol}`);
  }
});

test("TUN mode routes strict overseas AI desktop clients above adBlock/geosite-cn and rejects their QUIC", () => {
  const node = parseSingleShareUri("trojan://demo@node.example:443#Demo");
  assert.ok(node);

  const cfgTun = buildSingBoxConfig({
    nodes: [node],
    selectedOutbound: node.id,
    routingMode: "rule",
    tunMode: true,
    aiSuiteProxyEnabled: true,
    adBlockEnabled: true,
    forceProxyText: "",
    forceDirectText: "",
  });

  const routeRules = (cfgTun.route as { rules: Array<Record<string, unknown>> }).rules;
  const dnsRules = (cfgTun.dns as { rules: Array<Record<string, unknown>> }).rules;

  const strictQuicIdx = routeRules.findIndex(
    (r) =>
      r.protocol === "quic" &&
      r.port === 443 &&
      r.action === "reject" &&
      Array.isArray(r.process_path_regex) &&
      r.process_path_regex.some((p: string) => p.includes("cowork-svc\\.exe")),
  );
  const strictProxyIdx = routeRules.findIndex(
    (r) =>
      r.outbound === "proxy" &&
      Array.isArray(r.process_path_regex) &&
      r.process_path_regex.some((p: string) => p.includes("ChatGPT\\.exe")),
  );
  const geositeCnIdx = routeRules.findIndex((r) => r.rule_set === "geosite-cn");
  const geoipCnIdx = routeRules.findIndex((r) => r.rule_set === "geoip-cn");
  const ideIdx = routeRules.findIndex(
    (r) =>
      r.outbound === "proxy" &&
      Array.isArray(r.process_path_regex) &&
      r.process_path_regex.some((p: string) => p.includes("Antigravity\\.exe")),
  );

  assert.ok(strictQuicIdx !== -1);
  assert.ok(strictProxyIdx > strictQuicIdx);
  assert.ok(strictProxyIdx < geositeCnIdx);
  assert.ok(ideIdx > geoipCnIdx);

  const dnsStrictIdx = dnsRules.findIndex(
    (r) =>
      r.server === "dns-remote" &&
      Array.isArray(r.process_path_regex) &&
      r.process_path_regex.some((p: string) => p.includes("Claude\\.exe")),
  );
  const dnsGeositeCnIdx = dnsRules.findIndex((r) => r.rule_set === "geosite-cn");
  assert.ok(dnsStrictIdx !== -1 && dnsStrictIdx < dnsGeositeCnIdx);
});
