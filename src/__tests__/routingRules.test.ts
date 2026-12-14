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
  buildProcessPathRegexes,
  buildSingBoxConfig,
  countCustomRules,
  nodeToSingBoxOutbound,
  parseCustomRuleLines,
} from "../lib/configBuilder";
import { parseSingleShareUri } from "../lib/uriParser";
import { createAppStore, migratePersistedState } from "../store/useAppStore";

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
  assert.equal(route.rules[0]?.timeout, "30ms");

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
  const dnsIdxAdBlock = dns.rules.findIndex(isAdBlockRule);
  const dnsIdxGlobal = dns.rules.findIndex((r) => r.clash_mode === "global");
  const dnsIdxGeositeCn = dns.rules.findIndex((r) => r.rule_set === "geosite-cn");
  const cnProbeIdxDefault = dns.rules.findIndex((r) => r.tag === "cn-probe");
  assert.ok(dnsIdxDirectMode > 0);
  assert.ok(dnsIdxForceDirectProc > dnsIdxDirectMode);
  assert.ok(dnsIdxForceProxy > dnsIdxForceDirectProc);
  assert.ok(dnsIdxAiDomain > dnsIdxForceProxy);
  assert.ok(dnsIdxAdBlock > dnsIdxAiDomain);
  assert.ok(dnsIdxGlobal > dnsIdxAdBlock);
  assert.ok(dnsIdxGeositeCn > dnsIdxGlobal);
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
  assert.ok(idxAiDomain < idxAdBlockReject);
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
    disabledDnsRules.some(
      (r) => Array.isArray(r.domain_suffix) && r.domain_suffix.includes("openai.com"),
    ),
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
  const idxDirectDns = tunDns.rules.findIndex((r) => r.clash_mode === "direct");
  assert.ok(idxPrivateDns >= 0);
  assert.ok(idxAaaaNoError > idxPrivateDns);
  assert.ok(idxDirectDns > idxAaaaNoError);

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
