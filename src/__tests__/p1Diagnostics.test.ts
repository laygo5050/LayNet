import assert from "node:assert/strict";
import test from "node:test";
import { ClashUnauthorizedError } from "../lib/clashApi";
import { buildSanitizedDiagnosticReport } from "../lib/diagnosticReport";
import {
  evaluateClockCrossCheck,
  probeDualStackViaProxy,
} from "../lib/dualStackClock";
import {
  computeQualitySummary,
  runSerialQualityTest,
} from "../lib/networkQuality";
import { parseSingleShareUri } from "../lib/uriParser";
import { createAppStore } from "../store/useAppStore";
import {
  createTelemetryStore,
  MAX_NETWORK_EVENTS,
} from "../store/useTelemetryStore";

test("computeQualitySummary matches exact plan example (100, 120, timeout, 80, 110 -> 80%, 105ms, 25ms)", () => {
  const summary = computeQualitySummary([
    { seq: 1, status: "ok", delayMs: 100 },
    { seq: 2, status: "ok", delayMs: 120 },
    { seq: 3, status: "timeout", delayMs: null },
    { seq: 4, status: "ok", delayMs: 80 },
    { seq: 5, status: "ok", delayMs: 110 },
  ]);

  assert.equal(summary.sampleCount, 5);
  assert.equal(summary.successCount, 4);
  assert.equal(summary.failureCount, 1);
  assert.equal(summary.successRatePct, 80);
  assert.equal(summary.httpFailureRatePct, 20);
  assert.equal(summary.medianMs, 105);
  assert.equal(summary.consecutiveSuccessPairs, 2);
  assert.equal(summary.jitterMeanAbsDiffMs, 25);
  assert.equal(summary.insufficientData, false);
});

test("quality probe excludes cancel/401/stale from network failures and never shows 0 ms when all fail", async () => {
  // 1. All failed -> medianMs is null (never 0 ms), insufficientData=true
  const allFail = await runSerialQualityTest({
    nodeTag: "node-1",
    count: 3,
    probeFn: async () => -1,
  });
  assert.equal(allFail.summary.sampleCount, 3);
  assert.equal(allFail.summary.successCount, 0);
  assert.equal(allFail.summary.successRatePct, 0);
  assert.equal(allFail.summary.medianMs, null);
  assert.equal(allFail.summary.jitterMeanAbsDiffMs, null);
  assert.equal(allFail.summary.insufficientData, true);

  // 2. HTTP 401 -> stops, authFailed=true, excluded from network failures
  let probeIdx = 0;
  const auth401 = await runSerialQualityTest({
    nodeTag: "node-1",
    count: 5,
    probeFn: async () => {
      probeIdx += 1;
      if (probeIdx === 1) return 100;
      throw new ClashUnauthorizedError();
    },
  });
  assert.equal(auth401.summary.authFailed, true);
  assert.equal(auth401.summary.sampleCount, 1);
  assert.equal(auth401.summary.failureCount, 0);
  assert.equal(auth401.summary.excludedCount, 1);
  assert.equal(auth401.summary.successRatePct, 100);
  assert.equal(auth401.summary.insufficientData, true);

  // 3. Cancellation -> excluded from network failure
  const ctrl = new AbortController();
  let cancelStep = 0;
  const cancelledRes = await runSerialQualityTest({
    nodeTag: "node-1",
    count: 5,
    signal: ctrl.signal,
    probeFn: async () => {
      cancelStep += 1;
      if (cancelStep === 2) {
        ctrl.abort();
        const err = new Error("Aborted");
        err.name = "AbortError";
        throw err;
      }
      return 90;
    },
  });
  assert.equal(cancelledRes.summary.cancelled, true);
  assert.equal(cancelledRes.summary.sampleCount, 1);
  assert.equal(cancelledRes.summary.failureCount, 0);
  assert.equal(cancelledRes.summary.excludedCount, 1);

  // 4. Stale sample after node switch -> excluded from network failure
  let activeNode = "node-1";
  const staleRes = await runSerialQualityTest({
    nodeTag: "node-1",
    count: 5,
    isStale: () => activeNode !== "node-1",
    probeFn: async () => {
      activeNode = "node-2";
      return 75;
    },
  });
  assert.equal(staleRes.summary.sampleCount, 0);
  assert.equal(staleRes.summary.failureCount, 0);
  assert.equal(staleRes.summary.excludedCount, 1);
});

test("probeDualStackViaProxy and evaluateClockCrossCheck separate targets, limitations, and disagreement uncertainty", async () => {
  let tick = 1000;
  const ds = await probeDualStackViaProxy({
    connected: true,
    tunMode: false,
    sysProxy: true,
    nowFn: () => {
      tick += 25;
      return tick;
    },
    fetcher: async (url) => {
      if (url.includes("[2606:4700:4700::1111]")) {
        throw new Error("no ipv6 route");
      }
      return { body: "ip=1.1.1.1", serverDate: null };
    },
  });
  assert.equal(ds.ipv4.status, "reachable");
  assert.equal(ds.ipv6.status, "unreachable");
  assert.ok(ds.ipv4.limitation.includes("不能证明本机物理网卡直连"));
  assert.ok(ds.ipv6.limitation.includes("不能证明本机物理网卡直连"));

  // Disconnected -> not_applicable
  const dsOff = await probeDualStackViaProxy({
    connected: false,
    tunMode: false,
    sysProxy: true,
  });
  assert.equal(dsOff.ipv4.status, "not_applicable");
  assert.equal(dsOff.ipv6.status, "not_applicable");

  // Clock cross-check: agreeing sources within 30s -> matched
  const baseMs = Date.parse("2026-12-14T08:00:00Z");
  const okClk = evaluateClockCrossCheck([
    {
      id: "cf",
      label: "Cloudflare",
      serverDate: new Date(baseMs).toUTCString(),
      sampledAtMs: baseMs + 2000,
    },
    {
      id: "gg",
      label: "Google",
      serverDate: new Date(baseMs + 1000).toUTCString(),
      sampledAtMs: baseMs + 2000,
    },
  ]);
  assert.equal(okClk.status, "matched");
  assert.equal(okClk.offsetSec, 2);

  // Disagreeing sources (>10s spread) -> unverified ("未确定")
  const disagreeClk = evaluateClockCrossCheck([
    {
      id: "cf",
      label: "Cloudflare",
      serverDate: new Date(baseMs).toUTCString(),
      sampledAtMs: baseMs,
    },
    {
      id: "gg",
      label: "Google",
      serverDate: new Date(baseMs - 25_000).toUTCString(),
      sampledAtMs: baseMs,
    },
  ]);
  assert.equal(disagreeClk.status, "unverified");
  assert.equal(disagreeClk.offsetSec, null);
  assert.equal(disagreeClk.reasonCode, "clock_sources_disagree");

  // Missing dates -> unverified
  const emptyClk = evaluateClockCrossCheck([
    { id: "cf", label: "Cloudflare", serverDate: null, sampledAtMs: baseMs },
  ]);
  assert.equal(emptyClk.status, "unverified");
  assert.equal(emptyClk.reasonCode, "clock_no_valid_source");
});

test("networkEvents stays pure in-memory (0 partialize/setItem writes), caps at 100, deduplicates, and tracks real outcomes", async () => {
  const telemetry = createTelemetryStore();
  // Cap at 100 and deduplicate short bursts
  for (let i = 0; i < 120; i++) {
    telemetry.getState().appendNetworkEvent({
      type: "manual_switch",
      reasonCode: `switch_${i}`,
      summary: "切换",
      ts: 1000 + i * 2000,
    });
  }
  assert.equal(telemetry.getState().networkEvents.length, MAX_NETWORK_EVENTS);
  assert.equal(telemetry.getState().eventCounts.manual_switch, 120);

  // Dedupe identical event within window
  telemetry.getState().clearNetworkEvents();
  telemetry.getState().appendNetworkEvent({
    type: "auto_winner_changed",
    reasonCode: "auto_winner_updated",
    summary: "优选变化",
    ts: 5000,
  });
  telemetry.getState().appendNetworkEvent({
    type: "auto_winner_changed",
    reasonCode: "auto_winner_updated",
    summary: "优选变化",
    ts: 5500,
  });
  assert.equal(telemetry.getState().networkEvents.length, 1);
  assert.equal(telemetry.getState().networkEvents[0]?.count, 2);
  assert.equal(telemetry.getState().eventCounts.auto_winner_changed, 1);

  // Store integration: 0 partialize / 0 setItem writes when recording network events
  let partializeCount = 0;
  let setItemCount = 0;
  const nodeA = parseSingleShareUri("trojan://demo@a.example:443#NodeA");
  const nodeB = parseSingleShareUri("trojan://demo@b.example:443#NodeB");
  assert.ok(nodeA && nodeB);

  let failReload = false;
  let coreExitCb: ((reason: string) => void) | null = null;
  const memTelemetry = createTelemetryStore();
  const app = createAppStore({
    telemetryStore: memTelemetry,
    storage: {
      getItem: () => null,
      setItem: () => {
        setItemCount += 1;
      },
      removeItem: () => {},
    },
    onPartialize: () => {
      partializeCount += 1;
    },
    createTelemetrySession: () => ({ configure: () => {}, stop: () => {} }),
    fetchConnectionsSnapshot: async () => null,
    queryAutoWinnerNode: async () => null,
    getSysProxyState: async () => ({ enabled: true, server: "127.0.0.1:7890" }),
    syncTrayState: async () => {},
    subscribeTauriEvent: async (ev, handler) => {
      if (ev === "core-exited") {
        coreExitCb = handler as (reason: string) => void;
      }
      return () => {};
    },
    applyLayNetCoreConfig: async () => {
      if (failReload) {
        return {
          status: "rolled_back",
          failureStage: "readiness",
          error: "bad config",
          runningAfter: true,
        };
      }
      return { status: "applied", runningAfter: true };
    },
    switchClashOutbound: async () => {},
  });

  try {
    await app.useStore.getState().initializeApp();
    app.useStore.setState({ nodes: [nodeA, nodeB], selectedOutbound: nodeA.id });
    await app.useStore.getState().connectCore();
    await app.useStore.getState().selectOutbound(nodeB.id);
    failReload = true;
    await app.useStore.getState().setDnsLeakProtection(false);
    await app.useStore.getState().disconnectCore();

    const pBefore = partializeCount;
    const sBefore = setItemCount;
    memTelemetry.getState().appendNetworkEvent({
      type: "auto_winner_changed",
      reasonCode: "auto_winner_updated",
      summary: "优选变化",
    });
    assert.equal(partializeCount, pBefore);
    assert.equal(setItemCount, sBefore);

    // Connect again and simulate unexpected core exit
    failReload = false;
    await app.useStore.getState().connectCore();
    assert.ok(coreExitCb);
    (coreExitCb as (reason: string) => void)("unexpected exit");

    const counts = memTelemetry.getState().eventCounts;
    assert.equal(counts.reconnected, 2);
    assert.equal(counts.manual_switch, 1);
    assert.equal(counts.config_rollback, 1);
    assert.equal(counts.manual_disconnect, 1);
    assert.equal(counts.core_exited, 1);
  } finally {
    app.dispose();
  }
});

test("buildSanitizedDiagnosticReport strictly whitelists fields and strips all planted sensitive values", () => {
  const plantedSecrets = [
    "203.0.113.77",
    "secret-corp.internal",
    "VIP-Tokyo-Secret-01",
    "https://sub.secret.invalid/token=xyz123",
    "C:\\Users\\Alice\\AppData\\secret-app.exe",
    "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef",
    "fatal error ECONNREFUSED secret",
    "127.0.0.1:7890",
  ];

  const report = buildSanitizedDiagnosticReport({
    generatedAtMs: Date.parse("2026-12-14T09:00:00Z"),
    connected: true,
    effectivePolicy: {
      configVersion: 4,
      capturedAt: Date.parse("2026-12-14T08:59:00Z"),
      routingMode: "rule",
      tunMode: true,
      sysProxy: false,
      dnsLeakProtection: true,
      fakeIpConfigured: true,
      fakeIpActive: true,
      adBlockEnabled: true,
      aiSuiteProxyEnabled: true,
      selectedOutboundKind: "node",
      hasForceProxyRules: true,
      hasForceDirectRules: true,
    },
    draftRoutingMode: "rule",
    draftTunMode: true,
    draftSysProxy: false,
    draftDnsLeakProtection: true,
    draftFakeIpEnabled: true,
    draftAdBlockEnabled: true,
    draftAiSuiteProxyEnabled: true,
    hasPendingDraftChanges: false,
    dnsPathStatus: "unverified",
    // Intentionally pass a non-identifier error string to ensure sanitizeReasonCode redacts it!
    dnsPathReasonCode: "fatal error ECONNREFUSED secret 203.0.113.77",
    clockCrossCheck: {
      status: "matched",
      offsetSec: 1,
      disagreementSec: 0,
      validSourceCount: 2,
      totalSourceCount: 2,
      sources: [],
      reasonCode: "clock_cross_check_ok",
      reason: "ok",
      sampledAt: Date.parse("2026-12-14T08:59:30Z"),
    },
    qualitySummary: computeQualitySummary([
      { seq: 1, status: "ok", delayMs: 100 },
      { seq: 2, status: "ok", delayMs: 120 },
    ]),
    dualStackResult: {
      sampledAt: 1000,
      discarded: false,
      ipv4: {
        family: "ipv4",
        status: "reachable",
        latencyMs: 32,
        ingress: "tun",
        finalOutbound: "unconfirmed",
        limitation: "reachable only",
        reasonCode: "dual_stack_ipv4_reachable",
        sampledAt: 1000,
      },
      ipv6: {
        family: "ipv6",
        status: "unreachable",
        latencyMs: null,
        ingress: "tun",
        finalOutbound: "unconfirmed",
        limitation: "reachable only",
        reasonCode: "dual_stack_ipv6_unreachable",
        sampledAt: 1000,
      },
    },
    monitoringStartedAt: Date.parse("2026-12-14T08:00:00Z"),
    eventCounts: {
      manual_disconnect: 0,
      core_exited: 0,
      reconnected: 1,
      config_rollback: 0,
      manual_switch: 1,
      auto_winner_changed: 0,
    },
    networkEvents: [
      {
        id: 1,
        ts: Date.parse("2026-12-14T08:59:00Z"),
        type: "manual_switch",
        reasonCode: "VIP-Tokyo-Secret-01 203.0.113.77",
        summary: "C:\\Users\\Alice\\AppData\\secret-app.exe",
        count: 1,
      },
    ],
  });

  const json = JSON.stringify(report);
  for (const sensitive of plantedSecrets) {
    assert.equal(
      json.includes(sensitive),
      false,
      `Report leaked sensitive token: ${sensitive}`,
    );
  }
  assert.equal(report.verificationScope.dualStackPathScope, "final_outbound_unconfirmed");
  assert.equal(report.metrics.dualStack?.ipv4FinalOutbound, "unconfirmed");
  assert.equal(json.includes("proxy_remote_exit_only"), false);
  assert.equal(report.verificationScope.dnsPathReasonCode, "redacted_reason");
  assert.equal(report.metrics.recentEventReasonCodes[0]?.reasonCode, "redacted_reason");
  assert.equal(report.monitoring.windowCoverage, "foreground_window_only");
  assert.equal(report.schemaVersion, 2);
  assert.equal(report.posture.leakGuard, "off");
  assert.equal(report.posture.exitLock, "unlocked");
  assert.equal(report.posture.intercepting, false);
  assert.equal(report.posture.displayLanguage, "unknown");
  assert.equal(report.posture.physicalIpv6, "unknown");
  assert.equal(report.posture.geoCrossCheck, "not_run");
  assert.equal(report.posture.geoCrossCheckSources, 0);
  const postureJson = JSON.stringify(report.posture);
  assert.equal(postureJson.includes("203.0.113"), false);
  assert.equal(postureJson.includes("Ethernet"), false);
  assert.equal(postureJson.includes("secret"), false);
});

test("dual-stack success never claims a proxy exit without correlated outbound evidence", async () => {
  const modes = [
    { name: "global-direct", tunMode: false, sysProxy: false, ingress: "local_http_proxy" as const },
    { name: "selector-direct", tunMode: false, sysProxy: true, ingress: "local_http_proxy" as const },
    { name: "force-direct", tunMode: false, sysProxy: true, ingress: "local_http_proxy" as const },
    { name: "tun", tunMode: true, sysProxy: false, ingress: "tun" as const },
    { name: "browser", tunMode: false, sysProxy: true, ingress: "browser_fetch" as const },
  ];

  for (const mode of modes) {
    const probed = await probeDualStackViaProxy({
      connected: true,
      tunMode: mode.tunMode,
      sysProxy: mode.sysProxy,
      ingress: mode.ingress,
      fetcher: async (url) => {
        if (url.includes("[")) throw new Error("ipv6 down");
        return { body: "ok", serverDate: null };
      },
    });
    assert.equal(probed.discarded, false, mode.name);
    assert.equal(probed.ipv4.status, "reachable", mode.name);
    assert.equal(probed.ipv6.status, "unreachable", mode.name);
    assert.equal(probed.ipv4.finalOutbound, "unconfirmed", mode.name);
    assert.equal(probed.ipv6.finalOutbound, "unconfirmed", mode.name);
    assert.equal(probed.ipv4.ingress, mode.ingress, mode.name);
    assert.equal(JSON.stringify(probed).includes("代理节点出口"), false, mode.name);
    assert.equal(JSON.stringify(probed).includes("1.1.1.1"), false, mode.name);

    const report = buildSanitizedDiagnosticReport({
      connected: true,
      effectivePolicy: {
        configVersion: 1,
        capturedAt: 1,
        routingMode: mode.name === "global-direct" ? "direct" : "rule",
        tunMode: mode.tunMode,
        sysProxy: mode.sysProxy,
        dnsLeakProtection: true,
        fakeIpConfigured: false,
        fakeIpActive: false,
        adBlockEnabled: true,
        aiSuiteProxyEnabled: true,
        selectedOutboundKind: mode.name === "selector-direct" ? "direct" : "node",
        hasForceProxyRules: false,
        hasForceDirectRules: mode.name === "force-direct",
      },
      draftRoutingMode: "rule",
      draftTunMode: mode.tunMode,
      draftSysProxy: mode.sysProxy,
      draftDnsLeakProtection: true,
      draftFakeIpEnabled: false,
      draftAdBlockEnabled: true,
      draftAiSuiteProxyEnabled: true,
      hasPendingDraftChanges: false,
      dnsPathStatus: "unverified",
      clockCrossCheck: null,
      qualitySummary: null,
      dualStackResult: probed,
      monitoringStartedAt: 1,
      eventCounts: {
        manual_disconnect: 0,
        core_exited: 0,
        reconnected: 0,
        config_rollback: 0,
        manual_switch: 0,
        auto_winner_changed: 0,
      },
      networkEvents: [],
    });
    assert.equal(report.verificationScope.dualStackPathScope, "final_outbound_unconfirmed");
    assert.equal(JSON.stringify(report).includes("proxy_remote_exit_only"), false);
  }

  let stale = false;
  const discarded = await probeDualStackViaProxy({
    connected: true,
    tunMode: true,
    sysProxy: false,
    isStale: () => stale,
    fetcher: async () => {
      stale = true;
      return { body: "ok", serverDate: null };
    },
  });
  assert.equal(discarded.discarded, true);
  assert.equal(discarded.ipv4.status, "not_applicable");

  // Regression: IPv6 addresses and 64-hex secrets in reasonCode must be redacted, and posture only keeps whitelisted fields
  const redactedReport = buildSanitizedDiagnosticReport({
    connected: false,
    effectivePolicy: null,
    draftRoutingMode: "rule",
    draftTunMode: false,
    draftSysProxy: true,
    draftDnsLeakProtection: true,
    draftFakeIpEnabled: false,
    draftAdBlockEnabled: true,
    draftAiSuiteProxyEnabled: true,
    hasPendingDraftChanges: false,
    dnsPathStatus: "not_applicable",
    dnsPathReasonCode: "2001:db8::1",
    clockCrossCheck: null,
    qualitySummary: null,
    dualStackResult: null,
    monitoringStartedAt: 1,
    eventCounts: {
      manual_disconnect: 0,
      core_exited: 0,
      reconnected: 0,
      config_rollback: 0,
      manual_switch: 0,
      auto_winner_changed: 0,
    },
    networkEvents: [
      {
        id: 1,
        ts: 1,
        type: "core_exited",
        reasonCode: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        summary: "secret",
        count: 1,
      },
    ],
    posture: {
      leakGuard: "armed",
      exitLock: "locked",
      intercepting: false,
      displayLanguage: "matched",
      autoTimezone: "disabled",
      locationConsent: "deny",
      physicalIpv6: "tun_intercepted",
      geoCrossCheck: "consistent",
      geoCrossCheckSources: 4,
      startupRecovery: "elevated_ready",
      ...({ physicalIpv6Aliases: ["Wi-Fi Secret"] } as Record<string, unknown>),
    },
  });
  assert.equal(redactedReport.verificationScope.dnsPathReasonCode, "redacted_reason");
  assert.equal(redactedReport.metrics.recentEventReasonCodes[0]?.reasonCode, "redacted_reason");
  assert.equal("physicalIpv6Aliases" in redactedReport.posture, false);
  assert.equal(redactedReport.posture.leakGuard, "armed");
});
