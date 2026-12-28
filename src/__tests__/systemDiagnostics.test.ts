import assert from "node:assert/strict";
import test from "node:test";
import {
  DEFAULT_DIAGNOSTIC_GROUPS,
  createSystemDiagnosticsCoordinator,
  evaluateDiagnosticGroup,
  parseDiagnosticGroupEnvelope,
  type DiagnosticCompareContext,
  type DiagnosticGroupEnvelope,
  type DiagnosticGroupId,
  type ProxyGroupSummary,
  type PortsGroupSummary,
  type AdaptersGroupSummary,
  type HostsGroupSummary,
  type TimeGroupSummary,
  type CertsGroupSummary,
  type SystemGroupSummary,
  type SecurityGroupSummary,
} from "../lib/systemDiagnostics";

const BASE_ENV_EMPTY = {
  httpProxy: {
    set: false,
    targetKind: "unset" as const,
    schemeCategory: "none" as const,
    hasCredentials: false,
    hasProtocolMap: false,
  },
  httpsProxy: {
    set: false,
    targetKind: "unset" as const,
    schemeCategory: "none" as const,
    hasCredentials: false,
    hasProtocolMap: false,
  },
  allProxy: {
    set: false,
    targetKind: "unset" as const,
    schemeCategory: "none" as const,
    hasCredentials: false,
    hasProtocolMap: false,
  },
  noProxy: { set: false, entryCount: 0 },
};

const DISCONNECTED_CTX: DiagnosticCompareContext = {
  connected: false,
  effectiveConfigConfirmed: false,
  outboundUnconfirmed: false,
  effectiveSysProxy: null,
  effectiveTunMode: null,
};

const SYS_PROXY_CONNECTED_CTX: DiagnosticCompareContext = {
  connected: true,
  effectiveConfigConfirmed: true,
  outboundUnconfirmed: false,
  effectiveSysProxy: true,
  effectiveTunMode: false,
};

function makeProxySummary(overrides?: Partial<ProxyGroupSummary>): ProxyGroupSummary {
  return {
    wininet: {
      status: "ok",
      reasonCode: null,
      flagsReadable: true,
      manualEnabled: false,
      manualTargetKind: "unset",
      hasCredentials: false,
      hasProtocolMap: false,
      protocolTargets: [],
      schemeCategory: "none",
      bypassPresent: false,
      bypassCount: 0,
      pacUrlConfigured: false,
      pacFlagEnabled: false,
      autoDetectEnabled: false,
      ...overrides?.wininet,
    },
    winhttp: {
      status: "ok",
      reasonCode: null,
      accessType: "no_proxy",
      targetKind: "unset",
      hasCredentials: false,
      hasProtocolMap: false,
      schemeCategory: "none",
      bypassPresent: false,
      bypassCount: 0,
      ...overrides?.winhttp,
    },
    processEnv: overrides?.processEnv ?? BASE_ENV_EMPTY,
    userEnv: {
      status: "ok",
      reasonCode: null,
      vars: BASE_ENV_EMPTY,
      ...overrides?.userEnv,
    },
  };
}

function makeEnvelope<T>(
  group: DiagnosticGroupId,
  summary: T | null,
  readStatus: DiagnosticGroupEnvelope<T>["readStatus"] = "ok",
  reasonCode: DiagnosticGroupEnvelope<T>["reasonCode"] = null,
): DiagnosticGroupEnvelope<T> {
  return {
    group,
    sampledAt: 1_760_000_000_000,
    readStatus,
    reasonCode,
    summary,
  };
}

test("A2 proxy evaluator handles anti-cases without false positives", () => {
  // Expected sys proxy active and matching laynet endpoint -> normal
  const matched = evaluateDiagnosticGroup(
    makeEnvelope(
      "proxy",
      makeProxySummary({
        wininet: {
          ...makeProxySummary().wininet,
          manualEnabled: true,
          manualTargetKind: "laynet_endpoint",
          schemeCategory: "http",
          bypassPresent: true,
          bypassCount: 12,
        },
      }),
    ),
    SYS_PROXY_CONNECTED_CTX,
  );
  assert.equal(matched.verdict, "normal");

  // Expected sys proxy active but target differs -> attention
  const mismatch = evaluateDiagnosticGroup(
    makeEnvelope(
      "proxy",
      makeProxySummary({
        wininet: {
          ...makeProxySummary().wininet,
          manualEnabled: true,
          manualTargetKind: "other_loopback",
        },
      }),
    ),
    SYS_PROXY_CONNECTED_CTX,
  );
  assert.equal(mismatch.verdict, "attention");

  // Expected sys proxy active but WinINet disabled -> attention
  const disabledWhenExpected = evaluateDiagnosticGroup(
    makeEnvelope("proxy", makeProxySummary()),
    SYS_PROXY_CONNECTED_CTX,
  );
  assert.equal(disabledWhenExpected.verdict, "attention");

  // Draft / unconfirmed outbound / not requiring sys proxy -> read only (never alarm)
  for (const ctx of [
    DISCONNECTED_CTX,
    { ...SYS_PROXY_CONNECTED_CTX, effectiveConfigConfirmed: false },
    { ...SYS_PROXY_CONNECTED_CTX, outboundUnconfirmed: true },
    { ...SYS_PROXY_CONNECTED_CTX, effectiveSysProxy: false, effectiveTunMode: true },
  ]) {
    const factOnly = evaluateDiagnosticGroup(
      makeEnvelope(
        "proxy",
        makeProxySummary({
          wininet: {
            ...makeProxySummary().wininet,
            manualEnabled: true,
            manualTargetKind: "external_target",
            hasCredentials: true,
            hasProtocolMap: true,
            protocolTargets: [
              { protocol: "http", targetKind: "external_target" },
              { protocol: "https", targetKind: "other_loopback" },
            ],
            pacUrlConfigured: true,
            pacFlagEnabled: false,
            autoDetectEnabled: true,
          },
          userEnv: {
            status: "ok",
            reasonCode: null,
            vars: {
              ...BASE_ENV_EMPTY,
              httpProxy: {
                set: true,
                targetKind: "laynet_endpoint",
                schemeCategory: "http",
                hasCredentials: false,
                hasProtocolMap: false,
              },
            },
          },
        }),
      ),
      ctx,
    );
    assert.equal(factOnly.verdict, "read");
  }

  // PAC URL present while PAC flag is disabled is legal, not a failure
  const pacDisabledOk = evaluateDiagnosticGroup(
    makeEnvelope(
      "proxy",
      makeProxySummary({
        wininet: {
          ...makeProxySummary().wininet,
          manualEnabled: true,
          manualTargetKind: "laynet_endpoint",
          pacUrlConfigured: true,
          pacFlagEnabled: false,
        },
      }),
    ),
    SYS_PROXY_CONNECTED_CTX,
  );
  assert.equal(pacDisabledOk.verdict, "normal");

  // WinINet unreadable / access denied -> unconfirmed, never "normal" or "disabled"
  const unreadable = evaluateDiagnosticGroup(
    makeEnvelope(
      "proxy",
      makeProxySummary({
        wininet: {
          ...makeProxySummary().wininet,
          status: "unavailable",
          reasonCode: "access_denied",
          flagsReadable: false,
          manualEnabled: null,
          manualTargetKind: "unknown",
        },
      }),
      "partial",
      "access_denied",
    ),
    SYS_PROXY_CONNECTED_CTX,
  );
  assert.equal(unreadable.verdict, "unconfirmed");
  assert.equal(unreadable.reasonCode, "access_denied");
});

test("A3 ports evaluator enforces strict evidence requirements for confirmed_conflict", () => {
  // Offline idle -> normal
  const idle = evaluateDiagnosticGroup(
    makeEnvelope<PortsGroupSummary>("ports", {
      managedCoreRunning: false,
      managedCorePidKnown: false,
      ipv4TableStatus: "ok",
      ipv4TableReason: null,
      ipv6TableStatus: "ok",
      ipv6TableReason: null,
      resampledForStability: false,
      listeners: [],
      truncated: false,
    }),
    DISCONNECTED_CTX,
  );
  assert.equal(idle.verdict, "normal");

  // Connected and both ports stably owned by managed core on IPv4 loopback -> normal
  const ownedBoth = evaluateDiagnosticGroup(
    makeEnvelope<PortsGroupSummary>("ports", {
      managedCoreRunning: true,
      managedCorePidKnown: true,
      ipv4TableStatus: "ok",
      ipv4TableReason: null,
      ipv6TableStatus: "ok",
      ipv6TableReason: null,
      resampledForStability: true,
      truncated: false,
      listeners: [
        {
          port: 7890,
          family: "ipv4",
          bindScope: "loopback",
          endpointKind: "ipv4_localhost",
          isTargetEndpoint: true,
          ownerKind: "managed_core",
          processAccess: "ok",
          processName: "laynet-core.exe",
          stableAcrossSamples: true,
          pidChangedAcrossSamples: false,
        },
        {
          port: 9090,
          family: "ipv4",
          bindScope: "loopback",
          endpointKind: "ipv4_localhost",
          isTargetEndpoint: true,
          ownerKind: "managed_core",
          processAccess: "ok",
          processName: "laynet-core.exe",
          stableAcrossSamples: true,
          pidChangedAcrossSamples: false,
        },
      ],
    }),
    SYS_PROXY_CONNECTED_CTX,
  );
  assert.equal(ownedBoth.verdict, "normal");

  // Anti-cases that MUST NOT be confirmed_conflict:
  const antiCases: Array<{ name: string; listener: PortsGroupSummary["listeners"][number]; ctx?: DiagnosticCompareContext }> = [
    {
      name: "ipv6 loopback only",
      listener: {
        port: 7890,
        family: "ipv6",
        bindScope: "loopback",
        endpointKind: "ipv6_loopback",
        isTargetEndpoint: false,
        ownerKind: "foreign",
        processAccess: "ok",
        processName: "other.exe",
        stableAcrossSamples: true,
        pidChangedAcrossSamples: false,
      },
    },
    {
      name: "wildcard bind",
      listener: {
        port: 7890,
        family: "ipv4",
        bindScope: "unspecified",
        endpointKind: "ipv4_unspecified",
        isTargetEndpoint: false,
        ownerKind: "foreign",
        processAccess: "ok",
        processName: "other.exe",
        stableAcrossSamples: true,
        pidChangedAcrossSamples: false,
      },
    },
    {
      name: "access denied",
      listener: {
        port: 7890,
        family: "ipv4",
        bindScope: "loopback",
        endpointKind: "ipv4_localhost",
        isTargetEndpoint: true,
        ownerKind: "unknown",
        processAccess: "access_denied",
        processName: null,
        stableAcrossSamples: true,
        pidChangedAcrossSamples: false,
      },
    },
    {
      name: "pid exited",
      listener: {
        port: 7890,
        family: "ipv4",
        bindScope: "loopback",
        endpointKind: "ipv4_localhost",
        isTargetEndpoint: true,
        ownerKind: "unknown",
        processAccess: "exited",
        processName: null,
        stableAcrossSamples: false,
        pidChangedAcrossSamples: false,
      },
    },
    {
      name: "pid changed across snapshots",
      listener: {
        port: 7890,
        family: "ipv4",
        bindScope: "loopback",
        endpointKind: "ipv4_localhost",
        isTargetEndpoint: true,
        ownerKind: "foreign",
        processAccess: "pid_changed",
        processName: "other.exe",
        stableAcrossSamples: false,
        pidChangedAcrossSamples: true,
      },
    },
    {
      name: "single snapshot only (not resampled)",
      listener: {
        port: 7890,
        family: "ipv4",
        bindScope: "loopback",
        endpointKind: "ipv4_localhost",
        isTargetEndpoint: true,
        ownerKind: "foreign",
        processAccess: "ok",
        processName: "other.exe",
        stableAcrossSamples: null,
        pidChangedAcrossSamples: false,
      },
    },
    {
      name: "disconnected (no active usage demand)",
      ctx: DISCONNECTED_CTX,
      listener: {
        port: 7890,
        family: "ipv4",
        bindScope: "loopback",
        endpointKind: "ipv4_localhost",
        isTargetEndpoint: true,
        ownerKind: "foreign",
        processAccess: "ok",
        processName: "other.exe",
        stableAcrossSamples: true,
        pidChangedAcrossSamples: false,
      },
    },
  ];

  for (const tc of antiCases) {
    const res = evaluateDiagnosticGroup(
      makeEnvelope<PortsGroupSummary>("ports", {
        managedCoreRunning: (tc.ctx ?? SYS_PROXY_CONNECTED_CTX).connected,
        managedCorePidKnown: true,
        ipv4TableStatus: "ok",
        ipv4TableReason: null,
        ipv6TableStatus: "ok",
        ipv6TableReason: null,
        resampledForStability: tc.listener.stableAcrossSamples !== null,
        truncated: false,
        listeners: [tc.listener],
      }),
      tc.ctx ?? SYS_PROXY_CONNECTED_CTX,
    );
    assert.notEqual(
      res.verdict,
      "confirmed_conflict",
      `anti-case must not be confirmed_conflict: ${tc.name}`,
    );
  }

  // Confirmed conflict requires active demand + confirmed context + IPv4 127.0.0.1 + readable foreign owner + stable same identity
  const confirmed = evaluateDiagnosticGroup(
    makeEnvelope<PortsGroupSummary>("ports", {
      managedCoreRunning: true,
      managedCorePidKnown: true,
      ipv4TableStatus: "ok",
      ipv4TableReason: null,
      ipv6TableStatus: "ok",
      ipv6TableReason: null,
      resampledForStability: true,
      truncated: false,
      listeners: [
        {
          port: 7890,
          family: "ipv4",
          bindScope: "loopback",
          endpointKind: "ipv4_localhost",
          isTargetEndpoint: true,
          ownerKind: "foreign",
          processAccess: "ok",
          processName: "other-proxy.exe",
          stableAcrossSamples: true,
          pidChangedAcrossSamples: false,
        },
      ],
    }),
    SYS_PROXY_CONNECTED_CTX,
  );
  assert.equal(confirmed.verdict, "confirmed_conflict");
  assert.doesNotMatch(confirmed.headline, /未连接/);
});

test("A4 adapters & DNS never infers leak from multi-adapter or inconsistent DNS and flags truncation", () => {
  const normalMulti = evaluateDiagnosticGroup(
    makeEnvelope<AdaptersGroupSummary>("adapters", {
      adapterCount: 3,
      upAdapterCount: 3,
      truncated: false,
      retriesUsed: 0,
      adapters: [
        {
          index: 1,
          kind: "laytun",
          operStatus: "up",
          hasIpv4: true,
          hasIpv6: true,
          dnsCount: 1,
          dnsTruncated: false,
          dnsEntries: [
            { order: 1, refId: "D1", family: "ipv4", category: "cgnat_or_virtual", masked: "IPv4 *.*.*.*" },
          ],
        },
        {
          index: 2,
          kind: "physical",
          operStatus: "up",
          hasIpv4: true,
          hasIpv6: false,
          dnsCount: 2,
          dnsTruncated: false,
          dnsEntries: [
            { order: 1, refId: "D2", family: "ipv4", category: "private_lan", masked: "IPv4 *.*.*.*" },
            { order: 2, refId: "D3", family: "ipv4", category: "public_unicast", masked: "IPv4 *.*.*.*" },
          ],
        },
        {
          index: 3,
          kind: "virtual_other",
          operStatus: "up",
          hasIpv4: true,
          hasIpv6: true,
          dnsCount: 1,
          dnsTruncated: false,
          dnsEntries: [
            { order: 1, refId: "D2", family: "ipv4", category: "private_lan", masked: "IPv4 *.*.*.*" },
          ],
        },
      ],
    }),
    SYS_PROXY_CONNECTED_CTX,
  );
  assert.equal(normalMulti.verdict, "read");
  assert.match(normalMulti.headline, /未验证/);
  assert.doesNotMatch(normalMulti.headline, /泄漏|泄露|冲突|危险/);

  const truncated = evaluateDiagnosticGroup(
    makeEnvelope<AdaptersGroupSummary>(
      "adapters",
      {
        adapterCount: 64,
        upAdapterCount: 2,
        truncated: true,
        retriesUsed: 2,
        adapters: [],
      },
      "partial",
      "truncated",
    ),
    DISCONNECTED_CTX,
  );
  assert.equal(truncated.verdict, "unconfirmed");
  assert.equal(truncated.reasonCode, "truncated");
});

test("A5 hosts distinguishes empty, missing, access_denied, oversized, parse_error, and multi-address groups", () => {
  const empty = evaluateDiagnosticGroup(
    makeEnvelope<HostsGroupSummary>("hosts", {
      fileEmpty: true,
      mappingCount: 0,
      localhostMappingCount: 0,
      commentLineCount: 0,
      invalidLineCount: 0,
      multiAddressGroupCount: 0,
      conflictLineNumbers: [],
      conflictLinesTruncated: false,
      truncated: false,
    }),
    DISCONNECTED_CTX,
  );
  assert.equal(empty.verdict, "read");

  const multi = evaluateDiagnosticGroup(
    makeEnvelope<HostsGroupSummary>("hosts", {
      fileEmpty: false,
      mappingCount: 4,
      localhostMappingCount: 2,
      commentLineCount: 10,
      invalidLineCount: 0,
      multiAddressGroupCount: 1,
      conflictLineNumbers: [12, 15],
      conflictLinesTruncated: false,
      truncated: false,
    }),
    DISCONNECTED_CTX,
  );
  assert.equal(multi.verdict, "attention");
  assert.match(multi.headline, /同名多地址/);
  assert.doesNotMatch(multi.headline, /危险|故障|病毒/);

  for (const [reason, expected] of [
    ["source_missing", "unconfirmed"],
    ["access_denied", "unconfirmed"],
    ["truncated", "unconfirmed"],
    ["parse_error", "unconfirmed"],
  ] as const) {
    const res = evaluateDiagnosticGroup(
      makeEnvelope<HostsGroupSummary>("hosts", null, "unavailable", reason),
      DISCONNECTED_CTX,
    );
    assert.equal(res.verdict, expected);
    assert.equal(res.reasonCode, reason);
  }
});

test("B1-B4 evaluators degrade cleanly without false alarms or fabricated security claims", () => {
  // B1 domain sync without manual NTP is valid
  const domainTime = evaluateDiagnosticGroup(
    makeEnvelope<TimeGroupSummary>("time", {
      syncType: "nt5ds",
      ntpConfig: { configured: false, serverCount: 0, category: "unset" },
      serviceStart: "auto",
      serviceStatus: "ok",
      serviceReason: null,
      serviceRuntime: "running",
      currentSourceCategory: "domain_hierarchy",
      lastSyncStatus: "ok",
      lastSyncIso: "2026-12-27T08:00:00Z",
      lastSyncTimeKind: "utc",
      lastSyncDisplay: "2026-12-27T08:00:00Z",
    }),
    DISCONNECTED_CTX,
  );
  assert.equal(domainTime.verdict, "read");

  // B1 service stopped degrades to unconfirmed
  const stoppedTime = evaluateDiagnosticGroup(
    makeEnvelope<TimeGroupSummary>(
      "time",
      {
        syncType: "ntp",
        ntpConfig: { configured: true, serverCount: 1, category: "microsoft_default" },
        serviceStart: "manual",
        serviceStatus: "unavailable",
        serviceReason: "service_stopped",
        serviceRuntime: "stopped",
        currentSourceCategory: "unknown",
        lastSyncStatus: "unavailable",
        lastSyncIso: null,
        lastSyncTimeKind: "none",
        lastSyncDisplay: null,
      },
      "partial",
      "service_stopped",
    ),
    DISCONNECTED_CTX,
  );
  assert.equal(stoppedTime.verdict, "unconfirmed");
  assert.equal(stoppedTime.reasonCode, "service_stopped");

  // B2 cert store: never claims TLS interception and reports baseline unverified
  const certs = evaluateDiagnosticGroup(
    makeEnvelope<CertsGroupSummary>("certs", {
      currentUserCount: 42,
      currentUserStatus: "ok",
      currentUserReason: null,
      localMachineCount: 40,
      localMachineStatus: "ok",
      localMachineReason: null,
      deduplicatedTotal: 45,
      overlapCount: 37,
      publicRootBaselineStatus: "unverified",
      truncated: false,
    }),
    DISCONNECTED_CTX,
  );
  assert.equal(certs.verdict, "read");
  assert.match(certs.headline, /未核验/);
  assert.doesNotMatch(certs.headline, /劫持|拦截|风险/);

  // B3 system & remote session distinguishes RDP enabled from active remote session
  const sysLocalWithRdp = evaluateDiagnosticGroup(
    makeEnvelope<SystemGroupSummary>("system", {
      osFamily: "windows",
      osDisplayVersion: "Windows 11 24H2 (10.0.26100.1)",
      buildNumber: 26100,
      sessionType: "local",
      rdpSetting: "enabled",
    }),
    DISCONNECTED_CTX,
  );
  assert.equal(sysLocalWithRdp.verdict, "read");
  assert.match(sysLocalWithRdp.details.join(" "), /本地会话/);
  assert.match(sysLocalWithRdp.details.join(" "), /允许远程桌面/);

  // B4 security: registry config only never claims live realtime protection or unprotected
  const sec = evaluateDiagnosticGroup(
    makeEnvelope<SecurityGroupSummary>(
      "security",
      {
        secureBoot: { status: "ok", reasonCode: null, state: "enabled", source: "registry_config" },
        defender: {
          status: "ok",
          reasonCode: null,
          configState: "realtime_not_disabled_in_config",
          serviceStart: "manual",
          realtimeState: "unknown",
          source: "registry_config",
        },
        bitlocker: {
          status: "unavailable",
          reasonCode: "access_denied",
          protectionState: "unknown",
          source: "unavailable",
        },
      },
      "partial",
      "access_denied",
    ),
    DISCONNECTED_CTX,
  );
  assert.equal(sec.verdict, "unconfirmed");
  assert.doesNotMatch(sec.details.join(" "), /无防护|已裸奔|危险/);
});

test("DEFAULT_DIAGNOSTIC_GROUPS excludes optional B4 security group", () => {
  assert.equal(DEFAULT_DIAGNOSTIC_GROUPS.includes("security"), false);
  assert.deepEqual(
    [...DEFAULT_DIAGNOSTIC_GROUPS],
    ["proxy", "ports", "adapters", "hosts", "time", "certs", "system"],
  );
});

test("parseDiagnosticGroupEnvelope strictly rejects malformed IPC payloads without throwing or leaking extras", () => {
  const secretToken = "C:\\Users\\Alice\\secret-token-xyz";
  const bad = parseDiagnosticGroupEnvelope("hosts", {
    group: "hosts",
    sampledAt: 123,
    readStatus: "ok",
    summary: { secret: secretToken },
  });
  assert.equal(bad.readStatus, "unavailable");
  assert.equal(bad.reasonCode, "invalid_payload");
  assert.equal(JSON.stringify(bad).includes(secretToken), false);

  const wrongGroup = parseDiagnosticGroupEnvelope("proxy", {
    group: "hosts",
    sampledAt: 123,
    readStatus: "ok",
    reasonCode: null,
    summary: null,
  });
  assert.equal(wrongGroup.readStatus, "unavailable");
  assert.equal(wrongGroup.reasonCode, "invalid_payload");

  const validWithExtra = parseDiagnosticGroupEnvelope("system", {
    group: "system",
    sampledAt: 12345,
    readStatus: "ok",
    reasonCode: null,
    summary: {
      osFamily: "windows",
      osDisplayVersion: "Windows 11 24H2 (10.0.26100.1)",
      buildNumber: 26100,
      sessionType: "local",
      rdpSetting: "disabled",
      leakedExtra: secretToken,
    },
  });
  assert.equal(validWithExtra.readStatus, "ok");
  assert.equal(JSON.stringify(validWithExtra).includes(secretToken), false);
});

test("coordinator enforces concurrency cap=2, group timeout=3s, batch timeout=10s, A->B->A, cancel, retry, dispose, and 20x stress without leaked timers", async () => {
  type PendingCall = {
    group: DiagnosticGroupId;
    resolve: (val: DiagnosticGroupEnvelope) => void;
    reject: (err: unknown) => void;
  };

  let fakeNow = 10_000;
  let nextTimerId = 1;
  const timers = new Map<number, { fireAt: number; fn: () => void }>();
  const setTimer = (fn: () => void, ms: number) => {
    const id = nextTimerId++;
    timers.set(id, { fireAt: fakeNow + ms, fn });
    return id;
  };
  const clearTimer = (id: number) => {
    timers.delete(id);
  };
  const advanceBy = async (ms: number) => {
    const target = fakeNow + ms;
    while (true) {
      let earliest: [number, { fireAt: number; fn: () => void }] | null = null;
      for (const entry of timers.entries()) {
        if (entry[1].fireAt <= target && (!earliest || entry[1].fireAt < earliest[1].fireAt)) {
          earliest = entry;
        }
      }
      if (!earliest) break;
      timers.delete(earliest[0]);
      fakeNow = earliest[1].fireAt;
      earliest[1].fn();
      await Promise.resolve();
    }
    fakeNow = target;
    await Promise.resolve();
  };

  const pending: PendingCall[] = [];
  let inFlight = 0;
  let maxInFlight = 0;

  const coord = createSystemDiagnosticsCoordinator({
    now: () => fakeNow,
    setTimer,
    clearTimer,
    invokeGroup: (group) =>
      new Promise<DiagnosticGroupEnvelope>((resolve, reject) => {
        inFlight += 1;
        maxInFlight = Math.max(maxInFlight, inFlight);
        pending.push({
          group,
          resolve: (v) => {
            inFlight -= 1;
            resolve(v);
          },
          reject: (e) => {
            inFlight -= 1;
            reject(e);
          },
        });
      }),
  });

  // 1. Concurrency cap = 2 and duplicate click rejection
  assert.equal(coord.startBatch("ctx-A", ["proxy", "ports", "adapters", "hosts"]), true);
  assert.equal(coord.startBatch("ctx-A", ["proxy", "ports"]), false);
  assert.equal(pending.length, 2);
  assert.equal(maxInFlight, 2);

  // 2. A -> B -> A: late failure from old A must NOT overwrite newer A or clear loading state
  for (let round = 0; round < 3; round++) {
    const startIdx = pending.length;
    coord.invalidate();
    assert.equal(coord.startBatch("ctx-B", ["hosts"]), true);
    const bCall = pending[pending.length - 1]!;
    coord.invalidate();
    assert.equal(coord.startBatch("ctx-A", ["hosts"]), true);
    const a2Call = pending[pending.length - 1]!;

    a2Call.resolve(
      makeEnvelope<HostsGroupSummary>("hosts", {
        fileEmpty: true,
        mappingCount: 0,
        localhostMappingCount: 0,
        commentLineCount: round,
        invalidLineCount: 0,
        multiAddressGroupCount: 0,
        conflictLineNumbers: [],
        conflictLinesTruncated: false,
        truncated: false,
      }),
    );
    await Promise.resolve();
    bCall.reject(new Error("late failure from B"));
    await Promise.resolve();

    const oldHosts = pending[startIdx];
    if (oldHosts && oldHosts !== bCall && oldHosts !== a2Call) {
      oldHosts.reject(new Error("ancient failure"));
      await Promise.resolve();
    }
    assert.equal(coord.getState().groups.hosts.envelope?.readStatus, "ok");
    assert.equal(
      (coord.getState().groups.hosts.envelope?.summary as HostsGroupSummary | null)?.commentLineCount,
      round,
    );
    assert.equal(coord.getState().phase, "completed");
  }

  // Drain any stale pending handles safely
  while (pending.length > 0) {
    const p = pending.shift()!;
    p.reject(new Error("drained"));
  }
  await Promise.resolve();

  // 3. Per-group timeout (3s) then manual retry succeeds; late first response ignored
  assert.equal(coord.startBatch("ctx-T", ["system"]), true);
  const slowCall = pending.shift()!;
  await advanceBy(3000);
  assert.equal(coord.getState().groups.system.envelope?.reasonCode, "timeout");
  assert.equal(coord.retryGroup("system", "ctx-T"), true);
  const retryCall = pending.shift()!;
  retryCall.resolve(
    makeEnvelope<SystemGroupSummary>("system", {
      osFamily: "windows",
      osDisplayVersion: "Windows 11 24H2 (10.0.26100.1)",
      buildNumber: 26100,
      sessionType: "local",
      rdpSetting: "disabled",
    }),
  );
  await Promise.resolve();
  // Old slow call finally resolves -> must NOT overwrite retry result
  slowCall.resolve(makeEnvelope("system", null, "unavailable", "access_denied"));
  await Promise.resolve();
  assert.equal(coord.getState().groups.system.envelope?.readStatus, "ok");

  // 4. Batch timeout (10s) marks queued/pending groups timed out without hanging
  assert.equal(coord.startBatch("ctx-BT", ["proxy", "ports", "adapters", "hosts"]), true);
  await advanceBy(10_000);
  assert.equal(coord.getState().phase, "completed");
  assert.equal(coord.getState().groups.hosts.envelope?.reasonCode, "timeout");
  assert.equal(timers.size, 0);
  while (pending.length > 0) {
    pending.shift()!.reject(new Error("after batch timeout"));
  }
  await Promise.resolve();

  // 5. Partial failure keeps successful groups readable
  assert.equal(coord.startBatch("ctx-P", ["hosts", "system"]), true);
  const pHosts = pending.shift()!;
  const pSys = pending.shift()!;
  pHosts.resolve(makeEnvelope("hosts", null, "unavailable", "access_denied"));
  pSys.resolve(
    makeEnvelope<SystemGroupSummary>("system", {
      osFamily: "windows",
      osDisplayVersion: "Windows 11",
      buildNumber: 26100,
      sessionType: "local",
      rdpSetting: "unknown",
    }),
  );
  await Promise.resolve();
  assert.equal(coord.getState().groups.hosts.envelope?.reasonCode, "access_denied");
  assert.equal(coord.getState().groups.system.envelope?.readStatus, "ok");

  // 6. 20x refresh stress leaves zero leaked timers and only latest commit survives
  for (let i = 0; i < 20; i++) {
    coord.invalidate();
    assert.equal(coord.startBatch(`ctx-S-${i}`, ["system"]), true);
  }
  const latest = pending.pop()!;
  while (pending.length > 0) {
    pending.shift()!.reject(new Error("superseded"));
  }
  latest.resolve(
    makeEnvelope<SystemGroupSummary>("system", {
      osFamily: "windows",
      osDisplayVersion: "Windows 11 Final",
      buildNumber: 26100,
      sessionType: "local",
      rdpSetting: "disabled",
    }),
  );
  await Promise.resolve();
  assert.equal(timers.size, 0);
  assert.equal(
    (coord.getState().groups.system.envelope?.summary as SystemGroupSummary | null)?.osDisplayVersion,
    "Windows 11 Final",
  );

  // 7. Dispose invalidates and rejects further operations
  coord.dispose();
  assert.equal(coord.startBatch("ctx-Z", ["system"]), false);
  assert.equal(timers.size, 0);
});

test("browser/unsupported envelope reports unsupported cleanly with zero fake data", () => {
  const res = evaluateDiagnosticGroup(
    makeEnvelope("proxy", null, "unsupported", "unsupported_platform"),
    DISCONNECTED_CTX,
  );
  assert.equal(res.verdict, "unconfirmed");
  assert.equal(res.reasonCode, "unsupported_platform");
  assert.match(res.headline, /仅桌面端可用/);
});

test("privacy & read-only isolation: diagnostics modules contain no network/storage/clipboard/mutation calls and redact planted secrets", async () => {
  const fs = await import("node:fs");
  const path = await import("node:path");
  const libSrc = fs.readFileSync(path.resolve("src/lib/systemDiagnostics.ts"), "utf8");
  const panelSrc = fs.readFileSync(
    path.resolve("src/components/SystemDiagnosticsPanel.tsx"),
    "utf8",
  );
  const rustSrc = fs.readFileSync(
    path.resolve("src-tauri/src/system_diagnostics.rs"),
    "utf8",
  );

  for (const forbidden of [
    "fetch(",
    "WebSocket",
    "XMLHttpRequest",
    "localStorage",
    "sessionStorage",
    "writeClipboardText",
    "clipboard",
    "useAppStore",
    "useTelemetryStore",
    "buildSanitizedDiagnosticReport",
    "setSystemLanguages",
    "setSystemTimezone",
    "setWindowsSystemProxy",
    "take_wininet_backup",
    "ensure_local_ports_free",
    "WinHttpGetProxyForUrl",
    "TerminateProcess",
  ]) {
    assert.equal(libSrc.includes(forbidden), false, `systemDiagnostics.ts used forbidden: ${forbidden}`);
    assert.equal(panelSrc.includes(forbidden), false, `SystemDiagnosticsPanel.tsx used forbidden: ${forbidden}`);
  }
  for (const forbiddenRust of [
    "take_wininet_backup",
    "ensure_local_ports_free",
    "WinHttpGetProxyForUrl",
    "TerminateProcess",
    "TcpStream::connect",
    "RegSetValueExW",
    "RegDeleteValueW",
    "RegCreateKeyExW",
    "OpenProcess(PROCESS_TERMINATE",
    "/resync",
    "net.exe",
  ]) {
    assert.equal(rustSrc.includes(forbiddenRust), false, `system_diagnostics.rs used forbidden: ${forbiddenRust}`);
  }

  // Ensure planted sensitive fields passed through IPC are completely dropped by parser
  const planted = [
    "Alice",
    "C:\\Users\\Alice\\secret.exe",
    "http://alice:pw123@proxy.corp.local:8080",
    "https://pac.corp.local/proxy.pac?token=secret",
    "203.0.113.53",
    "2001:db8::53",
    "CN=Enterprise Root CA",
    "deadbeefdeadbeefdeadbeef",
    "RAW_OS_ERROR_DETAIL",
  ];
  const parsedProxy = parseDiagnosticGroupEnvelope("proxy", {
    group: "proxy",
    sampledAt: 1000,
    readStatus: "ok",
    reasonCode: null,
    summary: {
      wininet: {
        status: "ok",
        reasonCode: null,
        flagsReadable: true,
        manualEnabled: true,
        manualTargetKind: "external_target",
        hasCredentials: true,
        hasProtocolMap: false,
        protocolTargets: [],
        schemeCategory: "http",
        bypassPresent: true,
        bypassCount: 2,
        pacUrlConfigured: true,
        pacFlagEnabled: false,
        autoDetectEnabled: false,
        rawServer: planted[2],
        pacUrl: planted[3],
        error: planted[8],
      },
      winhttp: {
        status: "ok",
        reasonCode: null,
        accessType: "no_proxy",
        targetKind: "unset",
        hasCredentials: false,
        hasProtocolMap: false,
        schemeCategory: "none",
        bypassPresent: false,
        bypassCount: 0,
      },
      processEnv: BASE_ENV_EMPTY,
      userEnv: { status: "ok", reasonCode: null, vars: BASE_ENV_EMPTY },
    },
  });
  const evalProxy = evaluateDiagnosticGroup(parsedProxy, SYS_PROXY_CONNECTED_CTX);
  const combined = JSON.stringify({ parsedProxy, evalProxy });
  for (const s of planted) {
    assert.equal(combined.includes(s), false, `leaked sensitive string: ${s}`);
  }

  // Ensure port processName rejects paths containing usernames or separators
  const badPort = parseDiagnosticGroupEnvelope("ports", {
    group: "ports",
    sampledAt: 1000,
    readStatus: "ok",
    reasonCode: null,
    summary: {
      managedCoreRunning: false,
      managedCorePidKnown: false,
      ipv4TableStatus: "ok",
      ipv4TableReason: null,
      ipv6TableStatus: "ok",
      ipv6TableReason: null,
      resampledForStability: true,
      truncated: false,
      listeners: [
        {
          port: 7890,
          family: "ipv4",
          bindScope: "loopback",
          endpointKind: "ipv4_localhost",
          isTargetEndpoint: true,
          ownerKind: "foreign",
          processAccess: "ok",
          processName: planted[1],
          stableAcrossSamples: true,
          pidChangedAcrossSamples: false,
        },
      ],
    },
  });
  assert.equal(badPort.reasonCode, "invalid_payload");
  assert.equal(JSON.stringify(badPort).includes("Alice"), false);

  // Ensure queueWaitMs is separated from execution durationMs in coordinator
  let clock = 5000;
  let nextTimer = 1;
  const timers = new Map<number, () => void>();
  const resolvers: Array<(v: DiagnosticGroupEnvelope) => void> = [];
  const coord = createSystemDiagnosticsCoordinator({
    concurrencyLimit: 1,
    groupTimeoutMs: 3000,
    batchTimeoutMs: 10_000,
    now: () => clock,
    setTimer: (fn) => {
      const id = nextTimer++;
      timers.set(id, fn);
      return id;
    },
    clearTimer: (id) => timers.delete(id),
    invokeGroup: (group) =>
      new Promise<DiagnosticGroupEnvelope>((resolve) => {
        resolvers.push((v) => resolve({ ...v, group }));
      }),
  });
  assert.equal(coord.startBatch("q-ctx", ["proxy", "ports"]), true);
  clock += 450;
  resolvers.shift()!(makeEnvelope("proxy", makeProxySummary()));
  await Promise.resolve();
  await Promise.resolve();
  await Promise.resolve();
  clock += 120;
  resolvers.shift()!(
    makeEnvelope<PortsGroupSummary>("ports", {
      managedCoreRunning: false,
      managedCorePidKnown: false,
      ipv4TableStatus: "ok",
      ipv4TableReason: null,
      ipv6TableStatus: "ok",
      ipv6TableReason: null,
      resampledForStability: false,
      listeners: [],
      truncated: false,
    }),
  );
  await Promise.resolve();
  await Promise.resolve();
  assert.equal(coord.getState().groups.proxy.envelope?.queueWaitMs, 0);
  assert.equal(coord.getState().groups.proxy.envelope?.durationMs, 450);
  assert.equal(coord.getState().groups.ports.envelope?.queueWaitMs, 450);
  assert.equal(coord.getState().groups.ports.envelope?.durationMs, 120);
  assert.equal(timers.size, 0);
  coord.dispose();
});

test("EnvView.tsx keeps system diagnostics collapsed/manual and does not couple to runCheck", async () => {
  const fs = await import("node:fs");
  const path = await import("node:path");
  const envViewSrc = fs.readFileSync(path.resolve("src/components/EnvView.tsx"), "utf8");
  const panelSrc = fs.readFileSync(
    path.resolve("src/components/SystemDiagnosticsPanel.tsx"),
    "utf8",
  );
  // Independent coordinator ref in EnvView
  assert.match(envViewSrc, /diagContextCoordRef\s*=\s*useRef\(createEnvProbeCoordinator\(\)\)/);
  // Manual language sync button checks strict === false
  assert.match(envViewSrc, /report\.languageMatch === false/);
  // Panel starts collapsed by default
  assert.match(panelSrc, /useState\(false\);\s*const \[securityOpen, setSecurityOpen\] = useState\(false\)/);
  // runCheck in EnvView must NOT invoke runSystemDiagnosticsGroup
  assert.equal(envViewSrc.includes("runSystemDiagnosticsGroup"), false);
  // Panel must NOT auto-invoke on mount inside useEffect
  const effectBlocks = panelSrc.match(/useEffect\([\s\S]*?\}, \[[^\]]*\]\);/g) ?? [];
  for (const block of effectBlocks) {
    assert.equal(block.includes("startBatch"), false, "SystemDiagnosticsPanel auto-triggered batch in useEffect!");
    assert.equal(block.includes("readSecurityGroup"), false, "SystemDiagnosticsPanel auto-triggered security in useEffect!");
    assert.equal(block.includes("runSystemDiagnosticsGroup"), false, "SystemDiagnosticsPanel auto-triggered IPC in useEffect!");
  }
});

test("regression #2: cancelled request A settling later (resolve or reject) must not clear retry B timeout timer, and solo retry gets bounded fallback", async () => {
  for (const settleMode of ["resolve", "reject"] as const) {
    let fakeNow = 1000;
    let nextTimer = 1;
    const timers = new Map<number, { fireAt: number; fn: () => void }>();
    const setTimer = (fn: () => void, ms: number) => {
      const id = nextTimer++;
      timers.set(id, { fireAt: fakeNow + ms, fn });
      return id;
    };
    const clearTimer = (id: number) => timers.delete(id);
    const advanceBy = async (ms: number) => {
      const target = fakeNow + ms;
      while (true) {
        let earliest: [number, { fireAt: number; fn: () => void }] | null = null;
        for (const entry of timers.entries()) {
          if (entry[1].fireAt <= target && (!earliest || entry[1].fireAt < earliest[1].fireAt)) {
            earliest = entry;
          }
        }
        if (!earliest) break;
        timers.delete(earliest[0]);
        fakeNow = earliest[1].fireAt;
        earliest[1].fn();
        await Promise.resolve();
      }
      fakeNow = target;
      await Promise.resolve();
    };

    const calls: Array<{
      resolve: (v: DiagnosticGroupEnvelope) => void;
      reject: (e: unknown) => void;
    }> = [];
    const coord = createSystemDiagnosticsCoordinator({
      groupTimeoutMs: 3000,
      batchTimeoutMs: 10_000,
      now: () => fakeNow,
      setTimer,
      clearTimer,
      invokeGroup: () =>
        new Promise<DiagnosticGroupEnvelope>((resolve, reject) => {
          calls.push({ resolve, reject });
        }),
    });

    assert.equal(coord.startBatch("ctx-1", ["hosts"]), true);
    const callA = calls[0]!;
    coord.cancel();
    assert.equal(coord.retryGroup("hosts", "ctx-2"), true);
    const callB = calls[1]!;

    // Request A settles AFTER retry B started
    if (settleMode === "resolve") {
      callA.resolve(
        makeEnvelope<HostsGroupSummary>("hosts", {
          fileEmpty: true,
          mappingCount: 0,
          localhostMappingCount: 0,
          commentLineCount: 0,
          invalidLineCount: 0,
          multiAddressGroupCount: 0,
          conflictLineNumbers: [],
          conflictLinesTruncated: false,
          truncated: false,
        }),
      );
    } else {
      callA.reject(new Error("late failure from cancelled A"));
    }
    await Promise.resolve();
    await Promise.resolve();

    // Retry B hangs -> MUST still time out at 3000ms and become retryable again
    await advanceBy(3000);
    assert.equal(
      coord.getState().groups.hosts.loading,
      false,
      `settleMode=${settleMode}: B stayed stuck loading after A cleared B's timer`,
    );
    assert.equal(coord.getState().groups.hosts.envelope?.reasonCode, "timeout");
    assert.equal(coord.retryGroup("hosts", "ctx-2"), true);
    callB.reject(new Error("late reject from timed out B"));
    coord.dispose();
    assert.equal(timers.size, 0);
  }

  // Solo retry fallback bound (batchTimeoutMs fires even when groupTimeoutMs > batchTimeoutMs)
  let fakeNow2 = 0;
  let nextTimer2 = 1;
  const timers2 = new Map<number, { fireAt: number; fn: () => void }>();
  const coord2 = createSystemDiagnosticsCoordinator({
    groupTimeoutMs: 20_000,
    batchTimeoutMs: 10_000,
    now: () => fakeNow2,
    setTimer: (fn, ms) => {
      const id = nextTimer2++;
      timers2.set(id, { fireAt: fakeNow2 + ms, fn });
      return id;
    },
    clearTimer: (id) => timers2.delete(id),
    invokeGroup: () => new Promise(() => {}),
  });
  assert.equal(coord2.retryGroup("system", "ctx-solo"), true);
  // Advance to 10_000ms -> solo retry MUST have a batch timeout fallback!
  const target = 10_000;
  while (true) {
    let earliest: [number, { fireAt: number; fn: () => void }] | null = null;
    for (const entry of timers2.entries()) {
      if (entry[1].fireAt <= target && (!earliest || entry[1].fireAt < earliest[1].fireAt)) {
        earliest = entry;
      }
    }
    if (!earliest) break;
    timers2.delete(earliest[0]);
    fakeNow2 = earliest[1].fireAt;
    earliest[1].fn();
    await Promise.resolve();
  }
  assert.equal(coord2.getState().groups.system.loading, false);
  assert.equal(coord2.getState().groups.system.envelope?.reasonCode, "timeout");
  assert.equal(timers2.size, 0);
  coord2.dispose();
});

test("regression #4: ports evaluator distinguishes 127.0.0.1 vs 127.0.0.2, unknown managed PID, and incomplete IPv6 table", () => {
  // Foreign process stably bound to 127.0.0.2:7890 (NOT 127.0.0.1:7890) -> must NOT be confirmed_conflict
  const otherLoopback = evaluateDiagnosticGroup(
    makeEnvelope<PortsGroupSummary>("ports", {
      managedCoreRunning: true,
      managedCorePidKnown: true,
      ipv4TableStatus: "ok",
      ipv4TableReason: null,
      ipv6TableStatus: "ok",
      ipv6TableReason: null,
      resampledForStability: true,
      truncated: false,
      listeners: [
        {
          port: 7890,
          family: "ipv4",
          bindScope: "loopback",
          endpointKind: "ipv4_other_loopback",
          isTargetEndpoint: false,
          ownerKind: "foreign",
          processAccess: "ok",
          processName: "other.exe",
          stableAcrossSamples: true,
          pidChangedAcrossSamples: false,
        },
      ],
    }),
    SYS_PROXY_CONNECTED_CTX,
  );
  assert.notEqual(otherLoopback.verdict, "confirmed_conflict");

  // Managed core running with UNKNOWN PID must NOT claim confirmed_conflict
  const unknownManagedPid = evaluateDiagnosticGroup(
    makeEnvelope<PortsGroupSummary>("ports", {
      managedCoreRunning: true,
      managedCorePidKnown: false,
      ipv4TableStatus: "ok",
      ipv4TableReason: null,
      ipv6TableStatus: "ok",
      ipv6TableReason: null,
      resampledForStability: true,
      truncated: false,
      listeners: [
        {
          port: 7890,
          family: "ipv4",
          bindScope: "loopback",
          endpointKind: "ipv4_localhost",
          isTargetEndpoint: true,
          ownerKind: "foreign",
          processAccess: "ok",
          processName: "laynet-core.exe",
          stableAcrossSamples: true,
          pidChangedAcrossSamples: false,
        },
      ],
    }),
    SYS_PROXY_CONNECTED_CTX,
  );
  assert.notEqual(unknownManagedPid.verdict, "confirmed_conflict");
  assert.equal(unknownManagedPid.verdict, "unconfirmed");

  // Incomplete IPv6 table with empty listeners offline must NOT claim normal idle
  const incompleteV6 = evaluateDiagnosticGroup(
    makeEnvelope<PortsGroupSummary>("ports", {
      managedCoreRunning: false,
      managedCorePidKnown: false,
      ipv4TableStatus: "ok",
      ipv4TableReason: null,
      ipv6TableStatus: "unavailable",
      ipv6TableReason: "access_denied",
      resampledForStability: false,
      truncated: false,
      listeners: [],
    }),
    DISCONNECTED_CTX,
  );
  assert.notEqual(incompleteV6.verdict, "normal");
  assert.equal(incompleteV6.verdict, "unconfirmed");

  // True conflict on exact 127.0.0.1:7890 with known managed PID + full v4/v6 tables + stable foreign owner
  const realConflict = evaluateDiagnosticGroup(
    makeEnvelope<PortsGroupSummary>("ports", {
      managedCoreRunning: true,
      managedCorePidKnown: true,
      ipv4TableStatus: "ok",
      ipv4TableReason: null,
      ipv6TableStatus: "ok",
      ipv6TableReason: null,
      resampledForStability: true,
      truncated: false,
      listeners: [
        {
          port: 7890,
          family: "ipv4",
          bindScope: "loopback",
          endpointKind: "ipv4_localhost",
          isTargetEndpoint: true,
          ownerKind: "foreign",
          processAccess: "ok",
          processName: "conflict.exe",
          stableAcrossSamples: true,
          pidChangedAcrossSamples: false,
        },
      ],
    }),
    SYS_PROXY_CONNECTED_CTX,
  );
  assert.equal(realConflict.verdict, "confirmed_conflict");

  // Incomplete second sample (envelope partial OR managed listeners lack stableAcrossSamples=true) must NOT report normal
  const managedUnstable = evaluateDiagnosticGroup(
    makeEnvelope<PortsGroupSummary>(
      "ports",
      {
        managedCoreRunning: true,
        managedCorePidKnown: true,
        ipv4TableStatus: "ok",
        ipv4TableReason: null,
        ipv6TableStatus: "ok",
        ipv6TableReason: null,
        resampledForStability: true,
        truncated: false,
        listeners: [
          {
            port: 7890,
            family: "ipv4",
            bindScope: "loopback",
            endpointKind: "ipv4_localhost",
            isTargetEndpoint: true,
            ownerKind: "managed_core",
            processAccess: "ok",
            processName: "laynet-core.exe",
            stableAcrossSamples: null,
            pidChangedAcrossSamples: false,
          },
          {
            port: 9090,
            family: "ipv4",
            bindScope: "loopback",
            endpointKind: "ipv4_localhost",
            isTargetEndpoint: true,
            ownerKind: "managed_core",
            processAccess: "ok",
            processName: "laynet-core.exe",
            stableAcrossSamples: null,
            pidChangedAcrossSamples: false,
          },
        ],
      },
      "partial",
      "io_error",
    ),
    SYS_PROXY_CONNECTED_CTX,
  );
  assert.notEqual(managedUnstable.verdict, "normal");
  assert.equal(managedUnstable.verdict, "unconfirmed");

  // Even if envelope is marked ok, managed listener with stableAcrossSamples=null must NOT report normal
  const managedMissingStability = evaluateDiagnosticGroup(
    makeEnvelope<PortsGroupSummary>("ports", {
      managedCoreRunning: true,
      managedCorePidKnown: true,
      ipv4TableStatus: "ok",
      ipv4TableReason: null,
      ipv6TableStatus: "ok",
      ipv6TableReason: null,
      resampledForStability: true,
      truncated: false,
      listeners: [
        {
          port: 7890,
          family: "ipv4",
          bindScope: "loopback",
          endpointKind: "ipv4_localhost",
          isTargetEndpoint: true,
          ownerKind: "managed_core",
          processAccess: "ok",
          processName: "laynet-core.exe",
          stableAcrossSamples: null,
          pidChangedAcrossSamples: false,
        },
        {
          port: 9090,
          family: "ipv4",
          bindScope: "loopback",
          endpointKind: "ipv4_localhost",
          isTargetEndpoint: true,
          ownerKind: "managed_core",
          processAccess: "ok",
          processName: "laynet-core.exe",
          stableAcrossSamples: true,
          pidChangedAcrossSamples: false,
        },
      ],
    }),
    SYS_PROXY_CONNECTED_CTX,
  );
  assert.notEqual(managedMissingStability.verdict, "normal");
  assert.equal(managedMissingStability.verdict, "unconfirmed");

  // Contradictory metadata: listeners non-empty with resampledForStability=false while row claims stableAcrossSamples=true
  const unresampledManaged = evaluateDiagnosticGroup(
    makeEnvelope<PortsGroupSummary>("ports", {
      managedCoreRunning: true,
      managedCorePidKnown: true,
      ipv4TableStatus: "ok",
      ipv4TableReason: null,
      ipv6TableStatus: "ok",
      ipv6TableReason: null,
      resampledForStability: false,
      truncated: false,
      listeners: [
        {
          port: 7890,
          family: "ipv4",
          bindScope: "loopback",
          endpointKind: "ipv4_localhost",
          isTargetEndpoint: true,
          ownerKind: "managed_core",
          processAccess: "ok",
          processName: "laynet-core.exe",
          stableAcrossSamples: true,
          pidChangedAcrossSamples: false,
        },
        {
          port: 9090,
          family: "ipv4",
          bindScope: "loopback",
          endpointKind: "ipv4_localhost",
          isTargetEndpoint: true,
          ownerKind: "managed_core",
          processAccess: "ok",
          processName: "laynet-core.exe",
          stableAcrossSamples: true,
          pidChangedAcrossSamples: false,
        },
      ],
    }),
    SYS_PROXY_CONNECTED_CTX,
  );
  assert.equal(unresampledManaged.verdict, "unconfirmed");
  assert.equal(unresampledManaged.reasonCode, "invalid_payload");

  const unresampledForeign = evaluateDiagnosticGroup(
    makeEnvelope<PortsGroupSummary>("ports", {
      managedCoreRunning: true,
      managedCorePidKnown: true,
      ipv4TableStatus: "ok",
      ipv4TableReason: null,
      ipv6TableStatus: "ok",
      ipv6TableReason: null,
      resampledForStability: false,
      truncated: false,
      listeners: [
        {
          port: 7890,
          family: "ipv4",
          bindScope: "loopback",
          endpointKind: "ipv4_localhost",
          isTargetEndpoint: true,
          ownerKind: "foreign",
          processAccess: "ok",
          processName: "conflict.exe",
          stableAcrossSamples: true,
          pidChangedAcrossSamples: false,
        },
      ],
    }),
    SYS_PROXY_CONNECTED_CTX,
  );
  assert.equal(unresampledForeign.verdict, "unconfirmed");
  assert.equal(unresampledForeign.reasonCode, "invalid_payload");

  // Contradictory endpointKind vs isTargetEndpoint / family / bindScope -> unconfirmed
  const badMetaCases: Array<{ name: string; listener: PortsGroupSummary["listeners"][number] }> = [
    {
      name: "ipv4_other_loopback marked as target",
      listener: {
        port: 7890,
        family: "ipv4",
        bindScope: "loopback",
        endpointKind: "ipv4_other_loopback",
        isTargetEndpoint: true,
        ownerKind: "foreign",
        processAccess: "ok",
        processName: "other.exe",
        stableAcrossSamples: true,
        pidChangedAcrossSamples: false,
      },
    },
    {
      name: "ipv4_localhost marked as non-target",
      listener: {
        port: 7890,
        family: "ipv4",
        bindScope: "loopback",
        endpointKind: "ipv4_localhost",
        isTargetEndpoint: false,
        ownerKind: "foreign",
        processAccess: "ok",
        processName: "other.exe",
        stableAcrossSamples: true,
        pidChangedAcrossSamples: false,
      },
    },
    {
      name: "ipv4_localhost with ipv6 family",
      listener: {
        port: 7890,
        family: "ipv6",
        bindScope: "loopback",
        endpointKind: "ipv4_localhost",
        isTargetEndpoint: true,
        ownerKind: "foreign",
        processAccess: "ok",
        processName: "other.exe",
        stableAcrossSamples: true,
        pidChangedAcrossSamples: false,
      },
    },
    {
      name: "ipv6_loopback with ipv4 family",
      listener: {
        port: 7890,
        family: "ipv4",
        bindScope: "loopback",
        endpointKind: "ipv6_loopback",
        isTargetEndpoint: false,
        ownerKind: "foreign",
        processAccess: "ok",
        processName: "other.exe",
        stableAcrossSamples: true,
        pidChangedAcrossSamples: false,
      },
    },
    {
      name: "ipv4_localhost with other bindScope",
      listener: {
        port: 7890,
        family: "ipv4",
        bindScope: "other",
        endpointKind: "ipv4_localhost",
        isTargetEndpoint: true,
        ownerKind: "foreign",
        processAccess: "ok",
        processName: "other.exe",
        stableAcrossSamples: true,
        pidChangedAcrossSamples: false,
      },
    },
  ];
  for (const tc of badMetaCases) {
    const res = evaluateDiagnosticGroup(
      makeEnvelope<PortsGroupSummary>("ports", {
        managedCoreRunning: true,
        managedCorePidKnown: true,
        ipv4TableStatus: "ok",
        ipv4TableReason: null,
        ipv6TableStatus: "ok",
        ipv6TableReason: null,
        resampledForStability: true,
        truncated: false,
        listeners: [tc.listener],
      }),
      SYS_PROXY_CONNECTED_CTX,
    );
    assert.equal(res.verdict, "unconfirmed", `case=${tc.name}`);
    assert.equal(res.reasonCode, "invalid_payload", `case=${tc.name}`);
  }

  // Offline empty list with resampledForStability=false remains normal idle
  const offlineIdle = evaluateDiagnosticGroup(
    makeEnvelope<PortsGroupSummary>("ports", {
      managedCoreRunning: false,
      managedCorePidKnown: false,
      ipv4TableStatus: "ok",
      ipv4TableReason: null,
      ipv6TableStatus: "ok",
      ipv6TableReason: null,
      resampledForStability: false,
      truncated: false,
      listeners: [],
    }),
    DISCONNECTED_CTX,
  );
  assert.equal(offlineIdle.verdict, "normal");
});

test("regression #5: time evaluator displays local w32tm timestamp as local time (never UTC) and degrades ambiguous/parse_error", () => {
  const localEv = evaluateDiagnosticGroup(
    makeEnvelope<TimeGroupSummary>("time", {
      syncType: "ntp",
      ntpConfig: { configured: true, serverCount: 1, category: "microsoft_default" },
      serviceStart: "manual",
      serviceStatus: "ok",
      serviceReason: null,
      serviceRuntime: "running",
      currentSourceCategory: "ntp_server",
      lastSyncStatus: "ok",
      lastSyncIso: null,
      lastSyncTimeKind: "local",
      lastSyncDisplay: "2026-12-27 01:20:30",
    }),
    DISCONNECTED_CTX,
  );
  assert.match(localEv.details.join(" "), /2026-12-27 01:20:30/);
  assert.match(localEv.details.join(" "), /本机时间/);
  assert.doesNotMatch(localEv.details.join(" "), /UTC/);

  const ambigEv = evaluateDiagnosticGroup(
    makeEnvelope<TimeGroupSummary>(
      "time",
      {
        syncType: "ntp",
        ntpConfig: { configured: true, serverCount: 1, category: "microsoft_default" },
        serviceStart: "manual",
        serviceStatus: "partial",
        serviceReason: "parse_error",
        serviceRuntime: "running",
        currentSourceCategory: "ntp_server",
        lastSyncStatus: "ambiguous",
        lastSyncIso: null,
        lastSyncTimeKind: "none",
        lastSyncDisplay: null,
      },
      "partial",
      "parse_error",
    ),
    DISCONNECTED_CTX,
  );
  assert.equal(ambigEv.verdict, "unconfirmed");
  assert.match(ambigEv.details.join(" "), /歧义/);
});
