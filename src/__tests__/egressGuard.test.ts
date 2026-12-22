import assert from "node:assert/strict";
import test from "node:test";
import type { StateStorage } from "zustand/middleware";
import { buildSingBoxConfig } from "../lib/configBuilder";
import { readPrivacySettings } from "../lib/strictPrivacy";
import {
  autostartAfterToggle,
  buildProtectionChecklist,
  countAiSuiteActiveConnections,
  describeStartupRecovery,
  describeTakeover,
} from "../lib/egressGuard";
import { parseSingleShareUri } from "../lib/uriParser";
import {
  PERSIST_SCHEMA_VERSION,
  createAppStore,
  migratePersistedState,
  type AppStoreDependencies,
} from "../store/useAppStore";
import type {
  ClashConnection,
  CoreApplyRequest,
  LaunchContext,
} from "../types/proxy";

const NODE_URI = "trojan://demo@node.example:443#Demo";

class MemoryStorage implements StateStorage {
  map = new Map<string, string>();
  getItem(name: string): string | null {
    return this.map.get(name) ?? null;
  }
  setItem(name: string, value: string): void {
    this.map.set(name, value);
  }
  removeItem(name: string): void {
    this.map.delete(name);
  }
}

function launch(patch: Partial<LaunchContext> = {}): LaunchContext {
  return {
    silent: false,
    relaunchTun: false,
    isAdmin: true,
    sysProxyEnabled: false,
    preferredSysProxy: true,
    coreRunning: false,
    routingMode: "rule",
    tunMode: false,
    isColdStart: true,
    pendingExitError: null,
    ...patch,
  };
}

function appliedRequests() {
  const requests: CoreApplyRequest[] = [];
  const stops: Array<{ releaseGuard?: boolean } | undefined> = [];
  let releaseToTray = 0;
  let showWindow = 0;
  const deps: AppStoreDependencies = {
    storage: new MemoryStorage(),
    getLaunchContext: async () => launch(),
    applyLayNetCoreConfig: async (request: CoreApplyRequest) => {
      requests.push(request);
      return { status: "applied" as const, runningAfter: true };
    },
    stopLayNetCore: async (options?: { releaseGuard?: boolean }) => {
      stops.push(options);
    },
    releaseWindowToTray: async () => {
      releaseToTray += 1;
    },
    showMainWindow: async () => {
      showWindow += 1;
    },
    checkAdminPrivilege: async () => true,
    fetchConnectionsSnapshot: async () => ({
      connections: [] as ClashConnection[],
      uploadTotal: 0,
      downloadTotal: 0,
    }),
    queryAutoWinnerNode: async () => null,
    connectionsSnapshotTimeoutMs: 1500,
    syncTrayState: async () => {},
    settleCachedCoreConfig: async () => {},
    createTelemetrySession: () => ({ configure: () => {}, stop: () => {} }),
    getLeakGuardStatus: async () => ({ armed: false, intercepting: false }),
    setLeakGuardEnabled: async () => ({ armed: false, intercepting: false }),
    releaseLeakGuard: async () => ({ armed: false, intercepting: false }),
    fetchSubscriptionText: async () => "",
  };
  return {
    requests,
    stops,
    counts: () => ({ releaseToTray, showWindow }),
    deps,
  };
}

test("TUN ingress keeps strict_route and an IPv4-only address", () => {
  const node = parseSingleShareUri(NODE_URI);
  assert.ok(node);
  const config = buildSingBoxConfig({
    nodes: [node],
    selectedOutbound: node.id,
    routingMode: "rule",
    tunMode: true,
    forceProxyText: "",
    forceDirectText: "",
  });
  const tun = (config.inbounds as Array<Record<string, unknown>>).find(
    (item) => item.type === "tun",
  );
  assert.equal(tun?.auto_route, true);
  assert.equal(tun?.strict_route, true);
  const addresses = tun?.address as string[];
  assert.ok(addresses.every((item) => !item.includes(":")));
  assert.equal((config.dns as { strategy: string }).strategy, "ipv4_only");
});

test("legacy persisted state defaults both new switches to off", () => {
  const migrated = migratePersistedState({ routingMode: "rule", tunMode: true }, 3);
  assert.equal(migrated.leakGuard, false);
  assert.equal(migrated.exitLock, false);
  assert.equal(migrated.privacy?.enabled, false);
  assert.equal(PERSIST_SCHEMA_VERSION, 4);
});

test("strict privacy commits a protected session, rejects downgrades and keeps the last list on failure", async () => {
  const node = parseSingleShareUri(NODE_URI)!;
  const harness = appliedRequests();
  let fail = false;
  harness.deps.applyLayNetCoreConfig = async (req) => {
    harness.requests.push(req);
    return fail
      ? { status: "rolled_back", runningAfter: true, failureStage: "precheck" }
      : { status: "applied", runningAfter: true };
  };
  const app = createAppStore(harness.deps);
  const state = app.useStore.getState;
  try {
    const privacy = { ...readPrivacySettings(), enabled: true, exceptions: "desk.example" };
    assert.equal(await state().savePrivacy(privacy), false);
    app.useStore.setState({ nodes: [node], selectedOutbound: node.id, connected: true, tunMode: true, sysProxy: false });
    assert.equal(await state().savePrivacy(privacy), true);
    const req = harness.requests.at(-1)!;
    assert.ok(req.strictPrivacy && req.tunMode && req.leakGuard && req.exitLock && !req.sysProxy);
    assert.equal(req.routingMode, "global");
    assert.ok(state().effectivePolicy?.strictPrivacy);
    assert.equal(JSON.stringify(state().effectivePolicy).includes("desk.example"), false);
    await state().toggleTunMode("tray");
    await state().toggleSysProxy();
    await state().setLeakGuard(false);
    await state().setExitLock(false);
    await state().setFakeIpEnabled(false);
    await state().setDnsLeakProtection(false);
    await state().setRoutingMode("direct", "tray");
    await state().selectOutbound("auto");
    assert.ok(state().tunMode && state().exitLock && state().leakGuard && state().fakeIpEnabled && state().dnsLeakProtection);
    assert.equal(state().selectedOutbound, node.id);
    assert.equal(state().routingMode, "global");
    assert.equal(harness.requests.length, 1);
    fail = true;
    assert.equal(await state().savePrivacy({ ...privacy, apps: [], exceptions: "new.example" }), false);
    assert.deepEqual(state().privacy, privacy);
    fail = false;
    assert.equal(await state().savePrivacy({ ...privacy, enabled: false }), true);
    assert.equal(state().privacy.enabled, false);
    assert.ok(state().exitLock && state().leakGuard);
  } finally {
    app.dispose();
  }
});

test("offline privacy edits invalidate tray cache and survive restart without reselecting removed apps", async () => {
  const harness = appliedRequests();
  const node = parseSingleShareUri(NODE_URI)!;
  let invalidated = false;
  harness.deps.settleCachedCoreConfig = async (discard, expected) => { invalidated = !discard && !expected; };
  const app = createAppStore(harness.deps);
  app.useStore.setState({ nodes: [node], selectedOutbound: node.id, tunMode: true, sysProxy: false });
  assert.ok(await app.useStore.getState().savePrivacy({
    enabled: true, apps: ["elink"], exceptions: "https://oa.example/path?secret=remove",
  }));
  assert.ok(invalidated);
  app.dispose();
  const restored = createAppStore(harness.deps);
  try {
    const state = restored.useStore.getState();
    assert.deepEqual(state.privacy, { enabled: true, apps: ["elink"], exceptions: "oa.example" });
    assert.ok(state.exitLock && state.leakGuard && state.tunMode && !state.sysProxy);
    await state.connectCore();
    assert.equal(harness.requests.at(-1)?.strictPrivacy, true);
  } finally {
    restored.dispose();
  }
});

test("connect request carries leakGuard and exitLock without changing a locked node to auto", async () => {
  const node = parseSingleShareUri(NODE_URI);
  assert.ok(node);
  const harness = appliedRequests();
  const app = createAppStore(harness.deps);
  app.useStore.setState({
    nodes: [node],
    selectedOutbound: node.id,
    tunMode: true,
    leakGuard: true,
    exitLock: true,
    isAdmin: true,
  });
  await app.useStore.getState().connectCore();
  assert.equal(harness.requests.length, 1);
  assert.equal(harness.requests[0]?.leakGuard, true);
  assert.equal(harness.requests[0]?.exitLock, true);
  assert.equal(app.useStore.getState().selectedOutbound, node.id);
  const parsed = JSON.parse(harness.requests[0]!.configJson) as {
    outbounds: Array<{ tag?: string; default?: string }>;
  };
  const proxy = parsed.outbounds.find((item) => item.tag === "proxy");
  assert.equal(proxy?.default, node.tag);
  app.dispose();
});

test("armed disconnect offers keep, release, and cancel, while tray disconnect does not prompt", async () => {
  const node = parseSingleShareUri(NODE_URI);
  assert.ok(node);
  const harness = appliedRequests();
  harness.deps.getLeakGuardStatus = async () => ({
    armed: true,
    intercepting: true,
  });
  const app = createAppStore(harness.deps);
  app.useStore.setState({
    nodes: [node],
    selectedOutbound: node.id,
    connected: true,
    leakGuard: true,
    leakGuardArmed: true,
    tunMode: true,
  });

  await app.useStore.getState().requestWindowDisconnect();
  assert.equal(harness.stops.length, 0);
  assert.equal(app.useStore.getState().pendingProtection?.kind, "disconnect");
  await app.useStore.getState().cancelProtection();
  assert.equal(harness.stops.length, 0);
  assert.equal(app.useStore.getState().connected, true);

  await app.useStore.getState().requestWindowDisconnect();
  await app.useStore.getState().confirmProtection("keep");
  assert.equal(harness.stops.at(-1)?.releaseGuard, false);

  app.useStore.setState({ connected: true, leakGuardArmed: true });
  await app.useStore.getState().requestWindowDisconnect();
  await app.useStore.getState().confirmProtection("release");
  assert.equal(harness.stops.at(-1)?.releaseGuard, true);

  app.useStore.setState({ connected: true, leakGuardArmed: true, pendingProtection: null });
  await app.useStore.getState().toggleConnection("tray");
  assert.equal(app.useStore.getState().pendingProtection, null);
  assert.equal(harness.stops.at(-1)?.releaseGuard, false);
  app.dispose();
});

test("intercepting state is restored when the window is created again", async () => {
  const harness = appliedRequests();
  harness.deps.getLaunchContext = async () =>
    launch({ isColdStart: false, coreRunning: false });
  harness.deps.getLeakGuardStatus = async () => ({
    armed: true,
    intercepting: true,
  });
  const app = createAppStore(harness.deps);
  await app.useStore.getState().initializeApp();
  assert.equal(app.useStore.getState().leakGuardIntercepting, true);
  assert.equal(app.useStore.getState().connected, false);
  app.dispose();
});

test("silent subscription refresh waits until a guarded auto-connect succeeds", async () => {
  const node = parseSingleShareUri(NODE_URI);
  assert.ok(node);
  const order: string[] = [];
  const harness = appliedRequests();
  harness.deps.getLaunchContext = async () => launch({ silent: true, isAdmin: true });
  harness.deps.applyLayNetCoreConfig = async (request) => {
    order.push("connect");
    harness.requests.push(request);
    return { status: "applied", runningAfter: true };
  };
  harness.deps.fetchSubscriptionText = async () => {
    order.push("refresh");
    return "trojan://demo@node.example:443#Demo";
  };
  const app = createAppStore({
    ...harness.deps,
    storage: harness.deps.storage,
  });
  app.useStore.setState({
    nodes: [node],
    subscriptions: [
      {
        id: "sub-1",
        name: "Demo",
        url: "https://example.invalid/sub",
        updatedAt: 1,
        nodeCount: 1,
      },
    ],
    selectedOutbound: node.id,
    leakGuard: true,
    autoRestoreConnect: true,
    autoRefreshSubs: true,
    lastConnected: true,
    tunMode: true,
    isAdmin: true,
  });
  await app.useStore.getState().initializeApp();
  assert.equal(order[0], "connect");
  assert.ok(order.indexOf("refresh") > order.indexOf("connect"));
  app.dispose();
});

test("exit lock refuses deletion, direct mode, and a missing node connect", async () => {
  const node = parseSingleShareUri(NODE_URI);
  assert.ok(node);
  const harness = appliedRequests();
  const app = createAppStore(harness.deps);
  app.useStore.setState({
    nodes: [node],
    selectedOutbound: node.id,
    exitLock: true,
    routingMode: "rule",
    connected: true,
    isAdmin: true,
  });
  await app.useStore.getState().removeNode(node.id);
  assert.equal(app.useStore.getState().nodes.length, 1);
  assert.equal(app.useStore.getState().selectedOutbound, node.id);
  await app.useStore.getState().setRoutingMode("direct", "window");
  assert.equal(app.useStore.getState().routingMode, "rule");
  assert.equal(harness.requests.length, 0);

  app.useStore.setState({ nodes: [], connected: false });
  await app.useStore.getState().connectCore();
  assert.equal(harness.requests.length, 0);
  assert.equal(app.useStore.getState().selectedOutbound, node.id);
  app.dispose();
});

test("locked node missing from a subscription refresh stays in place", async () => {
  const node = parseSingleShareUri("trojan://demo@node.example:443#Locked");
  assert.ok(node);
  node.subscriptionId = "sub-1";
  const harness = appliedRequests();
  harness.deps.fetchSubscriptionText = async () =>
    "trojan://other@other.example:443#Other";
  const app = createAppStore(harness.deps);
  app.useStore.setState({
    nodes: [node],
    subscriptions: [
      {
        id: "sub-1",
        name: "Demo",
        url: "https://example.invalid/sub",
        updatedAt: 1,
        nodeCount: 1,
      },
    ],
    selectedOutbound: node.id,
    exitLock: true,
    connected: false,
  });
  await app.useStore.getState().refreshSubscription("sub-1", true);
  const state = app.useStore.getState();
  const kept = state.nodes.find((item) => item.id === node.id);
  assert.ok(kept);
  assert.equal(kept?.subscriptionId, undefined);
  assert.equal(state.selectedOutbound, node.id);
  assert.match(state.deferredNotice ?? "", /保留为独立节点/);
  app.dispose();
});

test("lowering protection confirms AI hits and ignores a stale confirmation", async () => {
  const node = parseSingleShareUri(NODE_URI);
  assert.ok(node);
  const ai: ClashConnection = {
    id: "c1",
    metadata: {
      network: "tcp",
      type: "tun",
      sourceIP: "redacted",
      destinationIP: "redacted",
      sourcePort: "1",
      destinationPort: "443",
      host: "API.OpenAI.com",
      process: "claude.exe",
    },
    upload: 1,
    download: 1,
    start: new Date().toISOString(),
    chains: ["proxy"],
    rule: "domain",
    rulePayload: "",
  };
  assert.equal(countAiSuiteActiveConnections([ai]), 1);
  assert.equal(
    countAiSuiteActiveConnections([
      { ...ai, id: "c2", metadata: { ...ai.metadata, host: "example.invalid", process: "notepad.exe" } },
    ]),
    0,
  );

  const harness = appliedRequests();
  harness.deps.fetchConnectionsSnapshot = async () => ({
    connections: [ai],
    uploadTotal: 0,
    downloadTotal: 0,
  });
  const app = createAppStore(harness.deps);
  app.useStore.setState({
    nodes: [node],
    selectedOutbound: node.id,
    connected: true,
    leakGuardArmed: false,
    routingMode: "rule",
  });
  await app.useStore.getState().setRoutingMode("direct", "window");
  assert.equal(app.useStore.getState().routingMode, "rule");
  assert.equal(app.useStore.getState().pendingProtection?.aiHits, 1);
  await app.useStore.getState().cancelProtection();
  assert.equal(app.useStore.getState().routingMode, "rule");

  await app.useStore.getState().setRoutingMode("direct", "window");
  app.useStore.setState({ selectedOutbound: "auto" });
  await app.useStore.getState().confirmProtection("keep");
  assert.equal(app.useStore.getState().routingMode, "rule");
  app.dispose();
});

test("snapshot timeout does not block a window disconnect", async () => {
  const node = parseSingleShareUri(NODE_URI);
  assert.ok(node);
  const harness = appliedRequests();
  harness.deps.connectionsSnapshotTimeoutMs = 20;
  harness.deps.fetchConnectionsSnapshot = () => new Promise(() => {});
  const app = createAppStore(harness.deps);
  app.useStore.setState({
    nodes: [node],
    selectedOutbound: node.id,
    connected: true,
    leakGuardArmed: false,
  });
  await app.useStore.getState().requestWindowDisconnect();
  assert.equal(harness.stops.length, 1);
  app.dispose();
});

test("non-admin silent startup follows the leak-guard table", async () => {
  const node = parseSingleShareUri(NODE_URI);
  assert.ok(node);
  const cases = [
    {
      name: "guard off and previous system proxy",
      leakGuard: false,
      sysProxyBeforeTun: true,
      applyCount: 1,
      tunMode: false,
      tray: true,
      message: "未取得管理员权限，已改用系统代理",
    },
    {
      name: "guard off without previous system proxy",
      leakGuard: false,
      sysProxyBeforeTun: false,
      applyCount: 0,
      tunMode: true,
      tray: true,
      message: "已保留 TUN 偏好并保持未连接",
    },
    {
      name: "guard on",
      leakGuard: true,
      sysProxyBeforeTun: false,
      applyCount: 0,
      tunMode: true,
      tray: false,
      message: "需要管理员权限才能恢复 TUN 与断网保护",
    },
  ] as const;

  for (const item of cases) {
    const harness = appliedRequests();
    harness.deps.getLaunchContext = async () =>
      launch({ silent: true, isAdmin: false });
    const app = createAppStore(harness.deps);
    app.useStore.setState({
      nodes: [node],
      selectedOutbound: node.id,
      tunMode: true,
      sysProxyBeforeTun: item.sysProxyBeforeTun,
      leakGuard: item.leakGuard,
      lastConnected: true,
      autoRestoreConnect: true,
      autoRefreshSubs: false,
    });
    await app.useStore.getState().initializeApp();
    assert.equal(harness.requests.length, item.applyCount, item.name);
    assert.equal(app.useStore.getState().tunMode, item.tunMode, item.name);
    assert.match(
      app.useStore.getState().toasts.map((toast) => toast.message).join("\n"),
      new RegExp(item.message),
      item.name,
    );
    const counts = harness.counts();
    assert.equal(counts.releaseToTray > 0, item.tray, item.name);
    assert.equal(counts.showWindow > 0, !item.tray, item.name);
    app.dispose();
  }
});

test("protection checklist derives takeover and startup recovery", () => {
  const node = parseSingleShareUri(NODE_URI);
  assert.ok(node);
  const list = buildProtectionChecklist({
    connected: true,
    tunMode: true,
    sysProxy: false,
    leakGuardEnabled: true,
    leakGuardArmed: true,
    leakGuardIntercepting: false,
    exitLock: true,
    selectedOutbound: node.id,
    nodes: [node],
    autostartEnabled: true,
    autostartScheduledTask: false,
    portable: true,
  });
  assert.equal(list.takeover, "tun");
  assert.equal(list.leakGuard, "armed");
  assert.equal(list.exitLock, "locked");
  assert.equal(list.startupRecovery, "standard");
  assert.equal(
    describeStartupRecovery({
      enabled: true,
      scheduledTask: true,
      portable: false,
    }),
    "elevated_ready",
  );
  assert.deepEqual(
    autostartAfterToggle(
      { enabled: true, scheduledTask: true },
      { ok: false },
    ),
    { enabled: true, scheduledTask: true },
  );
  assert.deepEqual(
    autostartAfterToggle(
      { enabled: true, scheduledTask: true },
      { ok: true, enabled: false, scheduledTask: false },
    ),
    { enabled: false, scheduledTask: false },
  );
});

test("toggleAutostart stays enabled when removing the task fails", async () => {
  const harness = appliedRequests();
  const app = createAppStore({
    ...harness.deps,
    reconcileAutostart: async () => ({
      enabled: true,
      scheduledTask: true,
      portable: false,
    }),
    setAutostartEnabled: async () => {
      throw new Error("已取消提权，开机自启仍为开启");
    },
  });
  await app.useStore.getState().initializeApp();
  assert.equal(app.useStore.getState().autostartEnabled, true);
  assert.equal(app.useStore.getState().autostartScheduledTask, true);
  await app.useStore.getState().toggleAutostart();
  assert.equal(app.useStore.getState().autostartEnabled, true);
  assert.equal(app.useStore.getState().autostartScheduledTask, true);
  assert.match(
    app.useStore.getState().toasts.map((toast) => toast.message).join("\n"),
    /仍为开启/,
  );
  app.dispose();
});

test("regression: syncTray sends unmasked sysProxy/tunMode, leak-guard-status syncs UI, setLeakGuard rolls back on error, and toggleSysProxy from TUN prompts", async () => {
  const node = parseSingleShareUri(NODE_URI);
  assert.ok(node);
  const syncedPayloads: Array<{ connected: boolean; sysProxy: boolean; tunMode: boolean }> = [];
  let leakHandler: ((payload: { armed?: boolean; intercepting?: boolean }) => void) | undefined;
  const harness = appliedRequests();
  harness.deps.syncTrayState = async (payload) => {
    syncedPayloads.push({
      connected: payload.connected,
      sysProxy: payload.sysProxy,
      tunMode: payload.tunMode,
    });
  };
  harness.deps.subscribeTauriEvent = async <T>(
    event: string,
    cb: (payload: T) => void,
  ) => {
    if (event === "leak-guard-status") {
      leakHandler = cb as unknown as (payload: { armed?: boolean; intercepting?: boolean }) => void;
    }
    return () => {};
  };
  harness.deps.setLeakGuardEnabled = async () => {
    throw new Error("leak_guard_bfe_unavailable");
  };

  const app = createAppStore(harness.deps);
  app.useStore.setState({
    nodes: [node],
    selectedOutbound: node.id,
    sysProxy: true,
    tunMode: true,
    connected: false,
  });
  await app.useStore.getState().initializeApp();
  assert.ok(syncedPayloads.length > 0);
  const lastSync = syncedPayloads.at(-1)!;
  assert.equal(lastSync.connected, false);
  assert.equal(lastSync.sysProxy, true);
  assert.equal(lastSync.tunMode, true);

  if (!leakHandler) {
    assert.fail("leak-guard-status listener should be registered");
  }
  leakHandler({ armed: true, intercepting: true });
  assert.equal(app.useStore.getState().leakGuardArmed, true);
  assert.equal(app.useStore.getState().leakGuardIntercepting, true);

  // setLeakGuard rolls back preference on IPC failure
  app.useStore.setState({ leakGuard: false });
  await app.useStore.getState().setLeakGuard(true);
  assert.equal(app.useStore.getState().leakGuard, false);
  assert.match(app.useStore.getState().toasts.at(-1)?.message ?? "", /BFE/);

  // toggleSysProxy("window") from TUN while armed prompts before disarming
  app.useStore.setState({ connected: true, tunMode: true, sysProxy: false, leakGuardArmed: true });
  await app.useStore.getState().toggleSysProxy("window");
  assert.equal(app.useStore.getState().pendingProtection?.kind, "switch-to-sysproxy");
  assert.equal(app.useStore.getState().tunMode, true);
  await app.useStore.getState().confirmProtection("keep");
  assert.equal(app.useStore.getState().tunMode, false);
  assert.equal(app.useStore.getState().sysProxy, true);

  // describeTakeover distinguishes local_only
  assert.equal(
    describeTakeover({ connected: true, tunMode: false, sysProxy: false }),
    "local_only",
  );
  app.dispose();
});

test("setExitLock hot-reloads core when connected so unlocking restores candidates and node switching", async () => {
  const nodeA = parseSingleShareUri("trojan://a@node-a.example:443#NodeA");
  const nodeB = parseSingleShareUri("trojan://b@node-b.example:443#NodeB");
  assert.ok(nodeA && nodeB);

  const switchedTags: Array<{ tag: string; selector: string }> = [];
  const harness = appliedRequests();
  harness.deps.switchClashOutbound = async (
    outboundTag: string,
    selectorName = "proxy",
  ) => {
    switchedTags.push({ tag: outboundTag, selector: selectorName });
    const latestConfig = harness.requests.at(-1)?.configJson;
    assert.ok(latestConfig);
    const parsed = JSON.parse(latestConfig) as {
      outbounds: Array<{ tag?: string; outbounds?: string[] }>;
    };
    const proxy = parsed.outbounds.find((o) => o.tag === selectorName);
    if (!proxy?.outbounds?.includes(outboundTag)) {
      throw new Error("切换节点失败 (HTTP 400)");
    }
  };
  harness.deps.queryClashSelectorNow = async () => nodeB.tag;

  const app = createAppStore(harness.deps);
  app.useStore.setState({
    nodes: [nodeA, nodeB],
    selectedOutbound: nodeA.id,
    exitLock: true,
    routingMode: "rule",
    sysProxy: true,
    tunMode: false,
    isAdmin: true,
  });

  await app.useStore.getState().connectCore();
  assert.equal(harness.requests.length, 1);
  const lockedCfg = JSON.parse(harness.requests[0]!.configJson) as {
    outbounds: Array<{ tag?: string; outbounds?: string[] }>;
    route: { rules: Array<{ clash_mode?: string }> };
  };
  assert.deepEqual(
    lockedCfg.outbounds.find((o) => o.tag === "proxy")?.outbounds,
    [nodeA.tag],
  );
  assert.equal(
    lockedCfg.outbounds.some((o) => o.tag === "auto"),
    false,
  );
  assert.equal(
    lockedCfg.route.rules.some((r) => r.clash_mode === "direct"),
    false,
  );

  // Unlock while connected: must hot-reload core with full candidate list
  await app.useStore.getState().setExitLock(false);
  assert.equal(harness.requests.length, 2);
  assert.equal(harness.requests[1]?.exitLock, false);
  assert.equal(app.useStore.getState().exitLock, false);
  const unlockedCfg = JSON.parse(harness.requests[1]!.configJson) as {
    outbounds: Array<{ tag?: string; outbounds?: string[] }>;
    route: { rules: Array<{ clash_mode?: string }> };
  };
  assert.deepEqual(
    unlockedCfg.outbounds.find((o) => o.tag === "proxy")?.outbounds,
    ["auto", nodeA.tag, nodeB.tag, "direct"],
  );
  assert.equal(
    unlockedCfg.outbounds.some((o) => o.tag === "auto"),
    true,
  );
  assert.equal(
    unlockedCfg.route.rules.some((r) => r.clash_mode === "direct"),
    true,
  );
  assert.match(
    app.useStore.getState().toasts.at(-1)?.message ?? "",
    /已解除出口锁定/,
  );

  // Subsequent node switch must succeed against the reloaded core
  await app.useStore.getState().selectOutbound(nodeB.id);
  assert.deepEqual(switchedTags, [{ tag: nodeB.tag, selector: "proxy" }]);
  assert.equal(app.useStore.getState().selectedOutbound, nodeB.id);

  // Re-locking while connected hot-reloads core back to single concrete outbound
  await app.useStore.getState().setExitLock(true);
  assert.equal(harness.requests.length, 3);
  assert.equal(harness.requests[2]?.exitLock, true);
  assert.equal(app.useStore.getState().exitLock, true);
  const relockedCfg = JSON.parse(harness.requests[2]!.configJson) as {
    outbounds: Array<{ tag?: string; outbounds?: string[] }>;
    route: { rules: Array<{ clash_mode?: string }> };
  };
  assert.deepEqual(
    relockedCfg.outbounds.find((o) => o.tag === "proxy")?.outbounds,
    [nodeB.tag],
  );
  assert.equal(
    relockedCfg.outbounds.some((o) => o.tag === "auto"),
    false,
  );
  assert.equal(
    relockedCfg.route.rules.some((r) => r.clash_mode === "direct"),
    false,
  );
  assert.match(
    app.useStore.getState().toasts.at(-1)?.message ?? "",
    /已锁定当前出口/,
  );
  app.dispose();
});

test("setExitLock rolls back on reload rollback and skips reload when offline", async () => {
  const node = parseSingleShareUri(NODE_URI);
  assert.ok(node);

  // 1. Offline toggling updates state & tray without applying core config
  const offlineHarness = appliedRequests();
  const syncedPayloads: Array<{ exitLock?: boolean }> = [];
  offlineHarness.deps.syncTrayState = async (payload) => {
    syncedPayloads.push({ exitLock: payload.exitLock });
  };
  const offlineApp = createAppStore(offlineHarness.deps);
  offlineApp.useStore.setState({
    nodes: [node],
    selectedOutbound: node.id,
    connected: false,
    exitLock: false,
  });
  await offlineApp.useStore.getState().setExitLock(true);
  assert.equal(offlineApp.useStore.getState().exitLock, true);
  assert.equal(offlineHarness.requests.length, 0);
  assert.equal(syncedPayloads.at(-1)?.exitLock, true);
  await offlineApp.useStore.getState().setExitLock(false);
  assert.equal(offlineApp.useStore.getState().exitLock, false);
  assert.equal(offlineHarness.requests.length, 0);
  assert.equal(syncedPayloads.at(-1)?.exitLock, false);
  offlineApp.dispose();

  // 2. Rollback during connected setExitLock(false) reverts exitLock without unlocked toast
  const rollbackHarness = appliedRequests();
  let applyCount = 0;
  rollbackHarness.deps.applyLayNetCoreConfig = async (request) => {
    applyCount += 1;
    rollbackHarness.requests.push(request);
    if (applyCount === 1) {
      return { status: "applied", runningAfter: true };
    }
    return {
      status: "rolled_back",
      runningAfter: true,
      error: "simulated reload failure",
      failureStage: "startup",
    };
  };
  const app = createAppStore(rollbackHarness.deps);
  app.useStore.setState({
    nodes: [node],
    selectedOutbound: node.id,
    exitLock: true,
    sysProxy: true,
    tunMode: false,
    isAdmin: true,
  });
  await app.useStore.getState().connectCore();
  assert.equal(app.useStore.getState().exitLock, true);

  await app.useStore.getState().setExitLock(false);
  assert.equal(app.useStore.getState().exitLock, true);
  const toasts = app.useStore.getState().toasts.map((t) => t.message);
  assert.equal(toasts.some((m) => m.includes("已解除出口锁定")), false);
  assert.equal(toasts.some((m) => m.includes("已回滚")), true);
  app.dispose();
});
