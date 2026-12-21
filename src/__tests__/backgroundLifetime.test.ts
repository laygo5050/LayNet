import assert from "node:assert/strict";
import test, { type TestContext } from "node:test";
import { ClashTelemetrySession, ClashUnauthorizedError } from "../lib/clashApi";
import { parseSingleShareUri } from "../lib/uriParser";
import {
  createAppStore,
  type AppStoreDependencies,
  type CreatedAppStore,
  type TelemetryCallbacks,
} from "../store/useAppStore";
import type { LaunchContext, ProxyNode, RoutingMode } from "../types/proxy";

const SECRET = "ab".repeat(32);
const T0 = 1_700_000_000_000;
const HOUR_MS = 60 * 60 * 1000;
const OLD_URI = "trojan://demo@old.example:443#Old";
const NEW_URI = "trojan://demo@new.example:443#New";
const SUB_URL = "https://sub.example/feed";

interface StreamFlags {
  traffic: boolean;
  connections: boolean;
  logs: boolean;
}

interface Deferred<T> {
  promise: Promise<T>;
  resolve: (value: T) => void;
  readonly settled: boolean;
}

function defer<T>(): Deferred<T> {
  let settled = false;
  let resolvePromise!: (value: T) => void;
  const promise = new Promise<T>((resolve) => {
    resolvePromise = (value) => {
      if (settled) return;
      settled = true;
      resolve(value);
    };
  });
  return {
    promise,
    resolve: (value) => resolvePromise(value),
    get settled() {
      return settled;
    },
  };
}

function nextMacrotask(): Promise<void> {
  return new Promise((resolve) => {
    setImmediate(resolve);
  });
}

async function drain(turns = 1): Promise<void> {
  for (let turn = 0; turn < turns; turn += 1) {
    await nextMacrotask();
  }
}

async function waitUntil(predicate: () => boolean, detail: () => string): Promise<void> {
  for (let attempt = 0; attempt < 50; attempt += 1) {
    if (predicate()) return;
    await nextMacrotask();
  }
  throw new Error(`timed out waiting: ${detail()}`);
}

function enableClock(t: TestContext, now = T0): void {
  t.mock.timers.enable({
    apis: ["setInterval", "setTimeout", "Date"],
    now,
  });
}

function blockNetwork(): () => void {
  const original = globalThis.fetch;
  globalThis.fetch = (async (input: unknown) => {
    throw new Error(`unexpected network fetch: ${String(input)}`);
  }) as typeof fetch;
  return () => {
    globalThis.fetch = original;
  };
}

function ownedNode(uri = OLD_URI): ProxyNode {
  const parsed = parseSingleShareUri(uri);
  if (!parsed) throw new Error(`failed to parse ${uri}`);
  return parsed;
}

function subscribedNode(uri = OLD_URI): ProxyNode {
  return { ...ownedNode(uri), subscriptionId: "sub-1" };
}

function subscription(updatedAt: number) {
  return {
    id: "sub-1",
    name: "Old",
    url: SUB_URL,
    updatedAt,
    nodeCount: 1,
  };
}

function persisted(state: Record<string, unknown>) {
  const raw = JSON.stringify({ state, version: 3 });
  return {
    getItem: () => raw,
    setItem: () => {},
    removeItem: () => {},
  };
}

interface MeasureCall {
  tag: string;
  timeout?: number;
}

interface Probe {
  app: CreatedAppStore;
  configures: StreamFlags[];
  callbacks: TelemetryCallbacks | null;
  measureCalls: MeasureCall[];
  reconnects: number;
  fetches: number;
  applies: number;
  shows: number;
  modeReads: number;
  snapReads: number;
  settleArgs: boolean[];
  order: string[];
  emit: (name: string, payload: unknown) => void;
  close: () => Promise<void>;
}

function createProbe(
  launchCtx: LaunchContext,
  state: Record<string, unknown>,
  patch: (deps: AppStoreDependencies, probe: Probe) => void,
): Probe {
  const events = new Map<string, Array<(payload: unknown) => void>>();
  const probe: Probe = {
    app: undefined as unknown as CreatedAppStore,
    configures: [],
    callbacks: null,
    measureCalls: [],
    reconnects: 0,
    fetches: 0,
    applies: 0,
    shows: 0,
    modeReads: 0,
    snapReads: 0,
    settleArgs: [],
    order: [],
    emit: () => {},
    close: async () => {},
  };
  const deps: AppStoreDependencies = {
    storage: persisted(state),
    getLaunchContext: async () => ({ ...launchCtx }),
    reconcileAutostart: async () => ({
      enabled: false,
      scheduledTask: false,
      portable: false,
    }),
    getAutostartState: async () => ({
      enabled: false,
      scheduledTask: false,
      portable: false,
    }),
    getLeakGuardStatus: async () => ({ armed: false, intercepting: false }),
    setLeakGuardEnabled: async () => ({ armed: false, intercepting: false }),
    releaseLeakGuard: async () => ({ armed: false, intercepting: false }),
    stopLayNetCore: async () => {},
    setWindowsSystemProxy: async () => {},
    checkAdminPrivilege: async () => launchCtx.isAdmin,
    elevateForTun: async () => {},
    syncTrayState: async () => {},
    readClipboardText: async () => "",
    writeClipboardText: async () => {},
    showMainWindow: async () => {
      probe.shows += 1;
    },
    releaseWindowToTray: async () => {
      probe.order.push("release");
    },
    fetchConnectionsSnapshot: async () => {
      probe.snapReads += 1;
      return null;
    },
    queryAutoWinnerNode: async () => null,
    switchClashOutbound: async () => {},
    queryClashSelectorNow: async () => null,
    patchClashRoutingMode: async () => {},
    closeAllClashConnections: async () => {},
    measureNodeHttp204Delay: async (tag, timeout) => {
      probe.measureCalls.push({ tag, timeout });
      return 42;
    },
    settleCachedCoreConfig: async (discardSaved) => {
      probe.settleArgs.push(discardSaved);
    },
    applyLayNetCoreConfig: async () => {
      probe.applies += 1;
      probe.order.push("apply");
      return { status: "applied", runningAfter: true };
    },
    fetchSubscriptionText: async () => {
      probe.fetches += 1;
      return OLD_URI;
    },
    fetchCurrentRoutingMode: async () => {
      probe.modeReads += 1;
      return "global";
    },
    getSysProxyState: async () => ({ enabled: false, server: "" }),
    createTelemetrySession: (callbacks) => {
      probe.callbacks = callbacks;
      return {
        configure: (opts) => {
          probe.configures.push({ ...opts });
        },
        stop: () => {
          probe.configures.push({ traffic: false, connections: false, logs: false });
        },
        reconnect: () => {
          probe.reconnects += 1;
        },
      };
    },
    subscribeTauriEvent: async <T>(eventName: string, handler: (payload: T) => void) => {
      const wrapped = (payload: unknown) => handler(payload as T);
      const list = events.get(eventName) ?? [];
      list.push(wrapped);
      events.set(eventName, list);
      return () => {
        const current = events.get(eventName) ?? [];
        events.set(
          eventName,
          current.filter((fn) => fn !== wrapped),
        );
      };
    },
  };
  patch(deps, probe);
  const restoreFetch = blockNetwork();
  const app = createAppStore(deps);
  probe.app = app;
  probe.emit = (name, payload) => {
    const handlers = events.get(name) ?? [];
    assert.ok(handlers.length > 0, `no ${name} handler was registered`);
    for (const handler of handlers) handler(payload);
  };
  let closed = false;
  probe.close = async () => {
    if (closed) return;
    closed = true;
    try {
      app.dispose();
    } finally {
      restoreFetch();
    }
  };
  return probe;
}

function read(app: CreatedAppStore) {
  return app.useStore.getState();
}

const reattachLaunch: LaunchContext = {
  silent: false,
  relaunchTun: false,
  isAdmin: false,
  sysProxyEnabled: false,
  preferredSysProxy: true,
  coreRunning: true,
  routingMode: "global",
  tunMode: false,
  isColdStart: false,
  pendingExitError: null,
};

const coldLaunch: LaunchContext = {
  silent: false,
  relaunchTun: false,
  isAdmin: false,
  sysProxyEnabled: false,
  preferredSysProxy: true,
  coreRunning: false,
  routingMode: "rule",
  tunMode: false,
  isColdStart: true,
  pendingExitError: null,
};

function attachedState(withSub = false, updatedAt = 1) {
  return {
    nodes: [withSub ? subscribedNode() : ownedNode()],
    subscriptions: withSub ? [subscription(updatedAt)] : [],
    selectedOutbound: "auto",
    selectionMigrated: true,
    routingMode: "rule",
    sysProxy: false,
    leakGuard: false,
    exitLock: false,
    autoRefreshSubs: false,
    lastConnected: true,
    clashApiSecret: SECRET,
  };
}

function coldState(updatedAt: number) {
  return {
    nodes: [subscribedNode()],
    subscriptions: [subscription(updatedAt)],
    selectedOutbound: "auto",
    selectionMigrated: true,
    routingMode: "rule",
    sysProxy: true,
    tunMode: false,
    autoRefreshSubs: false,
    autoRestoreConnect: true,
    lastConnected: true,
    leakGuard: false,
    exitLock: false,
    clashApiSecret: SECRET,
  };
}

function trueSettles(probe: Probe): number {
  return probe.settleArgs.filter((discard) => discard).length;
}

test("fix1: attaching probes the proxy selector and a success stays reachable", async (t) => {
  enableClock(t);
  const probe = createProbe(reattachLaunch, attachedState(), () => {});
  try {
    await probe.app.useStore.getState().initializeApp();
    await drain(3);
    assert.equal(probe.measureCalls.length >= 1, true);
    assert.equal(probe.measureCalls[0]?.tag, "proxy");
    assert.equal(probe.measureCalls[0]?.timeout, 5000);
    assert.equal(read(probe.app).egressUnreachable, false);
    assert.equal(read(probe.app).connected, true);
  } finally {
    await probe.close();
  }
});

test("fix1: three failed probes mark egress unreachable without reconnecting", async (t) => {
  enableClock(t);
  const probe = createProbe(reattachLaunch, attachedState(), (deps) => {
    deps.measureNodeHttp204Delay = async (tag, timeout) => {
      probe.measureCalls.push({ tag, timeout });
      return -1;
    };
  });
  try {
    await probe.app.useStore.getState().initializeApp();
    await waitUntil(
      () => probe.measureCalls.length === 1,
      () => `measures=${probe.measureCalls.length}`,
    );
    t.mock.timers.tick(3_000);
    await waitUntil(
      () => probe.measureCalls.length === 2,
      () => `measures=${probe.measureCalls.length}`,
    );
    t.mock.timers.tick(8_000);
    await waitUntil(
      () => probe.measureCalls.length === 3,
      () => `measures=${probe.measureCalls.length}`,
    );
    await drain(3);
    assert.equal(read(probe.app).egressUnreachable, true);
    assert.equal(read(probe.app).connected, true);
    assert.equal(probe.applies, 0);
    assert.equal(probe.measureCalls.length, 3);
  } finally {
    await probe.close();
  }
});

test("fix1: a later successful probe does not mark egress unreachable", async (t) => {
  enableClock(t);
  const script = [-1, 30];
  const probe = createProbe(reattachLaunch, attachedState(), (deps) => {
    deps.measureNodeHttp204Delay = async (tag, timeout) => {
      const value = script[probe.measureCalls.length] ?? 30;
      probe.measureCalls.push({ tag, timeout });
      return value;
    };
  });
  try {
    await probe.app.useStore.getState().initializeApp();
    await waitUntil(
      () => probe.measureCalls.length === 1,
      () => `measures=${probe.measureCalls.length}`,
    );
    t.mock.timers.tick(3_000);
    await waitUntil(
      () => probe.measureCalls.length === 2,
      () => `measures=${probe.measureCalls.length}`,
    );
    await drain(3);
    t.mock.timers.tick(8_000);
    await drain(3);
    assert.equal(read(probe.app).egressUnreachable, false);
    assert.equal(probe.measureCalls.length, 2);
    assert.equal(read(probe.app).connected, true);
  } finally {
    await probe.close();
  }
});

test("fix1: a successful recheck clears the unreachable warning", async (t) => {
  enableClock(t);
  const script = [-1, -1, -1, 40];
  const probe = createProbe(reattachLaunch, attachedState(), (deps) => {
    deps.measureNodeHttp204Delay = async (tag, timeout) => {
      const value = script[probe.measureCalls.length] ?? 40;
      probe.measureCalls.push({ tag, timeout });
      return value;
    };
  });
  try {
    await probe.app.useStore.getState().initializeApp();
    await waitUntil(() => probe.measureCalls.length === 1, () => "first probe");
    t.mock.timers.tick(3_000);
    await waitUntil(() => probe.measureCalls.length === 2, () => "second probe");
    t.mock.timers.tick(8_000);
    await waitUntil(() => probe.measureCalls.length === 3, () => "third probe");
    await drain(3);
    assert.equal(read(probe.app).egressUnreachable, true);
    t.mock.timers.tick(30_000);
    await waitUntil(
      () => probe.measureCalls.length >= 4,
      () => `measures=${probe.measureCalls.length}`,
    );
    await drain(3);
    assert.equal(read(probe.app).egressUnreachable, false);
    assert.equal(read(probe.app).connected, true);
  } finally {
    await probe.close();
  }
});

test("fix1: hiding skips probes and showing starts one", async (t) => {
  enableClock(t);
  const probe = createProbe(coldLaunch, coldState(T0), () => {});
  try {
    await probe.app.useStore.getState().initializeApp();
    await drain(3);
    assert.equal(read(probe.app).connected, true);
    assert.equal(probe.measureCalls.length, 0);
    read(probe.app).setWindowVisible(false);
    t.mock.timers.tick(60_000);
    await drain(3);
    assert.equal(probe.measureCalls.length, 0);
    read(probe.app).setWindowVisible(true);
    await drain(3);
    assert.equal(probe.measureCalls.length >= 1, true);
    assert.equal(probe.measureCalls.at(-1)?.tag, "proxy");
  } finally {
    await probe.close();
  }
});

test("fix1: a visible clock jump probes and reconnects telemetry; a 4s beat does not", async (t) => {
  enableClock(t);
  const clock = { value: T0 };
  const probe = createProbe(coldLaunch, coldState(T0), (deps) => {
    deps.now = () => clock.value;
  });
  try {
    await probe.app.useStore.getState().initializeApp();
    await drain(3);
    assert.equal(probe.measureCalls.length, 0);
    assert.equal(probe.reconnects, 0);
    clock.value += 4_000;
    t.mock.timers.tick(4_000);
    await drain(3);
    assert.equal(probe.measureCalls.length, 0);
    assert.equal(probe.reconnects, 0);
    clock.value += 30_000;
    t.mock.timers.tick(4_000);
    await drain(3);
    assert.equal(probe.measureCalls.length >= 1, true);
    assert.equal(probe.measureCalls[0]?.tag, "proxy");
    assert.equal(probe.reconnects >= 1, true);
  } finally {
    await probe.close();
  }
});

test("fix1: a disconnect discards an in-flight probe failure", async (t) => {
  enableClock(t);
  const gate = defer<number>();
  const probe = createProbe(reattachLaunch, attachedState(), (deps) => {
    deps.measureNodeHttp204Delay = async (tag, timeout) => {
      probe.measureCalls.push({ tag, timeout });
      return gate.promise;
    };
  });
  try {
    const pending = probe.app.useStore.getState().initializeApp();
    await waitUntil(
      () => probe.measureCalls.length === 1,
      () => `measures=${probe.measureCalls.length}`,
    );
    await read(probe.app).disconnectCore();
    gate.resolve(-1);
    t.mock.timers.tick(20_000);
    await drain(3);
    await pending;
    assert.equal(probe.measureCalls.length, 1);
    assert.equal(read(probe.app).egressUnreachable, false);
    assert.equal(read(probe.app).connected, false);
  } finally {
    await probe.close();
  }
});

test("fix1: direct mode does not probe", async (t) => {
  enableClock(t);
  const probe = createProbe(reattachLaunch, attachedState(), (deps) => {
    deps.fetchCurrentRoutingMode = async () => {
      probe.modeReads += 1;
      return "direct";
    };
  });
  try {
    await probe.app.useStore.getState().initializeApp();
    await drain(3);
    t.mock.timers.tick(30_000);
    await drain(3);
    assert.equal(read(probe.app).routingMode, "direct");
    assert.equal(read(probe.app).connected, true);
    assert.equal(read(probe.app).egressUnreachable, false);
    assert.equal(probe.measureCalls.length, 0);
  } finally {
    await probe.close();
  }
});

test("fix1: switching to direct clears an unreachable warning and stops rechecks", async (t) => {
  enableClock(t);
  const probe = createProbe(reattachLaunch, attachedState(), (deps) => {
    deps.measureNodeHttp204Delay = async (tag, timeout) => {
      probe.measureCalls.push({ tag, timeout });
      return -1;
    };
  });
  try {
    await probe.app.useStore.getState().initializeApp();
    await waitUntil(() => probe.measureCalls.length === 1, () => "first");
    t.mock.timers.tick(3_000);
    await waitUntil(() => probe.measureCalls.length === 2, () => "second");
    t.mock.timers.tick(8_000);
    await waitUntil(() => probe.measureCalls.length === 3, () => "third");
    await drain(3);
    assert.equal(read(probe.app).egressUnreachable, true);
    const calls = probe.measureCalls.length;
    await read(probe.app).setRoutingMode("direct");
    assert.equal(read(probe.app).egressUnreachable, false);
    t.mock.timers.tick(30_000);
    await drain(3);
    assert.equal(probe.measureCalls.length, calls);
    assert.equal(read(probe.app).connected, true);
  } finally {
    await probe.close();
  }
});

async function failEgressThreeTimes(t: TestContext, probe: Probe): Promise<void> {
  await probe.app.useStore.getState().initializeApp();
  await waitUntil(() => probe.measureCalls.length === 1, () => "first");
  t.mock.timers.tick(3_000);
  await waitUntil(() => probe.measureCalls.length === 2, () => "second");
  t.mock.timers.tick(8_000);
  await waitUntil(() => probe.measureCalls.length === 3, () => "third");
  await drain(3);
}

test("fix1: a successful reload keeps an unreachable warning until the new probe succeeds", async (t) => {
  enableClock(t);
  const nextProbe = defer<number>();
  const probe = createProbe(reattachLaunch, attachedState(), (deps) => {
    deps.measureNodeHttp204Delay = async (tag, timeout) => {
      probe.measureCalls.push({ tag, timeout });
      if (probe.measureCalls.length < 4) return -1;
      return nextProbe.promise;
    };
  });
  try {
    await failEgressThreeTimes(t, probe);
    assert.equal(read(probe.app).egressUnreachable, true);
    const status = await read(probe.app).reloadCoreConfig();
    assert.equal(status, "applied");
    assert.equal(read(probe.app).egressUnreachable, true);
    assert.equal(probe.measureCalls.length, 4);
    assert.equal(probe.measureCalls[3]?.tag, "proxy");
    nextProbe.resolve(42);
    await drain(3);
    assert.equal(read(probe.app).egressUnreachable, false);
    assert.equal(read(probe.app).connected, true);
  } finally {
    nextProbe.resolve(42);
    await probe.close();
  }
});

test("fix1: a reload that stays unreachable keeps the warning and rechecks after 30 seconds", async (t) => {
  enableClock(t);
  const probe = createProbe(reattachLaunch, attachedState(), (deps) => {
    deps.measureNodeHttp204Delay = async (tag, timeout) => {
      probe.measureCalls.push({ tag, timeout });
      return -1;
    };
  });
  try {
    await failEgressThreeTimes(t, probe);
    const status = await read(probe.app).reloadCoreConfig();
    assert.equal(status, "applied");
    assert.equal(read(probe.app).egressUnreachable, true);
    await waitUntil(() => probe.measureCalls.length === 4, () => "reload probe");
    t.mock.timers.tick(3_000);
    await waitUntil(() => probe.measureCalls.length === 5, () => "second of new round");
    t.mock.timers.tick(8_000);
    await waitUntil(() => probe.measureCalls.length === 6, () => "third of new round");
    await drain(3);
    assert.equal(read(probe.app).egressUnreachable, true);
    const calls = probe.measureCalls.length;
    t.mock.timers.tick(30_000);
    await waitUntil(
      () => probe.measureCalls.length > calls,
      () => `measures=${probe.measureCalls.length}`,
    );
    assert.equal(read(probe.app).egressUnreachable, true);
    assert.equal(read(probe.app).connected, true);
  } finally {
    await probe.close();
  }
});

test("fix1: a successful reload does not probe while egress is reachable", async (t) => {
  enableClock(t);
  const probe = createProbe(reattachLaunch, attachedState(), () => {});
  try {
    await probe.app.useStore.getState().initializeApp();
    await drain(3);
    assert.equal(read(probe.app).egressUnreachable, false);
    const calls = probe.measureCalls.length;
    const status = await read(probe.app).reloadCoreConfig();
    assert.equal(status, "applied");
    await drain(3);
    assert.equal(probe.measureCalls.length, calls);
    assert.equal(read(probe.app).egressUnreachable, false);
  } finally {
    await probe.close();
  }
});

test("fix1: a rolled-back reload does not leave an unreachable warning without a later probe", async (t) => {
  enableClock(t);
  const clock = { value: T0 };
  const hung = defer<number>();
  let applyStatus: "applied" | "rolled_back" = "applied";
  const probe = createProbe(reattachLaunch, attachedState(), (deps) => {
    deps.now = () => clock.value;
    deps.measureNodeHttp204Delay = async (tag, timeout) => {
      probe.measureCalls.push({ tag, timeout });
      if (probe.measureCalls.length < 4) return -1;
      if (probe.measureCalls.length === 4) return hung.promise;
      return 42;
    };
    deps.applyLayNetCoreConfig = async () => {
      probe.applies += 1;
      probe.order.push("apply");
      if (applyStatus === "rolled_back") {
        return {
          status: "rolled_back",
          runningAfter: true,
          failureStage: "startup",
          error: "mock rollback",
        };
      }
      return { status: "applied", runningAfter: true };
    };
  });
  const advancePatrol = async (steps: number) => {
    for (let step = 0; step < steps; step += 1) {
      clock.value += 4_000;
      t.mock.timers.tick(4_000);
      await drain(1);
    }
  };
  try {
    await failEgressThreeTimes(t, probe);
    await advancePatrol(8);
    await waitUntil(() => probe.measureCalls.length === 4, () => "recheck started");
    applyStatus = "rolled_back";
    const status = await read(probe.app).reloadCoreConfig();
    assert.equal(status, "rolled_back");
    assert.equal(read(probe.app).connected, true);
    assert.equal(read(probe.app).egressUnreachable, true);
    hung.resolve(-1);
    await drain(3);
    const calls = probe.measureCalls.length;
    await advancePatrol(8);
    await waitUntil(
      () => probe.measureCalls.length > calls,
      () => `measures=${probe.measureCalls.length}`,
    );
    await drain(3);
    assert.equal(read(probe.app).egressUnreachable, false);
  } finally {
    hung.resolve(-1);
    await probe.close();
  }
});

test("fix1: a reload does not wait for an old probe backoff before measuring again", async (t) => {
  enableClock(t);
  const probe = createProbe(reattachLaunch, attachedState(), (deps) => {
    deps.measureNodeHttp204Delay = async (tag, timeout) => {
      probe.measureCalls.push({ tag, timeout });
      return -1;
    };
  });
  try {
    await failEgressThreeTimes(t, probe);
    t.mock.timers.tick(30_000);
    await waitUntil(() => probe.measureCalls.length === 4, () => "recheck attempt");
    await drain(3);
    assert.equal(probe.measureCalls.length, 4);
    const status = await read(probe.app).reloadCoreConfig();
    assert.equal(status, "applied");
    assert.equal(probe.measureCalls.length >= 5, true);
    assert.equal(read(probe.app).egressUnreachable, true);
  } finally {
    await probe.close();
  }
});

test("fix1: reconnecting after a 30 second gap is not treated as a wake", async (t) => {
  enableClock(t);
  const clock = { value: T0 };
  const probe = createProbe(coldLaunch, coldState(T0), (deps) => {
    deps.now = () => clock.value;
  });
  try {
    await probe.app.useStore.getState().initializeApp();
    await drain(3);
    assert.equal(read(probe.app).connected, true);
    assert.equal(probe.measureCalls.length, 0);
    assert.equal(probe.reconnects, 0);
    await read(probe.app).disconnectCore();
    clock.value += 30_000;
    await read(probe.app).connectCore();
    await drain(3);
    assert.equal(probe.measureCalls.length, 0);
    assert.equal(probe.reconnects, 0);
    assert.equal(read(probe.app).connected, true);
  } finally {
    await probe.close();
  }
});

test("fix1: unreadable mode and snapshot retry, then apply the config once", async (t) => {
  enableClock(t);
  const probe = createProbe(reattachLaunch, attachedState(), (deps) => {
    deps.fetchCurrentRoutingMode = async () => {
      probe.modeReads += 1;
      return null;
    };
    deps.fetchConnectionsSnapshot = async () => {
      probe.snapReads += 1;
      return null;
    };
  });
  try {
    const pending = probe.app.useStore.getState().initializeApp();
    await waitUntil(() => probe.modeReads === 1, () => `modeReads=${probe.modeReads}`);
    t.mock.timers.tick(500);
    await waitUntil(() => probe.modeReads === 2, () => `modeReads=${probe.modeReads}`);
    t.mock.timers.tick(500);
    await waitUntil(() => probe.modeReads === 3, () => `modeReads=${probe.modeReads}`);
    await pending;
    // 三次挂接读取之后，连接成功还会为遥测再拉一次连接快照。
    assert.equal(probe.modeReads, 3);
    assert.equal(probe.snapReads, 4);
    assert.equal(probe.applies, 1);
    assert.equal(read(probe.app).connected, true);
  } finally {
    await probe.close();
  }
});

test("fix1: a readable snapshot still attaches when the routing mode is missing", async (t) => {
  enableClock(t);
  const probe = createProbe(reattachLaunch, attachedState(), (deps) => {
    deps.fetchCurrentRoutingMode = async () => {
      probe.modeReads += 1;
      return null;
    };
    deps.fetchConnectionsSnapshot = async () => {
      probe.snapReads += 1;
      return { connections: [], uploadTotal: 5, downloadTotal: 9 };
    };
  });
  try {
    await probe.app.useStore.getState().initializeApp();
    await drain(3);
    // 模式缺失但快照可读，只读一轮；随后的快照是遥测恢复，不是重试。
    assert.equal(probe.modeReads, 1);
    assert.equal(probe.snapReads, 2);
    assert.equal(probe.applies, 0);
    assert.equal(read(probe.app).connected, true);
    assert.equal(read(probe.app).routingMode, "global");
  } finally {
    await probe.close();
  }
});

test("fix1: an unauthorized routing read reloads the core once", async (t) => {
  enableClock(t);
  const probe = createProbe(reattachLaunch, attachedState(), (deps) => {
    deps.fetchCurrentRoutingMode = async () => {
      probe.modeReads += 1;
      throw new ClashUnauthorizedError();
    };
  });
  try {
    await probe.app.useStore.getState().initializeApp();
    assert.equal(probe.modeReads, 1);
    assert.equal(probe.applies, 1);
    assert.equal(read(probe.app).connected, true);
  } finally {
    await probe.close();
  }
});

test("fix2: a running core does not refresh subscriptions before routing mode is read", async (t) => {
  enableClock(t);
  const modeGate = defer<RoutingMode | null>();
  const subGate = defer<string>();
  let initDone = false;
  const probe = createProbe(reattachLaunch, attachedState(true, 1), (deps) => {
    deps.fetchCurrentRoutingMode = async () => {
      probe.modeReads += 1;
      return modeGate.promise;
    };
    deps.fetchSubscriptionText = async () => {
      probe.fetches += 1;
      return subGate.promise;
    };
  });
  const pending = probe.app.useStore
    .getState()
    .initializeApp()
    .then(() => {
      initDone = true;
    });
  try {
    await waitUntil(() => probe.modeReads === 1, () => `modeReads=${probe.modeReads}`);
    await drain(5);
    assert.equal(probe.fetches, 0);
    assert.equal(initDone, false);
    assert.equal(modeGate.settled, false);
  } finally {
    modeGate.resolve("global");
    subGate.resolve(OLD_URI);
    try {
      await pending;
    } catch {
      // asserted by the test body when it fails
    }
    await probe.close();
  }
});

test("fix2: a subscription change after attach hot-reloads and stays connected", async (t) => {
  enableClock(t);
  const modeGate = defer<RoutingMode | null>();
  const subGate = defer<string>();
  const probe = createProbe(reattachLaunch, attachedState(true, 1), (deps) => {
    deps.fetchCurrentRoutingMode = async () => modeGate.promise;
    deps.fetchSubscriptionText = async () => {
      probe.fetches += 1;
      return subGate.promise;
    };
  });
  const pending = probe.app.useStore.getState().initializeApp();
  try {
    await drain(2);
    modeGate.resolve("global");
    await waitUntil(
      () => read(probe.app).connected && probe.fetches === 1,
      () =>
        JSON.stringify({
          connected: read(probe.app).connected,
          fetches: probe.fetches,
          applies: probe.applies,
        }),
    );
    assert.equal(probe.applies, 0);
    let dropped = false;
    const unsubscribe = probe.app.useStore.subscribe((state) => {
      if (!state.connected) dropped = true;
    });
    subGate.resolve(NEW_URI);
    await waitUntil(
      () => read(probe.app).nodes[0]?.server === "new.example",
      () => read(probe.app).nodes[0]?.server ?? "missing",
    );
    await drain(3);
    await pending;
    unsubscribe();
    assert.equal(dropped, false);
    assert.equal(read(probe.app).connected, true);
    assert.equal(read(probe.app).nodes[0]?.server, "new.example");
    assert.equal(probe.applies, 1);
    assert.equal(trueSettles(probe), 0);
  } finally {
    modeGate.resolve("global");
    subGate.resolve(NEW_URI);
    try {
      await pending;
    } catch {
      // body already reported init failure
    }
    await probe.close();
  }
});

test("fix3: a hidden hour still refreshes a stale subscription", async (t) => {
  enableClock(t);
  const probe = createProbe(coldLaunch, coldState(T0 - 11.5 * HOUR_MS), () => {});
  try {
    await probe.app.useStore.getState().initializeApp();
    await drain(3);
    assert.equal(read(probe.app).connected, true);
    assert.equal(probe.fetches, 0);
    read(probe.app).setWindowVisible(false);
    t.mock.timers.tick(HOUR_MS);
    await drain(3);
    assert.equal(probe.fetches, 1);
    assert.equal(read(probe.app).windowVisible, false);
  } finally {
    await probe.close();
  }
});

test("fix3: hiding clears live rates and keeps cumulative traffic", async (t) => {
  enableClock(t);
  const probe = createProbe(coldLaunch, coldState(T0), () => {});
  try {
    await probe.app.useStore.getState().initializeApp();
    await drain(3);
    assert.ok(probe.callbacks, "telemetry session was not created");
    probe.callbacks.onTraffic(10, 1200);
    const before = probe.app.telemetryStore.getState().traffic;
    assert.equal(before.down, 1200);
    assert.equal(before.up, 10);
    assert.equal(before.downTotal, 1200);
    assert.equal(before.upTotal, 10);
    read(probe.app).setWindowVisible(false);
    const after = probe.app.telemetryStore.getState().traffic;
    assert.equal(after.up, 0);
    assert.equal(after.down, 0);
    assert.equal(after.upTotal, 10);
    assert.equal(after.downTotal, 1200);
    assert.equal(probe.configures.at(-1)?.traffic, false);
  } finally {
    await probe.close();
  }
});

test("preserve/core-exited marks the app disconnected", async (t) => {
  enableClock(t);
  const probe = createProbe(coldLaunch, coldState(T0), () => {});
  try {
    await probe.app.useStore.getState().initializeApp();
    await drain(3);
    assert.equal(read(probe.app).connected, true);
    probe.emit("core-exited", "mock-exit");
    assert.equal(read(probe.app).connected, false);
    assert.equal(read(probe.app).egressUnreachable, false);
  } finally {
    await probe.close();
  }
});

function startSilent(): {
  probe: Probe;
  init: Promise<void>;
  releaseSubscription: () => void;
  close: () => Promise<void>;
} {
  const subGate = defer<string>();
  let hidWindow = false;
  let app!: CreatedAppStore;
  const probe = createProbe(
    {
      silent: true,
      relaunchTun: false,
      isAdmin: true,
      sysProxyEnabled: false,
      preferredSysProxy: true,
      coreRunning: false,
      routingMode: "rule",
      tunMode: false,
      isColdStart: true,
      pendingExitError: null,
    },
    {
      nodes: [subscribedNode()],
      subscriptions: [subscription(T0)],
      selectedOutbound: "auto",
      selectionMigrated: true,
      routingMode: "rule",
      sysProxy: true,
      tunMode: false,
      autoRefreshSubs: true,
      autoRestoreConnect: true,
      lastConnected: true,
      leakGuard: false,
      exitLock: false,
      clashApiSecret: SECRET,
    },
    (deps) => {
      deps.getLaunchContext = async () => {
        if (!hidWindow) {
          hidWindow = true;
          app.useStore.getState().setWindowVisible(false);
        }
        return {
          silent: true,
          relaunchTun: false,
          isAdmin: true,
          sysProxyEnabled: false,
          preferredSysProxy: true,
          coreRunning: false,
          routingMode: "rule",
          tunMode: false,
          isColdStart: true,
          pendingExitError: null,
        };
      };
      deps.fetchSubscriptionText = async () => {
        probe.order.push("refresh-start");
        const body = await subGate.promise;
        probe.order.push("refresh-end");
        probe.fetches += 1;
        return body;
      };
    },
  );
  app = probe.app;
  const init = probe.app.useStore.getState().initializeApp();
  return {
    probe,
    init,
    releaseSubscription: () => subGate.resolve(OLD_URI),
    close: async () => {
      subGate.resolve(OLD_URI);
      try {
        await init;
      } catch {
        // The test body surfaces init failures.
      }
      await probe.close();
    },
  };
}

test("preserve/C1 silent startup order is apply, refresh, then release", async (t) => {
  enableClock(t);
  const scene = startSilent();
  try {
    await waitUntil(
      () => scene.probe.order.includes("refresh-start") || scene.probe.order.includes("release"),
      () => JSON.stringify(scene.probe.order),
    );
    scene.releaseSubscription();
    await scene.init;
    assert.deepEqual(scene.probe.order, [
      "apply",
      "refresh-start",
      "refresh-end",
      "release",
    ]);
  } finally {
    await scene.close();
  }
});

test("preserve/C1 the window is not released before the subscription fetch resolves", async (t) => {
  enableClock(t);
  const scene = startSilent();
  try {
    await waitUntil(
      () =>
        scene.probe.order.includes("refresh-start") || scene.probe.order.includes("release"),
      () => JSON.stringify(scene.probe.order),
    );
    assert.equal(scene.probe.order.includes("release"), false, JSON.stringify(scene.probe.order));
  } finally {
    await scene.close();
  }
});

test("preserve/C1 silent startup connects with traffic off and without showing the window", async (t) => {
  enableClock(t);
  const scene = startSilent();
  try {
    await waitUntil(
      () => scene.probe.order.includes("refresh-start"),
      () => JSON.stringify(scene.probe.order),
    );
    scene.releaseSubscription();
    await scene.init;
    await drain(2);
    assert.equal(scene.probe.shows, 0);
    assert.equal(read(scene.probe.app).connected, true);
    assert.equal(scene.probe.configures.at(-1)?.traffic, false);
  } finally {
    await scene.close();
  }
});

class FakeWebSocket {
  static sockets: FakeWebSocket[] = [];
  url: string;
  onmessage: ((event: { data: unknown }) => void) | null = null;
  onerror: ((event: unknown) => void) | null = null;
  onclose: ((event: unknown) => void) | null = null;

  constructor(url: string | URL) {
    this.url = String(url);
    FakeWebSocket.sockets.push(this);
  }

  close(): void {}
}

async function withFakeWebSocket(
  t: TestContext,
  run: () => Promise<void> | void,
): Promise<void> {
  enableClock(t);
  const original = globalThis.WebSocket;
  FakeWebSocket.sockets = [];
  globalThis.WebSocket = FakeWebSocket as unknown as typeof WebSocket;
  try {
    await run();
  } finally {
    globalThis.WebSocket = original;
    FakeWebSocket.sockets = [];
  }
}

function openSession(): ClashTelemetrySession {
  return new ClashTelemetrySession({
    onTraffic: () => {},
    onConnections: () => {},
    onLog: () => {},
  });
}

test("fix3: a silent traffic socket reconnects after 10 seconds", async (t) => {
  await withFakeWebSocket(t, () => {
    const session = openSession();
    session.configure({ traffic: true, connections: false, logs: false });
    assert.equal(FakeWebSocket.sockets.length, 1);
    t.mock.timers.tick(10_000);
    assert.equal(FakeWebSocket.sockets.length, 2);
    assert.match(FakeWebSocket.sockets[1]?.url ?? "", /\/traffic/);
    session.stop();
  });
});

test("fix3: traffic messages within 10 seconds do not reconnect", async (t) => {
  await withFakeWebSocket(t, () => {
    const session = openSession();
    session.configure({ traffic: true, connections: false, logs: false });
    for (let step = 0; step < 3; step += 1) {
      t.mock.timers.tick(5_000);
      FakeWebSocket.sockets[0]?.onmessage?.({ data: JSON.stringify({ up: 1, down: 1 }) });
    }
    assert.equal(FakeWebSocket.sockets.length, 1);
    session.stop();
  });
});

test("fix3: a silent log socket stays open", async (t) => {
  await withFakeWebSocket(t, () => {
    const session = openSession();
    session.configure({ traffic: false, connections: false, logs: true });
    assert.equal(FakeWebSocket.sockets.length, 1);
    t.mock.timers.tick(60_000);
    assert.equal(FakeWebSocket.sockets.length, 1);
    session.stop();
  });
});

test("fix3: reconnect rebuilds only enabled streams", async (t) => {
  await withFakeWebSocket(t, () => {
    const session = openSession();
    session.configure({ traffic: true, connections: false, logs: false });
    assert.equal(FakeWebSocket.sockets.length, 1);
    session.reconnect();
    assert.equal(FakeWebSocket.sockets.length, 2);
    assert.match(FakeWebSocket.sockets[1]?.url ?? "", /\/traffic/);
    assert.equal(
      FakeWebSocket.sockets.some((socket) => socket.url.includes("/connections")),
      false,
    );
    assert.equal(
      FakeWebSocket.sockets.some((socket) => socket.url.includes("/logs")),
      false,
    );
    session.stop();
  });
});

test("fix3: an idle reconnect cancels the close timer so only two sockets are created", async (t) => {
  await withFakeWebSocket(t, () => {
    const session = openSession();
    session.configure({ traffic: true, connections: false, logs: false });
    assert.equal(FakeWebSocket.sockets.length, 1);
    t.mock.timers.tick(9_000);
    FakeWebSocket.sockets[0]?.onclose?.({});
    t.mock.timers.tick(1_000);
    t.mock.timers.tick(500);
    assert.equal(FakeWebSocket.sockets.length, 2);
    session.stop();
  });
});

test("fix3: reconnect cancels a queued close timer", async (t) => {
  await withFakeWebSocket(t, () => {
    const session = openSession();
    session.configure({ traffic: true, connections: false, logs: false });
    FakeWebSocket.sockets[0]?.onclose?.({});
    session.reconnect();
    const afterReconnect = FakeWebSocket.sockets.length;
    t.mock.timers.tick(1_500);
    assert.equal(FakeWebSocket.sockets.length, afterReconnect);
    session.stop();
  });
});

test("fix3: stop does not open sockets when time advances", async (t) => {
  await withFakeWebSocket(t, () => {
    const session = openSession();
    session.configure({ traffic: true, connections: true, logs: false });
    assert.equal(FakeWebSocket.sockets.length, 2);
    session.stop();
    t.mock.timers.tick(60_000);
    assert.equal(FakeWebSocket.sockets.length, 2);
  });
});
