import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import {
  analyzeAffectedProxyConnections,
  cardActivationShouldSwitch,
  formatConnectionDuration,
  shouldPromptSwitch,
} from "../lib/outboundSwitchGuard";
import { parseSingleShareUri } from "../lib/uriParser";
import { createAppStore } from "../store/useAppStore";
import type { ClashConnection } from "../types/proxy";

function makeConn(
  id: string,
  chains: string[],
  startIso: string,
): ClashConnection {
  return {
    id,
    metadata: {
      network: "tcp",
      type: "mixed",
      sourceIP: "127.0.0.1",
      destinationIP: "93.184.216.34",
      sourcePort: "50000",
      destinationPort: "443",
      host: "example.com",
    },
    upload: 100,
    download: 200,
    start: startIso,
    chains,
    rule: "final",
    rulePayload: "",
  };
}

test("analyzeAffectedProxyConnections deduplicates by id, ignores direct, isolates undetermined, and handles unavailable snapshots", () => {
  const now = Date.parse("2026-12-14T08:00:00Z");

  // 1. Direct-only connections -> 0 affected, no prompt
  const directOnly = analyzeAffectedProxyConnections(
    {
      connections: [
        makeConn("c1", ["direct"], "2026-12-14T07:55:00Z"),
        makeConn("c2", ["direct"], "2026-12-14T07:50:00Z"),
      ],
    },
    { nowMs: now },
  );
  assert.equal(directOnly.snapshotAvailable, true);
  assert.equal(directOnly.affectedCount, 0);
  assert.equal(directOnly.undeterminedCount, 0);
  assert.equal(shouldPromptSwitch(directOnly), false);

  // 2. Duplicate IDs deduplicated; proxy connections counted with longest duration; incomplete chains counted separately
  const mixed = analyzeAffectedProxyConnections(
    {
      connections: [
        makeConn("c-dup", ["node-a", "proxy"], "2026-12-14T07:58:00Z"),
        makeConn("c-dup", ["node-a", "proxy"], "2026-12-14T07:58:00Z"),
        makeConn("c-long", ["node-a", "Proxy"], "2026-12-14T07:55:00Z"),
        makeConn("c-dir", ["direct"], "2026-12-14T07:00:00Z"),
        makeConn("c-bad", [], "2026-12-14T07:59:00Z"),
      ],
    },
    { nowMs: now },
  );
  assert.equal(mixed.affectedCount, 2);
  assert.equal(mixed.undeterminedCount, 1);
  assert.equal(mixed.longestDurationSec, 300);
  assert.equal(formatConnectionDuration(mixed.longestDurationSec), "5 分钟");
  assert.equal(shouldPromptSwitch(mixed), true);

  // 3. Null / timedOut -> snapshotAvailable=false, prompts
  const unavail = analyzeAffectedProxyConnections(null, { timedOut: true });
  assert.equal(unavail.snapshotAvailable, false);
  assert.equal(unavail.timedOut, true);
  assert.equal(shouldPromptSwitch(unavail), true);
});

test("requestOutboundSwitch and confirmPendingOutboundSwitch handle cancel, double-click confirm, direct-only, missing snapshot, deleted node, rollback, and disconnect race", async () => {
  const nodeA = parseSingleShareUri("trojan://demo@a.example:443#NodeA");
  const nodeB = parseSingleShareUri("trojan://demo@b.example:443#NodeB");
  assert.ok(nodeA && nodeB);

  let snapshotImpl: () => Promise<{
    connections: ClashConnection[];
    uploadTotal: number;
    downloadTotal: number;
  } | null> = async () => ({
    connections: [
      makeConn("p1", [nodeA.tag, "proxy"], new Date(Date.now() - 45_000).toISOString()),
    ],
    uploadTotal: 0,
    downloadTotal: 0,
  });

  const switchCalls: string[] = [];
  let switchShouldFail = false;
  let switchDelayMs = 0;
  let closeAllCalls = 0;
  const traySelectedTags: Array<string | null | undefined> = [];

  const app = createAppStore({
    storage: null,
    createTelemetrySession: () => ({ configure: () => {}, stop: () => {} }),
    fetchConnectionsSnapshot: () => snapshotImpl(),
    queryAutoWinnerNode: async () => null,
    getSysProxyState: async () => ({ enabled: true, server: "127.0.0.1:7890" }),
    syncTrayState: async (payload) => {
      traySelectedTags.push(payload.selectedOutboundTag);
    },
    applyLayNetCoreConfig: async () => ({ status: "applied", runningAfter: true }),
    switchClashOutbound: async (tag) => {
      switchCalls.push(tag);
      if (switchDelayMs > 0) {
        await new Promise((r) => setTimeout(r, switchDelayMs));
      }
      if (switchShouldFail) {
        throw new Error("mock switch failure");
      }
    },
    closeAllClashConnections: async () => {
      closeAllCalls += 1;
    },
    connectionsSnapshotTimeoutMs: 60,
  });

  try {
    app.useStore.setState({
      nodes: [nodeA, nodeB],
      selectedOutbound: nodeA.id,
    });

    // 1. Disconnected -> switches directly without prompt
    const offRes = await app.useStore.getState().requestOutboundSwitch(nodeB.id);
    assert.equal(offRes, "switched");
    assert.equal(app.useStore.getState().selectedOutbound, nodeB.id);
    assert.equal(app.useStore.getState().pendingOutboundSwitch, null);

    // Connect on nodeA
    await app.useStore.getState().selectOutbound(nodeA.id);
    await app.useStore.getState().connectCore();
    switchCalls.length = 0;

    // 2. Selecting already-active node -> noop, no prompt
    const sameRes = await app.useStore.getState().requestOutboundSwitch(nodeA.id);
    assert.equal(sameRes, "noop");
    assert.equal(app.useStore.getState().pendingOutboundSwitch, null);

    // 3. Active proxy connection -> prompts without changing selectedOutbound; cancel -> 0 switches
    const promptRes = await app.useStore.getState().requestOutboundSwitch(nodeB.id);
    assert.equal(promptRes, "prompted");
    assert.equal(app.useStore.getState().selectedOutbound, nodeA.id);
    assert.equal(app.useStore.getState().pendingOutboundSwitch?.analysis.affectedCount, 1);

    app.useStore.getState().cancelPendingOutboundSwitch();
    assert.equal(app.useStore.getState().pendingOutboundSwitch, null);
    assert.equal(app.useStore.getState().selectedOutbound, nodeA.id);
    assert.equal(switchCalls.length, 0);

    // 4. Confirm once + duplicate confirm click coalesced -> strictly 1 switch request, 0 closeAllCalls
    await app.useStore.getState().requestOutboundSwitch(nodeB.id);
    switchDelayMs = 25;
    const [ok1, ok2] = await Promise.all([
      app.useStore.getState().confirmPendingOutboundSwitch(),
      app.useStore.getState().confirmPendingOutboundSwitch(),
    ]);
    assert.equal(ok1, "switched");
    assert.equal(ok2, "busy");
    assert.equal(switchCalls.length, 1);
    assert.equal(switchCalls[0], nodeB.tag);
    assert.equal(app.useStore.getState().selectedOutbound, nodeB.id);
    assert.equal(closeAllCalls, 0);
    switchDelayMs = 0;

    // 5. Direct-only connections -> does not prompt, switches directly
    snapshotImpl = async () => ({
      connections: [makeConn("d1", ["direct"], new Date().toISOString())],
      uploadTotal: 0,
      downloadTotal: 0,
    });
    const directRes = await app.useStore.getState().requestOutboundSwitch(nodeA.id);
    assert.equal(directRes, "switched");
    assert.equal(app.useStore.getState().pendingOutboundSwitch, null);
    assert.equal(app.useStore.getState().selectedOutbound, nodeA.id);

    // 6. Snapshot unavailable -> prompts with snapshotAvailable=false
    snapshotImpl = async () => null;
    const nullRes = await app.useStore.getState().requestOutboundSwitch(nodeB.id);
    assert.equal(nullRes, "prompted");
    assert.equal(
      app.useStore.getState().pendingOutboundSwitch?.analysis.snapshotAvailable,
      false,
    );

    // 7. Target node deleted before confirm -> cancels cleanly with 0 switchCalls
    const callsBeforeDelete = switchCalls.length;
    app.useStore.setState({ nodes: [nodeA] });
    const deletedOk = await app.useStore.getState().confirmPendingOutboundSwitch();
    assert.equal(deletedOk, "cancelled");
    assert.equal(switchCalls.length, callsBeforeDelete);
    assert.equal(app.useStore.getState().selectedOutbound, nodeA.id);

    // Restore nodeB
    app.useStore.setState({ nodes: [nodeA, nodeB] });

    // 8. Switch failure rolls back selectedOutbound and syncs tray
    snapshotImpl = async () => ({
      connections: [makeConn("p2", ["proxy"], new Date().toISOString())],
      uploadTotal: 0,
      downloadTotal: 0,
    });
    await app.useStore.getState().requestOutboundSwitch(nodeB.id);
    switchShouldFail = true;
    const failOk = await app.useStore.getState().confirmPendingOutboundSwitch();
    assert.equal(failOk, "failed");
    assert.equal(app.useStore.getState().selectedOutbound, nodeA.id);
    assert.equal(traySelectedTags.at(-1), nodeA.tag);
    switchShouldFail = false;

    // 9. Disconnect racing with in-flight switch keeps disconnected state cleanly
    await app.useStore.getState().requestOutboundSwitch(nodeB.id);
    switchDelayMs = 40;
    const inflight = app.useStore.getState().confirmPendingOutboundSwitch();
    await app.useStore.getState().disconnectCore();
    await inflight;
    assert.equal(app.useStore.getState().connected, false);
    assert.equal(app.useStore.getState().pendingOutboundSwitch, null);
    assert.equal(closeAllCalls, 0);
  } finally {
    app.dispose();
  }
});

test("card activation keys on nested node buttons do not switch the parent card", () => {
  const card = {};
  const button = {};
  assert.equal(cardActivationShouldSwitch(button, card), false);
  assert.equal(cardActivationShouldSwitch(card, card), true);
  assert.equal(cardActivationShouldSwitch(null, card), false);
});

test("no-prompt switch failure, busy rejection, and a late result after reconnect stay consistent", async () => {
  const nodeA = parseSingleShareUri("trojan://demo@a.example:443#NodeA");
  const nodeB = parseSingleShareUri("trojan://demo@b.example:443#NodeB");
  const nodeC = parseSingleShareUri("trojan://demo@c.example:443#NodeC");
  assert.ok(nodeA && nodeB && nodeC);

  const switchCalls: string[] = [];
  let holdNextB = false;
  const gate: { release: ((result: "ok" | "fail") => void) | null } = {
    release: null,
  };
  const trayTags: string[] = [];
  let selectorNow: string | null = nodeA.tag;

  const app = createAppStore({
    storage: null,
    createTelemetrySession: () => ({ configure: () => {}, stop: () => {} }),
    fetchConnectionsSnapshot: async () => ({
      connections: [],
      uploadTotal: 0,
      downloadTotal: 0,
    }),
    queryAutoWinnerNode: async () => null,
    syncTrayState: async (payload) => {
      if (payload.selectedOutboundTag) trayTags.push(payload.selectedOutboundTag);
    },
    applyLayNetCoreConfig: async () => ({ status: "applied", runningAfter: true }),
    outboundSwitchTimeoutMs: 30,
    queryClashSelectorNow: async () => selectorNow,
    switchClashOutbound: (tag) => {
      switchCalls.push(tag);
      if (tag === nodeB.tag && holdNextB) {
        holdNextB = false;
        return new Promise<void>((resolve, reject) => {
          gate.release = (result) => {
            if (result === "fail") {
              reject(new Error("mock switch failure"));
              return;
            }
            selectorNow = tag;
            resolve();
          };
        });
      }
      selectorNow = tag;
      return Promise.resolve();
    },
  });

  try {
    app.useStore.setState({
      nodes: [nodeA, nodeB, nodeC],
      selectedOutbound: nodeA.id,
    });
    await app.useStore.getState().connectCore();
    switchCalls.length = 0;
    trayTags.length = 0;
    const eventsBefore = app.telemetryStore.getState().eventCounts.manual_switch;

    holdNextB = true;
    const switchingB = app.useStore.getState().requestOutboundSwitch(nodeB.id);
    for (let i = 0; i < 20 && !gate.release; i++) {
      await new Promise((resolve) => setTimeout(resolve, 5));
    }
    const finishB = gate.release;
    if (!finishB) throw new Error("switch did not start");
    const busy = await app.useStore.getState().requestOutboundSwitch(nodeC.id);
    assert.equal(busy, "busy");
    assert.equal(switchCalls.length, 1);
    assert.equal(switchCalls[0], nodeB.tag);

    finishB("fail");
    const failed = await switchingB;
    assert.equal(failed, "failed");
    assert.equal(app.useStore.getState().selectedOutbound, nodeA.id);
    assert.ok(!trayTags.includes(nodeB.tag));
    assert.equal(
      app.telemetryStore.getState().eventCounts.manual_switch,
      eventsBefore,
    );

    const switched = await app.useStore.getState().requestOutboundSwitch(nodeC.id);
    assert.equal(switched, "switched");
    assert.equal(switchCalls.length, 2);
    assert.equal(switchCalls[1], nodeC.tag);
    assert.equal(app.useStore.getState().selectedOutbound, nodeC.id);
    assert.equal(trayTags.at(-1), nodeC.tag);
    assert.equal(
      app.telemetryStore.getState().eventCounts.manual_switch,
      eventsBefore + 1,
    );

    holdNextB = true;
    gate.release = null;
    const late = app.useStore.getState().requestOutboundSwitch(nodeB.id);
    for (let i = 0; i < 20 && !gate.release; i++) {
      await new Promise((resolve) => setTimeout(resolve, 5));
    }
    const lateFinish: (result: "ok" | "fail") => void = gate.release ??
      (() => {
        throw new Error("late switch did not start");
      });
    await app.useStore.getState().disconnectCore();
    await app.useStore.getState().connectCore();
    const selectedAfterReconnect = app.useStore.getState().selectedOutbound;
    lateFinish("ok");
    assert.equal(await late, "cancelled");
    assert.equal(app.useStore.getState().selectedOutbound, selectedAfterReconnect);
    assert.notEqual(app.useStore.getState().selectedOutbound, nodeB.id);
    assert.equal(app.useStore.getState().connected, true);
  } finally {
    app.dispose();
  }
});

test("a late selector write after timeout reconciles the actual node without replaying a switch", async () => {
  const a = parseSingleShareUri("trojan://demo@a.example:443#A")!;
  const b = parseSingleShareUri("trojan://demo@b.example:443#B")!;
  const c = parseSingleShareUri("trojan://demo@c.example:443#C")!;
  let finishB!: () => void;
  const blocked = new Promise<void>((resolve) => { finishB = resolve; });
  let current = a.tag;
  const writes: string[] = [];
  const tray: (string | null | undefined)[] = [];
  const app = createAppStore({
    storage: null,
    createTelemetrySession: () => ({ configure() {}, stop() {} }),
    fetchConnectionsSnapshot: async () => ({ connections: [], uploadTotal: 0, downloadTotal: 0 }),
    queryAutoWinnerNode: async () => null,
    getSysProxyState: async () => ({ enabled: true, server: "127.0.0.1:7890" }),
    syncTrayState: async (payload) => { tray.push(payload.selectedOutboundTag); },
    applyLayNetCoreConfig: async () => ({ status: "applied", runningAfter: true }),
    outboundSwitchTimeoutMs: 25,
    queryClashSelectorNow: async () => current,
    switchClashOutbound: async (tag) => {
      writes.push(tag);
      if (tag === b.tag) await blocked;
      current = tag;
    },
  });
  const state = app.useStore.getState;
  try {
    app.useStore.setState({ nodes: [a, b, c], selectedOutbound: a.id });
    await state().connectCore();
    const outcome = await state().requestOutboundSwitch(b.id);
    assert.notEqual(outcome, "switched");
    assert.equal(await state().requestOutboundSwitch(c.id), "switched");
    assert.equal(state().selectedOutbound, c.id);
    finishB();
    await new Promise((resolve) => setImmediate(resolve));
    assert.equal(current, b.tag);
    assert.equal(state().selectedOutbound, b.id);
    assert.equal(tray.at(-1), b.tag);
    assert.deepEqual(writes, [b.tag, c.tag]);
    assert.equal(await state().requestOutboundSwitch(c.id), "switched");
    assert.equal(current, c.tag);
  } finally {
    app.dispose();
  }
});

test("a hung selector read has a deadline, aborts transport and unlocks the next switch", async () => {
  const a = parseSingleShareUri("trojan://demo@a.example:443#A")!;
  const b = parseSingleShareUri("trojan://demo@b.example:443#B")!;
  const signals: AbortSignal[] = [];
  const app = createAppStore({
    storage: null,
    fetchConnectionsSnapshot: async () => ({ connections: [], uploadTotal: 0, downloadTotal: 0 }),
    syncTrayState: async () => {},
    outboundSwitchTimeoutMs: 25,
    switchClashOutbound: async (tag, _group, signal) => {
      if (tag !== b.tag) return;
      if (signal) signals.push(signal);
      await new Promise<void>(() => {});
    },
    queryClashSelectorNow: (_group, signal) => {
      if (signal) signals.push(signal);
      return new Promise<string | null>(() => {});
    },
  });
  const state = app.useStore.getState;
  let watchdog: ReturnType<typeof setTimeout> | undefined;
  try {
    app.useStore.setState({ nodes: [a, b], selectedOutbound: a.id, connected: true });
    const outcome = await Promise.race([
      state().requestOutboundSwitch(b.id),
      new Promise<string>(resolve => { watchdog = setTimeout(() => resolve("stuck"), 750); }),
    ]);
    assert.equal(outcome, "unconfirmed");
    assert.equal(state().switchingOutbound, false);
    assert.deepEqual(signals.map(s => s.aborted), [true, true]);
    assert.equal(await state().requestOutboundSwitch(a.id), "switched");
  } finally {
    clearTimeout(watchdog);
    app.dispose();
  }
});

test("a timed-out outbound switch stays unconfirmed unless the selector group can be reread", async () => {
  const nodeA = parseSingleShareUri("trojan://demo@a.example:443#NodeA");
  const nodeB = parseSingleShareUri("trojan://demo@b.example:443#NodeB");
  assert.ok(nodeA && nodeB);
  let selectorNow: string | null = null;
  const app = createAppStore({
    storage: null,
    createTelemetrySession: () => ({ configure: () => {}, stop: () => {} }),
    fetchConnectionsSnapshot: async () => ({
      connections: [],
      uploadTotal: 0,
      downloadTotal: 0,
    }),
    queryAutoWinnerNode: async () => null,
    syncTrayState: async () => {},
    applyLayNetCoreConfig: async () => ({ status: "applied", runningAfter: true }),
    outboundSwitchTimeoutMs: 20,
    queryClashSelectorNow: async () => selectorNow,
    switchClashOutbound: () => new Promise<void>(() => {}),
  });
  try {
    app.useStore.setState({
      nodes: [nodeA, nodeB],
      selectedOutbound: nodeA.id,
    });
    await app.useStore.getState().connectCore();
    const eventsBefore = app.telemetryStore.getState().eventCounts.manual_switch;
    const unconfirmed = await app.useStore.getState().requestOutboundSwitch(nodeB.id);
    assert.equal(unconfirmed, "unconfirmed");
    assert.equal(app.useStore.getState().selectedOutbound, nodeA.id);
    assert.equal(
      app.telemetryStore.getState().eventCounts.manual_switch,
      eventsBefore,
    );
    assert.match(
      app.useStore.getState().toasts.at(-1)?.message ?? "",
      /未确认/,
    );

    selectorNow = nodeB.tag;
    const confirmed = await app.useStore.getState().requestOutboundSwitch(nodeB.id);
    assert.equal(confirmed, "switched");
    assert.equal(app.useStore.getState().selectedOutbound, nodeB.id);
  } finally {
    app.dispose();
  }
});

test("laynet-core proxy selector keeps live stream running when switch is cancelled and interrupts it upon confirmation", async () => {
  const coreBin = path.resolve(
    process.cwd(),
    "src-tauri",
    "binaries",
    "laynet-core-x86_64-pc-windows-msvc.exe",
  );
  if (!fs.existsSync(coreBin)) return;

  const getPort = () =>
    new Promise<number>((resolve, reject) => {
      const srv = net.createServer();
      srv.listen(0, "127.0.0.1", () => {
        const addr = srv.address();
        if (!addr || typeof addr === "string") {
          srv.close(() => reject(new Error("no port")));
          return;
        }
        const port = addr.port;
        srv.close(() => resolve(port));
      });
    });

  // Target TCP server sending periodic ticks over an open connection
  const targetSockets = new Set<net.Socket>();
  const targetServer = net.createServer((socket) => {
    targetSockets.add(socket);
    const timer = setInterval(() => {
      if (!socket.destroyed) socket.write("tick\n");
    }, 60);
    socket.on("close", () => {
      clearInterval(timer);
      targetSockets.delete(socket);
    });
    socket.on("error", () => clearInterval(timer));
  });
  await new Promise<void>((res) => targetServer.listen(0, "127.0.0.1", res));
  const targetAddr = targetServer.address();
  assert.ok(targetAddr && typeof targetAddr !== "string");

  // Two local HTTP CONNECT proxy upstreams simulating node-a and node-b
  const createConnectProxy = () => {
    const srv = http.createServer();
    srv.on("connect", (req, clientSocket) => {
      const [h, p] = (req.url ?? "").split(":");
      const upstream = net.connect(Number(p), h, () => {
        clientSocket.write("HTTP/1.1 200 Connection Established\r\n\r\n");
        upstream.pipe(clientSocket);
        clientSocket.pipe(upstream);
      });
      upstream.on("error", () => clientSocket.destroy());
      clientSocket.on("error", () => upstream.destroy());
    });
    return srv;
  };
  const proxyA = createConnectProxy();
  const proxyB = createConnectProxy();
  await Promise.all([
    new Promise<void>((res) => proxyA.listen(0, "127.0.0.1", res)),
    new Promise<void>((res) => proxyB.listen(0, "127.0.0.1", res)),
  ]);
  const addrA = proxyA.address();
  const addrB = proxyB.address();
  assert.ok(addrA && typeof addrA !== "string");
  assert.ok(addrB && typeof addrB !== "string");

  const [mixedPort, apiPort] = await Promise.all([getPort(), getPort()]);
  const secret = "c".repeat(64);
  const cfg = {
    log: { level: "info", timestamp: true },
    inbounds: [
      {
        type: "mixed",
        tag: "mixed-in",
        listen: "127.0.0.1",
        listen_port: mixedPort,
      },
    ],
    outbounds: [
      {
        type: "selector",
        tag: "proxy",
        outbounds: ["node-a", "node-b"],
        default: "node-a",
        interrupt_exist_connections: true,
      },
      { type: "http", tag: "node-a", server: "127.0.0.1", server_port: addrA.port },
      { type: "http", tag: "node-b", server: "127.0.0.1", server_port: addrB.port },
    ],
    route: { final: "proxy" },
    experimental: {
      clash_api: {
        external_controller: `127.0.0.1:${apiPort}`,
        default_mode: "rule",
        secret,
      },
    },
  };

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "laynet-switch-flow-"));
  const cfgPath = path.join(tmpDir, "config.json");
  fs.writeFileSync(cfgPath, JSON.stringify(cfg, null, 2));
  const child = spawn(coreBin, ["run", "-c", cfgPath, "-D", tmpDir], {
    stdio: ["ignore", "pipe", "pipe"],
  });

  let clientSock: net.Socket | null = null;
  try {
    for (let i = 0; i < 30; i++) {
      try {
        const res = await fetch(`http://127.0.0.1:${apiPort}/version`, {
          headers: { Authorization: `Bearer ${secret}` },
        });
        if (res.ok) break;
      } catch {
        // wait
      }
      await new Promise((r) => setTimeout(r, 150));
    }

    // Open a persistent CONNECT tunnel through mixedPort -> proxy -> node-a -> targetServer
    let receivedBytes = 0;
    let streamClosed = false;
    await new Promise<void>((resolve, reject) => {
      const sock = net.connect(mixedPort, "127.0.0.1", () => {
        sock.write(
          `CONNECT 127.0.0.1:${targetAddr.port} HTTP/1.1\r\nHost: 127.0.0.1:${targetAddr.port}\r\n\r\n`,
        );
      });
      clientSock = sock;
      let headerDone = false;
      sock.on("data", (chunk) => {
        if (!headerDone) {
          const text = chunk.toString();
          if (text.includes("200")) {
            headerDone = true;
            resolve();
          }
          return;
        }
        receivedBytes += chunk.length;
      });
      sock.on("close", () => {
        streamClosed = true;
      });
      sock.on("error", (err) => {
        if (!headerDone) reject(err);
      });
    });

    // Wait for initial stream ticks
    await new Promise((r) => setTimeout(r, 200));
    assert.ok(receivedBytes > 0);
    assert.equal(streamClosed, false);

    // Check snapshot sees active connection via "proxy"
    const app = createAppStore({
      storage: null,
      createTelemetrySession: () => ({ configure: () => {}, stop: () => {} }),
      fetchConnectionsSnapshot: async () => {
        const res = await fetch(`http://127.0.0.1:${apiPort}/connections`, {
          headers: { Authorization: `Bearer ${secret}` },
        });
        const data = (await res.json()) as {
          connections?: ClashConnection[];
          uploadTotal?: number;
          downloadTotal?: number;
        };
        return {
          connections: data.connections ?? [],
          uploadTotal: data.uploadTotal ?? 0,
          downloadTotal: data.downloadTotal ?? 0,
        };
      },
      switchClashOutbound: async (tag) => {
        const res = await fetch(`http://127.0.0.1:${apiPort}/proxies/proxy`, {
          method: "PUT",
          headers: {
            "Content-Type": "application/json",
            Authorization: `Bearer ${secret}`,
          },
          body: JSON.stringify({ name: tag }),
        });
        assert.equal(res.ok, true);
      },
      syncTrayState: async () => {},
    });

    try {
      app.useStore.setState({
        connected: true,
        nodes: [
          {
            id: "node-a",
            tag: "node-a",
            name: "A",
            protocol: "trojan",
            server: "127.0.0.1",
            serverPort: addrA.port,
            rawUri: "trojan://x@127.0.0.1:443#A",
          },
          {
            id: "node-b",
            tag: "node-b",
            name: "B",
            protocol: "trojan",
            server: "127.0.0.1",
            serverPort: addrB.port,
            rawUri: "trojan://x@127.0.0.1:443#B",
          },
        ],
        selectedOutbound: "node-a",
      });

      const outcome = await app.useStore.getState().requestOutboundSwitch("node-b");
      assert.equal(outcome, "prompted");
      assert.ok(
        (app.useStore.getState().pendingOutboundSwitch?.analysis.affectedCount ?? 0) >= 1,
      );

      // 1) Cancel -> original stream continues receiving data!
      app.useStore.getState().cancelPendingOutboundSwitch();
      const bytesBeforeCancelWait = receivedBytes;
      await new Promise((r) => setTimeout(r, 200));
      assert.equal(streamClosed, false);
      assert.ok(receivedBytes > bytesBeforeCancelWait);

      // 2) Confirm switch -> real core interrupts the active proxy connection
      const outcome2 = await app.useStore.getState().requestOutboundSwitch("node-b");
      assert.equal(outcome2, "prompted");
      const confirmed = await app.useStore.getState().confirmPendingOutboundSwitch();
      assert.equal(confirmed, "switched");

      for (let i = 0; i < 20 && !streamClosed; i++) {
        await new Promise((r) => setTimeout(r, 50));
      }
      assert.equal(streamClosed, true);
    } finally {
      app.dispose();
    }
  } finally {
    (clientSock as net.Socket | null)?.destroy();
    for (const s of targetSockets) s.destroy();
    // 内核提前退出时 exit 事件已经发过，再等会永远卡住
    if (child.exitCode === null && child.signalCode === null) {
      child.kill("SIGKILL");
      await new Promise<void>((resolve) => {
        child.once("exit", () => resolve());
        setTimeout(resolve, 1000);
      });
    }
    proxyA.closeAllConnections?.();
    proxyB.closeAllConnections?.();
    await Promise.all([
      new Promise<void>((r) => targetServer.close(() => r())),
      new Promise<void>((r) => proxyA.close(() => r())),
      new Promise<void>((r) => proxyB.close(() => r())),
    ]);
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
