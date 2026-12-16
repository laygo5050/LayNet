import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { buildSingBoxConfig } from "../lib/configBuilder";
import {
  parseSubscriptionUserinfo,
} from "../lib/subscriptionInfo";
import { formatSubscriptionQuota } from "../lib/formatters";
import { tryParseClashSubscription } from "../lib/clashSubscription";
import {
  ClashUnauthorizedError,
  isValidClashApiSecret,
} from "../lib/clashApi";
import {
  getNodeConnectionKey,
  matchSubscriptionNodeIds,
  parseShareBatch,
  parseSingleShareUri,
} from "../lib/uriParser";
import { createAppStore, migratePersistedState } from "../store/useAppStore";
import type { CoreApplyRequest, LaunchContext, ProxyNode } from "../types/proxy";

const SECRET = "ab".repeat(32);

function vmessUri(payload: Record<string, unknown>): string {
  return `vmess://${Buffer.from(JSON.stringify(payload), "utf8").toString("base64")}`;
}

function checkConfig(cfg: Record<string, unknown>, name: string): void {
  const coreBin = path.resolve(
    process.cwd(),
    "src-tauri",
    "binaries",
    "laynet-core-x86_64-pc-windows-msvc.exe",
  );
  if (!fs.existsSync(coreBin)) return;
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "laynet-hardening-"));
  try {
    const cfgPath = path.join(dir, `${name}.json`);
    fs.writeFileSync(cfgPath, JSON.stringify(cfg));
    const res = spawnSync(coreBin, ["check", "-c", cfgPath, "-D", dir], {
      encoding: "utf8",
      stdio: ["pipe", "pipe", "pipe"],
    });
    assert.equal(res.status, 0, res.stderr || res.stdout);
    assert.equal((res.stdout ?? "").trim(), "");
    assert.equal((res.stderr ?? "").trim(), "");
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

test("clash api secret is stable, hex, and written into CORS config", () => {
  const migrated = migratePersistedState(
    { routingMode: "rule", selectionMigrated: true },
    2,
  );
  assert.match(migrated.clashApiSecret ?? "", /^[0-9a-f]{64}$/);
  const again = migratePersistedState(
    {
      routingMode: "rule",
      selectionMigrated: true,
      clashApiSecret: migrated.clashApiSecret,
    },
    3,
  );
  assert.equal(again.clashApiSecret, migrated.clashApiSecret);
  assert.equal(isValidClashApiSecret("not-hex"), false);

  const node = parseSingleShareUri("trojan://demo@node.example:443#Demo");
  assert.ok(node);
  const cfg = buildSingBoxConfig({
    nodes: [node],
    selectedOutbound: node.id,
    routingMode: "rule",
    tunMode: false,
    forceProxyText: "",
    forceDirectText: "",
    clashApiSecret: SECRET,
    clashApiAllowedOrigins: ["http://tauri.localhost"],
  });
  const clash = (
    cfg.experimental as { clash_api: Record<string, unknown> }
  ).clash_api;
  assert.equal(clash.secret, SECRET);
  assert.deepEqual(clash.access_control_allow_origin, ["http://tauri.localhost"]);
  assert.equal(clash.access_control_allow_private_network, true);
  assert.equal(JSON.stringify(clash).includes("*"), false);
  const againCfg = buildSingBoxConfig({
    nodes: [node],
    selectedOutbound: node.id,
    routingMode: "rule",
    tunMode: false,
    forceProxyText: "",
    forceDirectText: "",
    clashApiSecret: SECRET,
    clashApiAllowedOrigins: ["http://tauri.localhost"],
  });
  assert.equal(JSON.stringify(cfg), JSON.stringify(againCfg));
  checkConfig(cfg, "secret");
});

test("running core with a mismatched secret is reloaded instead of shown as connected", async () => {
  const node = parseSingleShareUri("trojan://demo@node.example:443#Demo")!;
  const applied: CoreApplyRequest[] = [];
  const launch: LaunchContext = {
    silent: false,
    relaunchTun: false,
    isAdmin: true,
    sysProxyEnabled: true,
    preferredSysProxy: true,
    coreRunning: true,
    routingMode: "rule",
    tunMode: false,
    isColdStart: false,
    pendingExitError: null,
  };
  const app = createAppStore({
    storage: {
      getItem: () =>
        JSON.stringify({
          state: {
            nodes: [node],
            selectedOutbound: node.id,
            selectionMigrated: true,
            lastConnected: true,
            clashApiSecret: SECRET,
          },
          version: 3,
        }),
      setItem: () => {},
      removeItem: () => {},
    },
    getLaunchContext: async () => launch,
    fetchCurrentRoutingMode: async () => {
      throw new ClashUnauthorizedError();
    },
    fetchConnectionsSnapshot: async () => null,
    queryAutoWinnerNode: async () => null,
    applyLayNetCoreConfig: async (req) => {
      applied.push(req);
      return { status: "applied", runningAfter: true };
    },
    createTelemetrySession: () => ({ configure() {}, stop() {} }),
    syncTrayState: async () => {},
  });
  try {
    await app.useStore.getState().initializeApp();
    assert.equal(applied.length, 1);
    assert.match(applied[0]!.configJson, new RegExp(`"secret": "${SECRET}"`));
    assert.equal(app.useStore.getState().connected, true);
  } finally {
    app.dispose();
  }
});

test("cold start without admin restores the pre-TUN system proxy preference", async () => {
  const node = parseSingleShareUri("trojan://demo@node.example:443#Demo")!;
  const run = async (restoreSys: boolean, silent: boolean) => {
    const applied: CoreApplyRequest[] = [];
    const app = createAppStore({
      storage: {
        getItem: () =>
          JSON.stringify({
            state: {
              nodes: [node],
              selectedOutbound: node.id,
              selectionMigrated: true,
              tunMode: true,
              sysProxy: false,
              sysProxyBeforeTun: restoreSys,
              lastConnected: true,
              autoRestoreConnect: true,
              clashApiSecret: SECRET,
            },
            version: 3,
          }),
        setItem: () => {},
        removeItem: () => {},
      },
      getLaunchContext: async () => ({
        silent,
        relaunchTun: false,
        isAdmin: false,
        sysProxyEnabled: false,
        preferredSysProxy: restoreSys,
        coreRunning: false,
        routingMode: "rule",
        tunMode: true,
        isColdStart: true,
        pendingExitError: null,
      }),
      applyLayNetCoreConfig: async (req) => {
        applied.push(req);
        return { status: "applied", runningAfter: true };
      },
      createTelemetrySession: () => ({ configure() {}, stop() {} }),
      syncTrayState: async () => {},
      releaseWindowToTray: async () => {},
    });
    try {
      await app.useStore.getState().initializeApp();
      if (restoreSys) {
        assert.equal(applied.length, 1);
        assert.equal(applied[0]!.tunMode, false);
        assert.equal(applied[0]!.sysProxy, true);
      } else {
        // P2-2：没有可恢复的系统代理时不再启动一个什么都不接管的内核。
        assert.equal(applied.length, 0);
        assert.equal(app.useStore.getState().tunMode, true);
        assert.equal(app.useStore.getState().connected, false);
      }
      if (silent) {
        assert.match(app.useStore.getState().deferredNotice ?? "", /管理员权限/);
      }
    } finally {
      app.dispose();
    }
  };
  await run(true, false);
  await run(false, true);
});

test("vmess share links and clash nodes keep identity across refresh", () => {
  const tcp = vmessUri({
    v: "2",
    ps: "tcp",
    add: "tcp.example",
    port: "443",
    id: "11111111-1111-1111-1111-111111111111",
    aid: "0",
    scy: "auto",
    net: "tcp",
    tls: "tls",
    sni: "tcp.example",
  });
  const ws = vmessUri({
    ps: "ws",
    add: "ws.example",
    port: 443,
    id: "22222222-2222-2222-2222-222222222222",
    aid: 0,
    net: "ws",
    host: "ws.example",
    path: "/ray",
    tls: "tls",
  });
  const grpc = vmessUri({
    ps: "grpc",
    add: "grpc.example",
    port: 443,
    id: "33333333-3333-3333-3333-333333333333",
    aid: 0,
    net: "grpc",
    path: "GunService",
    tls: "tls",
  });
  const kcp = vmessUri({
    ps: "kcp",
    add: "kcp.example",
    port: 443,
    id: "44444444-4444-4444-4444-444444444444",
    aid: 0,
    net: "kcp",
  });
  const batch = parseShareBatch([tcp, ws, grpc, kcp].join("\n"));
  assert.equal(batch.nodes.map((node) => node.server).join(","), "tcp.example,ws.example,grpc.example");
  assert.equal(batch.nodes[0]?.vmess?.alterId, 0);
  assert.equal(batch.nodes[0]?.vmess?.tlsEnabled, true);
  assert.equal(batch.nodes[1]?.vmess?.transport?.type, "ws");
  assert.equal(batch.nodes[1]?.vmess?.transport?.host, "ws.example");
  assert.equal(batch.nodes[1]?.vmess?.transport?.path, "/ray");
  assert.equal(batch.nodes[2]?.vmess?.transport?.serviceName, "GunService");
  assert.equal(batch.skipped.length, 1);
  assert.match(batch.skipped[0]?.reason ?? "", /kcp/);

  const refreshed = batch.nodes.map((node) => ({
    ...parseSingleShareUri(node.rawUri)!,
    subscriptionId: "sub-vmess",
  }));
  const matched = matchSubscriptionNodeIds(
    batch.nodes.map((node) => ({ ...node, subscriptionId: "sub-vmess" })),
    refreshed,
  );
  assert.deepEqual(
    matched.map((node) => node.id),
    batch.nodes.map((node) => node.id),
  );
  assert.equal(getNodeConnectionKey(matched[0]!), getNodeConnectionKey(batch.nodes[0]!));

  const clash = tryParseClashSubscription(`
proxies:
  - name: clash-vmess
    type: vmess
    server: clash.example
    port: 8443
    uuid: 55555555-5555-5555-5555-555555555555
    alterId: 0
    cipher: auto
    tls: true
    servername: clash.example
    network: ws
    ws-opts:
      path: /ws
      headers:
        Host: clash.example
  - name: clash-kcp
    type: vmess
    server: kcp.example
    port: 443
    uuid: 66666666-6666-6666-6666-666666666666
    alterId: 0
    cipher: auto
    network: kcp
`);
  assert.equal(clash?.nodes.length, 1);
  assert.equal(clash?.nodes[0]?.vmess?.transport?.path, "/ws");
  assert.match(clash?.skipped[0]?.reason ?? "", /kcp/);

  const node = batch.nodes[1]!;
  for (const tunMode of [false, true]) {
    checkConfig(
      buildSingBoxConfig({
        nodes: batch.nodes,
        selectedOutbound: node.id,
        routingMode: "rule",
        tunMode,
        forceProxyText: "",
        forceDirectText: "",
        clashApiSecret: SECRET,
        clashApiAllowedOrigins: ["http://tauri.localhost"],
      }),
      `vmess-tun-${tunMode}`,
    );
  }
});

test("subscription userinfo parses partial headers and hides expire=0", () => {
  assert.deepEqual(
    parseSubscriptionUserinfo("upload=1; download=2; total=10; expire=1700000000"),
    { upload: 1, download: 2, total: 10, expire: 1700000000 },
  );
  assert.deepEqual(parseSubscriptionUserinfo("upload=4"), { upload: 4 });
  assert.equal(parseSubscriptionUserinfo(null), null);
  assert.equal(parseSubscriptionUserinfo("not a header"), null);
  const zero = parseSubscriptionUserinfo("upload=1; download=2; total=10; expire=0");
  assert.equal(zero?.expire, 0);
  assert.equal((formatSubscriptionQuota(zero ?? {}) ?? "").includes("到期"), false);
  assert.match(formatSubscriptionQuota({ upload: 1, download: 2, total: 10, expire: 1700000000 }) ?? "", /到期/);
});

test("a stale subscription refreshes once while a fresh one does not", async () => {
  const fetched: string[] = [];
  const node = parseSingleShareUri("trojan://demo@node.example:443#Demo")!;
  const app = createAppStore({
    storage: {
      getItem: () =>
        JSON.stringify({
          state: {
            nodes: [{ ...node, subscriptionId: "sub-old" }],
            subscriptions: [
              {
                id: "sub-old",
                name: "Old",
                url: "https://old.example/sub",
                updatedAt: 1,
                nodeCount: 1,
              },
              {
                id: "sub-new",
                name: "New",
                url: "https://new.example/sub",
                updatedAt: Date.now(),
                nodeCount: 1,
              },
            ],
            selectedOutbound: "auto",
            selectionMigrated: true,
            autoRefreshSubs: false,
            lastConnected: false,
            clashApiSecret: SECRET,
          },
          version: 3,
        }),
      setItem: () => {},
      removeItem: () => {},
    },
    fetchSubscriptionText: async (url) => {
      fetched.push(url);
      return {
        body: "trojan://demo@node.example:443#Demo",
        subscriptionUserinfo: "upload=10; download=20; total=100; expire=0",
      };
    },
    getLaunchContext: async () => ({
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
    }),
    syncTrayState: async () => {},
  });
  try {
    await app.useStore.getState().initializeApp();
    for (let i = 0; i < 50 && fetched.length === 0; i += 1) {
      await new Promise((resolve) => setTimeout(resolve, 10));
    }
    assert.deepEqual(fetched, ["https://old.example/sub"]);
    const old = app.useStore.getState().subscriptions.find((item) => item.id === "sub-old");
    assert.equal(old?.upload, 10);
    assert.equal(old?.download, 20);
    assert.equal(old?.total, 100);
    assert.equal(old?.expire, 0);
    assert.equal(
      app.useStore.getState().nodes.find((item) => item.subscriptionId === "sub-old")?.id,
      node.id,
    );
  } finally {
    app.dispose();
  }
});

test("fakeip is tun-only and keeps domestic dns ahead of the placeholder range", () => {
  const node = parseSingleShareUri("trojan://demo@node.example:443#Demo")!;
  const base = {
    nodes: [node] as ProxyNode[],
    selectedOutbound: node.id,
    routingMode: "rule" as const,
    forceProxyText: "forced.example",
    forceDirectText: "direct.example",
    clashApiSecret: SECRET,
    clashApiAllowedOrigins: ["http://tauri.localhost"],
  };
  const off = buildSingBoxConfig({ ...base, tunMode: true, fakeIpEnabled: false });
  assert.equal(
    (off.dns as { servers: Array<{ tag: string }> }).servers.some((server) => server.tag === "dns-fakeip"),
    false,
  );
  const sysProxy = buildSingBoxConfig({ ...base, tunMode: false, fakeIpEnabled: true });
  assert.equal(
    (sysProxy.dns as { servers: Array<{ tag: string }> }).servers.some((server) => server.tag === "dns-fakeip"),
    false,
  );

  const on = buildSingBoxConfig({
    ...base,
    tunMode: true,
    fakeIpEnabled: true,
    dnsLeakProtection: true,
  });
  const servers = (on.dns as { servers: Array<Record<string, unknown>> }).servers;
  const fake = servers.find((server) => server.tag === "dns-fakeip");
  assert.equal(fake?.inet4_range, "198.19.0.0/16");
  assert.equal(fake?.inet6_range, "2001:2::/48");
  assert.equal(
    (on.experimental as { cache_file: { store_fakeip?: boolean } }).cache_file.store_fakeip,
    true,
  );
  const rules = (on.dns as { rules: Array<Record<string, unknown>> }).rules;
  const cn = rules.findIndex((rule) => rule.rule_set === "geosite-cn" && rule.server === "dns-direct");
  const direct = rules.findIndex(
    (rule) => Array.isArray(rule.domain_suffix) && rule.domain_suffix.includes("direct.example"),
  );
  const catchAll = rules.findIndex(
    (rule) =>
      rule.server === "dns-fakeip" &&
      !rule.rule_set &&
      !rule.domain_suffix &&
      !rule.clash_mode &&
      !rule.process_path_regex,
  );
  assert.ok(direct >= 0 && direct < cn);
  assert.ok(cn >= 0 && cn < catchAll);
  assert.equal((on.dns as { independent_cache?: boolean }).independent_cache, undefined);
  const route = (on.route as { rules: Array<Record<string, unknown>> }).rules;
  const tail = [...route].reverse().find((rule) => rule.action === "resolve");
  assert.equal(tail?.server, "dns-remote");
  assert.equal(tail?.disable_cache, undefined);
  const tun = (on.inbounds as Array<Record<string, unknown>>).find((item) => item.type === "tun");
  assert.equal((tun?.address as string[])[0], "198.18.0.1/30");
  checkConfig(on, "fakeip");
  checkConfig(
    buildSingBoxConfig({ ...base, tunMode: true, fakeIpEnabled: true, dnsLeakProtection: false }),
    "fakeip-probe",
  );
});
