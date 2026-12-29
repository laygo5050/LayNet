import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { buildSingBoxConfig, resolveSelectedOutboundTag } from "../lib/configBuilder";
import { describeExitLock } from "../lib/egressGuard";
import { readPrivacySettings } from "../lib/strictPrivacy";
import { parseSingleShareUri } from "../lib/uriParser";
import { VPN365, vpn365Warning, type Vpn365Endpoint } from "../lib/vpn365";
import { createAppStore, migratePersistedState } from "../store/useAppStore";
import type { CoreApplyRequest } from "../types/proxy";

const endpoint = { port: 57777, processPath: "C:\\Program Files\\365VPN\\365VPN.exe" };
const node = parseSingleShareUri("trojan://demo@node.example:443#Demo")!;
const basic = {
  nodes: [], selectedOutbound: VPN365, vpn365: endpoint, routingMode: "rule" as const,
  tunMode: true, forceProxyText: "Protected.exe", forceDirectText: "OrdinaryOnly.exe",
};
const privacy = { ...readPrivacySettings(), enabled: true, exceptions: "Allowed.exe" };
const strict = { ...basic, privacy, routingMode: "global" as const, exitLock: true };

test("365VPN signals stale listeners and competing system proxy settings", () => {
  assert.equal(vpn365Warning(endpoint.port, endpoint, true, false), null);
  assert.equal(vpn365Warning(endpoint.port, endpoint, false, true), null);
  assert.match(vpn365Warning(endpoint.port, endpoint, true, true)!, /绕过/);
  assert.match(vpn365Warning(endpoint.port, null, true, false)!, /不可用/);
  assert.match(vpn365Warning(57778, endpoint, true, false)!, /端口已变化/);
});

test("365VPN is manual only, requires a verified endpoint and cannot loop into LayNet", () => {
  assert.equal(resolveSelectedOutboundTag([], VPN365), VPN365);
  const migrated = migratePersistedState({ selectedOutbound: VPN365, nodes: [], routingMode: "direct", sysProxy: true });
  assert.equal(migrated.selectedOutbound, VPN365);
  assert.ok(migrated.privacy?.enabled && migrated.tunMode && migrated.exitLock && migrated.leakGuard);
  assert.equal(migrated.routingMode, "global");
  assert.equal(migrated.sysProxy, false);
  const normal = buildSingBoxConfig({ ...basic, selectedOutbound: "auto", nodes: [node] });
  assert.doesNotMatch(JSON.stringify(normal), /365vpn/i);
  for (const vpn365 of [undefined, ...[0, 65536, 7890, 9090, 1.5].map((port) => ({ ...endpoint, port })),
    { ...endpoint, processPath: "C:\\Temp\\365VPN.exe" }]) {
    assert.throws(() => buildSingBoxConfig({ ...strict, vpn365 }), /365VPN/);
  }
  for (const patch of [{ tunMode: false }, { exitLock: false }, { routingMode: "rule" as const },
    { routingMode: "direct" as const }, { privacy: readPrivacySettings() }]) {
    assert.throws(() => buildSingBoxConfig({ ...strict, ...patch }), /仅支持/);
  }
});

test("365VPN permits strict exceptions only and passes the packaged core check", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "laynet-365-"));
  const file = path.join(dir, "sample-config.json");
  const core = path.resolve("src-tauri/binaries/laynet-core-x86_64-pc-windows-msvc.exe");
  try {
    for (const input of [strict, { ...strict, nodes: [node] }]) {
      const cfg = buildSingBoxConfig(input);
      const out = cfg.outbounds as Array<{ tag: string; type: string; outbounds: string[]; server: string; server_port: number }>;
      assert.deepEqual(out[0]!.outbounds, [VPN365]);
      assert.equal(out[1]!.type, "http");
      assert.equal(out[1]!.server, "127.0.0.1");
      assert.equal(out[1]!.server_port, endpoint.port);
      assert.ok(!out.some((o) => o.type === "urltest"));
      const route = cfg.route as { final: string; rules: Array<{inbound: string; process_path_regex?: string[]; outbound: string}> };
      assert.equal(route.final, "proxy");
      assert.match(JSON.stringify(route), /protected/i);
      assert.match(JSON.stringify(route), /allowed/i);
      assert.doesNotMatch(JSON.stringify(cfg), /ordinaryonly|node\.example/i);
      assert.deepEqual(route.rules.at(-1), { network: "udp", action: "reject" });
      const transport = route.rules[0]!;
      assert.equal(transport.inbound, "tun-in");
      assert.equal(transport.outbound, "direct");
      const match = new RegExp(transport.process_path_regex![0]!.slice(4), "i");
      assert.match(endpoint.processPath, match);
      assert.doesNotMatch("C:\\Temp\\365VPN.exe", match);
      assert.doesNotMatch(endpoint.processPath + ".bak", match);
      if (fs.existsSync(core)) {
        fs.writeFileSync(file, JSON.stringify(cfg));
        const result = spawnSync(core, ["check", "-c", file, "-D", dir], { encoding: "utf8", windowsHide: true });
        assert.equal(result.status, 0, result.stderr || String(result.error));
      }
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

function setup(admin = true) {
  const sent: CoreApplyRequest[] = [];
  let listener: Vpn365Endpoint | null = null;
  const app = createAppStore({
    storage: null,
    createTelemetrySession: () => ({ configure: () => {}, stop: () => {} }),
    getVpn365Endpoint: async () => listener,
    checkAdminPrivilege: async () => admin,
    elevateForTun: async () => { throw new Error("test cancelled UAC"); },
    stopLayNetCore: async () => {},
    fetchConnectionsSnapshot: async () => ({ connections: [], uploadTotal: 0, downloadTotal: 0 }),
    queryAutoWinnerNode: async () => null,
    switchClashOutbound: async () => { throw new Error("must rebuild transport rules"); },
    applyLayNetCoreConfig: async (req) => {
      sent.push(req);
      return { status: "applied", runningAfter: true };
    },
  });
  app.useStore.setState({ tunMode: false, sysProxy: true, routingMode: "rule" });
  return { ...app, get: app.useStore.getState, sent, setListener: (e: Vpn365Endpoint | null) => { listener = e; } };
}

test("365VPN works with no imported nodes, rechecks the port, and honors strict privacy and exit lock", async (t) => {
  const app = setup();
  t.after(app.dispose);
  const { get, sent } = app;
  assert.equal(await get().requestOutboundSwitch(VPN365), "switched");
  assert.ok(get().tunMode && !get().sysProxy && get().privacy.enabled && get().exitLock && get().leakGuard);
  assert.equal(get().routingMode, "global");
  await get().connectCore();
  assert.equal(get().connected, false);
  assert.equal(sent.length, 0);
  assert.equal(get().selectedOutbound, VPN365);
  app.setListener(endpoint);
  await get().connectCore();
  assert.equal(get().connected, true);
  assert.equal(sent.at(-1)?.activeNode, "365VPN");
  assert.equal(sent.at(-1)?.strictPrivacy, true);
  assert.equal(get().nodes.length, 0);
  app.setListener({ ...endpoint, port: 57778 });
  assert.equal(await get().savePrivacy(privacy), true);
  assert.equal(sent.at(-1)?.strictPrivacy, true);
  assert.equal(sent.at(-1)?.leakGuard, true);
  assert.equal(sent.at(-1)?.vpn365Port, 57778);
  assert.match(sent.at(-1)!.configJson, /57778/);
  assert.equal(describeExitLock(get()), "locked");
  assert.equal(await get().requestOutboundSwitch("auto"), "locked");
  assert.equal(get().selectedOutbound, VPN365);
});

test("365VPN stays strict until explicit exit while disconnected, retaining the user's exception list", async (t) => {
  const app = setup();
  t.after(app.dispose);
  const { get, sent } = app;
  app.useStore.setState({ nodes: [node], selectedOutbound: node.id, privacy: { ...privacy, enabled: false } });
  await get().connectCore();
  assert.equal(await get().requestOutboundSwitch(VPN365), "failed");
  assert.equal(get().connected, true);
  assert.equal(get().selectedOutbound, node.id);
  assert.equal(sent.length, 1);
  app.setListener(endpoint);
  assert.equal(await get().requestOutboundSwitch(VPN365), "switched");
  assert.equal(sent.at(-1)?.selectedOutboundTag, VPN365);
  assert.ok(get().privacy.enabled && get().tunMode && !get().sysProxy && get().exitLock && get().leakGuard);
  assert.ok(sent.at(-1)?.strictPrivacy && sent.at(-1)?.tunMode && sent.at(-1)?.leakGuard);
  assert.equal(get().privacy.exceptions, "Allowed.exe");
  await get().setRoutingMode("direct");
  await get().toggleSysProxy();
  await get().setExitLock(false);
  await get().setLeakGuard(false);
  assert.equal(get().routingMode, "global");
  assert.ok(!get().sysProxy && get().exitLock && get().leakGuard);
  assert.equal(await get().requestOutboundSwitch(node.id), "locked");
  assert.equal(await get().savePrivacy({ ...privacy, enabled: false }), false);
  await get().disconnectCore();
  assert.equal(await get().savePrivacy({ ...privacy, enabled: false }), true);
  assert.ok(!get().connected && get().leakGuard && !get().exitLock);
  assert.equal(get().selectedOutbound, "auto");
  app.setListener(null);
  assert.equal(await get().requestOutboundSwitch(node.id), "switched");
  await get().connectCore();
  assert.equal(sent.at(-1)?.selectedOutboundTag, node.tag);
  assert.doesNotMatch(sent.at(-1)!.configJson, /365vpn/i);
});

test("365VPN cannot fall back to system proxy on cancelled elevation", async (t) => {
  const app = setup(false);
  t.after(app.dispose);
  const { get, sent } = app;
  app.useStore.setState({ nodes: [node], selectedOutbound: node.id });
  await get().connectCore();
  app.setListener(endpoint);
  assert.equal(await get().requestOutboundSwitch(VPN365), "failed");
  assert.equal(get().elevationModalMode, "vpn365");
  assert.ok(get().showTunPrivilegeModal);
  await get().confirmElevateForTun();
  assert.equal(get().selectedOutbound, node.id);
  assert.equal(sent.length, 1);
  assert.ok(!get().privacy.enabled && get().sysProxy && !get().tunMode);
});
