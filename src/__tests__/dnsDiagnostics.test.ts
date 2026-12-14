import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import dgram from "node:dgram";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { buildSingBoxConfig } from "../lib/configBuilder";
import {
  computeDraftPolicyDiff,
  describeDnsPolicy,
  evaluateDnsPathProbe,
  explainEffectiveDnsStrategy,
  extractEffectivePolicySummary,
  isFakeIpAddress,
  parseSingBoxDnsLogLine,
  SING_BOX_DNS_OBSERVABILITY_REPORT,
} from "../lib/dnsDiagnostics";
import { parseSingleShareUri } from "../lib/uriParser";
import { createAppStore } from "../store/useAppStore";

test("extractEffectivePolicySummary omits raw config, secrets, node details, and rule text", () => {
  const summary = extractEffectivePolicySummary(
    {
      routingMode: "rule",
      tunMode: true,
      sysProxy: false,
      dnsLeakProtection: true,
      fakeIpEnabled: true,
      adBlockEnabled: true,
      aiSuiteProxyEnabled: true,
      selectedOutbound: "node-secret-id",
      forceProxyText: "secret-domain.example\n10.99.0.1",
      forceDirectText: "corp-internal.example",
      rulesDirty: false,
    },
    3,
    1_760_000_000_000,
  );

  assert.equal(summary.configVersion, 3);
  assert.equal(summary.fakeIpActive, true);
  assert.equal(summary.selectedOutboundKind, "node");
  assert.equal(summary.hasForceProxyRules, true);
  assert.equal(summary.hasForceDirectRules, true);

  const serialized = JSON.stringify(summary);
  assert.equal(serialized.includes("secret-domain.example"), false);
  assert.equal(serialized.includes("corp-internal.example"), false);
  assert.equal(serialized.includes("node-secret-id"), false);
});

test("describeDnsPolicy handles disconnected, sysProxy without TUN, and TUN + FakeIP branches accurately", () => {
  const baseDraft = {
    routingMode: "rule" as const,
    tunMode: false,
    sysProxy: true,
    dnsLeakProtection: true,
    fakeIpEnabled: false,
    adBlockEnabled: true,
    aiSuiteProxyEnabled: true,
    selectedOutbound: "auto",
    forceProxyText: "",
    forceDirectText: "",
    rulesDirty: false,
  };

  // 1. 断开，保护开关为开 -> 显示保存的设置，不声称已验证或接管
  const disconnected = describeDnsPolicy({
    connected: false,
    effectivePolicy: null,
    draftPolicy: baseDraft,
  });
  assert.equal(disconnected.policySource, "saved");
  assert.equal(disconnected.policyStatus, "enabled");
  assert.ok(disconnected.coverageScope.includes("未连接代理"));
  assert.equal(
    disconnected.branches.some((b) => b.id === "tun-aaaa"),
    false,
  );

  // 2. 系统代理，未启用 TUN -> 不声称覆盖全部进程，不显示 TUN IPv6 / AAAA 分支
  const sysEffective = extractEffectivePolicySummary(baseDraft, 1);
  const sysProxyDesc = describeDnsPolicy({
    connected: true,
    effectivePolicy: sysEffective,
    draftPolicy: baseDraft,
  });
  assert.equal(sysProxyDesc.policySource, "effective");
  assert.ok(sysProxyDesc.coverageScope.includes("不声称覆盖全部进程"));
  assert.equal(
    sysProxyDesc.branches.some((b) => b.id === "tun-aaaa"),
    false,
  );
  assert.equal(
    sysProxyDesc.branches.some((b) => b.id === "tun-fakeip"),
    false,
  );

  // 3. TUN + FakeIP 开启 -> 仅此时才展示 TUN AAAA 与 FakeIP 分支
  const tunDraft = { ...baseDraft, tunMode: true, sysProxy: false, fakeIpEnabled: true };
  const tunEffective = extractEffectivePolicySummary(tunDraft, 2);
  const tunDesc = describeDnsPolicy({
    connected: true,
    effectivePolicy: tunEffective,
    draftPolicy: tunDraft,
  });
  assert.equal(
    tunDesc.branches.some((b) => b.id === "tun-aaaa"),
    true,
  );
  assert.equal(
    tunDesc.branches.some((b) => b.id === "tun-fakeip"),
    true,
  );
  assert.equal(tunDesc.fakeIpActive, true);
  assert.equal(disconnected.unknownPublicA, "未确认");
  assert.equal(disconnected.strategyConfirmed, false);
});

test("DNS page summary follows generated rule order for unknown, private, and force-direct queries", () => {
  const sample = (input: {
    routingMode: "rule" | "global" | "direct";
    tunMode: boolean;
    dnsLeakProtection: boolean;
    fakeIpEnabled: boolean;
    forceDirectText?: string;
  }) => {
    const cfg = buildSingBoxConfig({
      nodes: [],
      selectedOutbound: "direct",
      routingMode: input.routingMode,
      tunMode: input.tunMode,
      forceProxyText: "",
      forceDirectText: input.forceDirectText ?? "",
      aiSuiteProxyEnabled: false,
      dnsLeakProtection: input.dnsLeakProtection,
      fakeIpEnabled: input.fakeIpEnabled,
      adBlockEnabled: false,
      clashApiSecret: "",
    });
    const rules = (cfg.dns as { rules: Array<Record<string, unknown>> }).rules;
    const indexOf = (pred: (rule: Record<string, unknown>) => boolean) =>
      rules.findIndex(pred);
    const described = describeDnsPolicy({
      connected: true,
      effectivePolicy: extractEffectivePolicySummary(
        {
          routingMode: input.routingMode,
          tunMode: input.tunMode,
          sysProxy: !input.tunMode,
          dnsLeakProtection: input.dnsLeakProtection,
          fakeIpEnabled: input.fakeIpEnabled,
          adBlockEnabled: false,
          aiSuiteProxyEnabled: false,
          selectedOutbound: "direct",
          forceProxyText: "",
          forceDirectText: input.forceDirectText ?? "",
          rulesDirty: false,
        },
        1,
      ),
      draftPolicy: {
        routingMode: input.routingMode,
        tunMode: input.tunMode,
        sysProxy: !input.tunMode,
        dnsLeakProtection: input.dnsLeakProtection,
        fakeIpEnabled: input.fakeIpEnabled,
        adBlockEnabled: false,
        aiSuiteProxyEnabled: false,
        selectedOutbound: "direct",
        forceProxyText: "",
        forceDirectText: input.forceDirectText ?? "",
        rulesDirty: false,
      },
    });
    const explained = explainEffectiveDnsStrategy({
      routingMode: input.routingMode,
      tunMode: input.tunMode,
      dnsLeakProtection: input.dnsLeakProtection,
      fakeIpEnabled: input.fakeIpEnabled,
      adBlockEnabled: false,
      aiSuiteProxyEnabled: false,
      hasForceDirectRules: Boolean(input.forceDirectText),
      hasForceProxyRules: false,
    });
    assert.equal(described.unknownPublicA, explained.unknownPublicA);
    assert.equal(described.strategyConfirmed, true);
    return { rules, indexOf, described };
  };

  const direct = sample({
    routingMode: "direct",
    tunMode: false,
    dnsLeakProtection: true,
    fakeIpEnabled: false,
  });
  assert.match(direct.described.unknownPublicA, /dns-direct/);

  const directFake = sample({
    routingMode: "direct",
    tunMode: true,
    dnsLeakProtection: true,
    fakeIpEnabled: true,
  });
  assert.match(directFake.described.unknownPublicA, /dns-direct/);
  assert.match(directFake.described.unknownPublicA, /直连先于 FakeIP/);
  const directIdx = directFake.indexOf((rule) => rule.clash_mode === "direct");
  const fakeIdx = directFake.indexOf((rule) => rule.server === "dns-fakeip");
  assert.ok(directIdx >= 0 && fakeIdx > directIdx);

  const globalOff = sample({
    routingMode: "global",
    tunMode: false,
    dnsLeakProtection: false,
    fakeIpEnabled: false,
  });
  assert.match(globalOff.described.unknownPublicA, /dns-remote/);
  assert.match(globalOff.described.unknownPublicA, /全局代理先于国内探测/);
  const globalIdx = globalOff.indexOf((rule) => rule.clash_mode === "global");
  const probeIdx = globalOff.indexOf((rule) => rule.tag === "cn-probe");
  assert.ok(globalIdx >= 0 && probeIdx > globalIdx);

  const ruleOn = sample({
    routingMode: "rule",
    tunMode: false,
    dnsLeakProtection: true,
    fakeIpEnabled: false,
  });
  assert.match(ruleOn.described.unknownPublicA, /远程解析/);
  assert.equal(ruleOn.indexOf((rule) => rule.tag === "cn-probe"), -1);

  const ruleOff = sample({
    routingMode: "rule",
    tunMode: false,
    dnsLeakProtection: false,
    fakeIpEnabled: false,
  });
  assert.match(ruleOff.described.unknownPublicA, /500 ms/);
  assert.match(ruleOff.described.unknownPublicA, /国内探测/);

  const tunAaaa = sample({
    routingMode: "rule",
    tunMode: true,
    dnsLeakProtection: true,
    fakeIpEnabled: true,
  });
  assert.match(tunAaaa.described.tunPublicAaaa, /空/);
  assert.doesNotMatch(tunAaaa.described.tunPublicAaaa, /已返回 IPv6/);
  assert.doesNotMatch(tunAaaa.described.tunPublicAaaa, /FakeIP 已返回/);
  const aaaaIdx = tunAaaa.indexOf(
    (rule) => rule.action === "predefined" && Array.isArray(rule.query_type),
  );
  assert.ok(aaaaIdx >= 0);
  assert.ok(aaaaIdx < tunAaaa.indexOf((rule) => rule.server === "dns-fakeip"));

  const forced = sample({
    routingMode: "rule",
    tunMode: false,
    dnsLeakProtection: true,
    fakeIpEnabled: false,
    forceDirectText: "direct.example",
  });
  assert.match(forced.described.privateDomainDns, /本地解析/);
  assert.match(forced.described.privateDomainDns, /dns-local/);
  assert.match(forced.described.forceDirectDomainDns, /直连解析/);
  assert.match(forced.described.forceDirectDomainDns, /dns-direct/);
  assert.match(forced.described.forceDirectDomainDns, /命中/);
});

test("evaluateDnsPathProbe distinguishes expected vs observed resolver, FakeIP synthetic, cache hit, timeout, and stale evidence", () => {
  const base = {
    connected: true,
    queryToken: "tok-123",
    queryDomain: "tok-123.probe.invalid",
    queryKind: "normal" as const,
    expectedResolver: "dns-remote",
    windowStartMs: 1000,
    windowEndMs: 2000,
    responseStatus: "ok" as const,
    observedAtMs: 1500,
    matchedQueryToken: "tok-123",
  };

  // 匹配
  const matched = evaluateDnsPathProbe({
    ...base,
    observedResolver: "dns-remote",
    returnedIps: ["93.184.216.34"],
  });
  assert.equal(matched.status, "matched");

  // 不匹配
  const mismatched = evaluateDnsPathProbe({
    ...base,
    observedResolver: "dns-direct",
    returnedIps: ["93.184.216.34"],
  });
  assert.equal(mismatched.status, "mismatched");

  // 超时
  const failed = evaluateDnsPathProbe({
    ...base,
    responseStatus: "timeout",
    errorMessage: "query timed out",
  });
  assert.equal(failed.status, "failed");

  // 过期证据（窗口外或 token 不一致）
  const staleWindow = evaluateDnsPathProbe({
    ...base,
    observedAtMs: 2500,
    observedResolver: "dns-remote",
  });
  assert.equal(staleWindow.status, "unverified");
  assert.equal(staleWindow.isStaleEvidence, true);

  const staleToken = evaluateDnsPathProbe({
    ...base,
    matchedQueryToken: "tok-old",
    observedResolver: "dns-remote",
  });
  assert.equal(staleToken.status, "unverified");
  assert.equal(staleToken.isStaleEvidence, true);

  // 缓存命中不能当成全新查询证据
  const cached = evaluateDnsPathProbe({
    ...base,
    cacheHit: true,
    observedResolver: "dns-remote",
  });
  assert.equal(cached.status, "unverified");
  assert.equal(cached.isCacheHit, true);

  // TUN FakeIP 合成地址不能冒充普通远端解析成功
  assert.equal(isFakeIpAddress("198.19.0.2"), true);
  assert.equal(isFakeIpAddress("2001:2::1"), true);
  assert.equal(isFakeIpAddress("1.1.1.1"), false);
  const fakeIpAsNormal = evaluateDnsPathProbe({
    ...base,
    queryKind: "normal",
    returnedIps: ["198.19.0.12"],
    observedResolver: "dns-fakeip",
  });
  assert.equal(fakeIpAsNormal.status, "unverified");
  assert.equal(fakeIpAsNormal.isFakeIpSynthetic, true);

  // FakeIP 专属检查与私有域名检查各自区分
  const fakeIpCheck = evaluateDnsPathProbe({
    ...base,
    queryKind: "fakeip",
    expectedResolver: "dns-fakeip",
    returnedIps: ["198.19.0.12"],
    observedResolver: "dns-fakeip",
  });
  assert.equal(fakeIpCheck.status, "matched");

  const privateCheck = evaluateDnsPathProbe({
    ...base,
    queryKind: "private",
    expectedResolver: "dns-local",
    returnedIps: ["192.168.1.10"],
    observedResolver: "dns-local",
  });
  assert.equal(privateCheck.status, "matched");

  // Clash API Server="internal" 且无日志证据时返回未验证
  const noEvidence = evaluateDnsPathProbe({
    ...base,
    clashApiServerField: "internal",
    observedResolver: null,
  });
  assert.equal(noEvidence.status, "unverified");

  // 解析 sing-box 1.15 debug 日志
  assert.deepEqual(
    parseSingBoxDnsLogLine(
      "dns: match[2] domain_suffix=qq.com => route(dns-direct)",
    ),
    { kind: "match", resolverTag: "dns-direct" },
  );
  assert.deepEqual(parseSingBoxDnsLogLine("dns: cached qq.com NOERROR 59"), {
    kind: "cached",
    domain: "qq.com",
  });
});

test("hot-reload rollback keeps effectivePolicy on running config while marking draft changes pending", async () => {
  const node = parseSingleShareUri("trojan://demo@node.example:443#Demo");
  assert.ok(node);

  let failReload = false;
  const app = createAppStore({
    storage: null,
    createTelemetrySession: () => ({ configure: () => {}, stop: () => {} }),
    fetchConnectionsSnapshot: async () => null,
    queryAutoWinnerNode: async () => null,
    getSysProxyState: async () => ({ enabled: true, server: "127.0.0.1:7890" }),
    syncTrayState: async () => {},
    applyLayNetCoreConfig: async () => {
      if (failReload) {
        return {
          status: "rolled_back",
          failureStage: "readiness",
          error: "simulated failure",
          runningAfter: true,
        };
      }
      return { status: "applied", runningAfter: true };
    },
  });

  try {
    app.useStore.setState({ nodes: [node], selectedOutbound: node.id });
    await app.useStore.getState().connectCore();

    const eff1 = app.useStore.getState().effectivePolicy;
    assert.ok(eff1);
    assert.equal(eff1.dnsLeakProtection, true);
    assert.equal(eff1.hasForceProxyRules, false);

    // 草稿尚未应用 -> effectivePolicy 保持不变，draftDiff 标注待应用
    app.useStore.getState().setForceProxyText("draft-only.example");
    const stDraft = app.useStore.getState();
    assert.equal(stDraft.effectivePolicy?.hasForceProxyRules, false);
    const diffDraft = computeDraftPolicyDiff(stDraft.effectivePolicy, stDraft);
    assert.equal(diffDraft.hasPendingChanges, true);
    assert.ok(diffDraft.pendingDnsItems.length > 0);

    // 热重载失败回滚 -> effectivePolicy 仍反映真实在运行的旧配置
    failReload = true;
    await app.useStore.getState().setDnsLeakProtection(false);
    const stAfterRollback = app.useStore.getState();
    assert.ok(stAfterRollback.effectiveConfigVersion > eff1.configVersion);
    assert.equal(stAfterRollback.effectivePolicy?.configVersion, stAfterRollback.effectiveConfigVersion);
    assert.equal(stAfterRollback.dnsLeakProtection, true);
    assert.equal(stAfterRollback.effectivePolicy?.dnsLeakProtection, true);
    const descAfterRollback = describeDnsPolicy({
      connected: stAfterRollback.connected,
      effectivePolicy: stAfterRollback.effectivePolicy,
      draftPolicy: stAfterRollback,
    });
    assert.equal(descAfterRollback.policyStatus, "pending_apply");
    assert.equal(descAfterRollback.policySource, "effective");

    // 断开后 effectivePolicy 清空
    await app.useStore.getState().disconnectCore();
    assert.equal(app.useStore.getState().effectivePolicy, null);
  } finally {
    app.dispose();
  }
});

test("sing-box 1.15 feasibility probe confirms /dns/query returns Server=internal and dns.final emits no route tag", async () => {
  const coreBin = path.resolve(
    process.cwd(),
    "src-tauri",
    "binaries",
    "laynet-core-x86_64-pc-windows-msvc.exe",
  );
  if (!fs.existsSync(coreBin)) return;

  assert.equal(
    SING_BOX_DNS_OBSERVABILITY_REPORT.coreVersion,
    "sing-box 1.15.0-alpha.17",
  );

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

  const [mixedPort, apiPort] = await Promise.all([getPort(), getPort()]);
  const udpRemote = dgram.createSocket("udp4");
  await new Promise<void>((res) => udpRemote.bind(0, "127.0.0.1", res));
  const remotePort = udpRemote.address().port;
  udpRemote.on("message", (msg, rinfo) => {
    const resp = Buffer.concat([
      msg,
      Buffer.from([
        0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04,
        1, 2, 3, 4,
      ]),
    ]);
    resp[2] = 0x81;
    resp[3] = 0x80;
    resp[6] = 0x00;
    resp[7] = 0x01;
    udpRemote.send(resp, rinfo.port, rinfo.address);
  });

  const secret = "b".repeat(64);
  const cfg = {
    log: { level: "info", timestamp: true },
    dns: {
      servers: [
        {
          type: "udp",
          tag: "dns-remote",
          server: "127.0.0.1",
          server_port: remotePort,
        },
      ],
      rules: [],
      final: "dns-remote",
      strategy: "prefer_ipv4",
    },
    inbounds: [
      {
        type: "mixed",
        tag: "mixed-in",
        listen: "127.0.0.1",
        listen_port: mixedPort,
      },
    ],
    outbounds: [{ type: "direct", tag: "direct" }],
    route: { auto_detect_interface: true, final: "direct" },
    experimental: {
      clash_api: {
        external_controller: `127.0.0.1:${apiPort}`,
        default_mode: "rule",
        secret,
      },
    },
  };

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "laynet-dns-obs-"));
  const cfgPath = path.join(tmpDir, "config.json");
  fs.writeFileSync(cfgPath, JSON.stringify(cfg, null, 2));
  const child = spawn(coreBin, ["run", "-c", cfgPath, "-D", tmpDir], {
    stdio: ["ignore", "pipe", "pipe"],
  });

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

    const ws = new WebSocket(
      `ws://127.0.0.1:${apiPort}/logs?level=debug&token=${secret}`,
    );
    const logs: string[] = [];
    ws.onmessage = (ev) => logs.push(String(ev.data));
    await new Promise((r) => setTimeout(r, 200));

    const dnsRes = await fetch(
      `http://127.0.0.1:${apiPort}/dns/query?name=obs-final.test.invalid&type=A`,
      { headers: { Authorization: `Bearer ${secret}` } },
    );
    assert.equal(dnsRes.status, 200);
    const payload = (await dnsRes.json()) as { Server?: string };
    // 实证 1：/dns/query 的 Server 字段恒为 "internal"，不返回上游 server tag
    assert.equal(payload.Server, "internal");

    await new Promise((r) => setTimeout(r, 200));
    ws.close();

    // 实证 2：dns.final 分支在 debug 日志中不产生 route(dns-remote)
    const hasRouteRemote = logs.some((line) =>
      line.includes("route(dns-remote)"),
    );
    assert.equal(hasRouteRemote, false);
  } finally {
    // 内核提前退出时 exit 事件已经发过，再等会永远卡住
    if (child.exitCode === null && child.signalCode === null) {
      child.kill("SIGKILL");
      await new Promise<void>((resolve) => {
        child.once("exit", () => resolve());
        setTimeout(resolve, 1000);
      });
    }
    udpRemote.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("regression: parseSingBoxDnsLogLine parses cached QTYPE and isFakeIpAddress handles canonical IPv6 /48", () => {
  const cached = parseSingBoxDnsLogLine(
    "dns: cached A example.com. NOERROR 60",
  );
  assert.equal(cached.kind, "exchanged");
  assert.equal(cached.domain, "example.com");

  assert.equal(isFakeIpAddress("198.19.1.2"), true);
  assert.equal(isFakeIpAddress("198.19.999.1"), false);
  assert.equal(isFakeIpAddress("2001:2::1"), true);
  assert.equal(isFakeIpAddress("2001:2:0:1::1"), true);
  assert.equal(isFakeIpAddress("2001:0002:0001::1"), false);
});
