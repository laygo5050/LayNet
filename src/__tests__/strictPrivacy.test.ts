import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { Resolver } from "node:dns/promises";
import dgram from "node:dgram";
import fs from "node:fs";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { Duplex } from "node:stream";
import test from "node:test";
import tls from "node:tls";
import { buildSingBoxConfig } from "../lib/configBuilder";
import { CLAUDE_INGRESS, EASYCONNECT_HOST, parsePrivacyExceptions, privacyAppPatterns, readPrivacySettings } from "../lib/strictPrivacy";
import { parseSingleShareUri } from "../lib/uriParser";
import { VPN365 } from "../lib/vpn365";

const core = path.resolve("src-tauri/binaries/laynet-core-x86_64-pc-windows-msvc.exe");
const artifactHosts = [
  "fonts.googleapis.com", "fonts.gstatic.com", "cdnjs.cloudflare.com", "cdn.jsdelivr.net",
  "cdn.tailwindcss.com", "code.jquery.com", "unpkg.com", "cdn.plot.ly",
];
const node = parseSingleShareUri("trojan://demo@node.example:443#Demo")!;
const strict = {
  nodes: [node], selectedOutbound: node.id, routingMode: "global" as const,
  tunMode: true, exitLock: true, aiSuiteProxyEnabled: false, dnsLeakProtection: false,
  forceDirectText: "unsafe.example\nchrome.exe\n0.0.0.0/0",
  forceProxyText: "full:protected.example.test",
  privacy: { ...readPrivacySettings(), enabled: true, exceptions: "*.example.test\napp.exe\n192.0.2.0/24" },
};

test("strict privacy limits exceptions to specific processes and directories", () => {
  function matches(name: string, apps = strict.privacy.apps) {
    return privacyAppPatterns({ ...strict.privacy, apps }).some((s) => new RegExp(s.slice(4), "i").test(name));
  }
  assert.ok(matches("D:/install/Weixin/Weixin.exe"));
  assert.ok(matches("C:/Profile/Tencent/xwechat/xplugin/plugins/RadiumWMPF/WeChatAppEx.exe"));
  assert.ok(matches("D:/WXWorkLocal/WXWorkLocal.exe"));
  assert.ok(matches("D:/WXWorkLocal/1.2/TBSWebRenderer.exe"));
  assert.ok(matches("D:/Office/WPS Office/12.1.0.30321/office6/wpscloudsvr.exe"));
  assert.ok(matches("D:/Office/WPS Office/12.1.0.30321/office6/et.exe"));
  assert.ok(matches("C:\\Windows\\SysWOW64\\vmnat.exe"));
  assert.ok(!matches("D:/Other/et.exe") && !matches("C:/Temp/vmnat.exe"));
  assert.ok(!matches("D:/WXWorkLocal/WeChatAppEx.exe", ["weixin"]));
  assert.ok(!matches("D:/Program Files/VMware Workstation/vmware.exe"));
  assert.ok(!matches("D:/Weixin/Weixin.exe", []));
});

test("exception parsing rejects broad syntax and overlapping Claude entries, stripping URL parameters", () => {
  const parsed = parsePrivacyExceptions("https://PAY.example.cn/a?token=secret\npay.example.cn\n*.oa.example.cn\n192.0.2.1\nMyApp.exe");
  assert.deepEqual(parsed.errors, []);
  assert.equal(parsePrivacyExceptions("https://download.example.cn/tool.exe").text, "download.example.cn");
  assert.equal(parsed.text, "pay.example.cn\n*.oa.example.cn\n192.0.2.1/32\nmyapp.exe");
  for (const invalid of ["*.com", "*", "keyword:all", "0.0.0.0/0", "192.0.2.7/24", "a..test", "999.2.3.4",
    "www.claude.app", "Claude.exe", "api.anthropic.com", "*.claudemcpcontent.com", "160.79.104.4", "153.61.0.0/16",
    "statsig.com", "api.statsigapi.net", "prodregistryv2.org", "js.stripe.com", "m.stripe.network",
    "cdn.siftscience.com", "api-iam.intercom.io", "api.segment.io", "accounts.google.com",
    "chrome.exe", "msedge.exe", "node.exe", "Code.exe", "Cursor.exe", "powershell.exe", "curl.exe"]) {
    assert.equal(parsePrivacyExceptions(invalid).errors.length, 1, invalid);
  }
});

test("Claude assets override direct apps without changing other sites or ordinary routing", () => {
  const cfg = buildSingBoxConfig(strict);
  type Rule = { domain?: string[]; domain_suffix?: string[]; outbound?: string; protocol?: string;
    action?: string; server?: string; type?: string; rules?: Rule[] };
  const route = (cfg.route as {rules: Rule[]}).rules;
  const dns = (cfg.dns as {rules: Rule[]}).rules;
  const allowIndex = route.findIndex((r) => r.type === "logical" && r.action === "resolve");
  assert.ok(allowIndex > 0);
  const before = route.slice(0, allowIndex);
  const matches = (r: Rule, host: string) =>
    r.domain?.includes(host) || r.domain_suffix?.some((suffix) => host === suffix || host.endsWith("." + suffix));
  for (const host of artifactHosts) {
    assert.ok(before.some((r) => matches(r, host) && r.outbound === "proxy"), host);
    assert.ok(before.some((r) => matches(r, host) && r.protocol === "quic" && r.action === "reject"), host);
    assert.ok(dns.some((r) => matches(r, host) && r.server === "dns-fakeip"), host);
    assert.ok(dns.some((r) => matches(r, host) && r.server === "dns-remote"), host);
    assert.equal(parsePrivacyExceptions("https://" + host + "/file").errors.length, 1, host);
  }
  for (const host of ["images.gstatic.com", "maps.googleapis.com", "other.unpkg.com", "jquery.com", "plot.ly"]) {
    assert.ok(!before.some((r) => matches(r, host)), host);
    assert.deepEqual(parsePrivacyExceptions(host).errors, []);
  }
  const ordinary = buildSingBoxConfig({ ...strict, routingMode: "rule", privacy: readPrivacySettings() });
  assert.doesNotMatch(JSON.stringify(ordinary.route), /fonts\.googleapis\.com|cdn\.tailwindcss\.com|unpkg\.com/);
});

test("upgrade removes only obsolete exact exceptions, preserving wildcard and app preferences", () => {
  const migrated = readPrivacySettings({
    enabled: true,
    apps: ["weixin", "vmware"],
    exceptions: "office.example\nfonts.gstatic.com\n*.gstatic.com\nunpkg.com\nstripe.com\nchrome.exe\nnode.exe",
  });
  assert.deepEqual(migrated, { enabled: true, apps: ["weixin", "vmware"], exceptions: "office.example\n*.gstatic.com" });
  assert.doesNotThrow(() => buildSingBoxConfig({ ...strict, privacy: migrated }));
});

test("VMware NAT only changes the exact EasyConnect A lookup, leaving routing and AAAA protection intact", () => {
  assert.equal(EASYCONNECT_HOST, "app.guangzhou.csg.cn");
  for (const vm of [true, false]) {
    const privacy = vm ? strict.privacy : { ...strict.privacy, apps: [] };
    const config = buildSingBoxConfig({ ...strict, privacy });
    const dns = config.dns as { rules: Record<string, unknown>[] };
    const real = dns.rules.filter((r) => r.server === "dns-direct");
    assert.deepEqual(real, vm ? [{ domain: [EASYCONNECT_HOST], query_type: ["A"], server: "dns-direct" }] : []);
    if (vm) {
      const index = dns.rules.indexOf(real[0]!);
      assert.ok(dns.rules.slice(0, index).some((r) => r.action === "predefined" && String(r.query_type) === "AAAA"));
      assert.ok(dns.rules.slice(index + 1).some((r) => r.server === "dns-fakeip"));
    }
    assert.ok(!JSON.stringify(config.route).includes(EASYCONNECT_HOST));
  }
  assert.ok(!JSON.stringify(buildSingBoxConfig({ ...strict, privacy: readPrivacySettings() })).includes(EASYCONNECT_HOST));
});

test("strict configuration has no automatic direct fallback, protects Claude before exceptions and passes core check", () => {
  for (const patch of [{ tunMode: false }, { exitLock: false }, { selectedOutbound: "auto" }, { selectedOutbound: "missing" }]) {
    assert.throws(() => buildSingBoxConfig({ ...strict, ...patch }), /严格隐私/);
  }
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "laynet-strict-"));
  const file = path.join(dir, "sample.json");
  try {
    for (const privacy of [strict.privacy, { enabled: true, apps: [], exceptions: "" }]) {
      const cfg = buildSingBoxConfig({ ...strict, privacy });
      const selector = (cfg.outbounds as {outbounds: string[]}[])[0]!;
      assert.deepEqual(selector.outbounds, [node.tag]);
      const route = cfg.route as { final: string; rules: Record<string, unknown>[] };
      assert.equal(route.final, "proxy");
      const rules = route.rules;
      const direct = rules.filter((r) => r.outbound === "direct" && !r.ip_is_private && !r.ip_cidr);
      assert.equal(direct.length, privacy.apps.length ? 1 : 0);
      const before = direct.length ? rules.slice(0, rules.indexOf(direct[0]!)) : rules;
      assert.ok(before.some((r) => r.outbound === "proxy" && JSON.stringify(r.process_path_regex)?.includes("Claude")));
      for (const token of [...CLAUDE_INGRESS, "claude.app", "claudemcpcontent.com", "anthropic.com"]) {
        assert.ok(before.some((r) => r.outbound === "proxy" && JSON.stringify(r).includes(token)));
      }
      const dns = cfg.dns as { final: string; rules: Record<string, unknown>[] };
      assert.equal(dns.final, "dns-remote");
      assert.ok(dns.rules.some((r) => r.server === "dns-fakeip"));
      assert.ok(dns.rules.some((r) => r.action === "predefined" && String(r.query_type) === "AAAA"));
      assert.ok(dns.rules.some((r) => r.action === "predefined" && String(r.query_type) === "HTTPS,SVCB"));
      for (const riskDomain of ["statsig.com", "prodregistryv2.org", "stripe.com", "sift.com", "intercom.io", "segment.io"]) {
        assert.ok(before.some((r) => r.outbound === "proxy" && JSON.stringify(r).includes(riskDomain)), riskDomain);
      }
      assert.doesNotMatch(JSON.stringify([rules, dns.rules]), /unsafe\.example|chrome|clash_mode|geoip-cn|geosite-cn|bittorrent|cn-probe/);
      if (fs.existsSync(core)) {
        fs.writeFileSync(file, JSON.stringify(cfg));
        const checked = spawnSync(core, ["check", "-c", file, "-D", dir], { encoding: "utf8" });
        assert.equal(checked.status, 0, checked.stderr);
      }
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

async function listen(server: net.Server): Promise<number> {
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", resolve);
  });
  return (server.address() as net.AddressInfo).port;
}

// 本地生成 TLS ClientHello，不做外网 DNS 查询或 TLS 连接。
async function clientHello(servername: string): Promise<Buffer> {
  let client: tls.TLSSocket | undefined;
  try {
    return await new Promise<Buffer>((resolve, reject) => {
      const stream = new Duplex({
        read() {},
        write(chunk, _encoding, done) { resolve(Buffer.from(chunk)); done(); },
      });
      client = tls.connect({ socket: stream, servername });
      client.on("error", reject);
    });
  } finally {
    client?.destroy();
  }
}

// 用独立回环端口替换两个出站，不配置虚拟网卡、不下载远程规则或访问真实服务。
test("core keeps protected hosts on proxy even for an allowed suffix", { skip: !fs.existsSync(core) }, () => checkCoreRoutes(false));
test("core allows only identified Windows processes and keeps protected hosts on proxy", {
  skip: process.platform !== "win32" || !fs.existsSync(core),
}, () => checkCoreRoutes(true));

test("365VPN HTTP upstream respects strict exceptions and fails closed when its listener stops", {
  skip: !fs.existsSync(core),
}, () => checkCoreRoutes(false, true));
test("365VPN strict process exceptions never override protected hosts", {
  skip: process.platform !== "win32" || !fs.existsSync(core),
}, () => checkCoreRoutes(true, true));

async function checkCoreRoutes(byProcess: boolean, vpn365 = false) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "laynet-strict-loop-"));
  const file = path.join(dir, "test.json");
  const reserve = net.createServer();
  const proxy = http.createServer();
  // IP 直连分支也只连接本地标记服务器，避免把测试握手发往任何真实目标。
  const marker = http.createServer();
  marker.on("connect", (_req, s) => s.end("HTTP/1.1 200 OK\r\n\r\ndirect"));
  const direct = byProcess ? net.createServer((s) => s.end("direct")) : marker;
  proxy.on("connect", (_req, s) => s.end("HTTP/1.1 200 OK\r\n\r\nproxy"));
  const [mixedPort, proxyPort, targetPort] = await Promise.all([listen(reserve), listen(proxy), listen(direct)]);
  await new Promise<void>((done) => reserve.close(() => done()));
  const privacy = byProcess
    ? { ...strict.privacy, apps: [], exceptions: "AllowedTestClient.exe" }
    : { ...strict.privacy, exceptions: strict.privacy.exceptions + "\n*.gstatic.com" };
  const cfg = buildSingBoxConfig({
    ...strict, privacy, mixedPort, adBlockEnabled: false,
    ...(vpn365 ? {
      nodes: [], selectedOutbound: VPN365,
      vpn365: { port: proxyPort, processPath: "C:\\Program Files\\365VPN\\365VPN.exe" },
    } : {}),
  });
  if (byProcess) {
    // 生产规则禁止 node.exe 加入例外；测试内核进程匹配能力时仅将临时配置中的占位进程正则替换为当前测试进程名。
    const runnerEscaped = path.basename(process.execPath).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    const replaceProc = (obj: unknown) => {
      if (!obj || typeof obj !== "object") return;
      if (Array.isArray(obj)) {
        obj.forEach(replaceProc);
        return;
      }
      const rec = obj as Record<string, unknown>;
      if (Array.isArray(rec.process_path_regex)) {
        rec.process_path_regex = rec.process_path_regex.map((p) =>
          typeof p === "string" && p.toLowerCase().includes("allowedtestclient")
            ? `(?i)(^|[\\\\/])${runnerEscaped}$`
            : p,
        );
      }
      Object.values(rec).forEach(replaceProc);
    };
    replaceProc(cfg.route);
  }
  cfg.inbounds = [
    (cfg.inbounds as unknown[])[0],
    { type: "direct", tag: "dns-test", network: "udp", listen: "127.0.0.1", listen_port: mixedPort },
  ];
  cfg.experimental = {};
  cfg.log = { level: "debug" };
  const route = cfg.route as {rule_set: unknown[]; rules: {domain_suffix?: string[]; ip_cidr?: string[]}[]};
  route.rule_set = [];
  (route.rules as Record<string, unknown>[]).unshift({ inbound: "dns-test", action: "hijack-dns" });
  // 仅在测试配置中把本地测试域名加入 Claude 保护规则，避免触碰真实站点。
  for (const rule of route.rules) {
    if (rule.domain_suffix?.includes("claude.app")) {
      rule.domain_suffix = [...rule.domain_suffix, "sensitive.example.test"];
    }
    if (rule.ip_cidr?.includes(CLAUDE_INGRESS[0]!)) {
      rule.ip_cidr = [...rule.ip_cidr, "127.0.0.2/32"];
    }
  }
  // 这些主机名仅用于匹配：两个出站和所有解析结果均留在本机回环。
  cfg.outbounds = [
    ...(vpn365
      ? (cfg.outbounds as {tag: string}[]).filter((o) => o.tag === "proxy" || o.tag === VPN365)
      : [{ type: "http", tag: "proxy", server: "127.0.0.1", server_port: proxyPort }]),
    byProcess ? { type: "direct", tag: "direct" }
      : { type: "http", tag: "direct", server: "127.0.0.1", server_port: targetPort },
  ];
  const dns = cfg.dns as {servers: {tag: string}[]};
  dns.servers = dns.servers.map((s) => s.tag === "dns-direct" || s.tag === "dns-remote"
    ? { type: "hosts", tag: s.tag, predefined: {
        [EASYCONNECT_HOST]: "192.0.2.88",
        ...Object.fromEntries(artifactHosts.map((host) => [host, "127.0.0.1"])),
        "images.gstatic.com": "127.0.0.1",
        "allowed.example.test": "127.0.0.1", "protected.example.test": "127.0.0.1",
        "sensitive.example.test": "127.0.0.1", "unsafe.example": "127.0.0.1",
        "cidr.example.test": "127.0.0.2",
      } } : s);
  fs.writeFileSync(file, JSON.stringify(cfg));
  const child = spawn(core, ["run", "-c", file, "-D", dir], { windowsHide: true });
  let log = "";
  child.stderr.on("data", (data) => { log += String(data); });
  child.stdout.on("data", (data) => { log += String(data); });
  const tunnel = (host: string, hello?: Buffer) => new Promise<string>((resolve, reject) => {
    const sock = net.connect(mixedPort, "127.0.0.1", () => {
      const port = hello ? 443 : targetPort;
      sock.write(`CONNECT ${host}:${port} HTTP/1.1\r\nHost: ${host}:${port}\r\n\r\n`);
      if (hello) sock.write(hello);
    });
    let buffer = "";
    sock.setTimeout(3000, () => sock.destroy(new Error("local test timeout")));
    sock.on("data", (data) => {
      buffer += data.toString();
      if (/\r\n\r\n(direct|proxy)$/.test(buffer)) {
        resolve(buffer.split("\r\n\r\n")[1]!);
        sock.destroy();
      }
    });
    sock.on("error", reject);
    sock.on("close", () => reject(new Error("no marker: " + log)));
  });
  try {
    let canIdentify = false;
    for (let i = 0; i < 40; i++) {
      if (child.exitCode !== null) assert.fail(log);
      try {
        const outbound = await tunnel("allowed.example.test");
        // Windows 沙箱可能禁用进程查询。这时无法确认白名单身份，必须仍走代理。
        canIdentify = !log.includes("failed to search process: GetExtendedTcpTable: Access is denied");
        assert.equal(outbound, byProcess && !canIdentify ? "proxy" : "direct");
        break;
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code !== "ECONNREFUSED" || i === 39) throw error;
        await new Promise((r) => setTimeout(r, 80));
      }
    }
    assert.equal(await tunnel("protected.example.test"), "proxy");
    assert.equal(await tunnel("sensitive.example.test"), "proxy");
    assert.equal(await tunnel("cidr.example.test"), "proxy");
    const results = await Promise.all(artifactHosts.map((host) => tunnel(host)));
    for (const [i, host] of artifactHosts.entries()) assert.equal(results[i], "proxy", host);
    assert.equal(await tunnel("images.gstatic.com"), byProcess && !canIdentify ? "proxy" : "direct");
    assert.equal(await tunnel("unsafe.example"), byProcess && canIdentify ? "direct" : "proxy");
    // 解析只向本机独立测试内核发送。用保留地址模拟国内 DNS，不触碰真实 VPN。
    const resolver = new Resolver({ timeout: 1200, tries: 1 });
    resolver.setServers([`127.0.0.1:${mixedPort}`]);
    const [answer] = await resolver.resolve4(EASYCONNECT_HOST);
    if (privacy.apps.includes("vmware")) assert.equal(answer, "192.0.2.88");
    else assert.match(answer!, /^198\.19\./);
    for (const name of ["other.guangzhou.csg.cn", "sub." + EASYCONNECT_HOST, ...artifactHosts]) {
      assert.match((await resolver.resolve4(name))[0]!, /^198\.19\./, name);
    }
    await assert.rejects(resolver.resolve6(EASYCONNECT_HOST), { code: "ENODATA" });
    // 验证 HTTPS (Type 65) 与 SVCB (Type 64) 真实返回 NOERROR 且 Answer 计数为 0，杜绝 ECH 与 ipv4hint 泄漏。
    for (const qtype of [65, 64]) {
      const ancount = await queryDnsAnswerCount(mixedPort, "claude.ai", qtype);
      assert.equal(ancount, 0, `expected empty NOERROR for DNS qtype ${qtype}`);
    }
    if (!byProcess) {
      // 模拟 NAT 仅交给宿主机 IP 的情形。相同目标 IP，只有受保护的 SNI 改走代理。
      for (const name of ["fonts.gstatic.com", "code.jquery.com", "images.gstatic.com"]) {
        assert.equal(await tunnel("192.0.2.42", await clientHello(name)),
          name === "images.gstatic.com" ? "direct" : "proxy", name);
      }
    }
    if (vpn365) {
      proxy.close();
      await assert.rejects(tunnel("protected.example.test"));
      if (byProcess && !canIdentify) await assert.rejects(tunnel("allowed.example.test"));
      else assert.equal(await tunnel("allowed.example.test"), "direct");
    }
  } finally {
    if (child.exitCode === null) {
      const ended = new Promise<void>((r) => child.once("exit", () => r()));
      child.kill();
      await ended;
    }
    direct.close();
    proxy.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

function queryDnsAnswerCount(port: number, domain: string, qtype: number): Promise<number> {
  return new Promise((resolve, reject) => {
    const labels = domain.split(".").map((label) => {
      const bytes = Buffer.from(label, "ascii");
      return Buffer.concat([Buffer.from([bytes.length]), bytes]);
    });
    const header = Buffer.from([0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    const tail = Buffer.from([(qtype >> 8) & 0xff, qtype & 0xff, 0x00, 0x01]);
    const packet = Buffer.concat([header, ...labels, Buffer.from([0x00]), tail]);
    const sock = dgram.createSocket("udp4");
    const timer = setTimeout(() => {
      sock.close();
      reject(new Error(`DNS qtype ${qtype} timeout`));
    }, 1500);
    sock.once("message", (msg) => {
      clearTimeout(timer);
      sock.close();
      if (msg.length < 12) {
        reject(new Error("short DNS response"));
        return;
      }
      const rcode = msg[3]! & 0x0f;
      assert.equal(rcode, 0, `expected NOERROR rcode 0 for qtype ${qtype}, got ${rcode}`);
      resolve(msg.readUInt16BE(6));
    });
    sock.once("error", (err) => {
      clearTimeout(timer);
      sock.close();
      reject(err);
    });
    sock.send(packet, port, "127.0.0.1");
  });
}
