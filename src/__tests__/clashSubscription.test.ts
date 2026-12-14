import assert from "node:assert/strict";
import test from "node:test";
import { nodeToSingBoxOutbound } from "../lib/configBuilder";
import {
  HYSTERIA2_CERT_PIN_SKIP_REASON,
  formatSkipSummary,
  getNodeConnectionKey,
  matchSubscriptionNodeIds,
  parseShareBatch,
  parseSingleShareUri,
} from "../lib/uriParser";
import { createAppStore } from "../store/useAppStore";
import type { ProxyNode } from "../types/proxy";

const FRIEND_URL =
  "http://64.83.30.218/cfa310ce81eb02e63788698d5289bc740f49/hy2.yaml";

const FRIEND_YAML = `
mixed-port: 7890
allow-lan: false
mode: rule
log-level: info
ipv6: false

proxies:
  - name: HY2-admin
    type: hysteria2
    server: 64.83.30.218
    port: 443
    password: "s3cret-pass"
    up: "100 Mbps"
    down: "50 Mbps"
    obfs: salamander
    obfs-password: "obfs-secret"
    sni: 64.83.30.218
    skip-cert-verify: true
    alpn:
      - h3

proxy-groups:
  - name: PROXY
    type: select
    proxies:
      - HY2-admin
      - DIRECT

rules:
  - MATCH,PROXY
`;

const FRIEND_FLOW = `
proxies:
  - {name: HY2-admin, type: hysteria2, server: 64.83.30.218, port: 443, password: s3cret-pass, up: "100 Mbps", down: "50 Mbps", obfs: salamander, obfs-password: obfs-secret, sni: 64.83.30.218, skip-cert-verify: true, alpn: [h3]}
`;

function roundTripKey(node: ProxyNode): string {
  const again = parseSingleShareUri(node.rawUri);
  assert.ok(again, node.rawUri);
  return getNodeConnectionKey(again);
}

test("Clash YAML hysteria2 subscription becomes one sing-box outbound", () => {
  const batch = parseShareBatch(FRIEND_YAML, "sub-friend");
  assert.equal(batch.nodes.length, 1);
  assert.equal(batch.skipped.length, 0);
  const node = batch.nodes[0]!;
  assert.equal(node.protocol, "hysteria2");
  assert.equal(node.name, "HY2-admin");
  assert.equal(node.server, "64.83.30.218");
  assert.equal(node.serverPort, 443);
  assert.equal(node.subscriptionId, "sub-friend");
  assert.equal(node.hysteria2?.password, "s3cret-pass");
  assert.equal(node.hysteria2?.obfsPassword, "obfs-secret");
  assert.equal(node.hysteria2?.sni, "64.83.30.218");
  assert.equal(node.hysteria2?.insecure, true);
  assert.deepEqual(node.hysteria2?.alpn, ["h3"]);
  assert.equal(node.hysteria2?.upMbps, 100);
  assert.equal(node.hysteria2?.downMbps, 50);
  assert.equal(roundTripKey(node), getNodeConnectionKey(node));

  const flow = parseShareBatch(FRIEND_FLOW).nodes[0]!;
  assert.equal(getNodeConnectionKey(flow), getNodeConnectionKey(node));

  const outbound = nodeToSingBoxOutbound(node, 0, 0);
  assert.equal(outbound.type, "hysteria2");
  assert.equal(outbound.server, "64.83.30.218");
  assert.equal(outbound.server_port, 443);
  assert.equal(outbound.password, "s3cret-pass");
  assert.equal(outbound.up_mbps, 100);
  assert.equal(outbound.down_mbps, 50);
  assert.deepEqual(outbound.obfs, { type: "salamander", password: "obfs-secret" });
  assert.deepEqual(outbound.tls, {
    enabled: true,
    server_name: "64.83.30.218",
    insecure: true,
    alpn: ["h3"],
  });
  assert.equal(outbound.server_ports, undefined);
});

test("Clash hysteria2 port hopping, numeric password and bandwidth units", () => {
  const batch = parseShareBatch(`
proxies:
  - name: hop
    type: hy2
    server: "2001:db8::1"
    port: 443
    ports: 20000-40000
    hop-interval: 15
    password: 123456
    up: 20
    down: "200 Mbps"
    skip-cert-verify: true
`);
  const node = batch.nodes[0]!;
  assert.equal(node.server, "2001:db8::1");
  assert.equal(node.hysteria2?.password, "123456");
  assert.deepEqual(node.hysteria2?.serverPorts, ["20000:40000"]);
  assert.equal(node.hysteria2?.hopInterval, "15s");
  assert.equal(node.hysteria2?.upMbps, 20);
  assert.equal(node.hysteria2?.downMbps, 200);
  assert.match(node.rawUri, /\[2001:db8::1\]:443/);
  assert.equal(roundTripKey(node), getNodeConnectionKey(node));

  const outbound = nodeToSingBoxOutbound(node, 0, 0);
  assert.deepEqual(outbound.server_ports, ["20000:40000"]);
  assert.equal(outbound.hop_interval, "15s");
  assert.equal(outbound.server_port, undefined);
  assert.equal(outbound.up_mbps, 20);
  assert.equal(outbound.down_mbps, 200);
});

test("Clash import converts valid certificate pins and skips unsupported proxies or invalid pins", () => {
  const pin = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
  const pinB64 = Buffer.from(pin, "hex").toString("base64");
  const batch = parseShareBatch(`
proxies:
  - name: good
    type: hysteria2
    server: 1.1.1.1
    port: 443
    password: pw
    skip-cert-verify: true
  - name: vmess-node
    type: vmess
    server: 2.2.2.2
    port: 443
    uuid: x
    network: kcp
  - name: pinned
    type: hysteria2
    server: 3.3.3.3
    port: 443
    password: pw
    fingerprint: ${pin}
  - name: bad-pinned
    type: hysteria2
    server: 9.9.9.9
    port: 443
    password: pw
    fingerprint: sha256:deadbeef
  - name: chrome-fp
    type: hysteria2
    server: 4.4.4.4
    port: 443
    password: pw
    fingerprint: chrome
    skip-cert-verify: true
  - name: custom-ca
    type: hysteria2
    server: 5.5.5.5
    port: 443
    password: pw
    ca-str: dummy-ca
  - name: ca-insecure
    type: hysteria2
    server: 6.6.6.6
    port: 443
    password: pw
    ca-str: dummy-ca
    skip-cert-verify: true
  - name: chained
    type: trojan
    server: 7.7.7.7
    port: 443
    password: pw
    dialer-proxy: other
  - name: bad-obfs
    type: hysteria2
    server: 8.8.8.8
    port: 443
    password: pw
    obfs: salamander-x
    obfs-password: x
`);
  assert.deepEqual(
    batch.nodes.map((node) => node.server).sort(),
    ["1.1.1.1", "3.3.3.3", "4.4.4.4", "6.6.6.6"],
  );
  const pinnedNode = batch.nodes.find((node) => node.server === "3.3.3.3");
  assert.ok(pinnedNode);
  assert.equal(pinnedNode.hysteria2?.certificateSha256, pinB64);
  assert.match(pinnedNode.rawUri, new RegExp(`pinSHA256=${pin}`));
  const roundTripped = parseSingleShareUri(pinnedNode.rawUri);
  assert.ok(roundTripped);
  assert.equal(getNodeConnectionKey(roundTripped), getNodeConnectionKey(pinnedNode));
  const pinnedOutbound = nodeToSingBoxOutbound(pinnedNode, 0, 0);
  assert.deepEqual(
    (pinnedOutbound.tls as Record<string, unknown>).certificate_sha256,
    [pinB64],
  );
  const reasons = batch.skipped.map((item) => item.reason).join("\n");
  assert.match(reasons, /vmess/);
  assert.match(reasons, new RegExp(HYSTERIA2_CERT_PIN_SKIP_REASON.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")));
  assert.match(reasons, /自定义 CA/);
  assert.match(reasons, /前置代理/);
  assert.match(reasons, /混淆/);
  assert.doesNotMatch(formatSkipSummary(batch.skipped), /^Hysteria2 的 pinSHA256/);
  assert.match(formatSkipSummary(batch.skipped), /vmess/);
});

test("Clash trojan, vless, and vmess support certificate pins alongside uTLS client-fingerprint", () => {
  const hexPin = "477b2806de7094b26ae28ab1c072ba75eefb3575632e75377bd434919129e822";
  const b64Pin = Buffer.from(hexPin, "hex").toString("base64");
  const batch = parseShareBatch(`
proxies:
  - name: trojan-pin
    type: trojan
    server: tr.example
    port: 443
    password: secret
    fingerprint: ${hexPin}
    client-fingerprint: chrome
  - name: vless-pin
    type: vless
    server: vl.example
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
    tls: true
    fingerprint: "${b64Pin}"
    client-fingerprint: firefox
  - name: vmess-pin
    type: vmess
    server: vm.example
    port: 443
    uuid: 22222222-2222-2222-2222-222222222222
    tls: true
    fingerprint: ${hexPin}
  - name: reality-pin
    type: vless
    server: bad-reality.example
    port: 443
    uuid: 33333333-3333-3333-3333-333333333333
    tls: true
    fingerprint: ${hexPin}
    reality-opts:
      public-key: pubkey123
      short-id: abcd
`);
  assert.equal(batch.nodes.length, 3);
  assert.equal(batch.skipped.length, 1);
  assert.match(batch.skipped[0]?.reason ?? "", /Reality/);

  const trOut = nodeToSingBoxOutbound(batch.nodes[0]!, 0, 0);
  assert.deepEqual((trOut.tls as Record<string, unknown>).certificate_sha256, [b64Pin]);
  assert.deepEqual((trOut.tls as Record<string, unknown>).utls, { enabled: true, fingerprint: "chrome" });

  const vlOut = nodeToSingBoxOutbound(batch.nodes[1]!, 0, 0);
  assert.deepEqual((vlOut.tls as Record<string, unknown>).certificate_sha256, [b64Pin]);
  assert.deepEqual((vlOut.tls as Record<string, unknown>).utls, { enabled: true, fingerprint: "firefox" });

  const vmOut = nodeToSingBoxOutbound(batch.nodes[2]!, 0, 0);
  assert.deepEqual((vmOut.tls as Record<string, unknown>).certificate_sha256, [b64Pin]);
});

test("Clash vless, trojan and shadowsocks round-trip into the existing URI parser", () => {
  const batch = parseShareBatch(`
proxies:
  - name: reality
    type: vless
    server: reality.example
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
    flow: xtls-rprx-vision
    tls: true
    servername: www.example.com
    client-fingerprint: chrome
    reality-opts:
      public-key: pubkey123
      short-id: abcd
  - name: ws
    type: vless
    server: ws.example
    port: 8443
    uuid: 22222222-2222-2222-2222-222222222222
    tls: true
    network: ws
    flow: xtls-rprx-vision
    ws-opts:
      path: /ws?ed=2048
      headers:
        Host: ws.example
  - name: xhttp
    type: vless
    server: xhttp.example
    port: 443
    uuid: 33333333-3333-3333-3333-333333333333
    network: xhttp
  - name: grpc-t
    type: trojan
    server: grpc.example
    port: 443
    password: trojan-pass
    sni: grpc.example
    network: grpc
    grpc-opts:
      grpc-service-name: GunService
    client-fingerprint: firefox
    skip-cert-verify: true
  - name: ss1
    type: ss
    server: ss.example
    port: 8388
    cipher: aes-128-gcm
    password: "a+b/c="
    plugin: obfs
    plugin-opts:
      mode: tls
      host: www.bing.com
  - name: bad-plugin
    type: ss
    server: bad.example
    port: 8388
    cipher: aes-128-gcm
    password: pw
    plugin: shadow-tls
`);
  assert.deepEqual(
    batch.nodes.map((node) => node.name),
    ["reality", "ws", "grpc-t", "ss1"],
  );
  const reality = batch.nodes[0]!;
  assert.equal(reality.vless?.flow, "xtls-rprx-vision");
  assert.equal(reality.vless?.reality?.publicKey, "pubkey123");
  assert.equal(reality.vless?.reality?.shortId, "abcd");
  assert.equal(reality.vless?.fingerprint, "chrome");
  assert.equal(reality.vless?.serverName, "www.example.com");
  assert.equal(reality.vless?.transport, undefined);

  const ws = batch.nodes[1]!;
  assert.equal(ws.vless?.flow, undefined);
  assert.equal(ws.vless?.transport?.type, "ws");
  assert.equal(ws.vless?.transport?.path, "/ws");
  assert.equal(ws.vless?.transport?.host, "ws.example");
  assert.equal(ws.vless?.transport?.maxEarlyData, 2048);

  const trojan = batch.nodes[2]!;
  assert.equal(trojan.trojan?.transport?.type, "grpc");
  assert.equal(trojan.trojan?.transport?.serviceName, "GunService");
  assert.equal(trojan.trojan?.fingerprint, "firefox");
  assert.equal(trojan.trojan?.insecure, true);

  const ss = batch.nodes[3]!;
  assert.equal(ss.shadowsocks?.method, "aes-128-gcm");
  assert.equal(ss.shadowsocks?.password, "a+b/c=");
  assert.equal(ss.shadowsocks?.plugin, "obfs-local");
  assert.equal(ss.shadowsocks?.pluginOpts, "obfs=tls;obfs-host=www.bing.com");

  for (const node of batch.nodes) {
    assert.equal(roundTripKey(node), getNodeConnectionKey(node));
  }
  assert.match(batch.skipped.map((item) => item.reason).join("\n"), /xhttp/);
  assert.match(batch.skipped.map((item) => item.reason).join("\n"), /shadow-tls/);
});

test("Clash subscriptions still import when base64-wrapped, anchored, or JSON", () => {
  const wrapped = Buffer.from(FRIEND_YAML, "utf8").toString("base64");
  assert.equal(parseShareBatch(wrapped).nodes[0]?.name, "HY2-admin");

  const merged = parseShareBatch(`
defaults: &hy2
  type: hysteria2
  server: 9.9.9.9
  port: 443
  password: pw
  skip-cert-verify: true
proxies:
  - name: A
    <<: *hy2
  - name: B
    <<: *hy2
    port: 8443
`);
  assert.deepEqual(
    merged.nodes.map((node) => [node.name, node.serverPort]),
    [
      ["A", 443],
      ["B", 8443],
    ],
  );
  assert.equal(merged.nodes[1]?.server, "9.9.9.9");

  const json = parseShareBatch(
    '{"proxies":[{"name":"json-hy2","type":"hysteria2","server":"8.8.8.8","port":443,"password":"pw","skip-cert-verify":true}]}',
  );
  assert.equal(json.nodes[0]?.server, "8.8.8.8");
  assert.equal(json.nodes[0]?.hysteria2?.insecure, true);
});

test("share links stay importable, and a broken Clash document explains itself", () => {
  const plain = parseShareBatch("hy2://pw@plain.example:443?insecure=1#Plain");
  assert.equal(plain.nodes[0]?.server, "plain.example");
  assert.equal(plain.skipped.length, 0);

  const encoded = Buffer.from("hy2://pw@b64.example:443?insecure=1#B", "utf8").toString(
    "base64",
  );
  assert.equal(parseShareBatch(encoded).nodes[0]?.server, "b64.example");

  const mixed = parseShareBatch(`proxies:\nhy2://pw@1.2.3.4:443?insecure=1#ok\nvless://11111111-1111-1111-1111-111111111111@1.2.3.4:443#v`);
  assert.deepEqual(
    mixed.nodes.map((node) => node.protocol).sort(),
    ["hysteria2", "vless"],
  );

  const broken = parseShareBatch("proxies:\n  - name: a\n    server: *missing\n");
  assert.equal(broken.nodes.length, 0);
  assert.match(broken.skipped[0]?.reason ?? "", /无法解析/);

  const original = parseShareBatch(FRIEND_YAML, "sub-1");
  const renamed = parseShareBatch(FRIEND_YAML.replace("HY2-admin", "HY2-renamed"), "sub-1");
  const matched = matchSubscriptionNodeIds(original.nodes, renamed.nodes);
  assert.equal(matched[0]?.id, original.nodes[0]?.id);
  assert.equal(matched[0]?.name, "HY2-renamed");
});

test("clipboard URL and raw Clash YAML both import, and refresh keeps the node id", async () => {
  const bodies = new Map<string, string>([[FRIEND_URL, FRIEND_YAML]]);
  const storage = {
    getItem: () => null,
    setItem: () => undefined,
    removeItem: () => undefined,
  };
  let clipboard = FRIEND_URL;
  const app = createAppStore({
    storage,
    fetchSubscriptionText: async (url) => {
      const body = bodies.get(url);
      if (!body) throw new Error(`missing ${url}`);
      return body;
    },
    readClipboardText: async () => clipboard,
  });
  try {
    await app.useStore.getState().importFromClipboard();
    const imported = app.useStore.getState();
    assert.equal(imported.nodes.length, 1);
    assert.equal(imported.nodes[0]?.server, "64.83.30.218");
    assert.equal(imported.subscriptions[0]?.name, "64.83.30.218");
    assert.equal(imported.subscriptions[0]?.nodeCount, 1);
    assert.match(
      imported.toasts.map((toast) => toast.message).join("\n"),
      /拉取成功/,
    );

    const previousId = imported.nodes[0]!.id;
    bodies.set(FRIEND_URL, FRIEND_YAML.replace("HY2-admin", "HY2-renamed"));
    await app.useStore
      .getState()
      .refreshSubscription(imported.subscriptions[0]!.id, false);
    const refreshed = app.useStore.getState();
    assert.equal(refreshed.nodes.length, 1);
    assert.equal(refreshed.nodes[0]?.id, previousId);
    assert.equal(refreshed.nodes[0]?.name, "HY2-renamed");
  } finally {
    app.dispose();
  }

  const pasted = createAppStore({
    storage,
    readClipboardText: async () => FRIEND_YAML,
  });
  try {
    await pasted.useStore.getState().importFromClipboard();
    const state = pasted.useStore.getState();
    assert.equal(state.nodes.length, 1);
    assert.equal(state.nodes[0]?.name, "HY2-admin");
    assert.equal(state.subscriptions.length, 0);
    assert.match(state.toasts.map((toast) => toast.message).join("\n"), /成功导入 1/);
  } finally {
    pasted.dispose();
  }
});

test("Clash hysteria2 parses hop-interval-max and bbr-profile into sing-box outbound", () => {
  const batch = parseShareBatch(`
proxies:
  - name: hy2-115
    type: hysteria2
    server: 198.51.100.10
    port: 443
    ports: 20000-40000
    hop-interval: 20s
    hop-interval-max: 45s
    bbr-profile: aggressive
    password: secret
    sni: www.bing.com
    skip-cert-verify: true
`);
  assert.equal(batch.skipped.length, 0);
  const node = batch.nodes[0]!;
  assert.equal(node.hysteria2?.hopInterval, "20s");
  assert.equal(node.hysteria2?.hopIntervalMax, "45s");
  assert.equal(node.hysteria2?.bbrProfile, "aggressive");
  assert.equal(roundTripKey(node), getNodeConnectionKey(node));

  const outbound = nodeToSingBoxOutbound(node, 0, 0);
  assert.equal(outbound.hop_interval, "20s");
  assert.equal(outbound.hop_interval_max, "45s");
  assert.equal(outbound.bbr_profile, "aggressive");
});

test("regression: ?ed= middle query param, h2-opts.host, MBps case-sensitivity, and invalid uTLS/port filtering", () => {
  const wsNode = parseSingleShareUri(
    "vless://11111111-1111-1111-1111-111111111111@ws.example:443?security=tls&type=ws&path=%2Fws%3Ffoo%3D1%26ed%3D2048%26bar%3D2&fp=invalid_fp#WS",
  );
  assert.ok(wsNode);
  assert.equal(wsNode.vless?.transport?.path, "/ws?foo=1&bar=2");
  assert.equal(wsNode.vless?.transport?.maxEarlyData, 2048);
  assert.equal(wsNode.vless?.fingerprint, undefined);

  assert.equal(
    parseSingleShareUri("vless://11111111-1111-1111-1111-111111111111@bad.example:99999#BadPort"),
    null,
  );
  assert.equal(
    parseSingleShareUri("hy2://pw@2001:db8::1#UnbracketedV6"),
    null,
  );

  const clashBatch = parseShareBatch(`
proxies:
  - name: h2-node
    type: trojan
    server: "[2001:db8::1]"
    port: 443
    password: pw
    network: h2
    h2-opts:
      path: /h2
      host:
        - a.example
        - b.example
  - name: hy2-bw
    type: hysteria2
    server: 198.51.100.2
    port: 443
    password: pw
    up: 10 MBps
    down: 100 Mbps
`);
  assert.equal(clashBatch.nodes.length, 2);
  assert.equal(clashBatch.nodes[0]?.server, "2001:db8::1");
  assert.equal(clashBatch.nodes[0]?.trojan?.transport?.host, "a.example,b.example");
  assert.equal(clashBatch.nodes[1]?.hysteria2?.upMbps, 80);
  assert.equal(clashBatch.nodes[1]?.hysteria2?.downMbps, 100);
});
