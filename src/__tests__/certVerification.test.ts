import assert from "node:assert/strict";
import test from "node:test";
import { getNodeCertVerification, nodeToSingBoxOutbound } from "../lib/configBuilder";
import { parseSingleShareUri } from "../lib/uriParser";
import type { ProxyNode } from "../types/proxy";

const UUID = "11111111-1111-1111-1111-111111111111";
const PIN_HEX = "ab".repeat(32);

function parse(uri: string): ProxyNode {
  const node = parseSingleShareUri(uri);
  assert.ok(node, `链接应能解析：${uri}`);
  return node;
}

function tlsOf(node: ProxyNode): Record<string, unknown> | undefined {
  return nodeToSingBoxOutbound(node).tls as Record<string, unknown> | undefined;
}

test("insecure without a certificate pin is reported as skipped for trojan, hysteria2, vless and vmess", () => {
  const vmessJson = Buffer.from(
    JSON.stringify({
      v: "2",
      ps: "m",
      add: "example.com",
      port: "443",
      id: UUID,
      aid: "0",
      net: "tcp",
      tls: "tls",
      sni: "example.com",
      allowInsecure: true,
    }),
  ).toString("base64");
  const uris = [
    "trojan://pw@example.com:443?allowInsecure=1&sni=example.com#t",
    "hy2://pw@example.com:443?insecure=1&sni=example.com#h",
    `vless://${UUID}@example.com:443?security=tls&sni=example.com&allowInsecure=1#v`,
    `vmess://${vmessJson}`,
  ];
  for (const uri of uris) {
    const node = parse(uri);
    assert.equal(getNodeCertVerification(node), "skipped", uri);
    assert.equal(tlsOf(node)?.insecure, true, uri);
  }
});

test("a certificate pin wins over insecure, so the node is pinned and the config verifies the pin", () => {
  const node = parse(`hy2://pw@example.com:443?insecure=1&pinSHA256=${PIN_HEX}#pinned`);
  assert.equal(getNodeCertVerification(node), "pinned");
  const tls = tlsOf(node);
  assert.equal(tls?.insecure, undefined);
  assert.ok(Array.isArray(tls?.certificate_sha256));
});

test("normal TLS is verified, Reality is reality, and non-TLS protocols are none", () => {
  assert.equal(
    getNodeCertVerification(parse("trojan://pw@example.com:443?sni=example.com#ok")),
    "verified",
  );
  assert.equal(
    getNodeCertVerification(parse("hy2://pw@example.com:443?sni=example.com#ok")),
    "verified",
  );
  assert.equal(
    getNodeCertVerification(parse(`vless://${UUID}@example.com:80?security=none#plain`)),
    "none",
  );
  assert.equal(
    getNodeCertVerification(parse("ss://YWVzLTEyOC1nY206cHc@example.com:8388#ss")),
    "none",
  );

  const reality = parse(
    `vless://${UUID}@example.com:443?security=reality&sni=www.example.com&fp=chrome&pbk=${"A".repeat(43)}&sid=ab&allowInsecure=1#r`,
  );
  assert.equal(getNodeCertVerification(reality), "reality");
});

test("a node missing its protocol options reports none instead of throwing", () => {
  const broken = {
    id: "x",
    tag: "x",
    name: "x",
    protocol: "trojan",
    server: "example.com",
    serverPort: 443,
    rawUri: "",
  } as ProxyNode;
  assert.equal(getNodeCertVerification(broken), "none");
});
