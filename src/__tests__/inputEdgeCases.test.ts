import assert from "node:assert/strict";
import test from "node:test";
import { parseCustomRuleEntries } from "../lib/configBuilder";
import { createAppStore } from "../store/useAppStore";

const storage = {
  getItem: () => null,
  setItem: () => undefined,
  removeItem: () => undefined,
};

test("pasting the same share link twice in one batch imports it once", async () => {
  const link = "trojan://pw@a.example:443?sni=a.example#A";
  const app = createAppStore({ storage });
  try {
    const count = await app.useStore.getState().importRawLinks(`${link}\n${link}`);
    assert.equal(count, 1);
    assert.equal(app.useStore.getState().nodes.length, 1);

    await app.useStore.getState().importRawLinks(link);
    assert.equal(app.useStore.getState().nodes.length, 1);
  } finally {
    app.dispose();
  }
});

test("custom rules convert Chinese domains to punycode instead of dropping them", () => {
  const values = (text: string) =>
    parseCustomRuleEntries(text).map((entry) => [entry.kind, entry.value]);

  assert.deepEqual(values("例子.中国"), [["domain_suffix", "xn--fsqu00a.xn--fiqs8s"]]);
  assert.deepEqual(values("*.例子.中国"), [["domain_suffix", "xn--fsqu00a.xn--fiqs8s"]]);
  assert.deepEqual(values("full:例子.中国"), [["domain", "xn--fsqu00a.xn--fiqs8s"]]);
  assert.deepEqual(values("https://例子.中国/path"), [["domain_suffix", "xn--fsqu00a.xn--fiqs8s"]]);
  assert.deepEqual(values("Example.COM"), [["domain_suffix", "example.com"]]);
});
