import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { pathToFileURL } from "node:url";

// Minimal DOM implementation sufficient for React 19 createRoot + StrictMode + events
function createPanelHarnessCode(mode: "development" | "production"): string {
  return `
import assert from "node:assert/strict";
import fs from "node:fs";
import { createRequire, registerHooks } from "node:module";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const ROOT = ${JSON.stringify(process.cwd())};
const requireFromRoot = createRequire(path.join(ROOT, "package.json"));
const ts = requireFromRoot("typescript");
const EXTENSIONS = [".ts", ".tsx", ".js", ".mjs"];

registerHooks({
  resolve(specifier, context, nextResolve) {
    if ((specifier.startsWith("./") || specifier.startsWith("../")) && !path.extname(specifier) && context.parentURL) {
      const parentDir = path.dirname(fileURLToPath(context.parentURL));
      for (const ext of EXTENSIONS) {
        const candidate = path.resolve(parentDir, specifier + ext);
        if (fs.existsSync(candidate) && fs.statSync(candidate).isFile()) {
          return nextResolve(pathToFileURL(candidate).href, context);
        }
      }
    }
    return nextResolve(specifier, context);
  },
  load(url, context, nextLoad) {
    if (url.endsWith(".tsx")) {
      const source = fs.readFileSync(fileURLToPath(url), "utf8");
      const out = ts.transpileModule(source, {
        fileName: fileURLToPath(url),
        compilerOptions: {
          module: ts.ModuleKind.ESNext,
          target: ts.ScriptTarget.ES2022,
          jsx: ts.JsxEmit.ReactJSX,
        },
      });
      return { format: "module", source: out.outputText, shortCircuit: true };
    }
    return nextLoad(url, context);
  },
});

// Minimal DOM shim for react-dom/client
class FakeEvent {
  constructor(type, opts = {}) {
    this.type = type;
    this.bubbles = Boolean(opts.bubbles);
    this.cancelable = Boolean(opts.cancelable);
    this.defaultPrevented = false;
    this.propagationStopped = false;
    this.target = null;
    this.currentTarget = null;
  }
  preventDefault() { this.defaultPrevented = true; }
  stopPropagation() { this.propagationStopped = true; }
}

class FakeNode {
  constructor(nodeType, nodeName) {
    this.nodeType = nodeType;
    this.nodeName = nodeName;
    this.parentNode = null;
    this.childNodes = [];
    this.ownerDocument = null;
    this._listeners = new Map();
  }
  get firstChild() { return this.childNodes[0] ?? null; }
  get lastChild() { return this.childNodes[this.childNodes.length - 1] ?? null; }
  get nextSibling() {
    if (!this.parentNode) return null;
    const idx = this.parentNode.childNodes.indexOf(this);
    return idx >= 0 && idx + 1 < this.parentNode.childNodes.length ? this.parentNode.childNodes[idx + 1] : null;
  }
  get previousSibling() {
    if (!this.parentNode) return null;
    const idx = this.parentNode.childNodes.indexOf(this);
    return idx > 0 ? this.parentNode.childNodes[idx - 1] : null;
  }
  appendChild(child) {
    if (child.parentNode) child.parentNode.removeChild(child);
    child.parentNode = this;
    child.ownerDocument = this.ownerDocument ?? this;
    this.childNodes.push(child);
    return child;
  }
  insertBefore(child, ref) {
    if (!ref) return this.appendChild(child);
    if (child.parentNode) child.parentNode.removeChild(child);
    const idx = this.childNodes.indexOf(ref);
    if (idx < 0) return this.appendChild(child);
    child.parentNode = this;
    child.ownerDocument = this.ownerDocument ?? this;
    this.childNodes.splice(idx, 0, child);
    return child;
  }
  removeChild(child) {
    const idx = this.childNodes.indexOf(child);
    if (idx >= 0) {
      this.childNodes.splice(idx, 1);
      child.parentNode = null;
    }
    return child;
  }
  addEventListener(type, fn) {
    if (!this._listeners.has(type)) this._listeners.set(type, new Set());
    this._listeners.get(type).add(fn);
  }
  removeEventListener(type, fn) {
    this._listeners.get(type)?.delete(fn);
  }
  dispatchEvent(ev) {
    ev.target = this;
    let cur = this;
    while (cur) {
      ev.currentTarget = cur;
      const set = cur._listeners.get(ev.type);
      if (set) {
        for (const fn of [...set]) fn.call(cur, ev);
      }
      if (!ev.bubbles || ev.propagationStopped) break;
      cur = cur.parentNode;
    }
    return !ev.defaultPrevented;
  }
  get textContent() {
    if (this.nodeType === 3) return this.nodeValue;
    return this.childNodes.map((c) => c.textContent).join("");
  }
  set textContent(v) {
    this.childNodes = [];
    if (v !== "" && v != null) {
      const t = new FakeText(String(v));
      t.ownerDocument = this.ownerDocument ?? this;
      this.appendChild(t);
    }
  }
}

class FakeText extends FakeNode {
  constructor(val) {
    super(3, "#text");
    this.nodeValue = String(val);
    this.data = this.nodeValue;
  }
  get textContent() { return this.nodeValue; }
  set textContent(v) { this.nodeValue = String(v); this.data = this.nodeValue; }
}

class FakeComment extends FakeNode {
  constructor(val) {
    super(8, "#comment");
    this.nodeValue = String(val);
  }
}

class FakeElement extends FakeNode {
  constructor(tag, ns = "http://www.w3.org/1999/xhtml") {
    super(1, tag.toUpperCase());
    this.tagName = tag.toUpperCase();
    this.namespaceURI = ns;
    this.attributes = new Map();
    this.style = { setProperty() {}, removeProperty() {} };
    this.disabled = false;
  }
  setAttribute(k, v) {
    const val = String(v);
    this.attributes.set(k, val);
    if (k === "disabled") this.disabled = true;
    if (k === "class") this.className = val;
  }
  setAttributeNS(_ns, k, v) { this.setAttribute(k, v); }
  getAttribute(k) { return this.attributes.get(k) ?? null; }
  removeAttribute(k) {
    this.attributes.delete(k);
    if (k === "disabled") this.disabled = false;
  }
  hasAttribute(k) { return this.attributes.has(k); }
  contains(other) {
    let cur = other;
    while (cur) {
      if (cur === this) return true;
      cur = cur.parentNode;
    }
    return false;
  }
  querySelectorAll() { return []; }
  getBoundingClientRect() { return { top: 0, left: 0, width: 0, height: 0, right: 0, bottom: 0 }; }
  focus() { if (this.ownerDocument) this.ownerDocument.activeElement = this; }
  click() {
    if (this.disabled) return;
    this.dispatchEvent(new FakeEvent("click", { bubbles: true, cancelable: true }));
  }
}

class FakeDocument extends FakeNode {
  constructor() {
    super(9, "#document");
    this.ownerDocument = this;
    this.nodeType = 9;
    this.documentElement = new FakeElement("html");
    this.body = new FakeElement("body");
    this.head = new FakeElement("head");
    this.documentElement.ownerDocument = this;
    this.body.ownerDocument = this;
    this.head.ownerDocument = this;
    this.documentElement.appendChild(this.head);
    this.documentElement.appendChild(this.body);
    this.activeElement = this.body;
    this.defaultView = null;
  }
  createElement(tag) {
    const el = new FakeElement(tag);
    el.ownerDocument = this;
    return el;
  }
  createElementNS(ns, tag) {
    const el = new FakeElement(tag, ns);
    el.ownerDocument = this;
    return el;
  }
  createTextNode(val) {
    const t = new FakeText(val);
    t.ownerDocument = this;
    return t;
  }
  createComment(val) {
    const c = new FakeComment(val);
    c.ownerDocument = this;
    return c;
  }
  getElementById() { return null; }
}

const doc = new FakeDocument();
const win = {
  document: doc,
  Event: FakeEvent,
  MouseEvent: FakeEvent,
  Node: FakeNode,
  Element: FakeElement,
  HTMLElement: FakeElement,
  SVGElement: FakeElement,
  HTMLIFrameElement: class {},
  navigator: { userAgent: "node-test" },
  location: { href: "http://localhost/" },
  addEventListener() {},
  removeEventListener() {},
  getComputedStyle() { return { getPropertyValue: () => "" }; },
  setTimeout,
  clearTimeout,
  requestAnimationFrame: (cb) => setTimeout(cb, 0),
  cancelAnimationFrame: (id) => clearTimeout(id),
  __TAURI_INTERNALS__: {
    invoke: null,
  },
};
doc.defaultView = win;
globalThis.window = win;
globalThis.document = doc;
globalThis.HTMLElement = FakeElement;
globalThis.SVGElement = FakeElement;
globalThis.Element = FakeElement;
globalThis.Node = FakeNode;
globalThis.Event = FakeEvent;
globalThis.IS_REACT_ACT_ENVIRONMENT = true;

function findButtons(root) {
  const out = [];
  const walk = (n) => {
    if (n.nodeType === 1 && n.tagName === "BUTTON") out.push(n);
    for (const c of n.childNodes) walk(c);
  };
  walk(root);
  return out;
}

function findButtonByText(root, label) {
  return findButtons(root).find((b) => b.textContent.trim().includes(label)) ?? null;
}

function makePortsEmpty() {
  return {
    managedCoreRunning: false,
    managedCorePidKnown: false,
    ipv4TableStatus: "ok",
    ipv4TableReason: null,
    ipv6TableStatus: "ok",
    ipv6TableReason: null,
    resampledForStability: false,
    listeners: [],
    truncated: false,
  };
}

function makeDefaultSummary(group) {
  const emptyEnv = {
    httpProxy: { set: false, targetKind: "unset", schemeCategory: "none", hasCredentials: false, hasProtocolMap: false },
    httpsProxy: { set: false, targetKind: "unset", schemeCategory: "none", hasCredentials: false, hasProtocolMap: false },
    allProxy: { set: false, targetKind: "unset", schemeCategory: "none", hasCredentials: false, hasProtocolMap: false },
    noProxy: { set: false, entryCount: 0 },
  };
  switch (group) {
    case "proxy":
      return {
        wininet: {
          status: "ok", reasonCode: null, flagsReadable: true, manualEnabled: false,
          manualTargetKind: "unset", hasCredentials: false, hasProtocolMap: false,
          protocolTargets: [], schemeCategory: "none", bypassPresent: false, bypassCount: 0,
          pacUrlConfigured: false, pacFlagEnabled: false, autoDetectEnabled: false,
        },
        winhttp: {
          status: "ok", reasonCode: null, accessType: "no_proxy", targetKind: "unset",
          hasCredentials: false, hasProtocolMap: false, schemeCategory: "none",
          bypassPresent: false, bypassCount: 0,
        },
        processEnv: emptyEnv,
        userEnv: { status: "ok", reasonCode: null, vars: emptyEnv },
      };
    case "ports":
      return makePortsEmpty();
    case "adapters":
      return { adapterCount: 0, upAdapterCount: 0, truncated: false, retriesUsed: 0, adapters: [] };
    case "hosts":
      return {
        fileEmpty: true, mappingCount: 0, localhostMappingCount: 0, commentLineCount: 0,
        invalidLineCount: 0, multiAddressGroupCount: 0, conflictLineNumbers: [],
        conflictLinesTruncated: false, truncated: false,
      };
    case "time":
      return {
        syncType: "ntp",
        ntpConfig: { configured: true, serverCount: 1, category: "microsoft_default" },
        serviceStart: "manual", serviceStatus: "ok", serviceReason: null,
        serviceRuntime: "running", currentSourceCategory: "ntp_server",
        lastSyncStatus: "ok", lastSyncIso: null, lastSyncTimeKind: "local", lastSyncDisplay: "2026-12-27 01:20:30",
      };
    case "certs":
      return {
        currentUserCount: 1, currentUserStatus: "ok", currentUserReason: null,
        localMachineCount: 1, localMachineStatus: "ok", localMachineReason: null,
        deduplicatedTotal: 1, overlapCount: 1, publicRootBaselineStatus: "unverified", truncated: false,
      };
    case "system":
      return {
        osFamily: "windows", osDisplayVersion: "Windows 11", buildNumber: 26100,
        sessionType: "local", rdpSetting: "disabled",
      };
    case "security":
      return {
        secureBoot: { status: "ok", reasonCode: null, state: "enabled", source: "registry_config" },
        defender: { status: "ok", reasonCode: null, configState: "realtime_not_disabled_in_config", serviceStart: "auto", realtimeState: "unknown", source: "registry_config" },
        bitlocker: { status: "unavailable", reasonCode: "access_denied", protectionState: "unknown", source: "unavailable" },
      };
  }
}

const React = requireFromRoot("react");
const { flushSync } = requireFromRoot("react-dom");
const { createRoot } = requireFromRoot("react-dom/client");
const { createEnvProbeCoordinator } = await import(pathToFileURL(path.join(ROOT, "src/lib/envCheck.ts")).href);
const { DEFAULT_DIAGNOSTIC_GROUPS } = await import(pathToFileURL(path.join(ROOT, "src/lib/systemDiagnostics.ts")).href);
const { SystemDiagnosticsPanel } = await import(pathToFileURL(path.join(ROOT, "src/components/SystemDiagnosticsPanel.tsx")).href);

const invoked = [];
let pendingCalls = [];
let modeResolveImmediate = true;

win.__TAURI_INTERNALS__.invoke = (cmd, args) => {
  assert.equal(cmd, "run_system_diagnostics_group");
  const group = args.group;
  invoked.push(group);
  if (modeResolveImmediate) {
    return Promise.resolve({
      group,
      sampledAt: Date.now(),
      readStatus: "ok",
      reasonCode: null,
      summary: makeDefaultSummary(group),
      queueWaitMs: 0,
      durationMs: 1,
    });
  }
  return new Promise((resolve, reject) => {
    pendingCalls.push({ group, resolve, reject });
  });
};

const container = doc.createElement("div");
doc.body.appendChild(container);
const root = createRoot(container);
const ctxCoord = createEnvProbeCoordinator();

const offlineCtx = {
  connected: false,
  effectiveConfigConfirmed: false,
  outboundUnconfirmed: false,
  effectiveSysProxy: null,
  effectiveTunMode: null,
  httpDateClock: null,
};
const onlineCtx = {
  connected: true,
  effectiveConfigConfirmed: true,
  outboundUnconfirmed: false,
  effectiveSysProxy: true,
  effectiveTunMode: false,
  httpDateClock: null,
};

let mountInvokedCount = -1;
let layoutClickCount = 0;

function ParentLayoutClickHarness(props) {
  const clickedRef = React.useRef(false);
  React.useLayoutEffect(() => {
    if (clickedRef.current) return;
    clickedRef.current = true;
    mountInvokedCount = invoked.length;
    const startBtn = findButtonByText(container, "开始检查");
    assert.ok(startBtn, "start button must be committed before parent useLayoutEffect runs");
    assert.equal(startBtn.disabled, false, "start button must be enabled during parent useLayoutEffect");
    layoutClickCount += 1;
    startBtn.click();
  }, []);
  return React.createElement(SystemDiagnosticsPanel, props);
}

function renderPanel(contextKey, compareContext, invalidationToken = 0) {
  const props = {
    contextKey,
    compareContext,
    contextCoordinator: ctxCoord,
    invalidationToken,
  };
  return ${mode === "development" ? "React.createElement(React.StrictMode, null, React.createElement(SystemDiagnosticsPanel, props))" : "React.createElement(ParentLayoutClickHarness, props)"};
}

function commitSync(fn) {
  flushSync(() => {
    fn();
  });
}

async function waitUntil(pred, label, timeoutMs = 2000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (pred()) return;
    await new Promise((r) => setTimeout(r, 5));
  }
  assert.fail("Timed out waiting for: " + label + "\\nCurrent text: " + container.textContent);
}

async function flushAsyncMockQueue(maxTurns = 20) {
  for (let turn = 0; turn < maxTurns; turn += 1) {
    if (pendingCalls.length === 0) {
      await Promise.resolve();
      await Promise.resolve();
      if (pendingCalls.length === 0) return;
    }
    const batch = pendingCalls.splice(0);
    for (const item of batch) {
      item.resolve({
        group: item.group,
        sampledAt: Date.now(),
        readStatus: "ok",
        reasonCode: null,
        summary: makeDefaultSummary(item.group),
        queueWaitMs: 0,
        durationMs: 1,
      });
    }
    await new Promise((r) => setTimeout(r, 0));
  }
  assert.fail("Async mock IPC queue did not drain within " + maxTurns + " turns");
}

const isDev = ${JSON.stringify(mode)} === "development";
if (!isDev) {
  globalThis.IS_REACT_ACT_ENVIRONMENT = false;
  // Deterministic reproduction: click "开始检查" inside a parent component's useLayoutEffect.
  // Child passive useEffect has NOT executed yet at this point; child useLayoutEffect HAS executed.
  modeResolveImmediate = false;

  commitSync(() => {
    root.render(renderPanel("0|rule|direct|auto||0", offlineCtx, 0));
  });

  await flushAsyncMockQueue();
  assert.equal(mountInvokedCount, 0, "mount must invoke 0 IPC calls before first click");
  assert.equal(layoutClickCount, 1, "parent useLayoutEffect must click start button exactly once");
  assert.equal(
    invoked.length,
    7,
    "expected exactly 7 default group calls after single click in parent useLayoutEffect (mount=" +
      mountInvokedCount +
      ", clicks=" +
      layoutClickCount +
      ", invoked=" +
      invoked.length +
      ")",
  );
  assert.deepEqual(
    [...invoked].sort(),
    [...DEFAULT_DIAGNOSTIC_GROUPS].sort(),
    "invoked groups must match the exact 7 default groups",
  );
  assert.equal(invoked.includes("security"), false, "security must not run in default batch");

  await waitUntil(
    () => container.textContent.includes("未连接，7890 与 9090 当前空闲"),
    "offline ports idle rendered after async queue drained",
  );
  modeResolveImmediate = true;
} else {
  // Dev StrictMode test runs separately to verify symmetric double-mount lifecycle.
  await React.act(async () => {
    root.render(renderPanel("0|rule|direct|auto||0", offlineCtx, 0));
  });
  assert.equal(invoked.length, 0, "mount must not invoke any IPC");

  const startBtn = findButtonByText(container, "开始检查");
  assert.ok(startBtn, "start button must exist");
  assert.equal(startBtn.disabled, false, "start button must be enabled on first commit");
  await React.act(async () => {
    startBtn.click();
  });
  await waitUntil(
    () => invoked.length === 7 && container.textContent.includes("未连接，7890 与 9090 当前空闲"),
    "exactly 7 default group calls and offline ports idle rendered",
  );
  assert.equal(invoked.length, 7, "expected exactly 7 default group calls in ${mode}");
  assert.deepEqual(
    [...invoked].sort(),
    [...DEFAULT_DIAGNOSTIC_GROUPS].sort(),
    "invoked groups must match the exact 7 default groups",
  );
  assert.equal(invoked.includes("security"), false, "security must not run in default batch");
}

const timeRowBtn = findButtons(container).find((b) => b.textContent.includes("时间服务"));
assert.ok(timeRowBtn, "time row button must exist");
if (isDev && typeof React.act === "function") {
  await React.act(async () => {
    timeRowBtn.click();
  });
} else {
  commitSync(() => {
    timeRowBtn.click();
  });
}
await waitUntil(
  () => container.textContent.includes("2026-12-27 01:20:30（本机时间）"),
  "local time rendered",
);
assert.doesNotMatch(container.textContent, /2026-12-27 01:20:30.*UTC/);

// 3. Expand security section: still 0 extra IPC calls until button clicked
const secToggle = findButtonByText(container, "可选系统安全状态");
assert.ok(secToggle, "security toggle must exist");
if (isDev && typeof React.act === "function") {
  await React.act(async () => {
    secToggle.click();
  });
} else {
  commitSync(() => {
    secToggle.click();
  });
}
assert.equal(invoked.length, 7, "expanding security must not invoke IPC");
const readSecBtn = findButtonByText(container, "读取安全状态");
assert.ok(readSecBtn, "read security button must exist");
if (isDev && typeof React.act === "function") {
  await React.act(async () => {
    readSecBtn.click();
  });
} else {
  commitSync(() => {
    readSecBtn.click();
  });
}
assert.equal(invoked.length, 8, "clicking read security must invoke security group");
assert.equal(invoked[7], "security");
await waitUntil(
  () => container.textContent.includes("已读取可选安全状态配置摘要"),
  "security summary rendered",
);

// 4. Bug #3: switch offline -> connected, then retry ONLY hosts
if (isDev && typeof React.act === "function") {
  await React.act(async () => {
    root.render(renderPanel("1|rule|sys|node-a||1", onlineCtx, 0));
  });
} else {
  commitSync(() => {
    root.render(renderPanel("1|rule|sys|node-a||1", onlineCtx, 0));
  });
}
const afterSwitchText = container.textContent;
assert.doesNotMatch(afterSwitchText, /未连接，7890 与 9090 当前空闲/, "invalidated ports must not pretend to be offline idle after context switch");
assert.doesNotMatch(afterSwitchText, /已读取可选安全状态配置摘要/, "invalidated security must not pretend to be current after context switch");
assert.match(afterSwitchText, /已失效/, "panel must show invalidated state after context switch");

const retryHostsBtn = findButtonByText(container, "重试Hosts") ?? findButtons(container).find((b) => b.getAttribute("aria-label") === "重试Hosts");
assert.ok(retryHostsBtn, "retry Hosts button must exist");
if (isDev && typeof React.act === "function") {
  await React.act(async () => {
    retryHostsBtn.click();
  });
} else {
  commitSync(() => {
    retryHostsBtn.click();
  });
}
await waitUntil(
  () => container.textContent.includes("7 项已失效"),
  "summary badge shows 7 invalidated groups after retrying only Hosts",
);
assert.doesNotMatch(container.textContent, /未连接，7890 与 9090 当前空闲/, "after retrying only Hosts, stale offline ports must NOT reappear as idle");
assert.doesNotMatch(container.textContent, /已读取可选安全状态配置摘要/, "after retrying only Hosts, stale security must NOT reappear as current");

// 5. Cancel during in-flight retry must invalidate and ignore late response
modeResolveImmediate = false;
pendingCalls = [];
const retryPortsBtn = findButtons(container).find((b) => b.getAttribute("aria-label") === "重试本地端口");
assert.ok(retryPortsBtn);
if (isDev && typeof React.act === "function") {
  await React.act(async () => {
    retryPortsBtn.click();
  });
} else {
  commitSync(() => {
    retryPortsBtn.click();
  });
}
const cancelBtn = findButtonByText(container, "取消");
assert.ok(cancelBtn, "cancel button must exist while running");
if (isDev && typeof React.act === "function") {
  await React.act(async () => {
    cancelBtn.click();
  });
} else {
  commitSync(() => {
    cancelBtn.click();
  });
}
if (isDev && typeof React.act === "function") {
  await React.act(async () => {
    for (const p of pendingCalls) {
      p.resolve({
        group: p.group,
        sampledAt: Date.now(),
        readStatus: "ok",
        reasonCode: null,
        summary: makeDefaultSummary(p.group),
      });
    }
    await Promise.resolve();
  });
} else {
  for (const p of pendingCalls) {
    p.resolve({
      group: p.group,
      sampledAt: Date.now(),
      readStatus: "ok",
      reasonCode: null,
      summary: makeDefaultSummary(p.group),
    });
  }
  await Promise.resolve();
  await Promise.resolve();
  commitSync(() => {});
}
assert.doesNotMatch(container.textContent, /未连接，7890 与 9090 当前空闲/, "cancelled retry must not render stale offline idle");

if (isDev && typeof React.act === "function") {
  await React.act(async () => {
    root.unmount();
  });
} else {
  commitSync(() => {
    root.unmount();
  });
}
console.log("PANEL_OK_" + ${JSON.stringify(mode)});
`;
}

function runPanelScenario(mode: "development" | "production") {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), `laynet-panel-${mode}-`));
  const scriptPath = path.join(dir, "runner.mjs");
  fs.writeFileSync(scriptPath, createPanelHarnessCode(mode), "utf8");
  try {
    return spawnSync(process.execPath, [scriptPath], {
      cwd: process.cwd(),
      env: { ...process.env, NODE_ENV: mode },
      encoding: "utf8",
      timeout: 20_000,
    });
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
    void pathToFileURL;
  }
}

test("SystemDiagnosticsPanel works under React 19 StrictMode (dev) and handles invalidation/cancel without stale offline idle", () => {
  const res = runPanelScenario("development");
  assert.equal(
    res.status,
    0,
    `StrictMode dev panel test failed:\nSTDOUT:\n${res.stdout}\nSTDERR:\n${res.stderr}`,
  );
  assert.match(res.stdout, /PANEL_OK_development/);
});

test("SystemDiagnosticsPanel works in React 19 production mode and invokes exactly 7 default groups on click", () => {
  const res = runPanelScenario("production");
  assert.equal(
    res.status,
    0,
    `Production panel test failed:\nSTDOUT:\n${res.stdout}\nSTDERR:\n${res.stderr}`,
  );
  assert.match(res.stdout, /PANEL_OK_production/);
});
