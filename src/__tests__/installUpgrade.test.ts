import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import type { StateStorage } from "zustand/middleware";
import {
  describeCoreFailure,
  ELEVATED_ORPHAN_MESSAGE,
  FOREIGN_PORT_HELD_MESSAGE,
  LAYNET_PORT_HELD_MESSAGE,
  ORPHAN_CORE_ELEVATED,
} from "../lib/coreConnectFailure";
import { APP_VERSION } from "../lib/diagnosticReport";
import { parseSingleShareUri } from "../lib/uriParser";
import { createAppStore } from "../store/useAppStore";
import type { CoreApplyResult, LaunchContext } from "../types/proxy";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");
const NODE_URI =
  "vless://11111111-1111-1111-1111-111111111111@v.example:443?type=ws&path=/ws1#N1";

class MemoryStorage implements StateStorage {
  private map = new Map<string, string>();
  getItem(name: string): string | null {
    return this.map.get(name) ?? null;
  }
  setItem(name: string, value: string): void {
    this.map.set(name, value);
  }
  removeItem(name: string): void {
    this.map.delete(name);
  }
}

function readPackageVersion(file: string): string {
  const raw = fs.readFileSync(path.join(ROOT, file), "utf8");
  if (file.endsWith(".toml")) {
    const matched = raw.match(/\[package\][\s\S]*?^version\s*=\s*"([^"]+)"/m);
    assert.ok(matched, `${file} is missing [package] version`);
    return matched[1];
  }
  const parsed = JSON.parse(raw) as { version?: string };
  assert.equal(typeof parsed.version, "string");
  return parsed.version as string;
}

test("package, tauri, and cargo versions stay in sync at 0.1.3", () => {
  const pkg = readPackageVersion("package.json");
  const tauri = readPackageVersion("src-tauri/tauri.conf.json");
  const cargo = readPackageVersion("src-tauri/Cargo.toml");
  assert.equal(pkg, "0.1.3");
  assert.equal(tauri, pkg);
  assert.equal(cargo, pkg);
  assert.equal(APP_VERSION, pkg);

  const tauriConf = JSON.parse(
    fs.readFileSync(path.join(ROOT, "src-tauri/tauri.conf.json"), "utf8"),
  ) as {
    bundle: {
      targets: string[] | string;
      windows: { nsis: { installMode: string; installerHooks: string } };
    };
  };
  assert.deepEqual(tauriConf.bundle.targets, ["nsis"]);
  assert.equal(tauriConf.bundle.windows.nsis.installMode, "perMachine");
  assert.equal(
    tauriConf.bundle.windows.nsis.installerHooks,
    "./windows/hooks.nsh",
  );
  const hooks = fs.readFileSync(
    path.join(ROOT, "src-tauri/windows/hooks.nsh"),
    "utf8",
  );
  const uninstall = hooks.slice(hooks.indexOf("NSIS_HOOK_PREUNINSTALL"));
  const postInstall = hooks.slice(
    hooks.indexOf("NSIS_HOOK_POSTINSTALL"),
    hooks.indexOf("NSIS_HOOK_PREUNINSTALL"),
  );
  assert.match(uninstall, /\$\{If\}\s+\$UpdateMode\s+<>\s+1[\s\S]*schtasks\.exe"?\s+\/Delete\s+\/TN\s+"LayNetService"\s+\/F/);
  assert.doesNotMatch(postInstall, /schtasks\.exe"?\s+\/Delete/);
});

test("core failure codes map to distinct prompts and never a ready-timeout", () => {
  const elevated = describeCoreFailure(
    `${ORPHAN_CORE_ELEVATED}: 检测到以管理员权限运行的旧内核，请以管理员身份重新打开 LayNet 或注销后重试`,
  );
  assert.equal(elevated.offerElevate, true);
  assert.equal(elevated.message, ELEVATED_ORPHAN_MESSAGE);
  assert.doesNotMatch(elevated.message, /就绪超时/);
  assert.doesNotMatch(elevated.message, /已连接/);

  const leftover = describeCoreFailure(
    "laynet_core_port_held: 检测到 LayNet 残留内核仍占用本地端口，请结束该进程后重试",
  );
  assert.equal(leftover.offerElevate, false);
  assert.equal(leftover.message, LAYNET_PORT_HELD_MESSAGE);

  const foreign = describeCoreFailure(
    "foreign_port_held: 本地端口已被其他程序占用，请先关闭冲突客户端后重试",
  );
  assert.equal(foreign.message, FOREIGN_PORT_HELD_MESSAGE);
  assert.notEqual(foreign.message, leftover.message);

  const legacyForeign = describeCoreFailure(
    "本地代理端口 (127.0.0.1:7890) 已被其他代理软件占用，请先关闭冲突客户端后重试",
  );
  assert.equal(legacyForeign.message, FOREIGN_PORT_HELD_MESSAGE);
  assert.equal(legacyForeign.offerElevate, false);
});

test("orphan_core_elevated keeps the app disconnected and offers admin relaunch without forcing TUN", async () => {
  const elevateOptions: Array<{ enableTun?: boolean } | undefined> = [];
  const app = createAppStore({
    storage: new MemoryStorage(),
    applyLayNetCoreConfig: async () =>
      ({
        status: "failed",
        configPath: null,
        failureStage: "startup",
        error:
          "orphan_core_elevated: 检测到以管理员权限运行的旧内核，请以管理员身份重新打开 LayNet 或注销后重试",
        rollbackError: null,
        runningAfter: false,
      }) satisfies CoreApplyResult,
    stopLayNetCore: async () => {},
    elevateForTun: async (opts) => {
      elevateOptions.push(opts);
    },
    syncTrayState: async () => {},
  });
  try {
    const node = parseSingleShareUri(NODE_URI);
    assert.ok(node);
    app.useStore.setState({ nodes: [node], tunMode: false, sysProxy: true });
    await app.useStore.getState().connectCore();
    const state = app.useStore.getState();
    assert.equal(state.connected, false);
    assert.equal(state.connecting, false);
    assert.equal(state.elevatedOrphanBlocked, true);
    assert.equal(state.toasts.at(-1)?.type, "error");
    assert.equal(state.toasts.at(-1)?.message, ELEVATED_ORPHAN_MESSAGE);
    assert.doesNotMatch(state.toasts.at(-1)?.message ?? "", /已连接/);
    assert.doesNotMatch(state.toasts.at(-1)?.message ?? "", /就绪超时/);

    await state.relaunchForElevatedOrphan();
    assert.deepEqual(elevateOptions, [{ enableTun: false }]);
    const afterElevate = app.useStore.getState();
    assert.equal(afterElevate.connected, false);
    assert.equal(afterElevate.tunMode, false);
    assert.equal(afterElevate.sysProxy, true);
    assert.equal(afterElevate.lastConnected, true);
  } finally {
    app.dispose();
  }
});

test("cold start surfaces an elevated orphan, skips duplicate auto-restore connect, and preserves TUN/lastConnected", async () => {
  let applyCalls = 0;
  const elevateOptions: Array<{ enableTun?: boolean } | undefined> = [];
  const launch: LaunchContext = {
    silent: false,
    relaunchTun: false,
    isAdmin: false,
    sysProxyEnabled: false,
    preferredSysProxy: true,
    coreRunning: false,
    routingMode: "rule",
    tunMode: false,
    isColdStart: true,
    pendingExitError: `orphan_core_elevated: ${ELEVATED_ORPHAN_MESSAGE}`,
  };
  const app = createAppStore({
    storage: new MemoryStorage(),
    getLaunchContext: async () => launch,
    applyLayNetCoreConfig: async () => {
      applyCalls += 1;
      throw new Error("should not auto-restore connect while blocked by elevated orphan");
    },
    elevateForTun: async (opts) => {
      elevateOptions.push(opts);
    },
    syncTrayState: async () => {},
  });
  try {
    const node = parseSingleShareUri(NODE_URI);
    assert.ok(node);
    app.useStore.setState({
      nodes: [node],
      tunMode: true,
      sysProxy: false,
      lastConnected: true,
      autoRestoreConnect: true,
    });
    await app.useStore.getState().initializeApp();
    const state = app.useStore.getState();
    assert.equal(applyCalls, 0);
    assert.equal(state.connected, false);
    assert.equal(state.elevatedOrphanBlocked, true);
    assert.equal(state.tunMode, true);
    assert.equal(state.sysProxy, false);
    assert.equal(state.lastConnected, true);
    assert.equal(state.toasts.length, 1);
    assert.equal(state.toasts[0]?.message, ELEVATED_ORPHAN_MESSAGE);
    assert.doesNotMatch(
      state.toasts.map((item) => item.message).join("\n"),
      /已连接/,
    );

    await state.relaunchForElevatedOrphan();
    assert.deepEqual(elevateOptions, [{ enableTun: false }]);
    assert.equal(app.useStore.getState().tunMode, true);
    assert.equal(app.useStore.getState().lastConnected, true);
  } finally {
    app.dispose();
  }
});
