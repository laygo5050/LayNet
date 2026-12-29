import { invoke } from "@tauri-apps/api/core";
import type { Vpn365Endpoint } from "./vpn365";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import { isEnabled as isAutostartEnabled } from "@tauri-apps/plugin-autostart";
import {
  readText as readClipboardPlugin,
  writeText as writeClipboardPlugin,
} from "@tauri-apps/plugin-clipboard-manager";
import type {
  CoreApplyRequest,
  CoreApplyResult,
  LaunchContext,
  RoutingMode,
  SystemEnvInfo,
} from "../types/proxy";
import type {
  DiagnosticGroupEnvelope,
  DiagnosticGroupId,
} from "./systemDiagnostics";

export function isTauriRuntime(): boolean {
  return typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
}

export async function getVpn365Endpoint(): Promise<Vpn365Endpoint | null> {
  if (!isTauriRuntime()) return null;
  return invoke<Vpn365Endpoint | null>("get_vpn365_endpoint");
}

export async function getLaunchContext(): Promise<LaunchContext> {
  if (!isTauriRuntime()) {
    return {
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
    };
  }
  return invoke<LaunchContext>("get_launch_context");
}

/**
 * 前端完成证书指纹筛选后，才允许托盘复用磁盘上的 running-config。
 * `discardSaved` 为真时先删除旧配置，避免升级后的静默恢复或无窗口重连绕过检查。
 */
export async function settleCachedCoreConfig(
  discardSaved: boolean,
  expectedConfig?: string,
): Promise<void> {
  if (!isTauriRuntime()) return;
  await invoke("settle_cached_core_config", { discardSaved, expectedConfig });
}

export async function releaseWindowToTray(): Promise<void> {
  if (!isTauriRuntime()) return;
  try {
    await invoke("release_window_to_tray");
  } catch {
    // ignore
  }
}

export async function applyLayNetCoreConfig(
  request: CoreApplyRequest,
): Promise<CoreApplyResult> {
  if (!isTauriRuntime()) {
    throw new Error("当前处于纯浏览器预览环境，请在 Tauri 桌面环境中启动内核");
  }
  return invoke<CoreApplyResult>("apply_core_config", { request });
}

export async function stopLayNetCore(options?: {
  releaseGuard?: boolean;
}): Promise<void> {
  if (!isTauriRuntime()) return;
  await invoke("disconnect_laynet_core", {
    releaseGuard: options?.releaseGuard ?? false,
  });
}

export async function getLeakGuardStatus(): Promise<{
  armed: boolean;
  intercepting: boolean;
}> {
  if (!isTauriRuntime()) return { armed: false, intercepting: false };
  return invoke("get_leak_guard_status");
}

export async function setLeakGuardEnabled(enabled: boolean): Promise<{
  armed: boolean;
  intercepting: boolean;
}> {
  if (!isTauriRuntime()) return { armed: false, intercepting: false };
  return invoke("set_leak_guard_enabled", { enabled });
}

export async function releaseLeakGuard(): Promise<{
  armed: boolean;
  intercepting: boolean;
}> {
  if (!isTauriRuntime()) return { armed: false, intercepting: false };
  return invoke("release_leak_guard");
}

export async function showMainWindow(): Promise<void> {
  if (!isTauriRuntime()) return;
  await invoke("show_main_window_cmd");
}

export async function setWindowsSystemProxy(
  enable: boolean,
  port = 7890,
): Promise<void> {
  if (!isTauriRuntime()) return;
  await invoke("set_sys_proxy", { enable, port });
}

export async function getSysProxyState(): Promise<{
  enabled: boolean;
  server: string;
}> {
  if (!isTauriRuntime()) {
    return { enabled: false, server: "" };
  }
  try {
    return await invoke<{ enabled: boolean; server: string }>(
      "get_sys_proxy_state",
    );
  } catch {
    return { enabled: false, server: "" };
  }
}

export async function checkAdminPrivilege(): Promise<boolean> {
  if (!isTauriRuntime()) return false;
  return invoke<boolean>("check_admin_privilege");
}

export async function elevateForTun(options?: {
  enableTun?: boolean;
}): Promise<void> {
  if (!isTauriRuntime()) {
    throw new Error("非桌面环境不支持 UAC 提权");
  }
  await invoke("elevate_for_tun", {
    enableTun: options?.enableTun ?? true,
  });
}

export async function syncTrayState(payload: {
  connected: boolean;
  sysProxy: boolean;
  tunMode: boolean;
  routingMode: RoutingMode;
  activeNode?: string;
  selectedOutboundTag?: string | null;
  terminalShell?: "powershell" | "cmd";
  leakGuard?: boolean;
  exitLock?: boolean;
  strictPrivacy?: boolean;
}): Promise<void> {
  if (!isTauriRuntime()) return;
  try {
    await invoke("sync_tray_state", { payload });
  } catch {
    // ignore tray sync error
  }
}

export async function fetchSubscriptionText(url: string): Promise<{
  body: string;
  subscriptionUserinfo: string | null;
}> {
  if (isTauriRuntime()) {
    return invoke<{ body: string; subscriptionUserinfo: string | null }>(
      "fetch_raw_text",
      { url },
    );
  }
  const res = await fetch(url);
  if (!res.ok) {
    throw new Error(`HTTP ${res.status}`);
  }
  return {
    body: await res.text(),
    subscriptionUserinfo: res.headers.get("subscription-userinfo"),
  };
}

export async function readClipboardText(): Promise<string> {
  if (isTauriRuntime()) {
    try {
      return await readClipboardPlugin();
    } catch {
      // fallback to browser API
    }
  }
  return navigator.clipboard.readText();
}

export async function writeClipboardText(text: string): Promise<void> {
  if (isTauriRuntime()) {
    try {
      await writeClipboardPlugin(text);
      return;
    } catch {
      // fallback to browser API
    }
  }
  await navigator.clipboard.writeText(text);
}

export interface AutostartState {
  enabled: boolean;
  scheduledTask: boolean;
  portable: boolean;
}

export async function getAutostartStatus(): Promise<boolean> {
  if (!isTauriRuntime()) return false;
  try {
    const state = await getAutostartState();
    return state.enabled;
  } catch {
    try {
      return await isAutostartEnabled();
    } catch {
      return false;
    }
  }
}

export async function getAutostartState(): Promise<AutostartState> {
  if (!isTauriRuntime()) {
    return { enabled: false, scheduledTask: false, portable: false };
  }
  return invoke<AutostartState>("get_autostart_state");
}

export async function reconcileAutostart(tunEnabled: boolean): Promise<AutostartState> {
  if (!isTauriRuntime()) {
    return { enabled: false, scheduledTask: false, portable: false };
  }
  return invoke<AutostartState>("reconcile_autostart", { tunEnabled });
}

export async function setAutostartEnabled(
  enabled: boolean,
  tunEnabled: boolean,
): Promise<AutostartState> {
  if (!isTauriRuntime()) {
    return { enabled, scheduledTask: false, portable: false };
  }
  return invoke<AutostartState>("set_autostart_enabled", { enabled, tunEnabled });
}

export async function setAutostartStatus(enable: boolean): Promise<void> {
  if (!isTauriRuntime()) return;
  await setAutostartEnabled(enable, false);
}

export async function subscribeTauriEvent<T>(
  eventName: string,
  handler: (payload: T) => void,
): Promise<UnlistenFn> {
  if (!isTauriRuntime()) {
    return () => {};
  }
  return listen<T>(eventName, (ev) => handler(ev.payload));
}

export function buildTerminalProxyCommand(shell: "powershell" | "cmd" = "powershell"): string {
  if (shell === "cmd") {
    return 'set HTTP_PROXY=http://127.0.0.1:7890&& set HTTPS_PROXY=http://127.0.0.1:7890&& set ALL_PROXY=socks5://127.0.0.1:7890';
  }
  return '$env:HTTP_PROXY="http://127.0.0.1:7890"; $env:HTTPS_PROXY="http://127.0.0.1:7890"; $env:ALL_PROXY="socks5://127.0.0.1:7890"';
}

export interface ProxyProbeResult {
  body: string;
  serverDate: string | null;
}

export async function fetchTextViaProxy(url: string): Promise<string> {
  if (isTauriRuntime()) {
    return invoke<string>("fetch_proxy_text", { url });
  }
  const res = await fetch(url);
  if (!res.ok) {
    throw new Error(`HTTP ${res.status}`);
  }
  return res.text();
}

export async function fetchProxyProbe(url: string): Promise<ProxyProbeResult> {
  if (isTauriRuntime()) {
    return invoke<ProxyProbeResult>("fetch_proxy_probe", { url });
  }
  const res = await fetch(url);
  if (!res.ok) {
    throw new Error(`HTTP ${res.status}`);
  }
  return {
    body: await res.text(),
    serverDate: res.headers.get("date"),
  };
}

export async function getSystemEnvInfo(): Promise<SystemEnvInfo> {
  if (!isTauriRuntime()) {
    return {
      windowsTimezone: "China Standard Time",
      languages: [typeof navigator !== "undefined" ? navigator.language : "zh-CN"],
      geoId: 45,
      geoCountryCode: "CN",
      localeName: "zh-CN",
      detectedBrowser: null,
    };
  }
  return invoke<SystemEnvInfo>("get_system_env_info");
}

export async function runSystemDiagnosticsGroup(
  group: DiagnosticGroupId,
): Promise<DiagnosticGroupEnvelope> {
  if (!isTauriRuntime()) {
    return {
      group,
      sampledAt: Date.now(),
      readStatus: "unsupported",
      reasonCode: "unsupported_platform",
      summary: null,
    };
  }
  return invoke<DiagnosticGroupEnvelope>("run_system_diagnostics_group", {
    group,
  });
}

export async function setSystemTimezone(tzId: string): Promise<void> {
  if (!isTauriRuntime()) {
    throw new Error("非桌面环境不支持修改系统时区");
  }
  await invoke("set_system_timezone", { tzId });
}

export async function setSystemLanguages(
  languages: string[],
  exactRestore = false,
): Promise<string[]> {
  if (!isTauriRuntime()) {
    throw new Error("非桌面环境不支持修改系统首选语言");
  }
  return invoke<string[]>("set_system_languages", {
    languages,
    exactRestore,
  });
}

export async function setSystemGeoId(geoId: number): Promise<void> {
  if (!isTauriRuntime()) {
    throw new Error("非桌面环境不支持修改系统国家/地区");
  }
  await invoke("set_system_geo_id", { geoId });
}

export async function setSystemLocale(localeName: string): Promise<void> {
  if (!isTauriRuntime()) {
    throw new Error("非桌面环境不支持修改系统区域格式");
  }
  await invoke("set_system_locale", { localeName });
}

export async function syncSystemClock(): Promise<void> {
  if (!isTauriRuntime()) {
    throw new Error("非桌面环境不支持同步系统时钟");
  }
  await invoke("sync_system_clock");
}

export async function launchLocalizedBrowser(
  lang: string,
  url?: string,
): Promise<string> {
  if (!isTauriRuntime()) {
    throw new Error("非桌面环境不支持启动隔离浏览器");
  }
  return invoke<string>("launch_localized_browser", {
    lang,
    url: url ?? null,
  });
}
