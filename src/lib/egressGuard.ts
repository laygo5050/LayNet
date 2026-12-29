import {
  AI_SUITE_FORCE_PROXY_DOMAINS,
  AI_SUITE_FORCE_PROXY_PROCESSES,
} from "./configBuilder";
import type { ClashConnection, ProxyNode, RoutingMode } from "../types/proxy";
import { VPN365 } from "./vpn365";

export const EXIT_LOCK_SWITCH_MESSAGE = "出口已锁定，请先解锁再切换";
export const EXIT_LOCK_DELETE_MESSAGE = "出口已锁定，请先解锁再删除";
export const EXIT_LOCK_DIRECT_MESSAGE = "出口已锁定，不能切换到直连";
export const EXIT_LOCK_MISSING_MESSAGE = "出口已锁定，但节点不在列表中，请先解锁";
export const EXIT_LOCK_UNUSABLE_MESSAGE = "出口已锁定，但该节点无法写入配置，请先解锁";
export const EXIT_LOCK_ENABLE_NODE_MESSAGE = "请先选中一个具体节点，再锁定出口";
export const EXIT_LOCK_ENABLE_DIRECT_MESSAGE = "直连模式下不能锁定出口";

export interface ExitLockState {
  exitLock: boolean;
  selectedOutbound: string;
  routingMode: RoutingMode;
  nodes: ProxyNode[];
}

export function isConcreteSelectedNode(
  nodes: ProxyNode[],
  selectedOutbound: string,
): ProxyNode | null {
  if (selectedOutbound === "auto" || selectedOutbound === "direct") return null;
  return nodes.find((node) => node.id === selectedOutbound) ?? null;
}

export function exitLockEnableRefusal(state: ExitLockState): string | null {
  if (state.routingMode === "direct") return EXIT_LOCK_ENABLE_DIRECT_MESSAGE;
  if (state.selectedOutbound !== VPN365 && !isConcreteSelectedNode(state.nodes, state.selectedOutbound)) {
    return EXIT_LOCK_ENABLE_NODE_MESSAGE;
  }
  return null;
}

export function exitLockSwitchRefusal(
  state: ExitLockState,
  nextSelection: string,
): string | null {
  if (!state.exitLock) return null;
  if (nextSelection === state.selectedOutbound) return null;
  if (state.selectedOutbound === VPN365) return "请先断开 LayNet，再在「严格隐私」中退出 365VPN";
  return EXIT_LOCK_SWITCH_MESSAGE;
}

export function exitLockDirectRefusal(state: ExitLockState): string | null {
  if (!state.exitLock) return null;
  return EXIT_LOCK_DIRECT_MESSAGE;
}

export function exitLockDeleteRefusal(
  state: ExitLockState,
  removedIds: string[],
): string | null {
  if (!state.exitLock) return null;
  if (removedIds.includes(state.selectedOutbound)) return EXIT_LOCK_DELETE_MESSAGE;
  return null;
}

/** 锁定节点无法进入配置时，拒绝连接/重载，不把选择改成 auto。 */
export function exitLockApplyRefusal(
  state: ExitLockState,
  nodeUnsupported: (node: ProxyNode) => boolean,
): string | null {
  if (!state.exitLock) return null;
  if (state.selectedOutbound === VPN365) return null; // 应用配置前另行核实本地监听进程
  const node = isConcreteSelectedNode(state.nodes, state.selectedOutbound);
  if (!node) return EXIT_LOCK_MISSING_MESSAGE;
  if (nodeUnsupported(node)) return EXIT_LOCK_UNUSABLE_MESSAGE;
  return null;
}

export function retainLockedSubscriptionNode(
  previous: ProxyNode[],
  merged: ProxyNode[],
  selectedOutbound: string,
  exitLock: boolean,
): { nodes: ProxyNode[]; retained: boolean } {
  if (!exitLock) return { nodes: merged, retained: false };
  const locked = previous.find((node) => node.id === selectedOutbound);
  if (!locked || selectedOutbound === "auto" || selectedOutbound === "direct") {
    return { nodes: merged, retained: false };
  }
  if (merged.some((node) => node.id === locked.id)) {
    return { nodes: merged, retained: false };
  }
  const kept: ProxyNode = { ...locked, subscriptionId: undefined };
  const index = previous.findIndex((node) => node.id === locked.id);
  const nodes = merged.slice();
  const insertAt = index < 0 ? nodes.length : Math.min(index, nodes.length);
  nodes.splice(insertAt, 0, kept);
  return { nodes, retained: true };
}

export function countAiSuiteActiveConnections(
  connections: ClashConnection[] | null | undefined,
): number {
  if (!connections || connections.length === 0) return 0;
  const domains = AI_SUITE_FORCE_PROXY_DOMAINS.map((item) => item.toLowerCase());
  const processes = AI_SUITE_FORCE_PROXY_PROCESSES.map((item) => item.toLowerCase());
  let count = 0;
  for (const connection of connections) {
    const host = connection.metadata?.host?.trim().toLowerCase() ?? "";
    const processName = connection.metadata?.process?.trim().toLowerCase() ?? "";
    const processPath = connection.metadata?.processPath?.trim().toLowerCase() ?? "";
    const domainHit =
      host.length > 0 &&
      domains.some((domain) => host === domain || host.endsWith(`.${domain}`));
    const processHit = processes.some((name) => {
      if (processName === name) return true;
      return (
        processPath === name ||
        processPath.endsWith(`\\${name}`) ||
        processPath.endsWith(`/${name}`)
      );
    });
    if (domainHit || processHit) count += 1;
  }
  return count;
}

export type TakeoverMode = "tun" | "system_proxy" | "local_only" | "disconnected";
export type LeakGuardPosture = "armed" | "enabled_inactive" | "off" | "intercepting";
export type ExitLockPosture = "locked" | "unlocked" | "missing";
export type StartupRecovery = "elevated_ready" | "standard" | "off";

export function describeTakeover(input: {
  connected: boolean;
  tunMode: boolean;
  sysProxy: boolean;
}): TakeoverMode {
  if (!input.connected) return "disconnected";
  if (input.tunMode) return "tun";
  if (input.sysProxy) return "system_proxy";
  return "local_only";
}

export function describeLeakGuard(input: {
  enabled: boolean;
  armed: boolean;
  intercepting: boolean;
  tunMode: boolean;
  connected: boolean;
}): LeakGuardPosture {
  if (input.intercepting || (input.armed && !input.connected)) return "intercepting";
  if (input.armed) return "armed";
  if (input.enabled && input.connected && input.tunMode) return "enabled_inactive";
  if (input.enabled) return "enabled_inactive";
  return "off";
}

export function describeExitLock(input: {
  exitLock: boolean;
  selectedOutbound: string;
  nodes: ProxyNode[];
}): ExitLockPosture {
  if (!input.exitLock) return "unlocked";
  return input.selectedOutbound === VPN365 || isConcreteSelectedNode(input.nodes, input.selectedOutbound)
    ? "locked"
    : "missing";
}

export function describeStartupRecovery(input: {
  enabled: boolean;
  scheduledTask: boolean;
  portable: boolean;
}): StartupRecovery {
  if (!input.enabled) return "off";
  if (input.scheduledTask && !input.portable) return "elevated_ready";
  return "standard";
}

export interface AutostartView {
  enabled: boolean;
  scheduledTask: boolean;
}

/** 删除失败时保持原开关，不能把「仍有计划任务」显示成已关闭。 */
export function autostartAfterToggle(
  previous: AutostartView,
  result: ({ ok: true } & AutostartView) | { ok: false },
): AutostartView {
  if (!result.ok) return previous;
  return { enabled: result.enabled, scheduledTask: result.scheduledTask };
}

export interface ProtectionChecklist {
  takeover: TakeoverMode;
  leakGuard: LeakGuardPosture;
  exitLock: ExitLockPosture;
  startupRecovery: StartupRecovery;
}

export function buildProtectionChecklist(input: {
  connected: boolean;
  tunMode: boolean;
  sysProxy: boolean;
  leakGuardEnabled: boolean;
  leakGuardArmed: boolean;
  leakGuardIntercepting: boolean;
  exitLock: boolean;
  selectedOutbound: string;
  nodes: ProxyNode[];
  autostartEnabled: boolean;
  autostartScheduledTask: boolean;
  portable: boolean;
}): ProtectionChecklist {
  return {
    takeover: describeTakeover(input),
    leakGuard: describeLeakGuard({
      enabled: input.leakGuardEnabled,
      armed: input.leakGuardArmed,
      intercepting: input.leakGuardIntercepting,
      tunMode: input.tunMode,
      connected: input.connected,
    }),
    exitLock: describeExitLock(input),
    startupRecovery: describeStartupRecovery({
      enabled: input.autostartEnabled,
      scheduledTask: input.autostartScheduledTask,
      portable: input.portable,
    }),
  };
}

export function protectionSessionKey(input: {
  connected: boolean;
  connecting: boolean;
  selectedOutbound: string;
  routingMode: RoutingMode;
  tunMode: boolean;
  epoch: number;
}): string {
  return [
    input.connected ? "1" : "0",
    input.connecting ? "1" : "0",
    input.selectedOutbound,
    input.routingMode,
    input.tunMode ? "1" : "0",
    String(input.epoch),
  ].join("|");
}
