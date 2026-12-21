import { create } from "zustand";
import type {
  ClashConnection,
  CoreLogEntry,
  TrafficStats,
} from "../types/proxy";

export const TRAFFIC_HISTORY_LENGTH = 36;
export const MAX_LOG_ENTRIES = 250;
export const MAX_NETWORK_EVENTS = 100;

export type NetworkEventType =
  | "manual_disconnect"
  | "core_exited"
  | "reconnected"
  | "config_rollback"
  | "manual_switch"
  | "auto_winner_changed";

export interface NetworkEventEntry {
  id: number;
  ts: number;
  type: NetworkEventType;
  reasonCode: string;
  summary: string;
  count: number;
}

export type NetworkEventCounts = Record<NetworkEventType, number>;

export function createEmptyNetworkEventCounts(): NetworkEventCounts {
  return {
    manual_disconnect: 0,
    core_exited: 0,
    reconnected: 0,
    config_rollback: 0,
    manual_switch: 0,
    auto_winner_changed: 0,
  };
}

export function createEmptyTrafficHistory(): { up: number; down: number }[] {
  return Array.from({ length: TRAFFIC_HISTORY_LENGTH }, () => ({
    up: 0,
    down: 0,
  }));
}

export interface TelemetryState {
  traffic: TrafficStats;
  trafficHistory: { up: number; down: number }[];
  connections: ClashConnection[];
  connectionCount: number;
  logs: CoreLogEntry[];
  monitoringStartedAt: number;
  networkEvents: NetworkEventEntry[];
  eventCounts: NetworkEventCounts;

  pushTrafficTick: (up: number, down: number, liveConnStream: boolean) => void;
  /** 窗口隐藏时清掉瞬时速率，累计流量保留。 */
  clearInstantTraffic: () => void;
  applyConnectionsSnapshot: (
    connections: ClashConnection[],
    uploadTotal: number,
    downloadTotal: number,
  ) => void;
  /** 仅同步连接计数与累计流量，立即释放连接明细对象数组以节省堆内存。 */
  applyConnectionsSummary: (
    connectionCount: number,
    uploadTotal: number,
    downloadTotal: number,
  ) => void;
  /** 离开连接明细视图或隐藏窗口时释放连接对象数组，保留计数。 */
  releaseInactiveConnections: () => void;
  appendLogEntry: (entry: CoreLogEntry) => void;
  appendNetworkEvent: (event: {
    type: NetworkEventType;
    reasonCode: string;
    summary: string;
    ts?: number;
    dedupeWindowMs?: number;
  }) => void;
  clearNetworkEvents: () => void;
  resetSessionTelemetry: () => void;
  clearLogs: () => void;
}

/**
 * 创建纯内存运行态遥测 Store（严禁挂载 persist 中间件，杜绝高频流量/连接/日志/事件更新触发配置序列化与写盘）
 */
export function createTelemetryStore() {
  let nextEventId = 1;

  return create<TelemetryState>((set) => ({
    traffic: { up: 0, down: 0, upTotal: 0, downTotal: 0 },
    trafficHistory: createEmptyTrafficHistory(),
    connections: [],
    connectionCount: 0,
    logs: [],
    monitoringStartedAt: Date.now(),
    networkEvents: [],
    eventCounts: createEmptyNetworkEventCounts(),

    pushTrafficTick: (up, down, liveConnStream) =>
      set((prev) => {
        const hist = prev.trafficHistory;
        return {
          traffic: {
            up,
            down,
            upTotal: liveConnStream
              ? prev.traffic.upTotal
              : prev.traffic.upTotal + up,
            downTotal: liveConnStream
              ? prev.traffic.downTotal
              : prev.traffic.downTotal + down,
          },
          trafficHistory: [
            ...(hist.length >= TRAFFIC_HISTORY_LENGTH
              ? hist.slice(hist.length - (TRAFFIC_HISTORY_LENGTH - 1))
              : hist),
            { up, down },
          ],
        };
      }),

    clearInstantTraffic: () =>
      set((prev) => ({
        traffic: { ...prev.traffic, up: 0, down: 0 },
      })),

    applyConnectionsSnapshot: (connections, uploadTotal, downloadTotal) =>
      set((prev) => ({
        connections,
        connectionCount: connections.length,
        traffic: {
          ...prev.traffic,
          upTotal: uploadTotal,
          downTotal: downloadTotal,
        },
      })),

    applyConnectionsSummary: (connectionCount, uploadTotal, downloadTotal) =>
      set((prev) => ({
        connections: prev.connections.length === 0 ? prev.connections : [],
        connectionCount,
        traffic: {
          ...prev.traffic,
          upTotal: uploadTotal,
          downTotal: downloadTotal,
        },
      })),

    releaseInactiveConnections: () =>
      set((prev) =>
        prev.connections.length === 0 ? prev : { connections: [] },
      ),

    appendLogEntry: (entry) =>
      set((prev) => ({
        logs:
          prev.logs.length >= MAX_LOG_ENTRIES
            ? [...prev.logs.slice(prev.logs.length - (MAX_LOG_ENTRIES - 1)), entry]
            : [...prev.logs, entry],
      })),

    appendNetworkEvent: (event) =>
      set((prev) => {
        const ts =
          typeof event.ts === "number" && Number.isFinite(event.ts)
            ? event.ts
            : Date.now();
        const dedupeWindowMs = event.dedupeWindowMs ?? 1500;
        const last = prev.networkEvents[prev.networkEvents.length - 1];

        // 短窗内重复同类事件仅合并去重，不重复计数/刷屏
        if (
          last &&
          last.type === event.type &&
          last.reasonCode === event.reasonCode &&
          ts - last.ts <= dedupeWindowMs
        ) {
          const updatedLast: NetworkEventEntry = {
            ...last,
            ts,
            count: last.count + 1,
          };
          return {
            networkEvents: [
              ...prev.networkEvents.slice(0, prev.networkEvents.length - 1),
              updatedLast,
            ],
          };
        }

        const entry: NetworkEventEntry = {
          id: nextEventId++,
          ts,
          type: event.type,
          reasonCode: event.reasonCode,
          summary: event.summary,
          count: 1,
        };
        const nextList =
          prev.networkEvents.length >= MAX_NETWORK_EVENTS
            ? [
                ...prev.networkEvents.slice(
                  prev.networkEvents.length - (MAX_NETWORK_EVENTS - 1),
                ),
                entry,
              ]
            : [...prev.networkEvents, entry];

        return {
          networkEvents: nextList,
          eventCounts: {
            ...prev.eventCounts,
            [event.type]: (prev.eventCounts[event.type] ?? 0) + 1,
          },
        };
      }),

    clearNetworkEvents: () =>
      set({
        monitoringStartedAt: Date.now(),
        networkEvents: [],
        eventCounts: createEmptyNetworkEventCounts(),
      }),

    resetSessionTelemetry: () =>
      set({
        traffic: { up: 0, down: 0, upTotal: 0, downTotal: 0 },
        trafficHistory: createEmptyTrafficHistory(),
        connections: [],
        connectionCount: 0,
      }),

    clearLogs: () => set({ logs: [] }),
  }));
}

export const useTelemetryStore = createTelemetryStore();
