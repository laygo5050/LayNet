/** 内置选择项。只保存选择，不把第三方进程的临时端口写进节点库。 */
export const VPN365 = "365vpn";

export interface Vpn365Endpoint {
  port: number;
  processPath: string;
}

export const VPN365_UNAVAILABLE = "未检测到 365VPN 本地代理，请先在 365VPN 连接全局线路并开启系统代理模式（关闭其 TUN）";

export function vpn365Warning(
  port: number | null, endpoint: Vpn365Endpoint | null, tun: boolean, systemProxyEnabled: boolean,
): string | null {
  if (!endpoint) return "365VPN 本地代理不可用，请先在 365VPN 连接线路";
  if (endpoint.port !== port) return "365VPN 端口已变化，请重新连接以更新分流";
  if (tun && systemProxyEnabled) return "检测到系统代理已开启，部分应用可能绕过 LayTun 分流";
  return null;
}

export function vpn365Routes(endpoint: Vpn365Endpoint | undefined, mixed: number, api: number) {
  if (!endpoint || !Number.isInteger(endpoint.port) || endpoint.port < 1 ||
      endpoint.port > 65535 || endpoint.port === mixed || endpoint.port === api ||
      !/^[a-z]:\\Program Files(?: \(x86\))?\\365VPN\\(?:resources\\)?365VPN\.exe$/i.test(endpoint.processPath)) {
    throw new Error(VPN365_UNAVAILABLE);
  }
  // 365VPN 在 Windows 注册的是 HTTP 系统代理。CONNECT 不支持 UDP，不能回落直连。
  const outbound = {
    tag: VPN365, type: "http", server: "127.0.0.1", server_port: endpoint.port,
    connect_timeout: "5s",
  };
  // 只放行已核实的代理进程自身发起的隧道连接，避免 LayTun 把它再次送回本机代理。
  const path = endpoint.processPath.replace(/[.*+?^$()|[\]{}\\]/g, "\\$&");
  const transport = { inbound: "tun-in", process_path_regex: ["(?i)^" + path + "$"], outbound: "direct" };
  return { outbound, transport };
}
