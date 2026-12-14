/** Rust `startup_block_message` prefixes. The UI maps these; it must not treat them as a successful connect. */
export const ORPHAN_CORE_ELEVATED = "orphan_core_elevated";
export const LAYNET_PORT_HELD = "laynet_core_port_held";
export const FOREIGN_PORT_HELD = "foreign_port_held";

export const ELEVATED_ORPHAN_MESSAGE =
  "检测到以管理员权限运行的旧内核，请以管理员身份重新打开 LayNet 或注销后重试";
export const LAYNET_PORT_HELD_MESSAGE =
  "检测到 LayNet 残留内核仍占用本地端口，请结束该进程后重试";
export const FOREIGN_PORT_HELD_MESSAGE =
  "本地端口已被其他程序占用，请先关闭冲突客户端后重试";

export interface CoreFailureDescription {
  message: string;
  offerElevate: boolean;
}

export function describeCoreFailure(
  raw: string | null | undefined,
): CoreFailureDescription {
  const text = raw ?? "";
  if (text.includes(ORPHAN_CORE_ELEVATED)) {
    return { message: ELEVATED_ORPHAN_MESSAGE, offerElevate: true };
  }
  if (text.includes(LAYNET_PORT_HELD)) {
    return { message: LAYNET_PORT_HELD_MESSAGE, offerElevate: false };
  }
  if (
    text.includes(FOREIGN_PORT_HELD) ||
    text.includes("已被其他代理软件占用")
  ) {
    return { message: FOREIGN_PORT_HELD_MESSAGE, offerElevate: false };
  }
  const trimmed = text.trim();
  return { message: trimmed || "连接失败", offerElevate: false };
}
