export interface SubscriptionFetchResult {
  body: string;
  subscriptionUserinfo: string | null;
}

export interface ParsedSubscriptionUserinfo {
  upload?: number;
  download?: number;
  total?: number;
  /** Unix 秒。0 表示订阅声明了该字段但没有到期时间。 */
  expire?: number;
}

const USERINFO_KEYS = ["upload", "download", "total", "expire"] as const;

export function normalizeSubscriptionFetch(
  value: string | SubscriptionFetchResult,
): SubscriptionFetchResult {
  if (typeof value === "string") {
    return { body: value, subscriptionUserinfo: null };
  }
  return {
    body: value.body,
    subscriptionUserinfo: value.subscriptionUserinfo ?? null,
  };
}

/**
 * 解析 Clash `subscription-userinfo` 原始头。
 * 缺字段、空串、非数字都忽略；四个字段都没有时返回 null。
 */
export function parseSubscriptionUserinfo(
  raw: string | null | undefined,
): ParsedSubscriptionUserinfo | null {
  if (!raw || !raw.trim()) return null;
  const parsed: ParsedSubscriptionUserinfo = {};
  for (const part of raw.split(";")) {
    const eq = part.indexOf("=");
    if (eq <= 0) continue;
    const key = part.slice(0, eq).trim().toLowerCase();
    const value = part.slice(eq + 1).trim();
    if (!value || !/^\d+$/.test(value)) continue;
    const numeric = Number(value);
    if (!Number.isSafeInteger(numeric)) continue;
    if (key === "upload") parsed.upload = numeric;
    else if (key === "download") parsed.download = numeric;
    else if (key === "total") parsed.total = numeric;
    else if (key === "expire") parsed.expire = numeric;
  }
  const present = USERINFO_KEYS.some((key) => parsed[key] !== undefined);
  return present ? parsed : null;
}
