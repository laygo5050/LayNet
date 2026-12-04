export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return "0 B";
  const units = ["B", "KB", "MB", "GB", "TB"];
  const idx = Math.min(
    Math.floor(Math.log(bytes) / Math.log(1024)),
    units.length - 1,
  );
  const val = bytes / Math.pow(1024, idx);
  return `${val >= 100 ? val.toFixed(0) : val >= 10 ? val.toFixed(1) : val.toFixed(2)} ${units[idx]}`;
}

export function formatSpeed(bytesPerSec: number): string {
  return `${formatBytes(bytesPerSec)}/s`;
}

export function extractProcessName(processPath?: string, process?: string): string {
  if (process && process.trim()) return process.trim();
  if (!processPath) return "System";
  const parts = processPath.split(/[\\/]/);
  return parts[parts.length - 1] || processPath;
}

export function formatSubscriptionQuota(input: {
  upload?: number;
  download?: number;
  total?: number;
  expire?: number;
}): string | null {
  const hasTraffic =
    input.upload !== undefined ||
    input.download !== undefined ||
    input.total !== undefined;
  const parts: string[] = [];
  if (hasTraffic) {
    const used = (input.upload ?? 0) + (input.download ?? 0);
    parts.push(
      input.total !== undefined
        ? `${formatBytes(used)} / ${formatBytes(input.total)}`
        : formatBytes(used),
    );
  }
  if (input.expire && input.expire > 0) {
    const date = new Date(input.expire * 1000);
    if (!Number.isNaN(date.getTime())) {
      const month = String(date.getMonth() + 1).padStart(2, "0");
      const day = String(date.getDate()).padStart(2, "0");
      parts.push(`${date.getFullYear()}-${month}-${day} 到期`);
    }
  }
  return parts.length > 0 ? parts.join(" · ") : null;
}

export function formatRelativeTime(ts: number): string {
  if (!ts) return "从未更新";
  const diffSec = Math.max(0, Math.floor((Date.now() - ts) / 1000));
  if (diffSec < 60) return "刚刚";
  if (diffSec < 3600) return `${Math.floor(diffSec / 60)} 分钟前`;
  if (diffSec < 86400) return `${Math.floor(diffSec / 3600)} 小时前`;
  return `${Math.floor(diffSec / 86400)} 天前`;
}
