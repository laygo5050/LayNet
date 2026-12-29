import { ShieldAlert, Sparkles, X } from "lucide-react";
import { useEffect } from "react";
import { useAppStore } from "../store/useAppStore";

export function TunPrivilegeModal() {
  const show = useAppStore((s) => s.showTunPrivilegeModal);
  const mode = useAppStore((s) => s.elevationModalMode);
  const setShow = useAppStore((s) => s.setShowTunPrivilegeModal);
  const confirmElevateForTun = useAppStore((s) => s.confirmElevateForTun);

  useEffect(() => {
    if (!show) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") setShow(false);
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [show, setShow]);

  if (!show) return null;

  const isAdminOnly = mode === "admin-only";

  return (
    <div
      onClick={(e) => {
        if (e.target === e.currentTarget) setShow(false);
      }}
      className="lg-modal-backdrop fixed inset-0 z-40 flex items-center justify-center"
    >
      <div className="lg-modal w-[360px] rounded-[30px] p-5">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-3">
            <div className="flex h-10 w-10 items-center justify-center rounded-full bg-violet-500/12 text-violet-600 dark:text-violet-400">
              <ShieldAlert className="h-5 w-5" />
            </div>
            <div>
              <h3 className="text-sm font-bold text-slate-900 dark:text-white">
                需要管理员权限
              </h3>
              <p className="text-[11px] text-slate-500 dark:text-slate-400">
                {isAdminOnly
                  ? "以管理员身份重启 LayNet"
                  : "创建 LayTun 全局虚拟网卡"}
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={() => setShow(false)}
            className="flex h-8 w-8 items-center justify-center rounded-full text-slate-400 hover:bg-black/[0.05] hover:text-slate-600 dark:hover:bg-white/[0.08] cursor-pointer"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <p className="mt-3.5 text-xs leading-relaxed text-slate-500 dark:text-slate-400">
          {mode === "vpn365"
            ? "重启后将选用 365VPN，开启 LayTun、严格隐私和断网保护。只有严格隐私例外可以直连。"
            : isAdminOnly
            ? "修改系统时区、同步系统时钟或管理提权计划任务需要 Windows 管理员权限，重启后保持当前连接策略。"
            : "TUN 模式接管系统全部三层网络流量，需经 Windows 管理员授权重启后生效。"}
          {import.meta.env.DEV && (
            <span className="mt-1.5 block text-[11px] text-amber-600 dark:text-amber-400">
              开发模式下请使用管理员终端运行{" "}
              <code className="font-mono">pnpm tauri dev</code>。
            </span>
          )}
        </p>

        <div className="mt-5 flex items-center justify-end gap-2">
          <button
            type="button"
            onClick={() => setShow(false)}
            className="lg-pill rounded-full px-4 py-2 text-xs font-medium text-slate-600 dark:text-slate-300 cursor-pointer"
          >
            取消
          </button>
          <button
            type="button"
            onClick={() => void confirmElevateForTun()}
            className="lg-pill-violet flex items-center gap-1.5 rounded-full px-4 py-2 text-xs font-semibold cursor-pointer"
          >
            <Sparkles className="h-3.5 w-3.5" />
            <span>{isAdminOnly ? "提权重启" : "提权并开启"}</span>
          </button>
        </div>
      </div>
    </div>
  );
}
