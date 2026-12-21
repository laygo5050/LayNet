import { AlertCircle, CheckCircle2, Info, X } from "lucide-react";
import { useAppStore } from "../store/useAppStore";

export function ToastContainer() {
  const toasts = useAppStore((s) => s.toasts);
  const dismissToast = useAppStore((s) => s.dismissToast);

  if (toasts.length === 0) return null;

  return (
    <div className="pointer-events-none fixed bottom-4 left-1/2 z-50 flex -translate-x-1/2 flex-col items-center gap-2">
      {toasts.map((t) => (
        <div
          key={t.id}
          className="lg-dock pointer-events-auto flex items-center gap-2 rounded-full px-4 py-2 text-xs font-medium text-slate-900 dark:text-slate-100"
        >
          {t.type === "success" ? (
            <CheckCircle2 className="h-3.5 w-3.5 shrink-0 text-emerald-500" />
          ) : t.type === "error" ? (
            <AlertCircle className="h-3.5 w-3.5 shrink-0 text-rose-500" />
          ) : (
            <Info className="h-3.5 w-3.5 shrink-0 text-[#3291ff]" />
          )}
          <span
            className={
              t.type === "error"
                ? "max-w-[min(480px,70vw)] wrap-anywhere select-text"
                : "max-w-[360px] truncate"
            }
          >
            {t.message}
          </span>
          <button
            type="button"
            onClick={() => dismissToast(t.id)}
            className="ml-0.5 shrink-0 rounded-full p-0.5 text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 cursor-pointer"
          >
            <X className="h-3 w-3" />
          </button>
        </div>
      ))}
    </div>
  );
}
