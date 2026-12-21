import {
  Compass,
  Gauge,
  Laptop,
  Moon,
  Server,
  ShieldAlert,
  ShieldCheck,
  SlidersHorizontal,
  Sun,
  Zap,
} from "lucide-react";
import { useAppStore } from "../store/useAppStore";
import type { NavTab, ThemeMode } from "../types/proxy";

export function Sidebar() {
  const activeTab = useAppStore((s) => s.activeTab);
  const setActiveTab = useAppStore((s) => s.setActiveTab);
  const connected = useAppStore((s) => s.connected);
  const sysProxy = useAppStore((s) => s.sysProxy);
  const tunMode = useAppStore((s) => s.tunMode);
  const nodeCount = useAppStore((s) => s.nodes.length);
  const theme = useAppStore((s) => s.theme);
  const setTheme = useAppStore((s) => s.setTheme);
  const isAdmin = useAppStore((s) => s.isAdmin);
  const systemEnvBackup = useAppStore((s) => s.systemEnvBackup);
  const openElevationModal = useAppStore((s) => s.openElevationModal);

  const cycleTheme = () => {
    const order: ThemeMode[] = ["system", "light", "dark"];
    const next = order[(order.indexOf(theme) + 1) % order.length] ?? "system";
    setTheme(next);
  };

  const navItems: {
    id: NavTab;
    label: string;
    icon: typeof Gauge;
    badge?: number;
    dot?: boolean;
  }[] = [
    { id: "dashboard", label: "控制台", icon: Gauge },
    { id: "nodes", label: "节点库", icon: Server, badge: nodeCount },
    {
      id: "env",
      label: "网络诊断",
      icon: Compass,
      dot: systemEnvBackup !== null,
    },
    { id: "settings", label: "设置与连接", icon: SlidersHorizontal },
  ];

  const statusDot = !connected
    ? "bg-slate-300 dark:bg-slate-600"
    : tunMode
      ? "bg-violet-500 shadow-[0_0_8px_rgba(139,92,246,0.85)]"
      : sysProxy
        ? "bg-[#3291ff] shadow-[0_0_8px_rgba(50,145,255,0.85)]"
        : "bg-emerald-500";

  return (
    <aside className="flex h-full w-[70px] shrink-0 flex-col items-center justify-between py-3.5 pl-3 pr-1">
      <div className="lg-dock flex h-full w-full flex-col items-center justify-between rounded-[28px] py-3.5">
        {/* 品牌液态微章 */}
        <div className="relative flex h-10 w-10 items-center justify-center rounded-full bg-slate-900 text-white shadow-[inset_0_1px_0_rgba(255,255,255,0.28),0_4px_10px_rgba(0,0,0,0.12)] dark:bg-white dark:text-slate-900">
          <Zap className="h-4 w-4 fill-current" />
          <span
            className={`absolute -right-0.5 -top-0.5 h-2.5 w-2.5 rounded-full ring-2 ring-white dark:ring-[#14161b] ${statusDot}`}
          />
        </div>

        {/* 折射胶囊导航项 */}
        <nav className="flex flex-col items-center gap-2">
          {navItems.map((item) => {
            const Icon = item.icon;
            const active = activeTab === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => setActiveTab(item.id)}
                title={item.label}
                className={`relative flex h-10.5 w-10.5 items-center justify-center rounded-full transition-all duration-150 active:scale-95 cursor-pointer ${
                  active
                    ? "lg-pill-brand"
                    : "text-slate-400 hover:bg-black/[0.045] hover:text-slate-800 dark:text-slate-500 dark:hover:bg-white/[0.07] dark:hover:text-slate-100"
                }`}
              >
                <Icon className="h-[18px] w-[18px]" strokeWidth={2} />
                {item.badge !== undefined && item.badge > 0 && (
                  <span
                    className={`absolute -right-1 -top-0.5 flex h-4 min-w-[16px] items-center justify-center rounded-full px-1 font-mono text-[9px] font-bold ${
                      active
                        ? "bg-slate-900 text-white shadow-xs dark:bg-white dark:text-slate-900"
                        : "lg-lens text-slate-600 dark:text-slate-300"
                    }`}
                  >
                    {item.badge > 99 ? "99+" : item.badge}
                  </span>
                )}
                {item.dot && (
                  <span className="absolute right-0.5 top-0.5 h-2 w-2 rounded-full bg-amber-500 ring-2 ring-white dark:ring-[#14161b]" />
                )}
              </button>
            );
          })}
        </nav>

        {/* 底部主题与权限胶囊 */}
        <div className="flex flex-col items-center gap-2">
          <button
            type="button"
            onClick={cycleTheme}
            title={
              theme === "system"
                ? "主题：跟随系统"
                : theme === "light"
                  ? "主题：浅色"
                  : "主题：深色"
            }
            className="flex h-8.5 w-8.5 items-center justify-center rounded-full text-slate-400 transition hover:bg-black/[0.045] hover:text-slate-700 active:scale-95 dark:text-slate-500 dark:hover:bg-white/[0.07] dark:hover:text-slate-200 cursor-pointer"
          >
            {theme === "light" ? (
              <Sun className="h-4 w-4" />
            ) : theme === "dark" ? (
              <Moon className="h-4 w-4" />
            ) : (
              <Laptop className="h-4 w-4" />
            )}
          </button>

          <button
            type="button"
            onClick={() => {
              if (!isAdmin) openElevationModal("admin-only");
            }}
            title={isAdmin ? "管理员权限已就绪" : "普通权限 · 点击以管理员身份重启"}
            className={`flex h-8 w-8 items-center justify-center rounded-full transition active:scale-95 ${
              isAdmin
                ? "bg-emerald-500/12 text-emerald-600 dark:text-emerald-400"
                : "bg-amber-500/12 text-amber-500 hover:bg-amber-500/20 cursor-pointer"
            }`}
          >
            {isAdmin ? (
              <ShieldCheck className="h-3.5 w-3.5" />
            ) : (
              <ShieldAlert className="h-3.5 w-3.5" />
            )}
          </button>
        </div>
      </div>
    </aside>
  );
}
