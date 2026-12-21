import { Suspense, lazy, useEffect } from "react";
import "./App.css";
import { DashboardView } from "./components/DashboardView";
import { Sidebar } from "./components/Sidebar";
import { ToastContainer } from "./components/ToastContainer";
import { TunPrivilegeModal } from "./components/TunPrivilegeModal";
import { useAppStore } from "./store/useAppStore";

const NodesView = lazy(() =>
  import("./components/NodesView").then((m) => ({ default: m.NodesView })),
);
const EnvView = lazy(() =>
  import("./components/EnvView").then((m) => ({ default: m.EnvView })),
);
const SettingsView = lazy(() =>
  import("./components/SettingsView").then((m) => ({ default: m.SettingsView })),
);

export default function App() {
  const activeTab = useAppStore((s) => s.activeTab);
  const theme = useAppStore((s) => s.theme);
  const windowVisible = useAppStore((s) => s.windowVisible);
  const initializeApp = useAppStore((s) => s.initializeApp);
  const setWindowVisible = useAppStore((s) => s.setWindowVisible);

  useEffect(() => {
    void initializeApp();
  }, [initializeApp]);

  // 窗口最小化或切到后台不可见时自动暂停 WebSocket 推送与动画帧，降低 CPU 与内存占用
  useEffect(() => {
    const onVisChange = () => {
      setWindowVisible(!document.hidden);
    };
    onVisChange();
    document.addEventListener("visibilitychange", onVisChange);
    return () => document.removeEventListener("visibilitychange", onVisChange);
  }, [setWindowVisible]);

  useEffect(() => {
    const root = document.documentElement;
    const media = window.matchMedia("(prefers-color-scheme: dark)");

    const applyTheme = () => {
      const isDark =
        theme === "dark" || (theme === "system" && media.matches);
      root.classList.toggle("dark", isDark);
    };

    applyTheme();
    media.addEventListener("change", applyTheme);
    return () => media.removeEventListener("change", applyTheme);
  }, [theme]);

  return (
    <div
      onContextMenu={(e) => {
        const tag = (e.target as HTMLElement)?.tagName;
        if (tag !== "INPUT" && tag !== "TEXTAREA") {
          e.preventDefault();
        }
      }}
      className={`lg-canvas flex h-screen w-screen overflow-hidden ${
        windowVisible ? "" : "window-hidden"
      }`}
    >
      <Sidebar />

      <main className="min-w-0 flex-1 overflow-hidden">
        {activeTab === "dashboard" ? (
          <DashboardView />
        ) : (
          <Suspense
            fallback={
              <div className="flex h-full items-center justify-center text-xs text-slate-400">
                加载中...
              </div>
            }
          >
            {activeTab === "nodes" && <NodesView />}
            {activeTab === "env" && <EnvView />}
            {activeTab === "settings" && <SettingsView />}
          </Suspense>
        )}
      </main>

      <TunPrivilegeModal />
      <ToastContainer />
    </div>
  );
}
