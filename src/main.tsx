import React from "react";
import ReactDOM from "react-dom/client";
import App from "./App";

interface ErrorBoundaryState {
  error: Error | null;
}

class AppErrorBoundary extends React.Component<
  { children: React.ReactNode },
  ErrorBoundaryState
> {
  state: ErrorBoundaryState = { error: null };

  static getDerivedStateFromError(error: Error): ErrorBoundaryState {
    return { error };
  }

  render() {
    if (this.state.error) {
      return (
        <div className="lg-canvas flex h-screen w-screen flex-col items-center justify-center p-6 text-center">
          <h2 className="text-base font-semibold">界面渲染出现异常</h2>
          <p className="mt-2 max-w-md break-all text-xs text-slate-500 dark:text-slate-400">
            {this.state.error.message || "未知错误"}
          </p>
          <button
            type="button"
            onClick={() => window.location.reload()}
            className="lg-pill-brand mt-4 rounded-full px-4 py-1.5 text-xs font-semibold cursor-pointer"
          >
            重新加载界面
          </button>
        </div>
      );
    }
    return this.props.children;
  }
}

ReactDOM.createRoot(document.getElementById("root") as HTMLElement).render(
  <React.StrictMode>
    <AppErrorBoundary>
      <App />
    </AppErrorBoundary>
  </React.StrictMode>,
);
