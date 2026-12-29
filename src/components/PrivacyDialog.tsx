import { ShieldCheck, X } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { PRIVACY_APPS, parsePrivacyExceptions } from "../lib/strictPrivacy";
import { VPN365 } from "../lib/vpn365";
import { useAppStore } from "../store/useAppStore";

export function PrivacyDialog({ onClose }: { onClose: () => void }) {
  const saved = useAppStore((s) => s.privacy);
  const savePrivacy = useAppStore((s) => s.savePrivacy);
  const connected = useAppStore((s) => s.connected);
  const connecting = useAppStore((s) => s.connecting);
  const tun = useAppStore((s) => s.tunMode);
  const nodes = useAppStore((s) => s.nodes);
  const selectedOutbound = useAppStore((s) => s.selectedOutbound);
  const is365 = selectedOutbound === VPN365;
  const concrete = useMemo(
    () => selectedOutbound === VPN365 || nodes.some((n) => n.id === selectedOutbound),
    [nodes, selectedOutbound],
  );
  const direct = useAppStore((s) => s.routingMode === "direct");
  const [draft, setDraft] = useState(saved);
  const [saving, setSaving] = useState(false);
  const checked = useMemo(() => parsePrivacyExceptions(draft.exceptions), [draft.exceptions]);
  const busy = saving || connecting;
  const missing = !concrete ? "请先选择一个具体节点" : !tun ? "请先开启 TUN 模式"
    : direct ? "请先退出全局直连" : "";
  const error = checked.errors[0] || (draft.enabled ? missing
    : is365 && connected ? "请先断开 LayNet，再退出 365VPN" : "");
  const unchanged = saved.enabled === draft.enabled && saved.exceptions === checked.text &&
    PRIVACY_APPS.every(({ id }) => saved.apps.includes(id) === draft.apps.includes(id));

  useEffect(() => {
    const close = (e: KeyboardEvent) => {
      if (e.key === "Escape" && !saving) onClose();
    };
    window.addEventListener("keydown", close);
    return () => window.removeEventListener("keydown", close);
  }, [onClose, saving]);

  const apply = async () => {
    if (busy || error || unchanged) return;
    setSaving(true);
    try {
      if (await savePrivacy(draft)) onClose();
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="lg-modal-backdrop fixed inset-0 z-40 flex items-center justify-center"
      onClick={() => !saving && onClose()}>
      <section role="dialog" aria-modal="true" aria-labelledby="privacy-title"
        className="lg-modal flex max-h-[94vh] w-[604px] flex-col gap-3 overflow-y-auto rounded-[28px] p-5 text-xs text-slate-800 dark:text-slate-100"
        onClick={(e) => e.stopPropagation()}>
        <div className="flex items-center gap-2">
          <ShieldCheck className="h-5 w-5 text-violet-500" />
          <h3 id="privacy-title" className="flex-1 text-sm font-bold">严格隐私模式</h3>
          <button type="button" role="switch" aria-label="严格隐私模式" aria-checked={draft.enabled}
            disabled={busy} onClick={() => setDraft({ ...draft, enabled: !draft.enabled })}
            className="lg-switch cursor-pointer" data-checked={draft.enabled} data-tone="violet">
            <span className="lg-switch-knob block" />
          </button>
          <button type="button" className="lg-pill ml-1 rounded-full p-1.5" aria-label="关闭"
            disabled={saving} onClick={onClose}><X className="h-4 w-4" /></button>
        </div>
        <p className="text-[11px] leading-relaxed text-slate-500 dark:text-slate-400">
          公网默认走固定节点。保留局域网访问，停用普通直连规则。Claude 及周边风控/支付域名强制代理优先，并阻断 HTTPS/SVCB DNS 防 ECH 绕过嗅探。
          开启后同时启用出口锁定、断网保护、DNS 防泄露和 FakeIP。
          {is365 && "365VPN 仅支持严格模式。LayTun 接管时关闭指向 365VPN 的系统代理。实际 IP 由 365VPN 控制，HTTP 出口仅代理 TCP，其他非例外 UDP 将阻断。"}
        </p>
        <div className="flex items-center justify-between">
          <h4 className="font-semibold">国内直连应用</h4>
          <button type="button" className="text-[11px] text-blue-500" disabled={busy}
            onClick={() => setDraft({ ...draft, apps: [] })}>全部取消</button>
        </div>
        <div className="grid grid-cols-2 gap-2">
          {PRIVACY_APPS.map(({ id, label, detail }) => {
            const active = draft.apps.includes(id);
            return (
              <button type="button" key={id} role="switch" aria-checked={active} disabled={busy}
                className="lg-stage flex cursor-pointer items-center justify-between rounded-2xl px-3 py-2 text-left"
                onClick={() => setDraft({ ...draft, apps: active
                  ? draft.apps.filter((app) => app !== id) : [...draft.apps, id] })}>
                <span>
                  <span className="block font-semibold">{label}</span>
                  <span className="text-[10px] text-slate-500 dark:text-slate-400">{detail}</span>
                </span>
                <span className="lg-switch" data-checked={active}><span className="lg-switch-knob block" /></span>
              </button>
            );
          })}
        </div>
        <label className="flex flex-col gap-1.5">
          <span className="font-semibold">其他直连例外
            <span className="ml-2 text-[10px] font-normal text-slate-500 dark:text-slate-400">
              每行一项（支持完整域名、*.子域、IPv4 网段与专用业务 .exe；禁止浏览器/node/终端等通用宿主）
            </span>
          </span>
          <textarea className="lg-stage h-[80px] resize-none select-text rounded-2xl px-3 py-2 font-mono text-[11px] focus:outline-violet-400"
            value={draft.exceptions} disabled={busy} spellCheck={false}
            placeholder={"pay.example.cn\n*.example.cn\n192.0.2.0/24\nMyApp.exe"}
            onChange={(e) => setDraft({ ...draft, exceptions: e.target.value })} />
        </label>
        <div className="text-[11px] leading-relaxed text-amber-700 dark:text-amber-300">
          直连会暴露本机公网 IP，包括应用内网页。VMware 桥接流量不受此设置控制。
          {saved.enabled && !draft.enabled && (is365
            ? "关闭将退出 365VPN 并返回自动选择，保持断开，保留 TUN 和断网保护。"
            : "关闭后恢复普通全局代理，保留出口锁定和断网保护。")}
          {is365 && draft.enabled && "退出 365VPN 请先断开 LayNet，再关闭上方开关并保存。"}
        </div>
        <div className="flex items-center justify-end gap-2">
          <span role="status" className={`mr-auto text-[11px] ${error ? "text-rose-500" : "text-slate-500 dark:text-slate-400"}`}>
            {error || (draft.enabled
              ? connected ? "应用将重载内核，现有连接会中断" : "下次连接时生效"
              : "模式关闭时，以上直连例外不生效")}
          </span>
          <button type="button" disabled={saving} onClick={onClose}
            className="lg-pill rounded-full px-4 py-2 font-medium">取消</button>
          <button type="button" disabled={busy || !!error || unchanged} onClick={() => void apply()}
            className="lg-pill-brand rounded-full px-4 py-2 font-semibold disabled:opacity-50">
            {saving ? "正在应用…" : !saved.enabled && draft.enabled ? "保存并开启"
              : saved.enabled && !draft.enabled ? (is365 ? "保存并退出 365VPN" : "保存并关闭")
              : connected && draft.enabled ? "保存并生效" : "保存"}
          </button>
        </div>
      </section>
    </div>
  );
}
