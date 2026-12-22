use std::sync::{
    atomic::{AtomicBool, Ordering},
    Mutex, OnceLock,
};

use serde::{Deserialize, Serialize};
use tauri::{
    image::Image,
    menu::{CheckMenuItem, Menu, MenuItem, PredefinedMenuItem},
    tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent},
    AppHandle, Emitter, Manager,
};
use tauri_plugin_clipboard_manager::ClipboardExt;

use crate::{
    core_manager::{
        headless_reconnect_request, patch_clash_routing_mode, CoreManager, StopReason,
    },
    proxy::force_disable_system_proxy,
};

pub const TRAY_ID: &str = "laynet-main-tray";

/// 全局退出标记：仅当用户主动点击「彻底退出」或 UAC 提权重启时置 true，防止销毁 WebView2 窗口时误退应用
pub static APP_QUITTING: AtomicBool = AtomicBool::new(false);

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TraySyncPayload {
    pub connected: bool,
    pub sys_proxy: bool,
    pub tun_mode: bool,
    pub routing_mode: String,
    pub active_node: Option<String>,
    #[serde(default)]
    pub selected_outbound_tag: Option<String>,
    #[serde(default)]
    pub terminal_shell: Option<String>,
    /// 偏好。托盘同步不能凭这个字段武装或解除。
    #[serde(default)]
    pub leak_guard: bool,
    #[serde(default)]
    pub exit_lock: bool,
    #[serde(default)]
    pub strict_privacy: bool,
    /// 事实源在 CoreManager。前端载荷里的值会被忽略。
    #[serde(default)]
    pub leak_guard_armed: bool,
}

impl Default for TraySyncPayload {
    fn default() -> Self {
        Self {
            connected: false,
            sys_proxy: true,
            tun_mode: false,
            routing_mode: "rule".to_string(),
            active_node: None,
            selected_outbound_tag: None,
            terminal_shell: None,
            leak_guard: false,
            exit_lock: false,
            strict_privacy: false,
            leak_guard_armed: false,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TrayBadgeKind {
    Disconnected,
    SysProxy,
    TunMode,
}

fn render_tray_rgba(kind: TrayBadgeKind) -> Vec<u8> {
    let size: usize = 32;
    let mut rgba = vec![0u8; size * size * 4];

    let (bg_r, bg_g, bg_b, dot_r, dot_g, dot_b) = match kind {
        TrayBadgeKind::Disconnected => (100u8, 116u8, 139u8, 203u8, 213u8, 225u8),
        TrayBadgeKind::SysProxy => (50u8, 145u8, 255u8, 52u8, 211u8, 153u8),
        TrayBadgeKind::TunMode => (124u8, 58u8, 237u8, 34u8, 211u8, 238u8),
    };

    let center = 15.5f32;
    let outer_r = 13.5f32;

    for y in 0..size {
        for x in 0..size {
            let dx = x as f32 - center;
            let dy = y as f32 - center;
            let dist = (dx * dx + dy * dy).sqrt();
            let idx = (y * size + x) * 4;

            if dist <= outer_r + 0.8 {
                let alpha = ((outer_r + 0.8 - dist).clamp(0.0, 1.0) * 255.0) as u8;
                let in_l_vert = (10..=13).contains(&x) && (9..=22).contains(&y);
                let in_l_horiz = (10..=21).contains(&x) && (19..=22).contains(&y);

                let dot_dx = x as f32 - 21.5;
                let dot_dy = y as f32 - 10.5;
                let dot_dist = (dot_dx * dot_dx + dot_dy * dot_dy).sqrt();

                if dot_dist <= 3.6 {
                    rgba[idx] = dot_r;
                    rgba[idx + 1] = dot_g;
                    rgba[idx + 2] = dot_b;
                    rgba[idx + 3] = alpha;
                } else if in_l_vert || in_l_horiz {
                    rgba[idx] = 255;
                    rgba[idx + 1] = 255;
                    rgba[idx + 2] = 255;
                    rgba[idx + 3] = alpha;
                } else {
                    rgba[idx] = bg_r;
                    rgba[idx + 1] = bg_g;
                    rgba[idx + 2] = bg_b;
                    rgba[idx + 3] = alpha;
                }
            }
        }
    }

    rgba
}

/// 复用预渲染 32x32 抗锯齿三态托盘位图，避免每次状态同步重复浮点光栅化
fn build_tray_icon(kind: TrayBadgeKind) -> Image<'static> {
    static ICON_CACHE: OnceLock<[Vec<u8>; 3]> = OnceLock::new();
    let cache = ICON_CACHE.get_or_init(|| {
        [
            render_tray_rgba(TrayBadgeKind::Disconnected),
            render_tray_rgba(TrayBadgeKind::SysProxy),
            render_tray_rgba(TrayBadgeKind::TunMode),
        ]
    });
    let slot = match kind {
        TrayBadgeKind::Disconnected => 0,
        TrayBadgeKind::SysProxy => 1,
        TrayBadgeKind::TunMode => 2,
    };
    Image::new(&cache[slot], 32, 32)
}

#[derive(Clone, PartialEq, Eq)]
struct CachedTrayVisual {
    badge: TrayBadgeKind,
    tooltip: &'static str,
    menu_key: (bool, bool, bool, String, Option<String>, bool, bool, bool),
}

fn tray_visual_cache() -> &'static Mutex<Option<CachedTrayVisual>> {
    static CACHE: OnceLock<Mutex<Option<CachedTrayVisual>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(None))
}

pub fn terminal_proxy_command_for(shell: Option<&str>) -> &'static str {
    if matches!(shell, Some(s) if s.eq_ignore_ascii_case("cmd")) {
        "set HTTP_PROXY=http://127.0.0.1:7890&& set HTTPS_PROXY=http://127.0.0.1:7890&& set ALL_PROXY=socks5://127.0.0.1:7890"
    } else {
        "$env:HTTP_PROXY=\"http://127.0.0.1:7890\"; $env:HTTPS_PROXY=\"http://127.0.0.1:7890\"; $env:ALL_PROXY=\"socks5://127.0.0.1:7890\""
    }
}

/// 零依赖极速本地 PATCH Clash API `/configs`（用于 WebView2 销毁状态下直接热切换规则/全局/直连模式）
fn patch_clash_mode_headless(app: &AppHandle, mode: &str) -> bool {
    let Some(endpoints) = app.state::<CoreManager>().current_clash_probe() else {
        return false;
    };
    patch_clash_routing_mode(&endpoints, mode).is_ok()
}

fn build_tray_menu(
    app: &AppHandle,
    state: &TraySyncPayload,
) -> tauri::Result<Menu<tauri::Wry>> {
    let show_item = MenuItem::with_id(app, "show", "显示 LayNet 主界面", true, None::<&str>)?;
    let sep1 = PredefinedMenuItem::separator(app)?;

    let conn_label = if !state.connected && state.leak_guard_armed {
        "未连接 · 断网保护拦截中".to_string()
    } else {
        match (&state.connected, &state.active_node) {
        (true, Some(node)) if !node.is_empty() => format!("代理已连接 ({})", node),
        (true, _) => "代理已连接".to_string(),
        (false, _) => "启动代理连接".to_string(),
        }
    };
    let toggle_connect = CheckMenuItem::with_id(
        app,
        "toggle-connect",
        conn_label,
        true,
        state.connected,
        None::<&str>,
    )?;
    let toggle_sysproxy = CheckMenuItem::with_id(
        app,
        "toggle-sysproxy",
        "系统代理 (127.0.0.1:7890)",
        !state.strict_privacy,
        state.connected && state.sys_proxy,
        None::<&str>,
    )?;
    let toggle_tun = CheckMenuItem::with_id(
        app,
        "toggle-tun",
        "TUN 虚拟网卡 (LayTun)",
        !state.strict_privacy,
        state.connected && state.tun_mode,
        None::<&str>,
    )?;

    let sep2 = PredefinedMenuItem::separator(app)?;
    let mode_rule = CheckMenuItem::with_id(
        app,
        "mode-rule",
        "分流: 规则模式 (Rule)",
        !state.strict_privacy,
        state.routing_mode == "rule",
        None::<&str>,
    )?;
    let mode_global = CheckMenuItem::with_id(
        app,
        "mode-global",
        if state.strict_privacy { "分流: 严格隐私模式" } else { "分流: 全局代理 (Global)" },
        !state.strict_privacy,
        state.routing_mode == "global",
        None::<&str>,
    )?;
    let mode_direct = CheckMenuItem::with_id(
        app,
        "mode-direct",
        "分流: 全局直连 (Direct)",
        !state.exit_lock && !state.strict_privacy,
        state.routing_mode == "direct",
        None::<&str>,
    )?;

    let sep3 = PredefinedMenuItem::separator(app)?;
    let copy_cmd = MenuItem::with_id(
        app,
        "copy-terminal-proxy",
        "复制终端代理命令",
        true,
        None::<&str>,
    )?;

    let release_guard = MenuItem::with_id(
        app,
        "release-leak-guard",
        "解除断网保护",
        state.leak_guard_armed && !state.connected,
        None::<&str>,
    )?;
    let sep4 = PredefinedMenuItem::separator(app)?;
    let quit_item = MenuItem::with_id(app, "quit", "彻底退出 LayNet", true, None::<&str>)?;

    Menu::with_items(
        app,
        &[
            &show_item,
            &sep1,
            &toggle_connect,
            &toggle_sysproxy,
            &toggle_tun,
            &sep2,
            &mode_rule,
            &mode_global,
            &mode_direct,
            &sep3,
            &copy_cmd,
            &release_guard,
            &sep4,
            &quit_item,
        ],
    )
}

/// 唤醒或按需瞬时重建主窗口（配合销毁 WebView2 实现后台 ~35 MB 超轻驻留）
pub fn show_main_window(app: &AppHandle) {
    if let Some(win) = app.get_webview_window("main") {
        let _ = win.unminimize();
        let _ = win.show();
        let _ = win.set_focus();
        return;
    }

    let _ = crate::build_main_window(app, true);
}

/// 处理托盘右键菜单动作（窗口存在时通知前端；WebView2 已销毁时直接在 Rust 层零唤醒原地执行）
fn handle_tray_action(app: &AppHandle, action: &str) {
    if app.get_webview_window("main").is_some() {
        let _ = app.emit("tray-action", action.to_string());
        return;
    }

    // 以下分支运行在「无 WebView2 极省内存后台态」
    match action {
        "toggle-connect" => {
            let core = app.state::<CoreManager>().inner().clone();
            if core.is_running() || core.is_busy() {
                let app_clone = app.clone();
                tauri::async_runtime::spawn(async move {
                    core.disconnect(&app_clone, false, false).await;
                });
            } else if let Some(saved_cfg) = CoreManager::read_saved_config(app) {
                // 未经过前端证书指纹筛选的旧配置会在 read_saved_config 中被拒绝，并落到下方唤起窗口。
                let snap = core.get_snapshot();
                let app_clone = app.clone();
                tauri::async_runtime::spawn(async move {
                    let req = headless_reconnect_request(saved_cfg, &snap);
                    match core.apply_config(&app_clone, req).await {
                        Ok(res) if res.status == "applied" => {}
                        Ok(res) if res.status == "cancelled" || res.status == "superseded" => {}
                        Ok(res) => {
                            if let Some(err) = res.error {
                                core.set_pending_exit_error(err);
                            }
                            show_main_window(&app_clone);
                        }
                        Err(err) => {
                            core.set_pending_exit_error(err);
                            show_main_window(&app_clone);
                        }
                    }
                });
            } else {
                core.request_frontend_reconnect();
                show_main_window(app);
            }
        }
        "toggle-sysproxy" => {
            let core = app.state::<CoreManager>();
            let snap = core.get_snapshot();
            // 未连接或处于 TUN 模式时需重合成配置或明确状态，唤起主面板统一处理，杜绝双栈冲突或盲切
            if !core.is_running() || snap.tun_mode {
                show_main_window(app);
                return;
            }
            let app = app.clone();
            tauri::async_runtime::spawn_blocking(move || {
                let core = app.state::<CoreManager>();
                if let Err(err) = core.update_headless_sys_proxy(&app) {
                    core.set_pending_exit_error(err);
                    let window_app = app.clone();
                    let _ = app.run_on_main_thread(move || show_main_window(&window_app));
                }
            });
        }
        "mode-rule" | "mode-global" | "mode-direct" => {
            let mode = action.strip_prefix("mode-").unwrap_or("rule").to_string();
            let core = app.state::<CoreManager>();
            let snap = core.get_snapshot();
            if snap.strict_privacy || (mode == "direct" && snap.exit_lock) {
                return;
            }
            let app = app.clone();
            tauri::async_runtime::spawn_blocking(move || {
                let core = app.state::<CoreManager>();
                if !core.is_running() || patch_clash_mode_headless(&app, &mode) {
                    core.update_headless_routing_mode(&app, &mode);
                }
            });
        }
        "toggle-tun" => {
            // TUN 开关可能涉及管理员提权引导与配置重合成，唤起主面板处理
            show_main_window(app);
        }
        _ => {}
    }
}

pub fn quit_should_prompt(armed: bool, user_initiated: bool) -> bool {
    armed && user_initiated
}

fn finish_quit(app: &AppHandle) {
    APP_QUITTING.store(true, Ordering::SeqCst);
    if let Some(core) = app.try_state::<CoreManager>() {
        core.stop_owned_processes(StopReason::Shutdown, Some(app));
    }
    force_disable_system_proxy();
    crate::proxy::notify_environment_change_sync();
    app.exit(0);
}

fn request_quit(app: &AppHandle) {
    let armed = app
        .try_state::<CoreManager>()
        .is_some_and(|core| core.leak_guard_armed());
    if !quit_should_prompt(armed, true) {
        finish_quit(app);
        return;
    }
    static QUIT_PROMPT_OPEN: AtomicBool = AtomicBool::new(false);
    if QUIT_PROMPT_OPEN.swap(true, Ordering::SeqCst) {
        return;
    }
    let app = app.clone();
    std::thread::spawn(move || {
        let confirmed = confirm_release_on_quit();
        QUIT_PROMPT_OPEN.store(false, Ordering::SeqCst);
        if confirmed {
            let app_for_main = app.clone();
            let _ = app.run_on_main_thread(move || finish_quit(&app_for_main));
        }
    });
}

fn confirm_release_on_quit() -> bool {
    #[cfg(windows)]
    {
        use std::ptr::null_mut;
        use windows_sys::Win32::UI::WindowsAndMessaging::{
            MessageBoxW, IDYES, MB_DEFBUTTON2, MB_ICONWARNING, MB_SETFOREGROUND, MB_TOPMOST,
            MB_YESNO,
        };
        let title: Vec<u16> = "LayNet".encode_utf16().chain(std::iter::once(0)).collect();
        let text: Vec<u16> = "退出后断网保护会解除，本机恢复直连。要退出 LayNet 吗？"
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        unsafe {
            MessageBoxW(
                null_mut(),
                text.as_ptr(),
                title.as_ptr(),
                MB_YESNO | MB_DEFBUTTON2 | MB_ICONWARNING | MB_SETFOREGROUND | MB_TOPMOST,
            ) == IDYES
        }
    }
    #[cfg(not(windows))]
    {
        false
    }
}

fn release_leak_guard_from_tray(app: &AppHandle) {
    let Some(core) = app.try_state::<CoreManager>() else {
        return;
    };
    let core = core.inner().clone();
    let app = app.clone();
    tauri::async_runtime::spawn(async move {
        if let Err(err) = core.release_leak_guard_with_app(&app).await {
            core.set_pending_exit_error(format!("解除断网保护失败: {}", err));
            let app_for_main = app.clone();
            let _ = app.run_on_main_thread(move || show_main_window(&app_for_main));
        }
    });
}

pub fn init_tray(app: &AppHandle) -> tauri::Result<()> {
    if let Ok(mut cached) = tray_visual_cache().lock() {
        *cached = None;
    }
    let initial = TraySyncPayload::default();
    let menu = build_tray_menu(app, &initial)?;
    let icon = build_tray_icon(TrayBadgeKind::Disconnected);

    TrayIconBuilder::with_id(TRAY_ID)
        .icon(icon)
        .tooltip("LayNet - 未连接")
        .menu(&menu)
        .show_menu_on_left_click(false)
        .on_menu_event(|app, event| {
            let id = event.id().as_ref();
            match id {
                "show" => {
                    show_main_window(app);
                }
                "copy-terminal-proxy" => {
                    let shell = app
                        .try_state::<CoreManager>()
                        .and_then(|c| c.get_snapshot().terminal_shell);
                    let _ = app
                        .clipboard()
                        .write_text(terminal_proxy_command_for(shell.as_deref()));
                    if app.get_webview_window("main").is_some() {
                        let _ = app.emit("tray-action", "copied-terminal-proxy");
                    }
                }
                "quit" => request_quit(app),
                "release-leak-guard" => release_leak_guard_from_tray(app),
                other => {
                    handle_tray_action(app, other);
                }
            }
        })
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                show_main_window(tray.app_handle());
            }
        })
        .build(app)?;

    Ok(())
}

pub fn sync_tray_visuals(app: &AppHandle, payload: &TraySyncPayload) -> Result<(), String> {
    let Some(tray) = app.tray_by_id(TRAY_ID) else {
        return Ok(());
    };

    let (badge, status_text) = if payload.connected && payload.tun_mode {
        (TrayBadgeKind::TunMode, "LayNet · TUN 全局接管中")
    } else if payload.connected && payload.sys_proxy {
        (TrayBadgeKind::SysProxy, "LayNet · 系统代理开启")
    } else if payload.connected {
        (TrayBadgeKind::SysProxy, "LayNet · 内核已连接 (仅本地端口)")
    } else if payload.leak_guard_armed {
        (TrayBadgeKind::Disconnected, "未连接 · 断网保护拦截中")
    } else {
        (TrayBadgeKind::Disconnected, "LayNet · 未连接")
    };

    let menu_key = (
        payload.connected,
        payload.sys_proxy,
        payload.tun_mode,
        payload.routing_mode.clone(),
        payload.active_node.clone(),
        payload.exit_lock,
        payload.leak_guard_armed,
        payload.strict_privacy,
    );

    let (need_icon, need_tooltip, need_menu) = if let Ok(mut guard) = tray_visual_cache().lock() {
        let icon_changed = guard.as_ref().map(|c| c.badge) != Some(badge);
        let tip_changed = guard.as_ref().map(|c| c.tooltip) != Some(status_text);
        let menu_changed = guard.as_ref().map(|c| &c.menu_key) != Some(&menu_key);
        *guard = Some(CachedTrayVisual {
            badge,
            tooltip: status_text,
            menu_key,
        });
        (icon_changed, tip_changed, menu_changed)
    } else {
        (true, true, true)
    };

    if need_icon {
        let _ = tray.set_icon(Some(build_tray_icon(badge)));
    }
    if need_tooltip {
        let _ = tray.set_tooltip(Some(status_text));
    }
    if need_menu {
        if let Ok(menu) = build_tray_menu(app, payload) {
            let _ = tray.set_menu(Some(menu));
        }
    }

    Ok(())
}

pub fn sync_tray(app: &AppHandle, payload: &TraySyncPayload) -> Result<(), String> {
    if let Some(core) = app.try_state::<CoreManager>() {
        core.sync_from_frontend(app, payload.clone());
        return Ok(());
    }
    sync_tray_visuals(app, payload)
}
