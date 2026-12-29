mod core_manager;
mod env_fix;
mod leak_guard;
mod privilege;
mod proxy;
mod system_diagnostics;
mod tray;
mod vpn365;

use std::fs;
#[cfg(windows)]
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    OnceLock,
};
use std::time::Duration;

use serde::Serialize;
use tauri::{AppHandle, Manager, RunEvent, WebviewWindowBuilder, WindowEvent};
use tauri_plugin_autostart::MacosLauncher;

use crate::{
    core_manager::{CoreApplyRequest, CoreApplyResult, CoreManager, StopReason},
    privilege::{is_admin, request_uac_relaunch, wait_for_parent_exit},
    proxy::{
        force_disable_system_proxy, get_system_proxy_enabled, get_system_proxy_state,
        release_laynet_system_proxy, set_system_proxy, SystemProxyState,
    },
    tray::{init_tray, show_main_window, sync_tray, TraySyncPayload, APP_QUITTING},
};

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x08000000;

/// WebView2 精简启动参数：关闭无用的 Edge PDF/翻译/SmartScreen/备用渲染进程/后台联网组件，保留窗口遮挡检测以维持后台挂起降耗
#[cfg(windows)]
const WEBVIEW2_LOW_MEM_ARGS: &str = "--disable-features=msWebOOUI,msPdfOOUI,msSmartScreenProtection,Translate,BackForwardCache,SpareRendererForSitePerProcess,MediaRouter,OptimizationHints --disable-extensions --disable-component-update --disable-background-networking --disable-sync --renderer-process-limit=1";

const PORTABLE_MARKER_FILE: &str = "portable.flag";

fn detect_portable_data_dir_in(exe_dir: &Path) -> Option<PathBuf> {
    if !exe_dir.join(PORTABLE_MARKER_FILE).is_file() && !exe_dir.join("data").is_dir() {
        return None;
    }
    let data_dir = exe_dir.join("data");
    fs::create_dir_all(&data_dir).ok()?;
    let probe = data_dir.join(".laynet-write-probe");
    fs::write(&probe, b"ok").ok()?;
    let _ = fs::remove_file(&probe);
    Some(data_dir)
}

/// 若可执行文件同目录存在 `portable.flag` 或 `data/` 且可写，则启用绿色便携数据目录
pub fn portable_data_dir() -> Option<PathBuf> {
    static PORTABLE_DIR: OnceLock<Option<PathBuf>> = OnceLock::new();
    PORTABLE_DIR
        .get_or_init(|| {
            std::env::current_exe()
                .ok()
                .and_then(|p| p.parent().map(detect_portable_data_dir_in))
                .flatten()
        })
        .clone()
}

/// 安装器在复制完新版文件后调用。只识别完整参数，避免误伤其它开关。
pub fn is_release_proxy_request(args: &[String]) -> bool {
    args.iter().any(|arg| arg == "--release-proxy")
}

/// 统一解析应用数据目录（便携模式优先 `./data`，否则回退系统 AppData\Local）
pub fn resolve_app_data_dir(app: &AppHandle) -> Result<PathBuf, String> {
    if let Some(dir) = portable_data_dir() {
        return Ok(dir);
    }
    app.path()
        .app_local_data_dir()
        .map_err(|e| format!("无法获取应用本地数据目录: {}", e))
}

/// 创建主窗口，并在便携模式下绑定独立的 WebView2 数据目录
pub fn build_main_window(app: &AppHandle, visible: bool) -> tauri::Result<()> {
    let Some(win_cfg) = app.config().app.windows.first() else {
        return Ok(());
    };
    let mut builder = WebviewWindowBuilder::from_config(app, win_cfg)?.visible(visible);
    #[cfg(windows)]
    {
        builder = builder.additional_browser_args(WEBVIEW2_LOW_MEM_ARGS);
    }
    if let Some(dir) = portable_data_dir() {
        let webview_dir = dir.join("webview");
        let _ = fs::create_dir_all(&webview_dir);
        builder = builder.data_directory(webview_dir);
    }
    let win = builder.build()?;
    if visible {
        let _ = win.show();
        let _ = win.set_focus();
    }
    Ok(())
}

pub struct LaunchFlags {
    pub silent: AtomicBool,
    pub relaunch_tun: AtomicBool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LaunchContext {
    pub vpn365_port: Option<u16>,
    pub silent: bool,
    pub relaunch_tun: bool,
    pub is_admin: bool,
    pub sys_proxy_enabled: bool,
    pub preferred_sys_proxy: bool,
    pub core_running: bool,
    pub routing_mode: String,
    pub tun_mode: bool,
    pub is_cold_start: bool,
    pub reconnect_requested: bool,
    pub pending_exit_error: Option<String>,
}

/// 统一防断网清理守卫（仅释放 LayNet 接管的系统代理 + 终止本实例持有的 laynet-core 进程）
fn emergency_cleanup(core: Option<&CoreManager>, app: Option<&AppHandle>) {
    if let Some(mgr) = core {
        mgr.stop_owned_processes(StopReason::Shutdown, app);
    }
    force_disable_system_proxy();
    crate::proxy::notify_environment_change_sync();
}

/// 安装全局 Rust PanicHook 防断网守卫（仅在取得单实例主进程资格后注册）
fn install_panic_guard(core: CoreManager) {
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        core.panic_cleanup();
        default_hook(info);
    }));
}

#[tauri::command]
fn get_launch_context(
    flags: tauri::State<'_, LaunchFlags>,
    core: tauri::State<'_, CoreManager>,
) -> LaunchContext {
    let silent = flags.silent.swap(false, Ordering::SeqCst);
    let relaunch_tun = flags.relaunch_tun.swap(false, Ordering::SeqCst);
    let snap = core.consume_launch_context();

    LaunchContext {
        vpn365_port: core.active_vpn365_port(),
        silent,
        relaunch_tun,
        is_admin: is_admin(),
        sys_proxy_enabled: get_system_proxy_enabled(),
        preferred_sys_proxy: snap.preferred_sys_proxy,
        core_running: snap.core_running,
        routing_mode: snap.routing_mode,
        tun_mode: snap.tun_mode,
        is_cold_start: snap.is_cold_start,
        reconnect_requested: core.take_frontend_reconnect(),
        pending_exit_error: snap.pending_exit_error,
    }
}

#[tauri::command]
async fn apply_core_config(
    app: AppHandle,
    core: tauri::State<'_, CoreManager>,
    request: CoreApplyRequest,
) -> Result<CoreApplyResult, String> {
    core.apply_config(&app, request).await
}

#[tauri::command]
async fn disconnect_laynet_core(
    app: AppHandle,
    core: tauri::State<'_, CoreManager>,
    release_guard: Option<bool>,
) -> Result<(), String> {
    core.disconnect(&app, false, release_guard.unwrap_or(false))
        .await;
    Ok(())
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct LeakGuardStatusDto {
    armed: bool,
    intercepting: bool,
}

fn leak_guard_dto(status: (bool, bool)) -> LeakGuardStatusDto {
    LeakGuardStatusDto {
        armed: status.0,
        intercepting: status.1,
    }
}

#[tauri::command]
fn get_leak_guard_status(core: tauri::State<'_, CoreManager>) -> LeakGuardStatusDto {
    leak_guard_dto(core.leak_guard_status())
}

#[tauri::command]
async fn set_leak_guard_enabled(
    app: AppHandle,
    core: tauri::State<'_, CoreManager>,
    enabled: bool,
) -> Result<LeakGuardStatusDto, String> {
    core.set_leak_guard_with_app(&app, enabled)
        .await
        .map(leak_guard_dto)
}

#[tauri::command]
async fn release_leak_guard(
    app: AppHandle,
    core: tauri::State<'_, CoreManager>,
) -> Result<LeakGuardStatusDto, String> {
    core.release_leak_guard_with_app(&app)
        .await
        .map(leak_guard_dto)
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AutostartStateDto {
    enabled: bool,
    scheduled_task: bool,
    portable: bool,
}

fn autostart_dto(state: privilege::AutostartState) -> AutostartStateDto {
    AutostartStateDto {
        enabled: state.enabled,
        scheduled_task: state.scheduled_task,
        portable: state.portable,
    }
}

fn autostart_context(
    tun_enabled: bool,
    user_wants_enabled: bool,
    explicit: bool,
) -> privilege::AutostartContext {
    let exe = std::env::current_exe()
        .map(|path| path.display().to_string())
        .unwrap_or_default();
    privilege::AutostartContext {
        portable: portable_data_dir().is_some(),
        is_admin: is_admin(),
        tun_enabled,
        user_wants_enabled,
        explicit,
        allow_scheduled_task: privilege::current_exe_allows_scheduled_task(&exe),
        exe,
        user: privilege::current_task_user(),
    }
}

#[tauri::command]
async fn get_autostart_state() -> Result<AutostartStateDto, String> {
    tauri::async_runtime::spawn_blocking(|| {
        let exe = std::env::current_exe()
            .map(|path| path.display().to_string())
            .unwrap_or_default();
        privilege::observed_autostart_state(
            &privilege::WindowsAutostartExecutor,
            portable_data_dir().is_some(),
            privilege::current_exe_allows_scheduled_task(&exe),
        )
    })
    .await
    .map_err(|err| format!("读取开机自启状态失败: {err}"))?
    .map(autostart_dto)
}

#[tauri::command]
async fn reconcile_autostart(tun_enabled: bool) -> Result<AutostartStateDto, String> {
    tauri::async_runtime::spawn_blocking(move || {
        privilege::reconcile_autostart(
            &privilege::WindowsAutostartExecutor,
            &autostart_context(tun_enabled, false, false),
        )
    })
    .await
    .map_err(|err| format!("开机自启自检失败: {err}"))?
    .map(autostart_dto)
}

#[tauri::command]
async fn set_autostart_enabled(enabled: bool, tun_enabled: bool) -> Result<AutostartStateDto, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let ctx = autostart_context(tun_enabled, enabled, true);
        if ctx.exe.trim().is_empty() {
            return Err("无法确定当前程序路径".to_string());
        }
        privilege::apply_autostart(&privilege::WindowsAutostartExecutor, &ctx)
    })
    .await
    .map_err(|err| format!("修改开机自启失败: {err}"))?
    .map(autostart_dto)
}

#[tauri::command]
async fn set_sys_proxy(enable: bool, port: Option<u16>) -> Result<(), String> {
    let target_port = port.unwrap_or(7890);
    tauri::async_runtime::spawn_blocking(move || {
        set_system_proxy(enable, "127.0.0.1", target_port)
    })
    .await
    .map_err(|e| format!("切换系统代理任务异常: {}", e))?
}

#[tauri::command]
fn get_sys_proxy_state() -> SystemProxyState {
    get_system_proxy_state()
}

#[tauri::command]
fn check_admin_privilege() -> bool {
    is_admin()
}

pub fn build_elevation_relaunch_args(pid: u32, enable_tun: bool) -> Vec<String> {
    let mut args = Vec::with_capacity(2);
    if enable_tun {
        args.push("--relaunch-tun".to_string());
    }
    args.push(format!("--wait-pid={}", pid));
    args
}

#[tauri::command]
fn elevate_for_tun(
    app: AppHandle,
    core: tauri::State<'_, CoreManager>,
    enable_tun: Option<bool>,
) -> Result<(), String> {
    let my_pid = std::process::id();
    let launch_args = build_elevation_relaunch_args(my_pid, enable_tun.unwrap_or(true));
    request_uac_relaunch(&launch_args)?;
    APP_QUITTING.store(true, Ordering::SeqCst);
    emergency_cleanup(Some(&core), Some(&app));
    app.exit(0);
    Ok(())
}

#[tauri::command]
fn sync_tray_state(app: AppHandle, payload: TraySyncPayload) -> Result<(), String> {
    sync_tray(&app, &payload)
}

/// 前端筛完 Hysteria2 整证指纹后，才允许托盘重连复用缓存。
/// `discard_saved` 为真时删除旧文件，避免升级后的静默恢复或无窗口重连绕过检查。
#[tauri::command]
async fn settle_cached_core_config(
    app: AppHandle,
    core: tauri::State<'_, CoreManager>,
    discard_saved: bool,
    expected_config: Option<String>,
) -> Result<(), String> {
    core.settle_cached_config(&app, discard_saved, expected_config.as_deref());
    Ok(())
}

/// 静默启动恢复连接完成后主动销毁 WebView2 窗口，释放全部前端渲染内存
#[tauri::command]
fn show_main_window_cmd(app: AppHandle) {
    show_main_window(&app);
}

#[tauri::command]
fn release_window_to_tray(app: AppHandle) {
    if let Some(win) = app.get_webview_window("main") {
        let _ = win.destroy();
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RawTextResponse {
    body: String,
    subscription_userinfo: Option<String>,
}

/// 取最后一次 HTTP 响应上的 `subscription-userinfo`。最终响应没有该头时不沿用重定向前的值。
pub fn last_subscription_userinfo(header_dump: &str) -> Option<String> {
    let normalized = header_dump.replace("\r\n", "\n");
    let mut found = None;
    for block in normalized.split("\n\n") {
        let mut is_http = false;
        let mut block_value = None;
        for line in block.lines() {
            if line.starts_with("HTTP/") {
                is_http = true;
            }
            if let Some((name, value)) = line.split_once(':') {
                if name.trim().eq_ignore_ascii_case("subscription-userinfo") {
                    let trimmed = value.trim();
                    if !trimmed.is_empty() {
                        block_value = Some(trimmed.to_string());
                    }
                }
            }
        }
        if is_http {
            found = block_value;
        }
    }
    found
}

/// 纯文本 HTTP 读取通道（仅用于绕过 WebView CORS 拉取远程订阅原始文本，绝不解析节点内容）
/// 内核连接中优先走本地代理端口拉取被墙订阅，若当前节点全失效则自动回退直连救活订阅；禁用 glob 通配符支持 IPv6/花括号 URL
#[tauri::command]
async fn fetch_raw_text(
    core: tauri::State<'_, CoreManager>,
    url: String,
) -> Result<RawTextResponse, String> {
    let trimmed = url.trim().to_string();
    let lower = trimmed.to_ascii_lowercase();
    if !lower.starts_with("http://") && !lower.starts_with("https://") {
        return Err("仅支持 http:// 或 https:// 订阅地址".to_string());
    }
    let use_local_proxy = core.is_running();
    let forbid_direct_fallback =
        use_local_proxy && (core.get_snapshot().exit_lock || core.leak_guard_armed());

    tauri::async_runtime::spawn_blocking(move || {
        #[cfg(windows)]
        {
            use std::sync::atomic::{AtomicU64, Ordering};
            static SUB_FETCH_SEQ: AtomicU64 = AtomicU64::new(1);

            let run_curl = |via_proxy: bool| -> Result<RawTextResponse, String> {
                let seq = SUB_FETCH_SEQ.fetch_add(1, Ordering::Relaxed);
                let header_path = std::env::temp_dir().join(format!(
                    "laynet-sub-headers-{}-{}-{}.txt",
                    std::process::id(),
                    std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_nanos())
                        .unwrap_or(0),
                    seq
                ));
                let header_arg = header_path.to_string_lossy().to_string();
                let mut cmd = std::process::Command::new(privilege::system32_exe("curl.exe"));
                cmd.args([
                    "-sSLg",
                    "--fail",
                    "--compressed",
                    "--connect-timeout",
                    "6",
                    "--max-time",
                    "14",
                    "-A",
                    "LayNet/0.1 (sing-box; clash.meta)",
                    "-D",
                    &header_arg,
                ]);
                if via_proxy {
                    cmd.args(["-x", "http://127.0.0.1:7890"]);
                } else {
                    cmd.args(["--noproxy", "*"]);
                }
                cmd.args(["--", &trimmed]);
                cmd.creation_flags(CREATE_NO_WINDOW);

                let out = cmd.output();
                let header_dump = fs::read_to_string(&header_path).unwrap_or_default();
                let _ = fs::remove_file(&header_path);
                let out = out.map_err(|e| format!("调用系统网络请求失败: {}", e))?;
                if !out.status.success() {
                    let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
                    return Err(if err.is_empty() {
                        format!("HTTP 请求返回错误码 {:?}", out.status.code())
                    } else {
                        err
                    });
                }
                Ok(RawTextResponse {
                    body: String::from_utf8_lossy(&out.stdout).to_string(),
                    subscription_userinfo: last_subscription_userinfo(&header_dump),
                })
            };

            if use_local_proxy {
                match run_curl(true) {
                    Ok(body) => Ok(body),
                    Err(proxy_err) if forbid_direct_fallback => {
                        Err(format!("订阅拉取失败（已锁定出口/断网保护，禁止直连回退）: {}", proxy_err))
                    }
                    Err(_proxy_err) => run_curl(false)
                        .map_err(|direct_err| format!("订阅拉取失败: {}", direct_err)),
                }
            } else {
                run_curl(false).map_err(|e| format!("订阅拉取失败: {}", e))
            }
        }
        #[cfg(not(windows))]
        {
            let _ = (trimmed, use_local_proxy, forbid_direct_fallback);
            Err("当前平台未启用原生拉取通道".to_string())
        }
    })
    .await
    .map_err(|e| format!("异步任务执行异常: {}", e))?
}

#[tauri::command]
async fn fetch_proxy_text(
    core: tauri::State<'_, CoreManager>,
    url: String,
) -> Result<String, String> {
    if !core.is_running() {
        return Err("请先连接代理节点后再检测出口地区".to_string());
    }
    tauri::async_runtime::spawn_blocking(move || env_fix::fetch_text_via_proxy(&url, 7890))
        .await
        .map_err(|e| format!("异步任务执行异常: {}", e))?
}

#[tauri::command]
async fn fetch_proxy_probe(
    core: tauri::State<'_, CoreManager>,
    url: String,
) -> Result<env_fix::ProxyProbeResponse, String> {
    if !core.is_running() {
        return Err("请先连接代理节点后再检测出口地区".to_string());
    }
    tauri::async_runtime::spawn_blocking(move || env_fix::fetch_probe_via_proxy(&url, 7890))
        .await
        .map_err(|e| format!("异步任务执行异常: {}", e))?
}

#[tauri::command]
async fn get_system_env_info() -> Result<env_fix::SystemEnvInfo, String> {
    tauri::async_runtime::spawn_blocking(env_fix::get_system_env_info)
        .await
        .map_err(|e| format!("异步任务执行异常: {}", e))?
}

#[tauri::command]
async fn run_system_diagnostics_group(
    core: tauri::State<'_, CoreManager>,
    group: system_diagnostics::DiagnosticGroup,
) -> Result<system_diagnostics::DiagnosticGroupEnvelope, String> {
    let identity = core.active_managed_core_identity();
    tauri::async_runtime::spawn_blocking(move || {
        system_diagnostics::run_diagnostic_group(group, identity)
    })
    .await
    .map_err(|_| "本机诊断任务执行异常".to_string())
}

#[tauri::command]
async fn set_system_timezone(tz_id: String) -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(move || env_fix::set_windows_timezone(&tz_id))
        .await
        .map_err(|e| format!("异步任务执行异常: {}", e))?
}

#[tauri::command]
async fn set_system_languages(
    languages: Vec<String>,
    exact_restore: bool,
) -> Result<Vec<String>, String> {
    tauri::async_runtime::spawn_blocking(move || {
        env_fix::set_windows_languages(&languages, exact_restore)
    })
    .await
    .map_err(|e| format!("异步任务执行异常: {}", e))?
}

#[tauri::command]
async fn set_system_geo_id(geo_id: u32) -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(move || env_fix::set_windows_geo_id(geo_id))
        .await
        .map_err(|e| format!("异步任务执行异常: {}", e))?
}

#[tauri::command]
async fn set_system_locale(locale_name: String) -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(move || env_fix::set_windows_locale(&locale_name))
        .await
        .map_err(|e| format!("异步任务执行异常: {}", e))?
}

#[tauri::command]
async fn sync_system_clock() -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(env_fix::sync_windows_clock)
        .await
        .map_err(|e| format!("异步任务执行异常: {}", e))?
}

#[tauri::command]
async fn launch_localized_browser(
    app: AppHandle,
    core: tauri::State<'_, CoreManager>,
    lang: String,
    url: Option<String>,
) -> Result<String, String> {
    let profile_root = resolve_app_data_dir(&app)?;
    let proxy_port = if core.is_running() { Some(7890) } else { None };
    tauri::async_runtime::spawn_blocking(move || {
        env_fix::launch_localized_browser(&profile_root, &lang, proxy_port, url.as_deref())
    })
    .await
    .map_err(|e| format!("异步任务执行异常: {}", e))?
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let args: Vec<String> = std::env::args().collect();
    // 必须在单实例锁、窗口和托盘之前处理。安装器用它复位代理，不能把第二次启动当成已有实例。
    if is_release_proxy_request(&args) {
        let _ = release_laynet_system_proxy(7890);
        crate::proxy::notify_environment_change_sync();
        std::process::exit(0);
    }
    let is_silent = args.iter().any(|a| a == "--silent");
    let is_relaunch_tun = args.iter().any(|a| a == "--relaunch-tun");
    let wait_pid: Option<u32> = args
        .iter()
        .find_map(|a| a.strip_prefix("--wait-pid="))
        .and_then(|v| v.parse::<u32>().ok());

    // 若为 UAC 提权重启，精确等待旧进程退出。旧进程的 Job 句柄随进程关闭，
    // KILL_ON_JOB_CLOSE 会结束旧内核；这里再留出端口释放时间，避免新实例抢 7890/9090。
    if let Some(pid) = wait_pid {
        wait_for_parent_exit(pid, 8000);
    } else if is_relaunch_tun {
        std::thread::sleep(Duration::from_millis(1200));
    }

    // 注意：冷启动代理与孤儿清理、PanicHook 注册严禁放在单实例锁之前！
    // 否则二次唤起时会误杀首实例内核并断开系统代理。
    let app = tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, _argv, _cwd| {
            show_main_window(app);
        }))
        .plugin(tauri_plugin_autostart::init(
            MacosLauncher::LaunchAgent,
            Some(vec!["--silent"]),
        ))
        .plugin(tauri_plugin_shell::init())
        .plugin(tauri_plugin_clipboard_manager::init())
        .plugin(tauri_plugin_opener::init())
        .manage(CoreManager::default())
        .manage(LaunchFlags {
            silent: AtomicBool::new(is_silent),
            relaunch_tun: AtomicBool::new(is_relaunch_tun),
        })
        .setup(move |app| {
            let handle = app.handle();
            // 已成为唯一主实例且尚未恢复任何连接：此时注册 PanicHook 并执行冷启动残留清理
            install_panic_guard(handle.state::<CoreManager>().inner().clone());
            CoreManager::cold_start_cleanup(handle);
            init_tray(handle)?;
            build_main_window(handle, !is_silent)?;
            Ok(())
        })
        .on_window_event(|window, event| {
            // 点击窗口右上角 × 时直接销毁 WebView2 渲染窗口以彻底释放 ~200MB 内存，
            // 同时通过 ExitRequested 的 prevent_exit 保持 Rust 托盘与 laynet-core 全速驻留后台
            if let WindowEvent::CloseRequested { api, .. } = event {
                api.prevent_close();
                let _ = window.destroy();
            }
        })
        .invoke_handler(tauri::generate_handler![
            get_launch_context,
            apply_core_config,
            disconnect_laynet_core,
            get_leak_guard_status,
            set_leak_guard_enabled,
            release_leak_guard,
            get_autostart_state,
            reconcile_autostart,
            set_autostart_enabled,
            set_sys_proxy,
            get_sys_proxy_state,
            vpn365::get_vpn365_endpoint,
            check_admin_privilege,
            elevate_for_tun,
            sync_tray_state,
            settle_cached_core_config,
            release_window_to_tray,
            show_main_window_cmd,
            fetch_raw_text,
            fetch_proxy_text,
            fetch_proxy_probe,
            get_system_env_info,
            run_system_diagnostics_group,
            set_system_timezone,
            set_system_languages,
            set_system_geo_id,
            set_system_locale,
            sync_system_clock,
            launch_localized_browser,
        ])
        .build(tauri::generate_context!())
        .expect("构建 LayNet 应用实例失败");

    app.run(|app_handle, event| match event {
        RunEvent::ExitRequested { api, code, .. } => {
            // 非主动退出（即最后一个 WebView2 窗口被销毁缩入托盘）时阻止进程退出
            if code.is_none() && !APP_QUITTING.load(Ordering::SeqCst) {
                api.prevent_exit();
                return;
            }
            let core = app_handle.try_state::<CoreManager>();
            emergency_cleanup(core.as_deref(), Some(app_handle));
        }
        RunEvent::Exit => {
            let core = app_handle.try_state::<CoreManager>();
            emergency_cleanup(core.as_deref(), Some(app_handle));
        }
        _ => {}
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn make_temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "laynet-portable-test-{}-{}-{}",
            label,
            std::process::id(),
            nanos
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn release_proxy_flag_is_exact_and_does_not_start_the_shell() {
        assert!(is_release_proxy_request(&[
            "laynet.exe".to_string(),
            "--release-proxy".to_string(),
        ]));
        assert!(!is_release_proxy_request(&[
            "laynet.exe".to_string(),
            "--silent".to_string(),
        ]));
        assert!(!is_release_proxy_request(&[
            "laynet.exe".to_string(),
            "--release-proxy-now".to_string(),
        ]));
        assert!(!is_release_proxy_request(&["--release-proxy=1".to_string()]));
    }

    #[test]
    fn elevation_relaunch_args_only_enable_tun_when_requested() {
        assert_eq!(
            build_elevation_relaunch_args(4321, true),
            vec![
                "--relaunch-tun".to_string(),
                "--wait-pid=4321".to_string()
            ]
        );
        assert_eq!(
            build_elevation_relaunch_args(4321, false),
            vec!["--wait-pid=4321".to_string()]
        );
    }

    #[test]
    fn portable_dir_disabled_without_marker_or_data() {
        let dir = make_temp_dir("disabled");
        assert_eq!(detect_portable_data_dir_in(&dir), None);
        assert!(!dir.join("data").exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn portable_dir_enabled_with_flag_creates_data() {
        let dir = make_temp_dir("flag");
        fs::write(dir.join(PORTABLE_MARKER_FILE), b"portable\n").unwrap();
        let expected = dir.join("data");
        assert_eq!(detect_portable_data_dir_in(&dir), Some(expected.clone()));
        assert!(expected.is_dir());
        assert!(!expected.join(".laynet-write-probe").exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn portable_dir_enabled_when_data_dir_exists_without_flag() {
        let dir = make_temp_dir("datadir");
        let expected = dir.join("data");
        fs::create_dir_all(&expected).unwrap();
        assert_eq!(detect_portable_data_dir_in(&dir), Some(expected));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn subscription_userinfo_uses_the_final_response_only() {
        let dump = "HTTP/1.1 302 Found\r\nsubscription-userinfo: upload=1; download=1; total=9; expire=1\r\n\r\nHTTP/1.1 200 OK\r\nSubscription-Userinfo: upload=2; download=3; total=10; expire=0\r\n\r\n";
        assert_eq!(
            last_subscription_userinfo(dump).as_deref(),
            Some("upload=2; download=3; total=10; expire=0")
        );
        let without = "HTTP/1.1 302 Found\r\nsubscription-userinfo: upload=1\r\n\r\nHTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n";
        assert_eq!(last_subscription_userinfo(without), None);
    }
}
