use std::fs;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{
    atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering},
    Arc, Mutex,
};
#[cfg(windows)]
use std::sync::OnceLock;
use std::time::{Duration, Instant};

#[cfg(windows)]
use std::os::windows::process::CommandExt;

use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter, Manager};
use tauri_plugin_shell::{
    process::{CommandChild, CommandEvent},
    ShellExt,
};

#[cfg(windows)]
use windows_sys::Win32::{
    Foundation::{
        CloseHandle, GetLastError, HANDLE, INVALID_HANDLE_VALUE, WAIT_TIMEOUT, ERROR_ACCESS_DENIED,
    },
    System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    },
    System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, SetInformationJobObject,
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        JobObjectExtendedLimitInformation,
    },
    System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, TerminateProcess, WaitForSingleObject,
        PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SET_QUOTA, PROCESS_SYNCHRONIZE,
        PROCESS_TERMINATE,
    },
};

use crate::{
    proxy::{release_laynet_system_proxy, set_system_proxy},
    tray::{sync_tray_visuals, TraySyncPayload},
};

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x08000000;

/// Go 内存软上限与回收步幅：适配规则集常驻 + LayTun 系统栈 + 高速 Hysteria2 QUIC 缓冲，同时抑制空闲堆膨胀
const CORE_GO_MEM_LIMIT: &str = "144MiB";
const CORE_GO_GC_PERCENT: &str = "75";

const DEFAULT_READY_TIMEOUT: Duration = Duration::from_millis(15_000);
const DEFAULT_POLL_INTERVAL: Duration = Duration::from_millis(80);
const DEFAULT_MIXED_PORT: u16 = 7890;
const DEFAULT_CLASH_PORT: u16 = 9090;

const INTENT_NONE: u8 = 0;
const INTENT_APPLY: u8 = 1;
const INTENT_DISCONNECT: u8 = 2;
const INTENT_SHUTDOWN: u8 = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StopReason {
    ManualStop,
    ReloadReplace,
    Shutdown,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CoreApplyRequest {
    pub config_json: String,
    pub sys_proxy: bool,
    pub tun_mode: bool,
    pub routing_mode: String,
    pub active_node: Option<String>,
    #[serde(default)]
    pub selected_outbound_tag: Option<String>,
    #[serde(default)]
    pub vpn365_port: Option<u16>,
    pub allow_rollback: bool,
    /// 断网保护偏好。缺省关闭，关闭时不武装、不解除。
    #[serde(default)]
    pub leak_guard: bool,
    /// 锁定出口。缺省关闭。
    #[serde(default)]
    pub exit_lock: bool,
    #[serde(default)]
    pub strict_privacy: bool,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CoreApplyResult {
    /// "applied" | "rolled_back" | "failed" | "cancelled" | "superseded"
    pub status: String,
    pub config_path: Option<String>,
    /// "precheck" | "startup" | "readiness" | "proxy" | "rollback"
    pub failure_stage: Option<String>,
    pub error: Option<String>,
    pub rollback_error: Option<String>,
    pub running_after: bool,
}

impl CoreApplyResult {
    fn precheck_failed(error: String, running_after: bool) -> Self {
        Self {
            status: "failed".to_string(),
            config_path: None,
            failure_stage: Some("precheck".to_string()),
            error: Some(error),
            rollback_error: None,
            running_after,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ProbeEndpoints {
    pub clash_api_addr: SocketAddr,
    pub mixed_addr: Option<SocketAddr>,
    pub clash_api_secret: String,
}

/// 只接受十六进制 secret，避免把配置里的任意字符串拼进手写 HTTP 报文。
pub fn clash_authorization_header(secret: &str) -> Result<String, ()> {
    if secret.is_empty() {
        return Ok(String::new());
    }
    if !secret.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(());
    }
    Ok(format!("Authorization: Bearer {secret}\r\n"))
}

#[derive(Debug, Clone)]
pub struct CoreExitEvent {
    pub run_id: u64,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessInfo {
    pub pid: u32,
    pub name: String,
    pub exe_path: Option<String>,
    pub command_line: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ManagedCoreRecord {
    pid: u32,
    exe_path: Option<String>,
    config_path: String,
    runtime_dir: String,
}

#[derive(Debug, Clone)]
struct CommittedSession {
    config_json: String,
    sys_proxy: bool,
    tun_mode: bool,
    routing_mode: String,
    active_node: Option<String>,
    selected_outbound_tag: Option<String>,
    vpn365_port: Option<u16>,
    leak_guard: bool,
    exit_lock: bool,
    strict_privacy: bool,
    endpoints: ProbeEndpoints,
}

pub trait ManagedProcessHandle: Send + Sync {
    fn pid(&self) -> Option<u32>;
    fn is_alive(&self) -> bool;
    fn terminate_and_wait(&mut self, timeout_ms: u32);
}

pub type StdioCallback = Arc<dyn Fn(u64, String) + Send + Sync>;
pub type ExitCallback = Arc<dyn Fn(CoreExitEvent) + Send + Sync>;

#[derive(Debug, Clone)]
pub enum PrecheckOutcome {
    Passed,
    Failed(String),
}

pub trait CoreDriver: Send + Sync {
    fn precheck_config(&self, config_path: &Path, runtime_dir: &Path) -> PrecheckOutcome;

    fn spawn_core(
        &self,
        run_id: u64,
        config_path: &Path,
        runtime_dir: &Path,
        on_stdio: StdioCallback,
        on_exit: ExitCallback,
    ) -> Result<Box<dyn ManagedProcessHandle>, String>;

    fn probe_ready(&self, endpoints: &ProbeEndpoints) -> bool;

    fn apply_proxy(&self, enable: bool, port: u16) -> Result<(), String>;

    fn release_proxy_if_owned(&self, port: u16);

    fn sync_ui(&self, snapshot: &TraySyncPayload, unexpected_exit: Option<&CoreExitEvent>);

    fn sync_runtime_state(
        &self,
        _endpoints: &ProbeEndpoints,
        _routing_mode: &str,
        _proxy_outbound: Option<&str>,
    ) -> Result<(), String> {
        Ok(())
    }

    fn on_tun_ready(&self) {}

    /// 在停旧内核之前武装。失败不得改动已有过滤器。
    fn arm_leak_guard(&self, config_json: &str) -> Result<(), String>;

    fn disarm_leak_guard(&self) -> Result<(), String>;

    fn note_guard_phase(&self, _phase: &str) {}

    /// 停掉本轮受管进程后，清理核实过的孤儿内核。测试驱动不得枚举或结束系统进程。
    fn reclaim_orphans(
        &self,
        use_install_paths: bool,
        runtime_dir: Option<&Path>,
        exclude_pids: &[u32],
    ) -> OrphanCleanupReport;

    /// 清理之后是否还有核实过的孤儿。与 `reclaim_orphans` 使用同一套核实规则。
    fn orphans_still_present(
        &self,
        use_install_paths: bool,
        runtime_dir: Option<&Path>,
        exclude_pids: &[u32],
    ) -> bool;
}

struct ManagedCoreEntry {
    run_id: u64,
    pid: Option<u32>,
    handle: Option<Box<dyn ManagedProcessHandle>>,
    intentional_stop: Option<StopReason>,
    exited: bool,
    exit_reason: Option<String>,
}

struct CoreSessionState {
    next_run_id: u64,
    state_epoch: u64,
    active: Option<ManagedCoreEntry>,
    candidate: Option<ManagedCoreEntry>,
    last_committed: Option<CommittedSession>,
    desired_connected: bool,
    pending_exit_error: Option<String>,
    cold_start_consumed: bool,
    snapshot: TraySyncPayload,
    runtime_dir: Option<PathBuf>,
    /// 武装状态只由驱动调用成功后更新，前端不能通过托盘载荷改它。
    leak_guard_armed: bool,
}

impl Default for CoreSessionState {
    fn default() -> Self {
        Self {
            next_run_id: 0,
            state_epoch: 0,
            active: None,
            candidate: None,
            last_committed: None,
            desired_connected: false,
            pending_exit_error: None,
            cold_start_consumed: false,
            snapshot: TraySyncPayload::default(),
            runtime_dir: None,
            leak_guard_armed: false,
        }
    }
}

#[derive(Clone)]
pub struct CoreManager {
    session: Arc<Mutex<CoreSessionState>>,
    effect_lock: Arc<Mutex<()>>,
    op_lock: Arc<tauri::async_runtime::Mutex<()>>,
    intent_seq: Arc<AtomicU64>,
    latest_intent_kind: Arc<AtomicU8>,
    /// 前端完成整证指纹筛选前，托盘不得复用磁盘上的旧 running-config。
    cached_config_ready: Arc<AtomicBool>,
    reconnect_requested: Arc<AtomicBool>,
    ready_timeout: Duration,
    poll_interval: Duration,
}

impl Default for CoreManager {
    fn default() -> Self {
        Self {
            session: Arc::new(Mutex::new(CoreSessionState::default())),
            effect_lock: Arc::new(Mutex::new(())),
            op_lock: Arc::new(tauri::async_runtime::Mutex::new(())),
            intent_seq: Arc::new(AtomicU64::new(0)),
            latest_intent_kind: Arc::new(AtomicU8::new(INTENT_NONE)),
            cached_config_ready: Arc::new(AtomicBool::new(false)),
            reconnect_requested: Arc::new(AtomicBool::new(false)),
            ready_timeout: DEFAULT_READY_TIMEOUT,
            poll_interval: DEFAULT_POLL_INTERVAL,
        }
    }
}

pub struct LaunchContextSnapshot {
    pub is_cold_start: bool,
    pub core_running: bool,
    pub preferred_sys_proxy: bool,
    pub routing_mode: String,
    pub tun_mode: bool,
    pub pending_exit_error: Option<String>,
}

fn normalize_path_cmp(raw: &str) -> String {
    let trimmed = raw.trim().trim_matches('"').replace('/', "\\");
    trimmed
        .strip_prefix(r"\\?\")
        .unwrap_or(&trimmed)
        .to_ascii_lowercase()
}

fn contains_token_case_insensitive(haystack_lower: &str, token_lower: &str) -> bool {
    haystack_lower
        .split(|c: char| c.is_whitespace() || c == '"' || c == '\'')
        .any(|part| part == token_lower)
}

/// 严格验证一个进程是否确实属于 LayNet 遗留内核，避免误杀系统其他 `sing-box.exe` 或其他目录同名程序
pub fn is_verified_laynet_orphan(
    proc_info: &ProcessInfo,
    expected_exe_paths: &[PathBuf],
    runtime_dir: Option<&Path>,
    recorded_pid: Option<u32>,
    exclude_pids: &[u32],
) -> bool {
    if exclude_pids.contains(&proc_info.pid) || proc_info.pid == 0 {
        return false;
    }

    let name_lower = proc_info.name.trim().to_ascii_lowercase();
    let is_core_image = name_lower == "laynet-core.exe"
        || name_lower == "laynet-core-x86_64-pc-windows-msvc.exe";
    if !is_core_image {
        return false;
    }

    let cmd_lower = proc_info
        .command_line
        .as_deref()
        .map(normalize_path_cmp)
        .unwrap_or_default();
    let exe_norm = proc_info.exe_path.as_deref().map(normalize_path_cmp);

    let looks_like_check = contains_token_case_insensitive(&cmd_lower, "check");
    let looks_like_run = contains_token_case_insensitive(&cmd_lower, "run")
        && (contains_token_case_insensitive(&cmd_lower, "-c")
            || contains_token_case_insensitive(&cmd_lower, "--config"));

    let runtime_match = if !cmd_lower.is_empty() && !looks_like_check {
        let dir_match = runtime_dir
            .map(|dir| {
                let norm = normalize_path_cmp(&dir.to_string_lossy());
                !norm.is_empty() && cmd_lower.contains(&norm)
            })
            .unwrap_or(false);
        let laynet_cfg_match = cmd_lower.contains("com.lay00.net")
            && (cmd_lower.contains("running-config.json")
                || cmd_lower.contains("candidate-config-"));
        dir_match || laynet_cfg_match
    } else {
        false
    };

    let exe_exact_match = exe_norm
        .as_deref()
        .map(|actual| {
            expected_exe_paths
                .iter()
                .map(|p| normalize_path_cmp(&p.to_string_lossy()))
                .any(|expected| !expected.is_empty() && actual == expected)
        })
        .unwrap_or(false);

    let exe_match = exe_exact_match
        && (looks_like_run || (proc_info.command_line.is_none() && !looks_like_check));

    let pid_match = recorded_pid == Some(proc_info.pid) && !looks_like_check;

    runtime_match || exe_match || pid_match
}

pub fn parse_probe_endpoints(config_json: &str) -> ProbeEndpoints {
    let mut clash_api_addr =
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), DEFAULT_CLASH_PORT);
    let mut clash_api_secret = String::new();
    let mut mixed_addr = Some(SocketAddr::new(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        DEFAULT_MIXED_PORT,
    ));

    if let Ok(val) = serde_json::from_str::<serde_json::Value>(config_json) {
        if let Some(ctrl) = val
            .get("experimental")
            .and_then(|e| e.get("clash_api"))
            .and_then(|c| c.get("external_controller"))
            .and_then(|v| v.as_str())
        {
            if let Some(addr) = parse_loopback_socket_addr(ctrl, DEFAULT_CLASH_PORT) {
                clash_api_addr = addr;
            }
        }
        if let Some(secret) = val
            .get("experimental")
            .and_then(|e| e.get("clash_api"))
            .and_then(|c| c.get("secret"))
            .and_then(|v| v.as_str())
        {
            clash_api_secret = secret.to_string();
        }

        if let Some(inbounds) = val.get("inbounds").and_then(|v| v.as_array()) {
            let mixed = inbounds.iter().find(|item| {
                item.get("type").and_then(|t| t.as_str()) == Some("mixed")
            });
            if let Some(m) = mixed {
                if let Some(port) = m.get("listen_port").and_then(|p| p.as_u64()) {
                    if port > 0 && port <= u16::MAX as u64 {
                        let listen_ip = m
                            .get("listen")
                            .and_then(|l| l.as_str())
                            .and_then(|s| s.parse::<IpAddr>().ok())
                            .map(normalize_loopback_ip)
                            .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
                        mixed_addr = Some(SocketAddr::new(listen_ip, port as u16));
                    }
                }
            } else {
                mixed_addr = None;
            }
        }
    }

    ProbeEndpoints {
        clash_api_addr,
        mixed_addr,
        clash_api_secret,
    }
}

fn normalize_loopback_ip(ip: IpAddr) -> IpAddr {
    if ip.is_unspecified() {
        IpAddr::V4(Ipv4Addr::LOCALHOST)
    } else {
        ip
    }
}

fn parse_loopback_socket_addr(raw: &str, default_port: u16) -> Option<SocketAddr> {
    let trimmed = raw.trim();
    if let Ok(mut sock) = trimmed.parse::<SocketAddr>() {
        sock.set_ip(normalize_loopback_ip(sock.ip()));
        return Some(sock);
    }
    if let Some((_, port_str)) = trimmed.rsplit_once(':') {
        if let Ok(port) = port_str.parse::<u16>() {
            return Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port));
        }
    }
    Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), default_port))
}

pub fn probe_endpoints_live(endpoints: &ProbeEndpoints) -> bool {
    if !probe_clash_api_version(endpoints.clash_api_addr, &endpoints.clash_api_secret) {
        return false;
    }
    if let Some(mixed_addr) = endpoints.mixed_addr {
        if TcpStream::connect_timeout(&mixed_addr, Duration::from_millis(350)).is_err() {
            return false;
        }
    }
    true
}

/// 启动候选内核前检测本地端口是否已被外部代理客户端监听（connect_timeout 免疫 TIME_WAIT 假阳性）
pub fn ensure_local_ports_free(endpoints: &ProbeEndpoints) -> Result<(), String> {
    let mut check_addrs = vec![("Clash 控制端口", endpoints.clash_api_addr)];
    if let Some(mixed) = endpoints.mixed_addr {
        check_addrs.insert(0, ("本地代理端口", mixed));
    }

    for (label, addr) in check_addrs {
        if TcpStream::connect_timeout(&addr, Duration::from_millis(80)).is_ok() {
            std::thread::sleep(Duration::from_millis(60));
            if TcpStream::connect_timeout(&addr, Duration::from_millis(80)).is_ok() {
                return Err(format!(
                    "{} ({}) 已被其他代理软件占用，请先关闭冲突客户端后重试",
                    label, addr
                ));
            }
        }
    }
    Ok(())
}

/// 冷启动或连接前无法结束已核实的管理员权限残留内核。前端按该错误码给出提权提示。
pub const ORPHAN_CORE_ELEVATED: &str = "orphan_core_elevated";
/// 已核实的 LayNet 内核仍在，端口不能交给新进程。不能说成就绪超时。
pub const LAYNET_PORT_HELD: &str = "laynet_core_port_held";
/// 端口被占用，但占用者不是已核实的 LayNet 内核。
pub const FOREIGN_PORT_HELD: &str = "foreign_port_held";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KillOutcome {
    Terminated,
    AccessDenied,
    TimedOut,
    NotFound,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrphanCleanupReport {
    pub outcomes: Vec<(u32, KillOutcome)>,
}

impl OrphanCleanupReport {
    fn empty() -> Self {
        Self {
            outcomes: Vec::new(),
        }
    }

    pub fn has_access_denied(&self) -> bool {
        self.outcomes
            .iter()
            .any(|(_, outcome)| *outcome == KillOutcome::AccessDenied)
    }

    pub fn has_timed_out(&self) -> bool {
        self.outcomes
            .iter()
            .any(|(_, outcome)| *outcome == KillOutcome::TimedOut)
    }
}

/// `OpenProcess` 失败时的 Win32 错误。5 是 `ERROR_ACCESS_DENIED`。
pub fn kill_outcome_from_open_error(win32_error: u32) -> KillOutcome {
    match win32_error {
        5 => KillOutcome::AccessDenied,
        6 | 87 => KillOutcome::NotFound,
        _ => KillOutcome::NotFound,
    }
}

/// 无权结束或仍未退出的已核实内核要留下 PID 记录，下一次启动才能再次认出它。
pub fn should_keep_managed_record(report: &OrphanCleanupReport) -> bool {
    report.has_access_denied() || report.has_timed_out()
}

/// 在真正 spawn 之前决定要不要停下来。`Err` 表示不能继续启动。
pub fn startup_block_from_cleanup(
    report: &OrphanCleanupReport,
    verified_still_present: bool,
    ports_busy: bool,
) -> Result<(), &'static str> {
    if report.has_access_denied() {
        return Err(ORPHAN_CORE_ELEVATED);
    }
    if report.has_timed_out() || verified_still_present {
        return Err(LAYNET_PORT_HELD);
    }
    if ports_busy {
        return Err(FOREIGN_PORT_HELD);
    }
    Ok(())
}

pub fn startup_block_message(code: &str) -> String {
    match code {
        ORPHAN_CORE_ELEVATED => format!(
            "{ORPHAN_CORE_ELEVATED}: 检测到以管理员权限运行的旧内核，请以管理员身份重新打开 LayNet 或注销后重试"
        ),
        LAYNET_PORT_HELD => format!(
            "{LAYNET_PORT_HELD}: 检测到 LayNet 残留内核仍占用本地端口，请结束该进程后重试"
        ),
        FOREIGN_PORT_HELD => format!(
            "{FOREIGN_PORT_HELD}: 本地端口已被其他程序占用，请先关闭冲突客户端后重试"
        ),
        other => other.to_string(),
    }
}

#[cfg(windows)]
fn create_kill_on_close_job() -> HANDLE {
    unsafe {
        let job = CreateJobObjectW(std::ptr::null(), std::ptr::null());
        if job.is_null() {
            return job;
        }
        let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        let ok = SetInformationJobObject(
            job,
            JobObjectExtendedLimitInformation,
            &info as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION as *const _,
            std::mem::size_of_val(&info) as u32,
        );
        if ok == 0 {
            let err = GetLastError();
            CloseHandle(job);
            eprintln!("LayNet: SetInformationJobObject failed (Win32 {err})");
            return std::ptr::null_mut();
        }
        job
    }
}

#[cfg(windows)]
fn assign_pid_to_job(job: HANDLE, pid: u32) -> Result<(), u32> {
    unsafe {
        let process = OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE, 0, pid);
        if process.is_null() {
            return Err(GetLastError());
        }
        let ok = AssignProcessToJobObject(job, process);
        let err = if ok == 0 { GetLastError() } else { 0 };
        CloseHandle(process);
        if ok == 0 { Err(err) } else { Ok(()) }
    }
}

/// Win32 `HANDLE` 是裸指针。这个句柄只传给线程安全的 Job API，并且进程退出前不关闭。
#[cfg(windows)]
struct SharedJobHandle(HANDLE);
#[cfg(windows)]
unsafe impl Send for SharedJobHandle {}
#[cfg(windows)]
unsafe impl Sync for SharedJobHandle {}

/// 进程级 Job。句柄在 laynet.exe 存活期间不关闭，进程死亡时由系统关闭并连带结束内核。
#[cfg(windows)]
fn lifecycle_job_handle() -> HANDLE {
    static JOB: OnceLock<SharedJobHandle> = OnceLock::new();
    JOB.get_or_init(|| {
        let job = create_kill_on_close_job();
        if job.is_null() {
            let err = unsafe { GetLastError() };
            eprintln!(
                "LayNet: CreateJobObjectW failed (Win32 {err}); a force-killed parent may leave laynet-core behind"
            );
        }
        SharedJobHandle(job)
    })
    .0
}

#[cfg(windows)]
fn assign_process_to_lifecycle_job(pid: u32) {
    let job = lifecycle_job_handle();
    if job.is_null() || pid == 0 {
        return;
    }
    if let Err(err) = assign_pid_to_job(job, pid) {
        eprintln!(
            "LayNet: failed to assign core pid {pid} to the lifecycle job (Win32 {err}); connection continues"
        );
    }
}

#[cfg(not(windows))]
fn assign_process_to_lifecycle_job(_pid: u32) {}

fn guard_local_ports_for_spawn(
    driver: &dyn CoreDriver,
    runtime_dir: &Path,
    endpoints: &ProbeEndpoints,
) -> Result<(), String> {
    let report = driver.reclaim_orphans(true, Some(runtime_dir), &[]);
    let ports_busy = ensure_local_ports_free(endpoints).is_err();
    let still_present = driver.orphans_still_present(true, Some(runtime_dir), &[]);
    match startup_block_from_cleanup(&report, still_present, ports_busy) {
        Ok(()) => Ok(()),
        Err(code) => Err(startup_block_message(code)),
    }
}

fn probe_clash_api_version(addr: SocketAddr, secret: &str) -> bool {
    let Ok(auth) = clash_authorization_header(secret) else {
        return false;
    };
    let Ok(mut stream) = TcpStream::connect_timeout(&addr, Duration::from_millis(400)) else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(Duration::from_millis(450)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(350)));
    let req = format!(
        "GET /version HTTP/1.1\r\nHost: {}\r\n{}Connection: close\r\n\r\n",
        addr, auth
    );
    if stream.write_all(req.as_bytes()).is_err() {
        return false;
    }
    let mut buf = [0u8; 256];
    let Ok(n) = stream.read(&mut buf) else {
        return false;
    };
    if n == 0 {
        return false;
    }
    let head = String::from_utf8_lossy(&buf[..n]);
    head.starts_with("HTTP/1.1 200") || head.starts_with("HTTP/1.0 200")
}

fn normalize_routing_mode(raw: &str) -> &'static str {
    match raw.trim().to_ascii_lowercase().as_str() {
        "global" => "global",
        "direct" => "direct",
        _ => "rule",
    }
}

/// 从生成配置解析 `proxy` 选择组的目标出站 tag；优先使用 `preferred_tag`，无效时回退 `default`。
pub fn resolve_target_proxy_outbound(
    config_json: &str,
    preferred_tag: Option<&str>,
) -> Option<String> {
    let val: serde_json::Value = serde_json::from_str(config_json).ok()?;
    let outbounds = val.get("outbounds")?.as_array()?;
    let selector = outbounds.iter().find(|item| {
        item.get("type").and_then(|v| v.as_str()) == Some("selector")
            && item.get("tag").and_then(|v| v.as_str()) == Some("proxy")
    })?;
    let candidates: Vec<&str> = selector
        .get("outbounds")?
        .as_array()?
        .iter()
        .filter_map(|v| v.as_str())
        .collect();

    if let Some(tag) = preferred_tag.map(str::trim).filter(|t| !t.is_empty()) {
        if candidates.contains(&tag) {
            return Some(tag.to_string());
        }
    }

    let default_tag = selector.get("default").and_then(|v| v.as_str())?.trim();
    if !default_tag.is_empty() && candidates.contains(&default_tag) {
        return Some(default_tag.to_string());
    }
    None
}

fn send_clash_json_request(
    endpoints: &ProbeEndpoints,
    method: &str,
    path: &str,
    body: &str,
) -> Result<(), String> {
    let auth = clash_authorization_header(&endpoints.clash_api_secret)
        .map_err(|()| "Clash API secret 格式无效".to_string())?;
    let addr = endpoints.clash_api_addr;
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_millis(600))
        .map_err(|e| format!("连接 Clash API ({}) 失败: {}", addr, e))?;
    let _ = stream.set_read_timeout(Some(Duration::from_millis(600)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(600)));
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\n{auth}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("写入 Clash API 请求 ({method} {path}) 失败: {}", e))?;
    let mut buf = [0u8; 256];
    let n = stream
        .read(&mut buf)
        .map_err(|e| format!("读取 Clash API 响应 ({method} {path}) 失败: {}", e))?;
    if n == 0 {
        return Err(format!("Clash API ({method} {path}) 返回空响应"));
    }
    let resp = String::from_utf8_lossy(&buf[..n]);
    let status_line = resp.lines().next().unwrap_or("").trim();
    if status_line.starts_with("HTTP/1.1 20") || status_line.starts_with("HTTP/1.0 20") {
        Ok(())
    } else {
        Err(format!("Clash API ({method} {path}) 返回错误: {status_line}"))
    }
}

/// 强制同步 Clash API 当前分流模式，覆盖 `cache.db` 中可能残留的旧 `clash_mode`。
pub fn patch_clash_routing_mode(endpoints: &ProbeEndpoints, mode: &str) -> Result<(), String> {
    let trimmed = mode.trim();
    if !matches!(trimmed, "rule" | "global" | "direct") {
        return Err(format!("不支持的分流模式: {}", mode));
    }
    let body = format!("{{\"mode\":\"{}\"}}", trimmed);
    send_clash_json_request(endpoints, "PATCH", "/configs", &body)
}

/// 强制同步 `proxy` 选择组当前出站节点，覆盖 `cache.db` 中可能残留的旧 `selected`。
pub fn select_clash_proxy_outbound(
    endpoints: &ProbeEndpoints,
    outbound_tag: &str,
) -> Result<(), String> {
    let trimmed = outbound_tag.trim();
    if trimmed.is_empty() {
        return Err("目标出站节点 tag 不能为空".to_string());
    }
    let body = serde_json::json!({ "name": trimmed }).to_string();
    send_clash_json_request(endpoints, "PUT", "/proxies/proxy", &body)
}

#[cfg(windows)]
#[repr(C)]
struct UnicodeString {
    length: u16,
    maximum_length: u16,
    buffer: *mut u16,
}

#[cfg(windows)]
#[link(name = "ntdll")]
unsafe extern "system" {
    fn NtQueryInformationProcess(
        process_handle: HANDLE,
        process_information_class: u32,
        process_information: *mut std::ffi::c_void,
        process_information_length: u32,
        return_length: *mut u32,
    ) -> i32;
}

#[cfg(windows)]
#[cfg_attr(test, allow(dead_code))]
pub(crate) fn query_process_image_path(handle: HANDLE) -> Option<String> {
    let mut buf = vec![0u16; 1024];
    let mut len = buf.len() as u32;
    let ok = unsafe { QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut len) };
    if ok != 0 && len > 0 {
        Some(String::from_utf16_lossy(&buf[..len as usize]))
    } else {
        None
    }
}

#[cfg(windows)]
pub fn query_process_command_line(handle: HANDLE) -> Option<String> {
    const PROCESS_COMMAND_LINE_INFORMATION: u32 = 60;
    let mut buf = vec![0u8; 4096];
    let mut needed: u32 = 0;

    let mut status = unsafe {
        NtQueryInformationProcess(
            handle,
            PROCESS_COMMAND_LINE_INFORMATION,
            buf.as_mut_ptr() as *mut _,
            buf.len() as u32,
            &mut needed,
        )
    };

    if status != 0 && needed > buf.len() as u32 && needed <= 1024 * 1024 {
        buf.resize(needed as usize + 32, 0);
        status = unsafe {
            NtQueryInformationProcess(
                handle,
                PROCESS_COMMAND_LINE_INFORMATION,
                buf.as_mut_ptr() as *mut _,
                buf.len() as u32,
                &mut needed,
            )
        };
    }

    if status != 0 || buf.len() < std::mem::size_of::<UnicodeString>() {
        return None;
    }

    let us = unsafe { &*(buf.as_ptr() as *const UnicodeString) };
    if us.buffer.is_null() || us.length == 0 {
        return Some(String::new());
    }

    let base = buf.as_ptr() as usize;
    let end = base + buf.len();
    let ptr_addr = us.buffer as usize;
    let byte_len = us.length as usize;
    if ptr_addr < base || ptr_addr.saturating_add(byte_len) > end {
        return None;
    }

    let slice = unsafe { std::slice::from_raw_parts(us.buffer, byte_len / 2) };
    Some(String::from_utf16_lossy(slice))
}

#[cfg(windows)]
#[cfg_attr(test, allow(dead_code))]
fn enumerate_core_candidate_processes() -> Vec<ProcessInfo> {
    let mut results = Vec::new();
    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snapshot == INVALID_HANDLE_VALUE || snapshot.is_null() {
        return results;
    }

    let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
    entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;

    if unsafe { Process32FirstW(snapshot, &mut entry) } != 0 {
        loop {
            let name_len = entry
                .szExeFile
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(entry.szExeFile.len());
            let name = String::from_utf16_lossy(&entry.szExeFile[..name_len]);
            let name_lower = name.to_ascii_lowercase();

            if name_lower == "laynet-core.exe"
                || name_lower == "laynet-core-x86_64-pc-windows-msvc.exe"
            {
                let pid = entry.th32ProcessID;
                let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
                let (exe_path, command_line) = if !handle.is_null() {
                    let exe = query_process_image_path(handle);
                    let cmd = query_process_command_line(handle);
                    unsafe { CloseHandle(handle) };
                    (exe, cmd)
                } else {
                    (None, None)
                };

                results.push(ProcessInfo {
                    pid,
                    name,
                    exe_path,
                    command_line,
                });
            }

            if unsafe { Process32NextW(snapshot, &mut entry) } == 0 {
                break;
            }
        }
    }

    unsafe { CloseHandle(snapshot) };
    results
}

#[cfg(windows)]
fn is_pid_alive_os(pid: u32) -> bool {
    unsafe {
        let handle = OpenProcess(PROCESS_SYNCHRONIZE, 0, pid);
        if handle.is_null() {
            return GetLastError() == ERROR_ACCESS_DENIED;
        }
        let wait_rc = WaitForSingleObject(handle, 0);
        CloseHandle(handle);
        wait_rc == WAIT_TIMEOUT
    }
}

#[cfg(not(windows))]
fn is_pid_alive_os(_pid: u32) -> bool {
    true
}

#[cfg(all(windows, test))]
fn wait_for_pid_exit(pid: u32, timeout: Duration) -> bool {
    unsafe {
        let handle = OpenProcess(PROCESS_SYNCHRONIZE, 0, pid);
        if handle.is_null() {
            return true;
        }
        let rc = WaitForSingleObject(handle, timeout.as_millis() as u32);
        CloseHandle(handle);
        rc != WAIT_TIMEOUT
    }
}

#[cfg(windows)]
fn taskkill_text_is_access_denied(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    lower.contains("access is denied")
        || lower.contains("access denied")
        || text.contains("拒绝访问")
}

#[cfg(windows)]
fn taskkill_pid(pid: u32) -> KillOutcome {
    let output = std::process::Command::new(crate::privilege::system32_exe("taskkill.exe"))
        .args(["/F", "/PID", &pid.to_string(), "/T"])
        .creation_flags(CREATE_NO_WINDOW)
        .output();
    match output {
        Ok(out) if out.status.success() => {
            if is_pid_alive_os(pid) {
                KillOutcome::TimedOut
            } else {
                KillOutcome::Terminated
            }
        }
        Ok(out) => {
            let text = format!(
                "{}{}",
                crate::privilege::decode_schtasks_output(&out.stdout),
                crate::privilege::decode_schtasks_output(&out.stderr)
            );
            if !is_pid_alive_os(pid) {
                KillOutcome::NotFound
            } else if taskkill_text_is_access_denied(&text) {
                KillOutcome::AccessDenied
            } else {
                KillOutcome::TimedOut
            }
        }
        Err(_) => {
            if is_pid_alive_os(pid) {
                KillOutcome::AccessDenied
            } else {
                KillOutcome::NotFound
            }
        }
    }
}

#[cfg(windows)]
fn kill_pid_and_wait(pid: u32, timeout_ms: u32) -> KillOutcome {
    unsafe {
        let handle = OpenProcess(PROCESS_TERMINATE | PROCESS_SYNCHRONIZE, 0, pid);
        if handle.is_null() {
            return kill_outcome_from_open_error(GetLastError());
        }
        let terminated = TerminateProcess(handle, 1);
        if terminated == 0 {
            let err = GetLastError();
            CloseHandle(handle);
            if err == ERROR_ACCESS_DENIED {
                return KillOutcome::AccessDenied;
            }
            return if is_pid_alive_os(pid) {
                KillOutcome::TimedOut
            } else {
                KillOutcome::NotFound
            };
        }
        let wait_rc = WaitForSingleObject(handle, timeout_ms);
        CloseHandle(handle);
        if wait_rc == WAIT_TIMEOUT {
            let fallback = taskkill_pid(pid);
            if fallback == KillOutcome::Terminated || !is_pid_alive_os(pid) {
                return KillOutcome::Terminated;
            }
            return fallback;
        }
        KillOutcome::Terminated
    }
}

#[cfg(not(windows))]
fn kill_pid_and_wait(_pid: u32, _timeout_ms: u32) -> KillOutcome {
    KillOutcome::NotFound
}

/// 测试构建里真实清理被调用的次数。正式构建不存在这些计数。
#[cfg(test)]
static REAL_ORPHAN_CLEANUP_CALLS: AtomicU64 = AtomicU64::new(0);
#[cfg(test)]
static REAL_ORPHAN_PRESENCE_CALLS: AtomicU64 = AtomicU64::new(0);

#[cfg(test)]
fn real_orphan_system_calls() -> u64 {
    REAL_ORPHAN_CLEANUP_CALLS.load(Ordering::SeqCst)
        + REAL_ORPHAN_PRESENCE_CALLS.load(Ordering::SeqCst)
}

#[cfg(test)]
fn reset_real_orphan_system_calls() {
    REAL_ORPHAN_CLEANUP_CALLS.store(0, Ordering::SeqCst);
    REAL_ORPHAN_PRESENCE_CALLS.store(0, Ordering::SeqCst);
}

fn kill_verified_orphan_processes(
    app: Option<&AppHandle>,
    runtime_dir: Option<&Path>,
    exclude_pids: &[u32],
) -> OrphanCleanupReport {
    // `cargo test` 与正在运行的 LayNet 编进同一个测试进程。这里若枚举并结束
    // laynet-core，普通权限就能杀掉用户安装版内核。测试构建只计数，不扫进程。
    #[cfg(test)]
    {
        REAL_ORPHAN_CLEANUP_CALLS.fetch_add(1, Ordering::SeqCst);
        let _ = (app, runtime_dir, exclude_pids);
        return OrphanCleanupReport::empty();
    }
    #[cfg(all(windows, not(test)))]
    {
        let recorded_pid = runtime_dir.and_then(read_recorded_pid);
        let expected_exes = expected_laynet_sidecar_paths(app);
        let mut report = OrphanCleanupReport::empty();
        for proc_info in enumerate_core_candidate_processes() {
            if is_verified_laynet_orphan(
                &proc_info,
                &expected_exes,
                runtime_dir,
                recorded_pid,
                exclude_pids,
            ) {
                let outcome = kill_pid_and_wait(proc_info.pid, 2500);
                if outcome == KillOutcome::AccessDenied {
                    eprintln!(
                        "LayNet: verified core pid {} is still running and this process cannot terminate it",
                        proc_info.pid
                    );
                }
                report.outcomes.push((proc_info.pid, outcome));
            }
        }
        return report;
    }

    #[cfg(all(not(windows), not(test)))]
    {
        let _ = (app, runtime_dir, exclude_pids);
        OrphanCleanupReport::empty()
    }
}

fn verified_laynet_processes_still_present(
    app: Option<&AppHandle>,
    runtime_dir: Option<&Path>,
    exclude_pids: &[u32],
) -> bool {
    #[cfg(test)]
    {
        REAL_ORPHAN_PRESENCE_CALLS.fetch_add(1, Ordering::SeqCst);
        let _ = (app, runtime_dir, exclude_pids);
        return false;
    }
    #[cfg(all(windows, not(test)))]
    {
        let recorded_pid = runtime_dir.and_then(read_recorded_pid);
        let expected_exes = expected_laynet_sidecar_paths(app);
        return enumerate_core_candidate_processes().into_iter().any(|proc_info| {
            is_verified_laynet_orphan(
                &proc_info,
                &expected_exes,
                runtime_dir,
                recorded_pid,
                exclude_pids,
            )
        });
    }

    #[cfg(all(not(windows), not(test)))]
    {
        let _ = (app, runtime_dir, exclude_pids);
        false
    }
}

struct TauriProcessHandle {
    pid: u32,
    child: Option<CommandChild>,
}

impl ManagedProcessHandle for TauriProcessHandle {
    fn pid(&self) -> Option<u32> {
        Some(self.pid)
    }

    fn is_alive(&self) -> bool {
        is_pid_alive_os(self.pid)
    }

    fn terminate_and_wait(&mut self, timeout_ms: u32) {
        #[cfg(windows)]
        let wait_handle = unsafe { OpenProcess(PROCESS_SYNCHRONIZE, 0, self.pid) };

        if let Some(child) = self.child.take() {
            let _ = child.kill();
        }

        #[cfg(windows)]
        {
            if !wait_handle.is_null() {
                let rc = unsafe { WaitForSingleObject(wait_handle, timeout_ms) };
                unsafe { CloseHandle(wait_handle) };
                if rc == WAIT_TIMEOUT {
                    kill_pid_and_wait(self.pid, timeout_ms);
                }
                return;
            }
        }

        if is_pid_alive_os(self.pid) {
            kill_pid_and_wait(self.pid, timeout_ms);
        }
    }
}

struct TauriCoreDriver {
    app: AppHandle,
}

impl CoreDriver for TauriCoreDriver {
    fn precheck_config(&self, config_path: &Path, runtime_dir: &Path) -> PrecheckOutcome {
        let config_str = config_path.to_string_lossy().to_string();
        let runtime_str = runtime_dir.to_string_lossy().to_string();
        let path_env = match std::env::var("PATH") {
            Ok(existing) => format!("{};{}", runtime_str, existing),
            Err(_) => runtime_str.clone(),
        };

        let sidecar = match self.app.shell().sidecar("laynet-core") {
            Ok(cmd) => cmd,
            Err(e) => {
                return PrecheckOutcome::Failed(format!("创建 laynet-core sidecar 失败: {}", e))
            }
        };

        let (done_tx, done_rx) = std::sync::mpsc::channel::<Result<(Option<i32>, Vec<u8>, Vec<u8>), String>>();
        let child_slot: Arc<Mutex<Option<tauri_plugin_shell::process::CommandChild>>> =
            Arc::new(Mutex::new(None));
        let child_slot_task = child_slot.clone();
        let pid_slot = Arc::new(std::sync::atomic::AtomicU32::new(0));
        let pid_slot_task = pid_slot.clone();

        let runtime_dir_owned = runtime_dir.to_path_buf();
        tauri::async_runtime::spawn(async move {
            let spawned = sidecar
                .args([
                    "check", "-c", &config_str, "-D", &runtime_str, "--disable-color",
                ])
                .current_dir(runtime_dir_owned)
                .env("PATH", &path_env)
                .env("GOMEMLIMIT", CORE_GO_MEM_LIMIT)
                .env("GOGC", CORE_GO_GC_PERCENT)
                .spawn();
            let (mut rx, child) = match spawned {
                Ok(pair) => pair,
                Err(err) => {
                    let _ = done_tx.send(Err(err.to_string()));
                    return;
                }
            };
            // 预检进程同样挂入 Job，父进程被强制结束时不会留下 check 子进程。
            let pid = child.pid();
            pid_slot_task.store(pid, Ordering::SeqCst);
            assign_process_to_lifecycle_job(pid);
            if let Ok(mut slot) = child_slot_task.lock() {
                *slot = Some(child);
            }
            let mut stdout = Vec::new();
            let mut stderr = Vec::new();
            let mut code = None;
            while let Some(event) = rx.recv().await {
                match event {
                    CommandEvent::Stdout(line) => {
                        stdout.extend(line);
                        stdout.push(b'\n');
                    }
                    CommandEvent::Stderr(line) => {
                        stderr.extend(line);
                        stderr.push(b'\n');
                    }
                    CommandEvent::Terminated(payload) => {
                        code = payload.code;
                        break;
                    }
                    CommandEvent::Error(_) => {}
                    _ => {}
                }
            }
            if let Ok(mut slot) = child_slot_task.lock() {
                drop(slot.take());
            }
            let _ = done_tx.send(Ok((code, stdout, stderr)));
        });

        let check_output = match done_rx.recv_timeout(Duration::from_secs(15)) {
            Ok(res) => res,
            Err(_) => {
                if let Ok(mut slot) = child_slot.lock() {
                    if let Some(c) = slot.take() {
                        let _ = c.kill();
                    }
                }
                let pid = pid_slot.load(Ordering::SeqCst);
                if pid != 0 {
                    let _ = kill_pid_and_wait(pid, 1500);
                }
                Err("配置预检超时 (15s)".to_string())
            }
        };

        match check_output {
            Ok((code, _, _)) if code == Some(0) => PrecheckOutcome::Passed,
            Ok((code, stdout, stderr)) => {
                let stderr = String::from_utf8_lossy(&stderr).trim().to_string();
                let stdout = String::from_utf8_lossy(&stdout).trim().to_string();
                let detail = if !stderr.is_empty() { stderr } else { stdout };
                PrecheckOutcome::Failed(if detail.is_empty() {
                    format!("配置校验未通过 (code: {:?})", code)
                } else {
                    format!("配置校验未通过: {}", detail)
                })
            }
            Err(e) => PrecheckOutcome::Failed(format!("执行 laynet-core 配置校验失败: {}", e)),
        }
    }

    fn spawn_core(
        &self,
        run_id: u64,
        config_path: &Path,
        runtime_dir: &Path,
        on_stdio: StdioCallback,
        on_exit: ExitCallback,
    ) -> Result<Box<dyn ManagedProcessHandle>, String> {
        if let Ok(cfg_raw) = fs::read_to_string(config_path) {
            let endpoints = parse_probe_endpoints(&cfg_raw);
            // 拒绝访问的残留内核在这里返回，不会继续 spawn，也不会落到就绪超时。
            guard_local_ports_for_spawn(self, runtime_dir, &endpoints)?;
        }

        let config_str = config_path.to_string_lossy().to_string();
        let runtime_str = runtime_dir.to_string_lossy().to_string();
        let path_env = match std::env::var("PATH") {
            Ok(existing) => format!("{};{}", runtime_str, existing),
            Err(_) => runtime_str.clone(),
        };

        let (mut rx, child) = self
            .app
            .shell()
            .sidecar("laynet-core")
            .map_err(|e| format!("创建 laynet-core sidecar 失败: {}", e))?
            .args(["run", "-c", &config_str, "-D", &runtime_str, "--disable-color"])
            .current_dir(runtime_dir)
            .env("PATH", &path_env)
            .env("GOMEMLIMIT", CORE_GO_MEM_LIMIT)
            .env("GOGC", CORE_GO_GC_PERCENT)
            .spawn()
            .map_err(|e| format!("启动 laynet-core 失败: {}", e))?;

        let pid = child.pid();
        assign_process_to_lifecycle_job(pid);

        tauri::async_runtime::spawn(async move {
            let mut last_err_line = String::new();
            while let Some(event) = rx.recv().await {
                match event {
                    CommandEvent::Stderr(bytes) | CommandEvent::Stdout(bytes) => {
                        let line = String::from_utf8_lossy(&bytes).trim().to_string();
                        if !line.is_empty() {
                            let upper = line.to_ascii_uppercase();
                            let is_err = upper.contains("FATAL") || upper.contains("ERROR");
                            if is_err {
                                last_err_line = line.clone();
                            }
                            // 仅跨进程转发告警与错误行，避免高速下载时每秒数百条 INFO 连接日志淹没 WebView2 IPC
                            if is_err || upper.contains("WARN") {
                                on_stdio(run_id, line);
                            }
                        }
                    }
                    CommandEvent::Terminated(payload) => {
                        let reason = if !last_err_line.is_empty() {
                            last_err_line.clone()
                        } else {
                            format!("laynet-core 已退出 (code: {:?})", payload.code)
                        };
                        on_exit(CoreExitEvent {
                            run_id,
                            reason,
                        });
                        break;
                    }
                    CommandEvent::Error(err) => {
                        last_err_line = err;
                    }
                    _ => {}
                }
            }
        });

        Ok(Box::new(TauriProcessHandle {
            pid,
            child: Some(child),
        }))
    }

    fn probe_ready(&self, endpoints: &ProbeEndpoints) -> bool {
        probe_endpoints_live(endpoints)
    }

    fn apply_proxy(&self, enable: bool, port: u16) -> Result<(), String> {
        set_system_proxy(enable, "127.0.0.1", port)
    }

    fn release_proxy_if_owned(&self, port: u16) {
        let _ = release_laynet_system_proxy(port);
    }

    fn sync_ui(&self, snapshot: &TraySyncPayload, unexpected_exit: Option<&CoreExitEvent>) {
        let _ = sync_tray_visuals(&self.app, snapshot);
        if self.app.get_webview_window("main").is_some() {
            let _ = self.app.emit(
                "leak-guard-status",
                serde_json::json!({
                    "armed": snapshot.leak_guard_armed,
                    "intercepting": snapshot.leak_guard_armed && !snapshot.connected,
                }),
            );
            if let Some(exit) = unexpected_exit {
                let _ = self.app.emit("core-exited", exit.reason.clone());
            }
        }
    }

    fn sync_runtime_state(
        &self,
        endpoints: &ProbeEndpoints,
        routing_mode: &str,
        proxy_outbound: Option<&str>,
    ) -> Result<(), String> {
        patch_clash_routing_mode(endpoints, routing_mode)?;
        if let Some(tag) = proxy_outbound {
            select_clash_proxy_outbound(endpoints, tag)?;
        }
        Ok(())
    }

    fn on_tun_ready(&self) {
        #[cfg(windows)]
        {
            // 开启 TUN 后后台异步刷新系统 Dnscache，清除连网前可能残留的污染 IP（如 127.0.0.1 / 0.0.0.0）
            let _ = std::thread::spawn(|| {
                let _ = std::process::Command::new(crate::privilege::system32_exe("ipconfig.exe"))
                    .arg("/flushdns")
                    .creation_flags(CREATE_NO_WINDOW)
                    .output();
            });
        }
    }

    fn arm_leak_guard(&self, config_json: &str) -> Result<(), String> {
        let core_exe = resolve_laynet_core_exe(&self.app)?;
        crate::leak_guard::arm_from_config(config_json, &core_exe)
    }

    fn disarm_leak_guard(&self) -> Result<(), String> {
        crate::leak_guard::disarm()
    }

    fn reclaim_orphans(
        &self,
        use_install_paths: bool,
        runtime_dir: Option<&Path>,
        exclude_pids: &[u32],
    ) -> OrphanCleanupReport {
        let app = if use_install_paths {
            Some(&self.app)
        } else {
            None
        };
        kill_verified_orphan_processes(app, runtime_dir, exclude_pids)
    }

    fn orphans_still_present(
        &self,
        use_install_paths: bool,
        runtime_dir: Option<&Path>,
        exclude_pids: &[u32],
    ) -> bool {
        let app = if use_install_paths {
            Some(&self.app)
        } else {
            None
        };
        verified_laynet_processes_still_present(app, runtime_dir, exclude_pids)
    }
}

pub fn headless_reconnect_request(config_json: String, snap: &TraySyncPayload) -> CoreApplyRequest {
    CoreApplyRequest {
        config_json,
        sys_proxy: snap.sys_proxy,
        tun_mode: snap.tun_mode,
        routing_mode: snap.routing_mode.clone(),
        active_node: snap.active_node.clone(),
        selected_outbound_tag: snap.selected_outbound_tag.clone(),
        vpn365_port: None,
        allow_rollback: false,
        leak_guard: snap.leak_guard,
        exit_lock: snap.exit_lock,
        strict_privacy: snap.strict_privacy,
    }
}

fn resolve_laynet_core_exe(app: &AppHandle) -> Result<PathBuf, String> {
    let mut candidates = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            candidates.push(dir.join("laynet-core.exe"));
            candidates.push(dir.join("laynet-core-x86_64-pc-windows-msvc.exe"));
            candidates.push(dir.join("binaries").join("laynet-core-x86_64-pc-windows-msvc.exe"));
            if let Some(target) = dir.parent() {
                if let Some(src_tauri) = target.parent() {
                    candidates.push(
                        src_tauri
                            .join("binaries")
                            .join("laynet-core-x86_64-pc-windows-msvc.exe"),
                    );
                }
            }
        }
    }
    if let Ok(resource) = app.path().resource_dir() {
        candidates.push(resource.join("laynet-core.exe"));
        candidates.push(resource.join("binaries").join("laynet-core-x86_64-pc-windows-msvc.exe"));
    }
    candidates
        .into_iter()
        .find(|path| path.is_file())
        .ok_or_else(|| "leak_guard_core_path".to_string())
}

fn candidate_config_path(runtime_dir: &Path, id: u64) -> PathBuf {
    runtime_dir.join(format!("candidate-config-{}.json", id))
}

fn running_config_path(runtime_dir: &Path) -> PathBuf {
    runtime_dir.join("running-config.json")
}

/// 升级后托盘无窗口重连只能使用「已按整证指纹策略生成」的缓存。
/// 旧文件没有该标记时必须拒绝，避免把丢掉 pinSHA256 的配置重新拉起来。
const SAVED_CONFIG_POLICY: &str = "cert-pin-v2";

fn config_policy_path(runtime_dir: &Path) -> PathBuf {
    runtime_dir.join("running-config.policy")
}

fn write_config_policy(runtime_dir: &Path) -> Result<(), String> {
    write_file_atomic(&config_policy_path(runtime_dir), SAVED_CONFIG_POLICY.as_bytes())
        .map_err(|e| format!("写入配置策略标记失败: {}", e))
}

fn saved_config_if_current(runtime_dir: &Path) -> Option<String> {
    let policy = fs::read_to_string(config_policy_path(runtime_dir)).ok()?;
    if policy.trim() != SAVED_CONFIG_POLICY {
        return None;
    }
    let config = fs::read_to_string(running_config_path(runtime_dir)).ok()?;
    if config.trim().is_empty() {
        return None;
    }
    Some(config)
}

fn saved_config_matches(runtime_dir: &Path, expected: &str) -> bool {
    saved_config_if_current(runtime_dir).as_deref() == Some(expected)
}

fn managed_record_path(runtime_dir: &Path) -> PathBuf {
    runtime_dir.join("managed-core.json")
}

fn write_file_atomic(target: &Path, content: &[u8]) -> Result<(), String> {
    let tmp = target.with_extension("json.tmp");
    fs::write(&tmp, content)
        .map_err(|e| format!("写入临时配置文件失败 ({:?}): {}", tmp, e))?;
    fs::rename(&tmp, target).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("提交配置文件失败 ({:?}): {}", target, e)
    })
}

fn write_managed_record(runtime_dir: &Path, pid: Option<u32>, config_path: &Path) {
    let Some(pid) = pid else { return };
    let exe_path = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.join("laynet-core.exe")))
        .map(|p| p.to_string_lossy().to_string());
    let rec = ManagedCoreRecord {
        pid,
        exe_path,
        config_path: config_path.to_string_lossy().to_string(),
        runtime_dir: runtime_dir.to_string_lossy().to_string(),
    };
    if let Ok(json) = serde_json::to_string(&rec) {
        let _ = fs::write(managed_record_path(runtime_dir), json);
    }
}

#[cfg_attr(test, allow(dead_code))]
fn read_recorded_pid(runtime_dir: &Path) -> Option<u32> {
    let raw = fs::read_to_string(managed_record_path(runtime_dir)).ok()?;
    serde_json::from_str::<ManagedCoreRecord>(&raw)
        .ok()
        .map(|r| r.pid)
}

fn clear_managed_record(runtime_dir: &Path) {
    let _ = fs::remove_file(managed_record_path(runtime_dir));
}

#[cfg_attr(test, allow(dead_code))]
fn expected_laynet_sidecar_paths(app: Option<&AppHandle>) -> Vec<PathBuf> {
    let mut paths = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            paths.push(dir.join("laynet-core.exe"));
            paths.push(dir.join("laynet-core-x86_64-pc-windows-msvc.exe"));
            if let Some(target_dir) = dir.parent() {
                if let Some(src_tauri_dir) = target_dir.parent() {
                    paths.push(
                        src_tauri_dir
                            .join("binaries")
                            .join("laynet-core-x86_64-pc-windows-msvc.exe"),
                    );
                }
            }
        }
    }
    if let Some(app) = app {
        if let Ok(res_dir) = app.path().resource_dir() {
            paths.push(res_dir.join("laynet-core.exe"));
            paths.push(res_dir.join("laynet-core-x86_64-pc-windows-msvc.exe"));
            paths.push(
                res_dir
                    .join("binaries")
                    .join("laynet-core-x86_64-pc-windows-msvc.exe"),
            );
        }
    }
    paths
}

impl CoreManager {
    #[cfg(test)]
    fn with_timeouts(ready_timeout: Duration, poll_interval: Duration) -> Self {
        Self {
            ready_timeout,
            poll_interval,
            ..Self::default()
        }
    }

    fn set_leak_guard_armed(&self, armed: bool) {
        if let Ok(mut guard) = self.session.lock() {
            guard.leak_guard_armed = armed;
            guard.snapshot.leak_guard_armed = armed;
        }
    }

    pub fn leak_guard_armed(&self) -> bool {
        self.session
            .lock()
            .map(|guard| guard.leak_guard_armed)
            .unwrap_or(false)
    }

    /// (armed, intercepting)。拦截中 = 已武装且没有受管内核。
    pub fn leak_guard_status(&self) -> (bool, bool) {
        self.session
            .lock()
            .map(|guard| {
                let armed = guard.leak_guard_armed;
                let running = guard.active.is_some();
                (armed, armed && !running)
            })
            .unwrap_or((false, false))
    }

    fn reconcile_guard_after_commit(
        &self,
        driver: &Arc<dyn CoreDriver>,
        committed: &CommittedSession,
    ) {
        let needs = committed.leak_guard && committed.tun_mode;
        let armed = self.leak_guard_armed();
        if needs {
            if driver.arm_leak_guard(&committed.config_json).is_ok() {
                if !armed {
                    self.set_leak_guard_armed(true);
                    let snap = self.get_snapshot();
                    driver.sync_ui(&snap, None);
                }
            }
            return;
        }
        if armed && driver.disarm_leak_guard().is_ok() {
            self.set_leak_guard_armed(false);
            let snap = self.get_snapshot();
            driver.sync_ui(&snap, None);
        }
    }

    pub fn set_leak_guard_enabled(
        &self,
        driver: &Arc<dyn CoreDriver>,
        enabled: bool,
    ) -> Result<(bool, bool), String> {
        let (running, tun, config) = {
            let guard = self.session.lock().map_err(|err| err.to_string())?;
            if !enabled && guard.active.is_some() && guard.snapshot.strict_privacy {
                return Err("请先关闭严格隐私模式".to_string());
            }
            (
                guard.active.is_some(),
                guard.active.is_some() && guard.snapshot.tun_mode,
                guard.last_committed.as_ref().map(|item| item.config_json.clone()),
            )
        };
        if running && tun {
            if enabled {
                let config = config.ok_or_else(|| crate::leak_guard::LEAK_GUARD_NO_TUN.to_string())?;
                driver.arm_leak_guard(&config)?;
                self.set_leak_guard_armed(true);
                if let Ok(mut guard) = self.session.lock() {
                    guard.snapshot.leak_guard = true;
                    if let Some(committed) = guard.last_committed.as_mut() {
                        committed.leak_guard = true;
                    }
                    guard.state_epoch += 1;
                }
            } else {
                if self.leak_guard_armed() {
                    driver.disarm_leak_guard()?;
                    self.set_leak_guard_armed(false);
                }
                if let Ok(mut guard) = self.session.lock() {
                    guard.snapshot.leak_guard = false;
                    if let Some(committed) = guard.last_committed.as_mut() {
                        committed.leak_guard = false;
                    }
                    guard.state_epoch += 1;
                }
            }
        } else if !enabled {
            if self.leak_guard_armed() {
                driver.disarm_leak_guard()?;
                self.set_leak_guard_armed(false);
            }
            if let Ok(mut guard) = self.session.lock() {
                guard.snapshot.leak_guard = false;
                guard.state_epoch += 1;
            }
        } else if let Ok(mut guard) = self.session.lock() {
            guard.snapshot.leak_guard = true;
            guard.state_epoch += 1;
        }
        if let Ok(_effect) = self.effect_lock.lock() {
            let snap = self.get_snapshot();
            driver.sync_ui(&snap, None);
        }
        Ok(self.leak_guard_status())
    }

    pub async fn release_leak_guard_with_app(
        &self,
        app: &AppHandle,
    ) -> Result<(bool, bool), String> {
        let _op = self.op_lock.lock().await;
        let mgr = self.clone();
        let app_clone = app.clone();
        tauri::async_runtime::spawn_blocking(move || {
            let driver: Arc<dyn CoreDriver> = Arc::new(TauriCoreDriver { app: app_clone });
            mgr.release_leak_guard_now(&driver)
        })
        .await
        .map_err(|e| format!("解除断网保护任务异常: {}", e))?
    }

    pub async fn set_leak_guard_with_app(
        &self,
        app: &AppHandle,
        enabled: bool,
    ) -> Result<(bool, bool), String> {
        let _op = self.op_lock.lock().await;
        let mgr = self.clone();
        let app_clone = app.clone();
        tauri::async_runtime::spawn_blocking(move || {
            let driver: Arc<dyn CoreDriver> = Arc::new(TauriCoreDriver { app: app_clone });
            mgr.set_leak_guard_enabled(&driver, enabled)
        })
        .await
        .map_err(|e| format!("切换断网保护任务异常: {}", e))?
    }

    pub fn release_leak_guard_now(
        &self,
        driver: &Arc<dyn CoreDriver>,
    ) -> Result<(bool, bool), String> {
        if self.is_busy() {
            return Err("leak_guard_core_running".to_string());
        }
        if self.leak_guard_armed() {
            driver.disarm_leak_guard()?;
            self.set_leak_guard_armed(false);
        }
        if let Ok(mut guard) = self.session.lock() {
            guard.state_epoch += 1;
        }
        if let Ok(_effect) = self.effect_lock.lock() {
            let snap = self.get_snapshot();
            driver.sync_ui(&snap, None);
        }
        Ok(self.leak_guard_status())
    }

    pub fn is_running(&self) -> bool {
        self.session
            .lock()
            .map(|guard| guard.active.is_some())
            .unwrap_or(false)
    }

    /// 仅短暂读取当前受管内核 PID（供只读端口诊断使用），不在锁内执行任何系统调用。
    pub fn active_managed_core_identity(&self) -> (bool, Option<u32>) {
        self.session
            .lock()
            .map(|guard| match guard.active.as_ref() {
                Some(entry) => (true, entry.pid),
                None => (false, None),
            })
            .unwrap_or((false, None))
    }

    pub fn is_busy(&self) -> bool {
        self.session
            .lock()
            .map(|guard| guard.active.is_some() || guard.candidate.is_some())
            .unwrap_or(false)
    }

    pub fn get_snapshot(&self) -> TraySyncPayload {
        self.session
            .lock()
            .map(|g| g.snapshot.clone())
            .unwrap_or_default()
    }

    pub fn active_vpn365_port(&self) -> Option<u16> {
        let guard = self.session.lock().ok()?;
        guard.active.as_ref()?;
        guard.last_committed.as_ref()?.vpn365_port
    }

    /// 当前已提交内核的控制端口和 secret。不读磁盘缓存，避免策略标记未放开时托盘无法切模式。
    pub fn current_clash_probe(&self) -> Option<ProbeEndpoints> {
        self.session
            .lock()
            .ok()
            .and_then(|guard| guard.last_committed.as_ref().map(|c| c.endpoints.clone()))
    }

    pub fn set_pending_exit_error(&self, err: String) {
        if let Ok(mut guard) = self.session.lock() {
            guard.pending_exit_error = Some(err);
            guard.cold_start_consumed = true;
        }
    }

    /// 冷启动期间记录启动前拦截错误，不提前消费 `is_cold_start`，避免前端误走托盘重开分支并覆盖持久化模式。
    pub fn set_cold_start_error(&self, err: String) {
        if let Ok(mut guard) = self.session.lock() {
            guard.pending_exit_error = Some(err);
        }
    }

    pub fn consume_launch_context(&self) -> LaunchContextSnapshot {
        let mut guard = match self.session.lock() {
            Ok(g) => g,
            Err(_) => {
                return LaunchContextSnapshot {
                    is_cold_start: true,
                    core_running: false,
                    preferred_sys_proxy: true,
                    routing_mode: "rule".to_string(),
                    tun_mode: false,
                    pending_exit_error: None,
                }
            }
        };

        let is_cold_start = !guard.cold_start_consumed;
        guard.cold_start_consumed = true;
        LaunchContextSnapshot {
            is_cold_start,
            core_running: guard.active.is_some(),
            preferred_sys_proxy: guard.snapshot.sys_proxy,
            routing_mode: guard.snapshot.routing_mode.clone(),
            tun_mode: guard.snapshot.tun_mode,
            pending_exit_error: guard.pending_exit_error.take(),
        }
    }

    pub fn sync_from_frontend(&self, app: &AppHandle, mut payload: TraySyncPayload) {
        let (snap_clone, my_epoch) = {
            let Ok(mut guard) = self.session.lock() else {
                return;
            };
            let actual_running = guard.active.is_some();
            payload.connected = actual_running;
            if actual_running && guard.last_committed.as_ref().is_some_and(|s| s.strict_privacy) {
                payload.strict_privacy = true;
                payload.tun_mode = true;
                payload.sys_proxy = false;
                payload.routing_mode = "global".to_string();
                payload.leak_guard = true;
                payload.exit_lock = true;
            }
            // 托盘载荷只更新偏好，不能把前端传来的武装位写成事实。
            payload.leak_guard_armed = guard.leak_guard_armed;
            if payload.terminal_shell.is_none() {
                payload.terminal_shell = guard.snapshot.terminal_shell.clone();
            }
            if payload.selected_outbound_tag.is_none() {
                payload.selected_outbound_tag = guard.snapshot.selected_outbound_tag.clone();
            }
            guard.snapshot = payload.clone();
            if let Some(ref mut committed) = guard.last_committed {
                if actual_running {
                    committed.sys_proxy = payload.sys_proxy;
                    committed.routing_mode = payload.routing_mode.clone();
                    committed.active_node = payload.active_node.clone();
                    committed.selected_outbound_tag = payload.selected_outbound_tag.clone();
                    committed.leak_guard = payload.leak_guard;
                    committed.exit_lock = payload.exit_lock;
                }
            }
            guard.state_epoch += 1;
            (guard.snapshot.clone(), guard.state_epoch)
        };

        if let Ok(_effect) = self.effect_lock.lock() {
            if let Ok(guard) = self.session.lock() {
                if guard.state_epoch != my_epoch {
                    return;
                }
            }
            let _ = sync_tray_visuals(app, &snap_clone);
        }
    }

    pub fn update_headless_sys_proxy(&self, app: &AppHandle) -> Result<(), String> {
        let _effect = self.effect_lock.lock().map_err(|err| err.to_string())?;
        let mut session = self.session.lock().map_err(|err| err.to_string())?;
        let enable = !session.snapshot.sys_proxy;
        if session.active.is_some() {
            if enable {
                set_system_proxy(true, "127.0.0.1", DEFAULT_MIXED_PORT)
                    .map_err(|err| format!("系统代理接管失败: {}", err))?;
            } else {
                release_laynet_system_proxy(DEFAULT_MIXED_PORT)
                    .map_err(|err| format!("系统代理关闭失败: {}", err))?;
            }
            if let Some(committed) = session.last_committed.as_mut() {
                committed.sys_proxy = enable;
            }
        }
        session.cold_start_consumed = true;
        session.snapshot.sys_proxy = enable;
        session.state_epoch += 1;
        let snapshot = session.snapshot.clone();
        drop(session);
        sync_tray_visuals(app, &snapshot)
    }

    pub fn update_headless_routing_mode(&self, app: &AppHandle, mode: &str) {
        let (next_snap, my_epoch) = {
            let Ok(mut guard) = self.session.lock() else {
                return;
            };
            guard.cold_start_consumed = true;
            guard.snapshot.routing_mode = mode.to_string();
            let running = guard.active.is_some();
            if running {
                if let Some(ref mut committed) = guard.last_committed {
                    committed.routing_mode = mode.to_string();
                }
            }
            guard.state_epoch += 1;
            (guard.snapshot.clone(), guard.state_epoch)
        };

        if let Ok(_effect) = self.effect_lock.lock() {
            if let Ok(guard) = self.session.lock() {
                if guard.state_epoch != my_epoch {
                    return;
                }
            }
            let _ = sync_tray_visuals(app, &next_snap);
        }
    }

    /// 准备运行时工作目录，并确保 `wintun.dll` 部署到运行目录及可执行文件同目录
    pub fn prepare_runtime_dir(app: &AppHandle) -> Result<PathBuf, String> {
        let base_dir = crate::resolve_app_data_dir(app)?;
        let runtime_dir = base_dir.join("runtime");
        fs::create_dir_all(&runtime_dir)
            .map_err(|e| format!("创建运行时目录失败 ({:?}): {}", runtime_dir, e))?;

        let mut candidates: Vec<PathBuf> = Vec::new();
        if let Ok(res_dir) = app.path().resource_dir() {
            candidates.push(res_dir.join("wintun.dll"));
            candidates.push(res_dir.join("binaries").join("wintun.dll"));
        }
        if let Ok(exe_path) = std::env::current_exe() {
            if let Some(exe_dir) = exe_path.parent() {
                candidates.push(exe_dir.join("wintun.dll"));
                if let Some(target_dir) = exe_dir.parent() {
                    if let Some(src_tauri_dir) = target_dir.parent() {
                        candidates.push(src_tauri_dir.join("binaries").join("wintun.dll"));
                    }
                }
            }
        }

        if let Some(src_dll) = candidates.into_iter().find(|p| p.is_file()) {
            let dst_runtime_dll = runtime_dir.join("wintun.dll");
            let need_copy_runtime = match (fs::metadata(&src_dll), fs::metadata(&dst_runtime_dll)) {
                (Ok(s), Ok(d)) => s.len() != d.len(),
                (Ok(_), Err(_)) => true,
                _ => false,
            };
            if need_copy_runtime {
                let _ = fs::copy(&src_dll, &dst_runtime_dll);
            }

            if let Ok(exe_path) = std::env::current_exe() {
                if let Some(exe_dir) = exe_path.parent() {
                    let dst_exe_dll = exe_dir.join("wintun.dll");
                    if !dst_exe_dll.is_file() {
                        let _ = fs::copy(&src_dll, &dst_exe_dll);
                    }
                }
            }
        }

        if let Some(mgr) = app.try_state::<CoreManager>() {
            if let Ok(mut guard) = mgr.session.lock() {
                guard.runtime_dir = Some(runtime_dir.clone());
            }
        }

        Ok(runtime_dir)
    }

    /// 仅清理经过路径/命令行/记录PID核实确属 LayNet 的遗留内核进程与临时候选文件。
    /// 无权结束或超时未退出时保留 PID 记录，避免下一轮失去核实依据。
    pub fn cleanup_verified_orphans(
        app: Option<&AppHandle>,
        runtime_dir: Option<&Path>,
        exclude_pids: &[u32],
    ) -> OrphanCleanupReport {
        let report = kill_verified_orphan_processes(app, runtime_dir, exclude_pids);

        if let Some(dir) = runtime_dir {
            if !should_keep_managed_record(&report) {
                clear_managed_record(dir);
            }
            if let Ok(entries) = fs::read_dir(dir) {
                for entry in entries.flatten() {
                    let name = entry.file_name();
                    let name_str = name.to_string_lossy();
                    if name_str.starts_with("candidate-config-") && name_str.ends_with(".json") {
                        let _ = fs::remove_file(entry.path());
                    }
                }
            }
        }
        report
    }

    /// 冷启动防断网清理（必须在单实例锁确立为唯一主实例之后、恢复连接之前执行）
    pub fn cold_start_cleanup(app: &AppHandle) {
        let runtime_dir = Self::prepare_runtime_dir(app).ok();
        let report = Self::cleanup_verified_orphans(Some(app), runtime_dir.as_deref(), &[]);
        let _ = release_laynet_system_proxy(DEFAULT_MIXED_PORT);
        if report.has_access_denied() {
            if let Some(mgr) = app.try_state::<CoreManager>() {
                mgr.set_cold_start_error(startup_block_message(ORPHAN_CORE_ELEVATED));
            }
        }
    }

    /// 读取上次已提交、且带当前证书指纹策略标记的 `running-config.json`。
    /// 进程刚启动、或文件仍是升级前的无标记缓存时，托盘重连不能使用它。
    pub fn read_saved_config(app: &AppHandle) -> Option<String> {
        let core = app.state::<CoreManager>();
        // 365VPN 每次连接都要重新核实端口，唤起前端重建配置，不能复用历史监听地址。
        if core.get_snapshot().selected_outbound_tag.as_deref() == Some("365vpn") {
            return None;
        }
        if !core.cached_config_ready.load(Ordering::SeqCst) {
            return None;
        }
        let runtime_dir = Self::prepare_runtime_dir(app).ok()?;
        let config = saved_config_if_current(&runtime_dir)?;
        if crate::leak_guard::selector_contains_tag(&config, "365vpn") {
            return None;
        }
        Some(config)
    }

    /// 前端确认证书指纹筛选后调用。
    /// 缓存策略由成功提交配置的路径写入，前端只负责开放读取或作废旧缓存。
    pub fn settle_cached_config(
        &self,
        app: &AppHandle,
        discard_saved: bool,
        expected: Option<&str>,
    ) {
        let Ok(_effect) = self.effect_lock.lock() else {
            return;
        };
        if discard_saved {
            self.cached_config_ready.store(false, Ordering::SeqCst);
            if let Ok(runtime_dir) = Self::prepare_runtime_dir(app) {
                let _ = fs::remove_file(config_policy_path(&runtime_dir));
                let _ = fs::remove_file(running_config_path(&runtime_dir));
            }
            return;
        }
        let ready = expected.is_some_and(|config| {
            Self::prepare_runtime_dir(app)
                .is_ok_and(|dir| saved_config_matches(&dir, config))
        });
        self.cached_config_ready.store(ready, Ordering::SeqCst);
    }

    pub fn request_frontend_reconnect(&self) {
        self.reconnect_requested.store(true, Ordering::SeqCst);
    }

    pub fn take_frontend_reconnect(&self) -> bool {
        self.reconnect_requested.swap(false, Ordering::SeqCst)
    }

    /// 停止本实例当前持有的受管进程，用于普通停止或应用退出/Panic 收尾
    pub fn stop_owned_processes(&self, reason: StopReason, app: Option<&AppHandle>) {
        if reason == StopReason::Shutdown {
            self.latest_intent_kind.store(INTENT_SHUTDOWN, Ordering::SeqCst);
        } else {
            self.latest_intent_kind.store(INTENT_DISCONNECT, Ordering::SeqCst);
        }
        self.intent_seq.fetch_add(1, Ordering::SeqCst);
        if reason == StopReason::Shutdown {
            let _ = crate::leak_guard::disarm();
            self.set_leak_guard_armed(false);
        }

        let (handles, runtime_dir) = {
            let Ok(mut guard) = self.session.lock() else {
                return;
            };
            let mut list: Vec<Box<dyn ManagedProcessHandle>> = Vec::new();
            if let Some(mut entry) = guard.active.take() {
                entry.intentional_stop = Some(reason);
                if let Some(h) = entry.handle.take() {
                    list.push(h);
                }
            }
            if let Some(mut entry) = guard.candidate.take() {
                entry.intentional_stop = Some(reason);
                if let Some(h) = entry.handle.take() {
                    list.push(h);
                }
            }
            guard.desired_connected = false;
            guard.snapshot.connected = false;
            guard.last_committed = None;
            guard.state_epoch += 1;
            (list, guard.runtime_dir.clone())
        };

        for mut handle in handles {
            handle.terminate_and_wait(3000);
        }
        if let Some(dir) = runtime_dir.as_deref() {
            clear_managed_record(dir);
        }
        if reason == StopReason::Shutdown {
            let _ = crate::leak_guard::disarm();
            self.set_leak_guard_armed(false);
            if let Some(a) = app {
                let _ = sync_tray_visuals(a, &self.get_snapshot());
            }
        }
    }

    /// 供 PanicHook 使用：非阻塞终止本实例持有的进程并释放 LayNet 接管的代理，避免与 panic 线程已有锁死锁
    pub fn panic_cleanup(&self) {
        let _ = release_laynet_system_proxy(DEFAULT_MIXED_PORT);
        crate::proxy::notify_environment_change_sync();
        let _ = crate::leak_guard::try_disarm();
        self.latest_intent_kind.store(INTENT_SHUTDOWN, Ordering::SeqCst);
        self.intent_seq.fetch_add(1, Ordering::SeqCst);

        let (handles, runtime_dir) = match self.session.try_lock() {
            Ok(mut guard) => {
                let mut list: Vec<Box<dyn ManagedProcessHandle>> = Vec::new();
                if let Some(mut entry) = guard.active.take() {
                    entry.intentional_stop = Some(StopReason::Shutdown);
                    if let Some(h) = entry.handle.take() {
                        list.push(h);
                    }
                }
                if let Some(mut entry) = guard.candidate.take() {
                    entry.intentional_stop = Some(StopReason::Shutdown);
                    if let Some(h) = entry.handle.take() {
                        list.push(h);
                    }
                }
                guard.desired_connected = false;
                guard.snapshot.connected = false;
                guard.leak_guard_armed = false;
                guard.snapshot.leak_guard_armed = false;
                guard.last_committed = None;
                guard.state_epoch += 1;
                (list, guard.runtime_dir.clone())
            }
            Err(_) => return,
        };

        for mut handle in handles {
            handle.terminate_and_wait(1500);
        }
        if let Some(dir) = runtime_dir.as_deref() {
            clear_managed_record(dir);
            Self::cleanup_verified_orphans(None, Some(dir), &[]);
        }
    }

    pub async fn disconnect(&self, app: &AppHandle, is_shutdown: bool, release_guard: bool) {
        let driver = Arc::new(TauriCoreDriver { app: app.clone() });
        self.disconnect_with_driver(driver, is_shutdown, is_shutdown || release_guard)
            .await;
    }

    pub async fn disconnect_with_driver(
        &self,
        driver: Arc<dyn CoreDriver>,
        is_shutdown: bool,
        release_guard: bool,
    ) {
        let kind = if is_shutdown {
            INTENT_SHUTDOWN
        } else {
            INTENT_DISCONNECT
        };
        let reason = if is_shutdown {
            StopReason::Shutdown
        } else {
            StopReason::ManualStop
        };

        self.latest_intent_kind.store(kind, Ordering::SeqCst);
        self.intent_seq.fetch_add(1, Ordering::SeqCst);

        let _op = self.op_lock.lock().await;

        let (handles, runtime_dir, snap_clone, my_epoch) = {
            let Ok(mut guard) = self.session.lock() else {
                return;
            };
            let mut list = Vec::new();
            if let Some(mut entry) = guard.active.take() {
                entry.intentional_stop = Some(reason);
                if let Some(h) = entry.handle.take() {
                    list.push(h);
                }
            }
            if let Some(mut entry) = guard.candidate.take() {
                entry.intentional_stop = Some(reason);
                if let Some(h) = entry.handle.take() {
                    list.push(h);
                }
            }
            guard.desired_connected = false;
            guard.snapshot.connected = false;
            guard.last_committed = None;
            guard.cold_start_consumed = true;
            guard.pending_exit_error = None;
            guard.state_epoch += 1;
            (
                list,
                guard.runtime_dir.clone(),
                guard.snapshot.clone(),
                guard.state_epoch,
            )
        };

        for mut h in handles {
            h.terminate_and_wait(3000);
        }
        if let Some(dir) = runtime_dir.as_deref() {
            clear_managed_record(dir);
        }

        let port = DEFAULT_MIXED_PORT;
        if let Ok(_effect) = self.effect_lock.lock() {
            let same_epoch = self
                .session
                .lock()
                .map(|guard| guard.state_epoch == my_epoch)
                .unwrap_or(false);
            if !same_epoch && !is_shutdown {
                return;
            }
            let should_release = is_shutdown || (release_guard && same_epoch);
            if should_release && self.leak_guard_armed() && driver.disarm_leak_guard().is_ok() {
                self.set_leak_guard_armed(false);
            }
            if same_epoch || is_shutdown {
                driver.release_proxy_if_owned(port);
                let snap = self.get_snapshot();
                let _ = snap_clone;
                driver.sync_ui(&snap, None);
            }
        }
    }

    pub async fn apply_config(
        &self,
        app: &AppHandle,
        req: CoreApplyRequest,
    ) -> Result<CoreApplyResult, String> {
        let runtime_dir = match Self::prepare_runtime_dir(app) {
            Ok(dir) => dir,
            Err(err) => return Ok(CoreApplyResult::precheck_failed(err, self.is_running())),
        };
        let driver = Arc::new(TauriCoreDriver { app: app.clone() });
        let stdio_app = app.clone();
        let on_stdio_forward: StdioCallback = {
            let session = self.session.clone();
            Arc::new(move |run_id, line| {
                let is_current = session
                    .lock()
                    .map(|g| {
                        g.active.as_ref().map(|a| a.run_id) == Some(run_id)
                            || g.candidate.as_ref().map(|c| c.run_id) == Some(run_id)
                    })
                    .unwrap_or(false);
                if is_current && stdio_app.get_webview_window("main").is_some() {
                    let _ = stdio_app.emit("core-stdio", line);
                }
            })
        };
        Ok(self
            .apply_config_with_driver(&runtime_dir, driver, req, Some(on_stdio_forward))
            .await)
    }

    pub async fn apply_config_with_driver(
        &self,
        runtime_dir: &Path,
        driver: Arc<dyn CoreDriver>,
        req: CoreApplyRequest,
        extra_stdio: Option<StdioCallback>,
    ) -> CoreApplyResult {
        if (req.selected_outbound_tag.as_deref() == Some("365vpn")
            || req.vpn365_port.is_some()
            || crate::leak_guard::selector_contains_tag(&req.config_json, "365vpn"))
            && (!req.strict_privacy || req.vpn365_port.is_none()
                || req.selected_outbound_tag.as_deref() != Some("365vpn"))
        {
            return CoreApplyResult::precheck_failed(
                "365VPN 需要已核实的本地端口和严格隐私模式".to_string(),
                self.is_running(),
            );
        }
        if req.strict_privacy
            && (!req.tun_mode || req.sys_proxy || !req.leak_guard || !req.exit_lock
                || req.routing_mode != "global")
        {
            return CoreApplyResult::precheck_failed(
                "严格隐私模式需要 TUN、全局代理、断网保护和锁定出口".to_string(),
                self.is_running(),
            );
        }
        if let Err(e) = fs::create_dir_all(runtime_dir) {
            return CoreApplyResult::precheck_failed(
                format!("创建运行时目录失败: {}", e),
                self.is_running(),
            );
        }

        self.latest_intent_kind.store(INTENT_APPLY, Ordering::SeqCst);
        let my_intent = self.intent_seq.fetch_add(1, Ordering::SeqCst) + 1;

        let _op = self.op_lock.lock().await;

        if let Some(aborted) = self.check_aborted(my_intent) {
            return aborted;
        }

        {
            if let Ok(mut guard) = self.session.lock() {
                guard.runtime_dir = Some(runtime_dir.to_path_buf());
                guard.cold_start_consumed = true;
            }
        }

        let cand_path = candidate_config_path(runtime_dir, my_intent);
        if let Err(e) = fs::write(&cand_path, req.config_json.as_bytes()) {
            let msg = format!("写入候选配置失败: {}", e);
            if !self.is_running() && self.get_snapshot().connected {
                let rollback_session = if req.allow_rollback {
                    self.extract_rollback_session(runtime_dir)
                } else {
                    None
                };
                return self
                    .attempt_rollback_or_fail(
                        runtime_dir,
                        &driver,
                        my_intent,
                        "precheck",
                        msg,
                        rollback_session,
                        &req,
                        extra_stdio,
                    )
                    .await;
            }
            return CoreApplyResult::precheck_failed(msg, self.is_running());
        }

        // 1. 候选配置独立文件预检：预检期间旧内核、running-config.json、代理、遥测均不受影响
        let precheck_drv = driver.clone();
        let cand_for_check = cand_path.clone();
        let dir_for_check = runtime_dir.to_path_buf();
        let precheck = tauri::async_runtime::spawn_blocking(move || {
            precheck_drv.precheck_config(&cand_for_check, &dir_for_check)
        })
        .await
        .unwrap_or_else(|e| PrecheckOutcome::Failed(format!("预检任务异常: {}", e)));

        if let Some(aborted) = self.check_aborted(my_intent) {
            let _ = fs::remove_file(&cand_path);
            self.cleanup_on_cancelled_switch(runtime_dir, &driver, my_intent);
            return aborted;
        }

        if let PrecheckOutcome::Failed(reason) = precheck {
            let _ = fs::remove_file(&cand_path);
            let msg = format!("[预检失败] {}", reason);
            let still_running = self.is_running();
            if !still_running && self.get_snapshot().connected {
                let rollback_session = if req.allow_rollback {
                    self.extract_rollback_session(runtime_dir)
                } else {
                    None
                };
                return self
                    .attempt_rollback_or_fail(
                        runtime_dir,
                        &driver,
                        my_intent,
                        "precheck",
                        msg,
                        rollback_session,
                        &req,
                        extra_stdio,
                    )
                    .await;
            }
            if req.allow_rollback && still_running {
                return CoreApplyResult {
                    status: "rolled_back".to_string(),
                    config_path: Some(running_config_path(runtime_dir).to_string_lossy().to_string()),
                    failure_stage: Some("precheck".to_string()),
                    error: Some(msg),
                    rollback_error: None,
                    running_after: true,
                };
            }
            return CoreApplyResult {
                status: "failed".to_string(),
                config_path: None,
                failure_stage: Some("precheck".to_string()),
                error: Some(msg),
                rollback_error: None,
                running_after: still_running,
            };
        }

        // 锁定出口必须在停旧内核之前失败，旧内核和系统代理都保持不动。
        if req.exit_lock {
            if let Err(error) = crate::leak_guard::validate_exit_lock(
                &req.config_json,
                req.selected_outbound_tag.as_deref(),
            ) {
                let _ = fs::remove_file(&cand_path);
                if !self.is_running() && self.get_snapshot().connected {
                    let rollback_session = if req.allow_rollback {
                        self.extract_rollback_session(runtime_dir)
                    } else {
                        None
                    };
                    return self
                        .attempt_rollback_or_fail(
                            runtime_dir,
                            &driver,
                            my_intent,
                            "exit_lock",
                            error,
                            rollback_session,
                            &req,
                            extra_stdio,
                        )
                        .await;
                }
                return CoreApplyResult {
                    status: "failed".to_string(),
                    config_path: None,
                    failure_stage: Some("exit_lock".to_string()),
                    error: Some(error),
                    rollback_error: None,
                    running_after: self.is_running(),
                };
            }
        }

        // 需要武装时，发生在预检之后、停止旧内核之前。失败则旧内核继续跑。
        if req.leak_guard && req.tun_mode {
            if let Err(error) = driver.arm_leak_guard(&req.config_json) {
                let _ = fs::remove_file(&cand_path);
                if !self.is_running() && self.get_snapshot().connected {
                    let rollback_session = if req.allow_rollback {
                        self.extract_rollback_session(runtime_dir)
                    } else {
                        None
                    };
                    return self
                        .attempt_rollback_or_fail(
                            runtime_dir,
                            &driver,
                            my_intent,
                            "leak_guard",
                            error,
                            rollback_session,
                            &req,
                            extra_stdio,
                        )
                        .await;
                }
                return CoreApplyResult {
                    status: "failed".to_string(),
                    config_path: None,
                    failure_stage: Some("leak_guard".to_string()),
                    error: Some(error),
                    rollback_error: None,
                    running_after: self.is_running(),
                };
            }
            self.set_leak_guard_armed(true);
        }

        // 2. 预检通过后准备切换进程：先保留上一份已提交配置作为回滚凭据
        let rollback_session = if req.allow_rollback {
            self.extract_rollback_session(runtime_dir)
        } else {
            None
        };

        // 停止上一轮受管内核（标记为 ReloadReplace，不释放系统代理，不触发异常退出）
        let old_handle = {
            let Ok(mut guard) = self.session.lock() else {
                let _ = fs::remove_file(&cand_path);
                return CoreApplyResult {
                    status: "failed".to_string(),
                    config_path: None,
                    failure_stage: Some("startup".to_string()),
                    error: Some("获取内核会话锁失败".to_string()),
                    rollback_error: None,
                    running_after: false,
                };
            };
            guard.active.take().and_then(|mut entry| {
                entry.intentional_stop = Some(StopReason::ReloadReplace);
                entry.handle.take()
            })
        };

        if let Some(mut h) = old_handle {
            h.terminate_and_wait(3000);
        }
        // 先按记录 PID 尝试结束残留内核。无权结束时保留记录，后面的 spawn 才能报 orphan_core_elevated，而不是把端口占用说成其他软件。
        // 与改动前一致：这条路径不带安装目录，只按运行时目录和命令行核实。
        let orphan_report = driver.reclaim_orphans(false, Some(runtime_dir), &[]);
        if !should_keep_managed_record(&orphan_report) {
            clear_managed_record(runtime_dir);
        }

        if let Some(aborted) = self.check_aborted(my_intent) {
            let _ = fs::remove_file(&cand_path);
            self.cleanup_on_cancelled_switch(runtime_dir, &driver, my_intent);
            return aborted;
        }

        // 3. 启动候选进程并等待存活 + 9090/7890 就绪
        let endpoints = parse_probe_endpoints(&req.config_json);
        let cand_attempt = self
            .spawn_and_wait_ready(
                runtime_dir,
                &cand_path,
                &endpoints,
                &driver,
                my_intent,
                extra_stdio.clone(),
            )
            .await;

        if let Some(aborted) = self.check_aborted(my_intent) {
            let _ = fs::remove_file(&cand_path);
            self.cleanup_on_cancelled_switch(runtime_dir, &driver, my_intent);
            return aborted;
        }

        let normalized_mode = normalize_routing_mode(&req.routing_mode).to_string();
        let target_outbound =
            resolve_target_proxy_outbound(&req.config_json, req.selected_outbound_tag.as_deref());

        let cand_attempt = match cand_attempt {
            Ok((run_id, pid)) => {
                let sync_drv = driver.clone();
                let sync_ep = endpoints.clone();
                let sync_mode = normalized_mode.clone();
                let sync_outbound = target_outbound.clone();
                let sync_res = tauri::async_runtime::spawn_blocking(move || {
                    sync_drv.sync_runtime_state(&sync_ep, &sync_mode, sync_outbound.as_deref())
                })
                .await
                .unwrap_or_else(|e| Err(format!("状态同步任务异常: {}", e)));

                if let Some(aborted) = self.check_aborted(my_intent) {
                    let _ = fs::remove_file(&cand_path);
                    self.cleanup_on_cancelled_switch(runtime_dir, &driver, my_intent);
                    return aborted;
                }

                match sync_res {
                    Ok(()) => Ok((run_id, pid)),
                    Err(err) => Err(("readiness".to_string(), format!("[状态同步失败] {}", err))),
                }
            }
            Err(err) => Err(err),
        };

        let committed = CommittedSession {
            config_json: req.config_json.clone(),
            sys_proxy: req.sys_proxy,
            tun_mode: req.tun_mode,
            routing_mode: normalized_mode,
            active_node: req.active_node.clone(),
            selected_outbound_tag: target_outbound.or_else(|| req.selected_outbound_tag.clone()),
            vpn365_port: req.vpn365_port,
            leak_guard: req.leak_guard,
            exit_lock: req.exit_lock,
            strict_privacy: req.strict_privacy,
            endpoints,
        };

        let outcome = cand_attempt.and_then(|(run_id, pid)| {
            self.commit_candidate(runtime_dir, &driver, my_intent, run_id, pid, committed)
        });
        let _ = fs::remove_file(&cand_path);
        match outcome {
            Ok(()) => CoreApplyResult {
                status: "applied".to_string(),
                config_path: Some(running_config_path(runtime_dir).to_string_lossy().to_string()),
                failure_stage: None,
                error: None,
                rollback_error: None,
                running_after: true,
            },
            Err((stage, error)) => {
                self.abort_candidate(runtime_dir);
                self.attempt_rollback_or_fail(
                    runtime_dir,
                    &driver,
                    my_intent,
                    &stage,
                    error,
                    rollback_session,
                    &req,
                    extra_stdio,
                )
                .await
            }
        }
    }

    fn commit_candidate(
        &self,
        runtime_dir: &Path,
        driver: &Arc<dyn CoreDriver>,
        intent: u64,
        run_id: u64,
        pid: Option<u32>,
        committed: CommittedSession,
    ) -> Result<(), (String, String)> {
        let startup_error = |message: String| ("startup".to_string(), message);
        let _effect = self
            .effect_lock
            .lock()
            .map_err(|_| startup_error("获取系统状态锁失败".to_string()))?;
        let mut session = self
            .session
            .lock()
            .map_err(|_| startup_error("获取会话锁失败".to_string()))?;
        if self.intent_seq.load(Ordering::SeqCst) != intent {
            return Err(("cancelled".to_string(), "操作已取消".to_string()));
        }

        let candidate = session
            .candidate
            .as_ref()
            .filter(|entry| entry.run_id == run_id)
            .ok_or_else(|| startup_error("候选内核已被清理".to_string()))?;
        let is_alive = || {
            !candidate.exited
                && candidate.handle.as_ref().is_some_and(|handle| handle.is_alive())
        };
        if !is_alive() {
            return Err(startup_error(candidate.exit_reason.clone()
                .unwrap_or_else(|| "候选内核在提交前退出".to_string())));
        }

        let port = committed
            .endpoints
            .mixed_addr
            .map(|addr| addr.port())
            .unwrap_or(DEFAULT_MIXED_PORT);
        #[cfg(windows)]
        if committed.selected_outbound_tag.as_deref() == Some("365vpn") {
            let endpoint = crate::vpn365::get_vpn365_endpoint()
                .filter(|ep| Some(ep.port) == committed.vpn365_port)
                .ok_or_else(|| ("proxy".to_string(), "365VPN 本地代理已断开或端口变化".to_string()))?;
            if committed.tun_mode {
                crate::proxy::detach_vpn365_system_proxy(endpoint.port)
                    .map_err(|error| ("proxy".to_string(), error))?;
            }
        }
        if committed.sys_proxy {
            if let Err(error) = driver.apply_proxy(true, port) {
                driver.release_proxy_if_owned(port);
                return Err(("proxy".to_string(), format!("系统代理接管失败: {}", error)));
            }
        } else {
            driver.release_proxy_if_owned(port);
        }

        self.cached_config_ready.store(false, Ordering::SeqCst);
        if let Err(error) = fs::remove_file(config_policy_path(runtime_dir))
            && error.kind() != std::io::ErrorKind::NotFound
        {
            driver.release_proxy_if_owned(port);
            return Err(startup_error(format!("作废上一份配置策略标记失败: {}", error)));
        }
        let running_path = running_config_path(runtime_dir);
        if let Err(error) = write_file_atomic(&running_path, committed.config_json.as_bytes()) {
            driver.release_proxy_if_owned(port);
            return Err(startup_error(error));
        }
        if !is_alive() || self.intent_seq.load(Ordering::SeqCst) != intent {
            driver.release_proxy_if_owned(port);
            return Err(startup_error("候选内核已退出或切换已取消".to_string()));
        }

        let cache_ready = write_config_policy(runtime_dir).is_ok();
        self.cached_config_ready.store(cache_ready, Ordering::SeqCst);
        write_managed_record(runtime_dir, pid, &running_path);
        session.active = session.candidate.take();
        session.desired_connected = true;
        session.pending_exit_error = None;
        let is_tun = committed.tun_mode;
        let prev_shell = session.snapshot.terminal_shell.clone();
        let armed_now = session.leak_guard_armed;
        let snapshot = TraySyncPayload {
            connected: true,
            sys_proxy: committed.sys_proxy,
            tun_mode: committed.tun_mode,
            routing_mode: committed.routing_mode.clone(),
            active_node: committed.active_node.clone(),
            selected_outbound_tag: committed.selected_outbound_tag.clone(),
            terminal_shell: prev_shell,
            leak_guard: committed.leak_guard,
            exit_lock: committed.exit_lock,
            strict_privacy: committed.strict_privacy,
            leak_guard_armed: armed_now,
        };
        session.snapshot = snapshot.clone();
        session.last_committed = Some(committed.clone());
        session.state_epoch += 1;
        drop(session);
        if is_tun {
            driver.on_tun_ready();
        }
        driver.note_guard_phase("commit");
        driver.sync_ui(&snapshot, None);
        self.reconcile_guard_after_commit(driver, &committed);
        Ok(())
    }

    async fn attempt_rollback_or_fail(
        &self,
        runtime_dir: &Path,
        driver: &Arc<dyn CoreDriver>,
        my_intent: u64,
        cand_stage: &str,
        cand_err: String,
        rollback_session: Option<CommittedSession>,
        req: &CoreApplyRequest,
        extra_stdio: Option<StdioCallback>,
    ) -> CoreApplyResult {
        if let Some(aborted) = self.check_aborted(my_intent) {
            self.cleanup_on_cancelled_switch(runtime_dir, driver, my_intent);
            return aborted;
        }

        if let Some(prev) = rollback_session {
            let cand_path = candidate_config_path(runtime_dir, my_intent);
            let rollback = match fs::write(&cand_path, prev.config_json.as_bytes()) {
                Ok(()) => self
                    .spawn_and_wait_ready(
                        runtime_dir,
                        &cand_path,
                        &prev.endpoints,
                        driver,
                        my_intent,
                        extra_stdio,
                    )
                    .await,
                Err(error) => Err(("rollback".to_string(), format!("写入回滚配置失败: {}", error))),
            };
            let rollback = match rollback {
                Ok((run_id, pid)) => {
                    let prev_mode = normalize_routing_mode(&prev.routing_mode).to_string();
                    let prev_outbound = resolve_target_proxy_outbound(
                        &prev.config_json,
                        prev.selected_outbound_tag.as_deref(),
                    );
                    let sync_drv = driver.clone();
                    let sync_ep = prev.endpoints.clone();
                    let sync_res = tauri::async_runtime::spawn_blocking(move || {
                        sync_drv.sync_runtime_state(
                            &sync_ep,
                            &prev_mode,
                            prev_outbound.as_deref(),
                        )
                    })
                    .await
                    .unwrap_or_else(|e| Err(format!("回滚状态同步任务异常: {}", e)));
                    match sync_res {
                        Ok(()) => Ok((run_id, pid)),
                        Err(err) => {
                            Err(("rollback".to_string(), format!("[回滚状态同步失败] {}", err)))
                        }
                    }
                }
                Err(err) => Err(err),
            };
            let preserve_sys_proxy = prev.sys_proxy;
            let rollback = rollback.and_then(|(run_id, pid)| {
                self.commit_candidate(runtime_dir, driver, my_intent, run_id, pid, prev)
            });
            let _ = fs::remove_file(&cand_path);
            if rollback.is_err() && let Some(aborted) = self.check_aborted(my_intent) {
                self.cleanup_on_cancelled_switch(runtime_dir, driver, my_intent);
                return aborted;
            }
            return match rollback {
                Ok(()) => CoreApplyResult {
                    status: "rolled_back".to_string(),
                    config_path: Some(running_config_path(runtime_dir).to_string_lossy().to_string()),
                    failure_stage: Some(cand_stage.to_string()),
                    error: Some(cand_err),
                    rollback_error: None,
                    running_after: true,
                },
                Err((_, error)) => {
                    self.finalize_total_failure(runtime_dir, driver, preserve_sys_proxy);
                    CoreApplyResult {
                        status: "failed".to_string(),
                        config_path: None,
                        failure_stage: Some("rollback".to_string()),
                        error: Some(cand_err),
                        rollback_error: Some(format!("[回滚失败] {}", error)),
                        running_after: false,
                    }
                }
            };
        }

        // 无旧配置或首次连接失败：清理并返回断开状态，同时保留用户的代理偏好
        self.finalize_total_failure(runtime_dir, driver, req.sys_proxy);
        CoreApplyResult {
            status: "failed".to_string(),
            config_path: None,
            failure_stage: Some(cand_stage.to_string()),
            error: Some(cand_err),
            rollback_error: None,
            running_after: false,
        }
    }

    fn finalize_total_failure(
        &self,
        runtime_dir: &Path,
        driver: &Arc<dyn CoreDriver>,
        preserve_sys_proxy: bool,
    ) {
        self.abort_candidate(runtime_dir);
        let (snap_clone, my_epoch) = {
            let Ok(mut guard) = self.session.lock() else {
                return;
            };
            guard.active = None;
            guard.candidate = None;
            guard.last_committed = None;
            guard.desired_connected = false;
            guard.snapshot.connected = false;
            guard.snapshot.sys_proxy = preserve_sys_proxy;
            guard.state_epoch += 1;
            (guard.snapshot.clone(), guard.state_epoch)
        };
        clear_managed_record(runtime_dir);
        if let Ok(_effect) = self.effect_lock.lock() {
            let same = self
                .session
                .lock()
                .map(|g| g.state_epoch == my_epoch)
                .unwrap_or(false);
            if same {
                driver.release_proxy_if_owned(DEFAULT_MIXED_PORT);
                driver.sync_ui(&snap_clone, None);
            }
        }
    }

    fn cleanup_on_cancelled_switch(
        &self,
        runtime_dir: &Path,
        driver: &Arc<dyn CoreDriver>,
        _my_intent: u64,
    ) {
        self.abort_candidate(runtime_dir);
        let kind = self.latest_intent_kind.load(Ordering::SeqCst);
        if kind == INTENT_DISCONNECT || kind == INTENT_SHUTDOWN {
            let (snap_clone, my_epoch) = {
                let Ok(mut guard) = self.session.lock() else {
                    return;
                };
                guard.active = None;
                guard.desired_connected = false;
                guard.snapshot.connected = false;
                guard.last_committed = None;
                guard.state_epoch += 1;
                (guard.snapshot.clone(), guard.state_epoch)
            };
            clear_managed_record(runtime_dir);
            if let Ok(_effect) = self.effect_lock.lock() {
                let same = self
                    .session
                    .lock()
                    .map(|g| g.state_epoch == my_epoch)
                    .unwrap_or(false);
                if same {
                    driver.release_proxy_if_owned(DEFAULT_MIXED_PORT);
                    driver.sync_ui(&snap_clone, None);
                }
            }
        }
    }

    fn abort_candidate(&self, runtime_dir: &Path) {
        let cand_handle = {
            let Ok(mut guard) = self.session.lock() else {
                return;
            };
            guard.candidate.take().and_then(|mut c| {
                c.intentional_stop = Some(StopReason::ManualStop);
                c.handle.take()
            })
        };
        if let Some(mut h) = cand_handle {
            h.terminate_and_wait(2500);
        }
        clear_managed_record(runtime_dir);
    }

    fn extract_rollback_session(&self, runtime_dir: &Path) -> Option<CommittedSession> {
        let guard = self.session.lock().ok()?;
        if let Some(committed) = guard.last_committed.clone() {
            return Some(committed);
        }
        if guard.active.is_some() {
            let cfg = fs::read_to_string(running_config_path(runtime_dir)).ok()?;
            let endpoints = parse_probe_endpoints(&cfg);
            return Some(CommittedSession {
                config_json: cfg,
                sys_proxy: guard.snapshot.sys_proxy,
                tun_mode: guard.snapshot.tun_mode,
                routing_mode: guard.snapshot.routing_mode.clone(),
                active_node: guard.snapshot.active_node.clone(),
                selected_outbound_tag: guard.snapshot.selected_outbound_tag.clone(),
                vpn365_port: None,
                leak_guard: guard.snapshot.leak_guard,
                exit_lock: guard.snapshot.exit_lock,
                strict_privacy: guard.snapshot.strict_privacy,
                endpoints,
            });
        }
        None
    }

    fn check_aborted(&self, my_intent: u64) -> Option<CoreApplyResult> {
        if self.intent_seq.load(Ordering::SeqCst) == my_intent {
            return None;
        }
        Some(self.check_aborted_locked(my_intent).unwrap_or(CoreApplyResult {
            status: "superseded".to_string(),
            config_path: None,
            failure_stage: None,
            error: None,
            rollback_error: None,
            running_after: self.is_running(),
        }))
    }

    fn check_aborted_locked(&self, my_intent: u64) -> Option<CoreApplyResult> {
        if self.intent_seq.load(Ordering::SeqCst) == my_intent {
            return None;
        }
        let kind = self.latest_intent_kind.load(Ordering::SeqCst);
        let status = if kind == INTENT_DISCONNECT || kind == INTENT_SHUTDOWN {
            "cancelled"
        } else {
            "superseded"
        };
        Some(CoreApplyResult {
            status: status.to_string(),
            config_path: None,
            failure_stage: None,
            error: None,
            rollback_error: None,
            running_after: false,
        })
    }

    async fn spawn_and_wait_ready(
        &self,
        runtime_dir: &Path,
        config_path: &Path,
        endpoints: &ProbeEndpoints,
        driver: &Arc<dyn CoreDriver>,
        my_intent: u64,
        extra_stdio: Option<StdioCallback>,
    ) -> Result<(u64, Option<u32>), (String, String)> {
        let run_id = {
            let mut guard = self
                .session
                .lock()
                .map_err(|_| ("startup".to_string(), "获取会话锁失败".to_string()))?;
            guard.next_run_id += 1;
            let id = guard.next_run_id;
            guard.candidate = Some(ManagedCoreEntry {
                run_id: id,
                pid: None,
                handle: None,
                intentional_stop: None,
                exited: false,
                exit_reason: None,
            });
            id
        };

        let on_stdio: StdioCallback = if let Some(cb) = extra_stdio {
            cb
        } else {
            Arc::new(|_, _| {})
        };

        let session_for_exit = self.session.clone();
        let effect_for_exit = self.effect_lock.clone();
        let driver_for_exit = driver.clone();
        let runtime_for_exit = runtime_dir.to_path_buf();

        let on_exit: ExitCallback = Arc::new(move |ev: CoreExitEvent| {
            handle_core_exit_sync(
                &session_for_exit,
                &effect_for_exit,
                &driver_for_exit,
                &runtime_for_exit,
                ev,
            );
        });

        let spawned = driver.spawn_core(run_id, config_path, runtime_dir, on_stdio, on_exit);
        let handle = match spawned {
            Ok(h) => h,
            Err(e) => {
                if let Ok(mut guard) = self.session.lock() {
                    if guard.candidate.as_ref().map(|c| c.run_id) == Some(run_id) {
                        guard.candidate = None;
                    }
                }
                return Err(("startup".to_string(), format!("[启动失败] {}", e)));
            }
        };

        let pid = handle.pid();
        {
            if let Ok(mut guard) = self.session.lock() {
                if let Some(ref mut cand) = guard.candidate {
                    if cand.run_id == run_id {
                        cand.pid = pid;
                        cand.handle = Some(handle);
                    }
                }
            }
        }

        let deadline = Instant::now() + self.ready_timeout;
        loop {
            if self.intent_seq.load(Ordering::SeqCst) != my_intent {
                self.abort_candidate(runtime_dir);
                return Err(("cancelled".to_string(), "操作已取消".to_string()));
            }

            // 检查候选进程是否已触发 Terminated 或不再存活
            let early_exit_reason = {
                let guard = self
                    .session
                    .lock()
                    .map_err(|_| ("startup".to_string(), "获取会话锁失败".to_string()))?;
                match guard.candidate.as_ref() {
                    Some(c) if c.run_id == run_id => {
                        if c.exited {
                            Some(
                                c.exit_reason
                                    .clone()
                                    .unwrap_or_else(|| "候选内核已意外退出".to_string()),
                            )
                        } else if let Some(ref h) = c.handle {
                            if !h.is_alive() {
                                Some("候选内核启动后提前退出".to_string())
                            } else {
                                None
                            }
                        } else {
                            Some("候选进程句柄丢失".to_string())
                        }
                    }
                    _ => Some("候选进程已被清理".to_string()),
                }
            };

            if let Some(reason) = early_exit_reason {
                self.abort_candidate(runtime_dir);
                return Err(("startup".to_string(), format!("[启动失败] {}", reason)));
            }

            let drv = driver.clone();
            let ep = endpoints.clone();
            let ready = tauri::async_runtime::spawn_blocking(move || drv.probe_ready(&ep))
                .await
                .unwrap_or(false);

            if ready {
                if self.intent_seq.load(Ordering::SeqCst) != my_intent {
                    self.abort_candidate(runtime_dir);
                    return Err(("cancelled".to_string(), "操作已取消".to_string()));
                }

                // 二次确认：端口就绪后进程仍存活，排除被遗留/无关监听误导
                let still_alive = {
                    let guard = self
                        .session
                        .lock()
                        .map_err(|_| ("startup".to_string(), "获取会话锁失败".to_string()))?;
                    match guard.candidate.as_ref() {
                        Some(c) if c.run_id == run_id => {
                            !c.exited && c.handle.as_ref().map(|h| h.is_alive()).unwrap_or(false)
                        }
                        _ => false,
                    }
                };

                if still_alive {
                    return Ok((run_id, pid));
                }
                self.abort_candidate(runtime_dir);
                return Err((
                    "startup".to_string(),
                    "[启动失败] 候选内核在接口就绪瞬间退出".to_string(),
                ));
            }

            if Instant::now() >= deadline {
                self.abort_candidate(runtime_dir);
                return Err((
                    "readiness".to_string(),
                    "[就绪超时] 候选内核未能在规定时间内就绪 (Clash API / Mixed 端口不可达)"
                        .to_string(),
                ));
            }

            let interval = self.poll_interval;
            let _ = tauri::async_runtime::spawn_blocking(move || {
                std::thread::sleep(interval);
            })
            .await;
        }
    }
}

/// 退出归属判断与运行状态/代理/托盘同步在统一同步机制下原子协同执行，杜绝旧进程迟到事件覆盖新会话
fn handle_core_exit_sync(
    session: &Arc<Mutex<CoreSessionState>>,
    effect_lock: &Arc<Mutex<()>>,
    driver: &Arc<dyn CoreDriver>,
    runtime_dir: &Path,
    ev: CoreExitEvent,
) {
    let transition = {
        let Ok(mut guard) = session.lock() else {
            return;
        };

        // 1. 如果是等待就绪中的候选进程提前退出：仅标记 candidate 供等待循环立刻失败并回滚
        if let Some(ref mut cand) = guard.candidate {
            if cand.run_id == ev.run_id {
                cand.exited = true;
                cand.exit_reason = Some(ev.reason.clone());
                cand.handle = None;
                return;
            }
        }

        // 2. 只有当退出 run_id 确属当前激活中的这一轮内核，且不是主动停机/重载换进程时，才执行意外退出恢复
        let is_current_unexpected = match guard.active.as_ref() {
            Some(active) => active.run_id == ev.run_id && active.intentional_stop.is_none(),
            None => false,
        };

        if !is_current_unexpected {
            return;
        }

        // 清除当前进程句柄，更新运行态并保留用户下次连接的代理偏好 (snapshot.sys_proxy 等)
        guard.active = None;
        guard.desired_connected = false;
        guard.last_committed = None;
        guard.snapshot.connected = false;
        guard.cold_start_consumed = true;
        guard.pending_exit_error = Some(ev.reason.clone());
        guard.state_epoch += 1;

        let port = DEFAULT_MIXED_PORT;
        Some((guard.snapshot.clone(), guard.state_epoch, port))
    };

    let Some((snap_clone, my_epoch, port)) = transition else {
        return;
    };

    clear_managed_record(runtime_dir);

    if let Ok(_effect) = effect_lock.lock() {
        let still_current = session
            .lock()
            .map(|g| g.state_epoch == my_epoch)
            .unwrap_or(false);
        if !still_current {
            return;
        }

        driver.release_proxy_if_owned(port);
        driver.sync_ui(&snap_clone, Some(&ev));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;
    use std::net::TcpListener;
    use std::sync::atomic::AtomicBool;
    use std::sync::mpsc::{self, Receiver, Sender};
    #[cfg(windows)]
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, HANDLE};

    struct FakeHandle {
        pid: u32,
        alive: Arc<AtomicBool>,
        terminated: Arc<AtomicBool>,
        checks_until_exit: Option<AtomicU8>,
        log: Arc<Mutex<Vec<String>>>,
    }

    impl ManagedProcessHandle for FakeHandle {
        fn pid(&self) -> Option<u32> {
            Some(self.pid)
        }
        fn is_alive(&self) -> bool {
            if self
                .checks_until_exit
                .as_ref()
                .is_some_and(|checks| checks.fetch_sub(1, Ordering::SeqCst) == 1)
            {
                self.alive.store(false, Ordering::SeqCst);
            }
            self.alive.load(Ordering::SeqCst)
        }
        fn terminate_and_wait(&mut self, _timeout_ms: u32) {
            self.log.lock().unwrap().push("terminate".to_string());
            self.alive.store(false, Ordering::SeqCst);
            self.terminated.store(true, Ordering::SeqCst);
        }
    }

    #[derive(Clone)]
    struct FakeDriver {
        state: Arc<Mutex<FakeDriverState>>,
        log: Arc<Mutex<Vec<String>>>,
    }

    struct FakeDriverState {
        precheck_results: VecDeque<PrecheckOutcome>,
        spawn_behaviors: VecDeque<SpawnBehavior>,
        probe_behaviors: VecDeque<Vec<bool>>,
        probe_gate: Option<(Sender<()>, Receiver<()>)>,
        proxy_enabled: bool,
        proxy_server: String,
        proxy_apply_log: Vec<(bool, u16)>,
        proxy_apply_error: Option<String>,
        proxy_release_calls: usize,
        runtime_syncs: Vec<(String, Option<String>)>,
        sync_results: VecDeque<Result<(), String>>,
        event_log: Vec<String>,
        ui_syncs: Vec<TraySyncPayload>,
        exit_events: Vec<CoreExitEvent>,
        exit_callbacks: Vec<(u64, ExitCallback, Arc<AtomicBool>)>,
        next_pid: u32,
        arm_error: Option<String>,
    }

    enum SpawnBehavior {
        Success,
        ExitBeforeCommit,
        FailImmediate(String),
        CrashBeforeReady(String),
    }

    impl FakeDriver {
        fn new(proxy_enabled: bool, proxy_server: &str) -> Self {
            Self {
                log: Arc::new(Mutex::new(Vec::new())),
                state: Arc::new(Mutex::new(FakeDriverState {
                    precheck_results: VecDeque::new(),
                    spawn_behaviors: VecDeque::new(),
                    probe_behaviors: VecDeque::new(),
                    probe_gate: None,
                    proxy_enabled,
                    proxy_server: proxy_server.to_string(),
                    proxy_apply_log: Vec::new(),
                    proxy_apply_error: None,
                    proxy_release_calls: 0,
                    runtime_syncs: Vec::new(),
                    sync_results: VecDeque::new(),
                    event_log: Vec::new(),
                    ui_syncs: Vec::new(),
                    exit_events: Vec::new(),
                    exit_callbacks: Vec::new(),
                    next_pid: 1000,
                    arm_error: None,
                })),
            }
        }

        fn guard_log(&self) -> Vec<String> {
            self.log.lock().unwrap().clone()
        }

        fn fail_next_arm(&self, error: &str) {
            self.state.lock().unwrap().arm_error = Some(error.to_string());
        }

        fn trigger_exit_for_index(&self, idx: usize, reason: &str) {
            let (run_id, cb, alive) = {
                let g = self.state.lock().unwrap();
                g.exit_callbacks[idx].clone()
            };
            alive.store(false, Ordering::SeqCst);
            cb(CoreExitEvent {
                run_id,
                reason: reason.to_string(),
            });
        }

        fn pause_next_probe(&self) -> (Receiver<()>, Sender<()>) {
            let (started, wait_for_start) = mpsc::channel();
            let (resume, wait_for_resume) = mpsc::channel();
            self.state.lock().unwrap().probe_gate = Some((started, wait_for_resume));
            (wait_for_start, resume)
        }
    }

    impl CoreDriver for FakeDriver {
        fn precheck_config(&self, _config_path: &Path, _runtime_dir: &Path) -> PrecheckOutcome {
            let mut g = self.state.lock().unwrap();
            g.precheck_results
                .pop_front()
                .unwrap_or(PrecheckOutcome::Passed)
        }

        fn spawn_core(
            &self,
            run_id: u64,
            _config_path: &Path,
            _runtime_dir: &Path,
            _on_stdio: StdioCallback,
            on_exit: ExitCallback,
        ) -> Result<Box<dyn ManagedProcessHandle>, String> {
            let mut g = self.state.lock().unwrap();
            let behavior = g
                .spawn_behaviors
                .pop_front()
                .unwrap_or(SpawnBehavior::Success);
            let pid = g.next_pid;
            g.next_pid += 1;

            match behavior {
                SpawnBehavior::FailImmediate(err) => Err(err),
                SpawnBehavior::CrashBeforeReady(reason) => {
                    let alive = Arc::new(AtomicBool::new(false));
                    let terminated = Arc::new(AtomicBool::new(false));
                    let cb_clone = on_exit.clone();
                    g.exit_callbacks.push((run_id, on_exit, alive.clone()));
                    std::thread::spawn(move || {
                        cb_clone(CoreExitEvent {
                            run_id,
                            reason,
                        });
                    });
                    Ok(Box::new(FakeHandle {
                        pid,
                        alive,
                        terminated,
                        checks_until_exit: None,
                        log: self.log.clone(),
                    }))
                }
                SpawnBehavior::Success | SpawnBehavior::ExitBeforeCommit => {
                    let alive = Arc::new(AtomicBool::new(true));
                    let terminated = Arc::new(AtomicBool::new(false));
                    g.exit_callbacks.push((run_id, on_exit, alive.clone()));
                    Ok(Box::new(FakeHandle {
                        pid,
                        alive,
                        terminated,
                        checks_until_exit: matches!(behavior, SpawnBehavior::ExitBeforeCommit)
                            .then(|| AtomicU8::new(3)),
                        log: self.log.clone(),
                    }))
                }
            }
        }

        fn probe_ready(&self, _endpoints: &ProbeEndpoints) -> bool {
            let mut g = self.state.lock().unwrap();
            if let Some((started, wait_for_resume)) = g.probe_gate.take() {
                drop(g);
                started.send(()).unwrap();
                return wait_for_resume.recv_timeout(Duration::from_secs(5)).is_ok();
            }
            if let Some(seq) = g.probe_behaviors.front_mut() {
                if !seq.is_empty() {
                    let res = seq.remove(0);
                    if seq.is_empty() {
                        g.probe_behaviors.pop_front();
                    }
                    return res;
                }
                g.probe_behaviors.pop_front();
            }
            true
        }

        fn apply_proxy(&self, enable: bool, port: u16) -> Result<(), String> {
            let mut g = self.state.lock().unwrap();
            g.event_log.push(format!("proxy:{}:{}", enable, port));
            g.proxy_apply_log.push((enable, port));
            if let Some(error) = g.proxy_apply_error.take() {
                return Err(error);
            }
            if enable {
                g.proxy_enabled = true;
                g.proxy_server = format!("127.0.0.1:{}", port);
            } else if g.proxy_enabled && g.proxy_server == format!("127.0.0.1:{}", port) {
                g.proxy_enabled = false;
            }
            Ok(())
        }

        fn release_proxy_if_owned(&self, port: u16) {
            let mut g = self.state.lock().unwrap();
            g.proxy_release_calls += 1;
            if g.proxy_enabled && g.proxy_server == format!("127.0.0.1:{}", port) {
                g.proxy_enabled = false;
            }
        }

        fn sync_ui(&self, snapshot: &TraySyncPayload, unexpected_exit: Option<&CoreExitEvent>) {
            let mut g = self.state.lock().unwrap();
            g.ui_syncs.push(snapshot.clone());
            if let Some(ev) = unexpected_exit {
                g.exit_events.push(ev.clone());
            }
        }

        fn sync_runtime_state(
            &self,
            _endpoints: &ProbeEndpoints,
            routing_mode: &str,
            proxy_outbound: Option<&str>,
        ) -> Result<(), String> {
            let mut g = self.state.lock().unwrap();
            g.event_log.push(format!(
                "sync:{}:{}",
                routing_mode,
                proxy_outbound.unwrap_or("")
            ));
            g.runtime_syncs
                .push((routing_mode.to_string(), proxy_outbound.map(str::to_string)));
            if let Some(res) = g.sync_results.pop_front() {
                return res;
            }
            Ok(())
        }

        fn arm_leak_guard(&self, config_json: &str) -> Result<(), String> {
            if let Err(error) = crate::leak_guard::plan_leak_guard(config_json) {
                return Err(error);
            }
            let mut state = self.state.lock().unwrap();
            if let Some(error) = state.arm_error.take() {
                return Err(error);
            }
            drop(state);
            self.log.lock().unwrap().push("arm".to_string());
            Ok(())
        }

        fn disarm_leak_guard(&self) -> Result<(), String> {
            self.log.lock().unwrap().push("disarm".to_string());
            Ok(())
        }

        fn note_guard_phase(&self, phase: &str) {
            self.log.lock().unwrap().push(phase.to_string());
        }

        fn reclaim_orphans(
            &self,
            _use_install_paths: bool,
            _runtime_dir: Option<&Path>,
            _exclude_pids: &[u32],
        ) -> OrphanCleanupReport {
            self.log.lock().unwrap().push("orphan-cleanup".to_string());
            OrphanCleanupReport::empty()
        }

        fn orphans_still_present(
            &self,
            _use_install_paths: bool,
            _runtime_dir: Option<&Path>,
            _exclude_pids: &[u32],
        ) -> bool {
            self.log
                .lock()
                .unwrap()
                .push("orphan-present".to_string());
            false
        }
    }

    async fn resume_probe_after_intent<F: std::future::Future>(
        next_intent: F,
        resume: Sender<()>,
    ) -> F::Output {
        let mut next_intent = std::pin::pin!(next_intent);
        std::future::poll_fn(|cx| {
            assert!(next_intent.as_mut().poll(cx).is_pending());
            std::task::Poll::Ready(())
        })
        .await;
        resume.send(()).unwrap();
        next_intent.await
    }

    fn temp_runtime_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "laynet-test-{}-{}",
            label,
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn sample_req(tag: &str, sys_proxy: bool, allow_rollback: bool) -> CoreApplyRequest {
        CoreApplyRequest {
            config_json: format!(
                "{{\"inbounds\":[{{\"type\":\"mixed\",\"tag\":\"mixed-in\",\"listen\":\"127.0.0.1\",\"listen_port\":7890}}],\"experimental\":{{\"clash_api\":{{\"external_controller\":\"127.0.0.1:9090\"}}}},\"_marker\":\"{}\"}}",
                tag
            ),
            sys_proxy,
            tun_mode: !sys_proxy,
            routing_mode: "rule".to_string(),
            active_node: Some(tag.to_string()),
            selected_outbound_tag: None,
            vpn365_port: None,
            allow_rollback,
            leak_guard: false,
            exit_lock: false,
            strict_privacy: false,
        }
    }

    fn guard_req(tag: &str, leak_guard: bool, tun_mode: bool, allow_rollback: bool) -> CoreApplyRequest {
        let mut req = sample_req(tag, !tun_mode, allow_rollback);
        req.tun_mode = tun_mode;
        req.sys_proxy = !tun_mode;
        req.leak_guard = leak_guard;
        req.config_json = format!(
            "{{\"inbounds\":[{{\"type\":\"mixed\",\"tag\":\"mixed-in\",\"listen\":\"127.0.0.1\",\"listen_port\":7890}},{{\"type\":\"tun\",\"address\":[\"198.18.0.1/30\"]}}],\"outbounds\":[{{\"type\":\"selector\",\"tag\":\"proxy\",\"outbounds\":[\"node-a\",\"auto\",\"direct\"],\"default\":\"node-a\"}}],\"experimental\":{{\"clash_api\":{{\"external_controller\":\"127.0.0.1:9090\"}}}},\"_marker\":\"{}\"}}",
            tag
        );
        req.selected_outbound_tag = Some("node-a".to_string());
        req
    }

    #[test]
    fn orphan_verification_isolates_laynet_from_unrelated_processes() {
        let runtime_dir = PathBuf::from(r"C:\Users\demo\AppData\Local\com.lay00.net\runtime");
        let expected_exes = vec![PathBuf::from(r"C:\Program Files\LayNet\laynet-core.exe")];

        // 1. 合法 LayNet 残留（路径和 runtime 参数匹配）-> 应回收
        let real_orphan = ProcessInfo {
            pid: 2001,
            name: "laynet-core.exe".to_string(),
            exe_path: Some(r"C:\Program Files\LayNet\laynet-core.exe".to_string()),
            command_line: Some(
                r#""C:\Program Files\LayNet\laynet-core.exe" run -c "C:\Users\demo\AppData\Local\com.lay00.net\runtime\running-config.json""#
                    .to_string(),
            ),
        };
        assert!(is_verified_laynet_orphan(
            &real_orphan,
            &expected_exes,
            Some(&runtime_dir),
            None,
            &[]
        ));

        // 2. 系统其他 sing-box.exe -> 绝不误杀
        let other_sing_box = ProcessInfo {
            pid: 2002,
            name: "sing-box.exe".to_string(),
            exe_path: Some(r"D:\Tools\sing-box\sing-box.exe".to_string()),
            command_line: Some(r#"sing-box.exe run -c D:\Tools\sing-box\config.json"#.to_string()),
        };
        assert!(!is_verified_laynet_orphan(
            &other_sing_box,
            &expected_exes,
            Some(&runtime_dir),
            None,
            &[]
        ));

        // 3. 其他目录下的同名 laynet-core.exe 且参数不属于 LayNet -> 绝不误杀
        let foreign_core = ProcessInfo {
            pid: 2003,
            name: "laynet-core.exe".to_string(),
            exe_path: Some(r"D:\OtherApp\laynet-core.exe".to_string()),
            command_line: Some(r#"laynet-core.exe run -c D:\OtherApp\other.json"#.to_string()),
        };
        assert!(!is_verified_laynet_orphan(
            &foreign_core,
            &expected_exes,
            Some(&runtime_dir),
            None,
            &[]
        ));

        // 4. 当前受管 PID 在 exclude_pids 中 -> 绝不误杀
        assert!(!is_verified_laynet_orphan(
            &real_orphan,
            &expected_exes,
            Some(&runtime_dir),
            Some(2001),
            &[2001]
        ));

        // 5. 读不到路径的同名进程只在记录 PID 对上时才算 LayNet，避免按进程名误杀
        let unreadable = ProcessInfo {
            pid: 2004,
            name: "laynet-core.exe".to_string(),
            exe_path: None,
            command_line: None,
        };
        assert!(is_verified_laynet_orphan(
            &unreadable,
            &expected_exes,
            Some(&runtime_dir),
            Some(2004),
            &[]
        ));
        assert!(!is_verified_laynet_orphan(
            &unreadable,
            &expected_exes,
            Some(&runtime_dir),
            None,
            &[]
        ));
        assert!(!is_verified_laynet_orphan(
            &unreadable,
            &expected_exes,
            Some(&runtime_dir),
            Some(9999),
            &[]
        ));
    }

    #[test]
    fn access_denied_orphan_blocks_startup_with_orphan_core_elevated() {
        #[cfg(windows)]
        {
            assert_eq!(ERROR_ACCESS_DENIED, 5);
            assert_eq!(
                kill_outcome_from_open_error(ERROR_ACCESS_DENIED),
                KillOutcome::AccessDenied
            );
        }
        let outcome = kill_outcome_from_open_error(5);
        assert_eq!(outcome, KillOutcome::AccessDenied);
        let report = OrphanCleanupReport {
            outcomes: vec![(4242, outcome)],
        };
        let blocked = startup_block_from_cleanup(&report, true, true);
        assert_eq!(blocked.unwrap_err(), ORPHAN_CORE_ELEVATED);
        let message = startup_block_message(ORPHAN_CORE_ELEVATED);
        assert!(message.contains(ORPHAN_CORE_ELEVATED));
        assert!(message.contains("管理员"));
        assert!(!message.contains("就绪超时"));
        assert!(should_keep_managed_record(&report));

        let mgr = CoreManager::default();
        mgr.set_cold_start_error(message.clone());
        let ctx = mgr.consume_launch_context();
        assert!(ctx.is_cold_start);
        assert_eq!(ctx.pending_exit_error.as_deref(), Some(message.as_str()));
    }

    #[test]
    fn port_conflicts_distinguish_laynet_leftover_from_other_programs() {
        let clean = OrphanCleanupReport::empty();
        assert_eq!(
            startup_block_from_cleanup(&clean, false, true).unwrap_err(),
            FOREIGN_PORT_HELD
        );
        assert_eq!(
            startup_block_from_cleanup(&clean, true, true).unwrap_err(),
            LAYNET_PORT_HELD
        );
        let timed_out = OrphanCleanupReport {
            outcomes: vec![(7, KillOutcome::TimedOut)],
        };
        assert_eq!(
            startup_block_from_cleanup(&timed_out, true, false).unwrap_err(),
            LAYNET_PORT_HELD
        );
        assert!(!startup_block_message(LAYNET_PORT_HELD).contains("就绪超时"));
        assert!(!startup_block_message(FOREIGN_PORT_HELD).contains("就绪超时"));
        let killed = OrphanCleanupReport {
            outcomes: vec![(8, KillOutcome::Terminated), (9, KillOutcome::NotFound)],
        };
        assert!(startup_block_from_cleanup(&killed, false, false).is_ok());
        assert!(!should_keep_managed_record(&killed));
    }

    #[cfg(windows)]
    #[test]
    fn kill_on_job_close_stops_child_within_three_seconds() {
        struct CloseJob(HANDLE);
        impl Drop for CloseJob {
            fn drop(&mut self) {
                if !self.0.is_null() {
                    unsafe { CloseHandle(self.0) };
                    self.0 = std::ptr::null_mut();
                }
            }
        }

        let mut child = std::process::Command::new("powershell.exe")
            .args(["-NoProfile", "-Command", "Start-Sleep 30"])
            .creation_flags(super::CREATE_NO_WINDOW)
            .spawn()
            .expect("spawn powershell");
        let pid = child.id();
        let mut job = CloseJob(super::create_kill_on_close_job());
        assert!(
            !job.0.is_null(),
            "CreateJobObjectW / SetInformationJobObject failed: {}",
            unsafe { GetLastError() }
        );
        let assigned = super::assign_pid_to_job(job.0, pid);
        assert!(
            assigned.is_ok(),
            "AssignProcessToJobObject failed: {:?}",
            assigned.err()
        );
        assert!(
            super::is_pid_alive_os(pid),
            "child exited before the job handle was closed"
        );
        let handle = std::mem::replace(&mut job.0, std::ptr::null_mut());
        unsafe { CloseHandle(handle) };
        let exited = super::wait_for_pid_exit(pid, Duration::from_secs(3));
        if !exited {
            let _ = child.kill();
        }
        let _ = child.wait();
        assert!(
            exited,
            "powershell was still alive 3 seconds after the job handle closed"
        );
    }

    #[cfg(windows)]
    #[test]
    fn windows_nt_query_command_line_works_on_current_process() {
        let pid = std::process::id();
        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        assert!(!handle.is_null());
        let cmd = query_process_command_line(handle);
        unsafe { CloseHandle(handle) };
        let cmd_str = cmd.expect("NtQueryInformationProcess should read current command line");
        assert!(!cmd_str.is_empty());
    }

    #[test]
    fn clash_secret_is_read_from_config_and_rejected_when_not_hex() {
        let parsed = parse_probe_endpoints(
            r#"{"experimental":{"clash_api":{"external_controller":"127.0.0.1:9090","secret":"abcd"}}}"#,
        );
        assert_eq!(parsed.clash_api_secret, "abcd");
        assert!(clash_authorization_header("abcd").is_ok());
        assert!(clash_authorization_header("not hex").is_err());
        assert_eq!(clash_authorization_header("").unwrap(), "");
        assert!(!probe_clash_api_version(
            "127.0.0.1:1".parse().unwrap(),
            "secret with space"
        ));
    }

    #[test]
    fn probe_endpoints_live_validates_http_200_and_mixed_port() {
        let clash_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let clash_addr = clash_listener.local_addr().unwrap();
        let mixed_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mixed_addr = mixed_listener.local_addr().unwrap();

        let t1 = std::thread::spawn(move || {
            if let Ok((mut stream, _)) = clash_listener.accept() {
                let mut buf = [0u8; 256];
                let _ = stream.read(&mut buf);
                let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}");
            }
        });
        let t2 = std::thread::spawn(move || {
            let _ = mixed_listener.accept();
        });

        let ok = probe_endpoints_live(&ProbeEndpoints {
            clash_api_addr: clash_addr,
            mixed_addr: Some(mixed_addr),
            clash_api_secret: String::new(),
        });
        let _ = t1.join();
        let _ = t2.join();
        assert!(ok);
    }

    #[test]
    fn ensure_local_ports_free_detects_occupied_listener_and_allows_unbound_ports() {
        let occupied = TcpListener::bind("127.0.0.1:0").unwrap();
        let occupied_addr = occupied.local_addr().unwrap();
        let accept_thread = std::thread::spawn(move || {
            for _ in 0..2 {
                let _ = occupied.accept();
            }
        });

        let free_probe = TcpListener::bind("127.0.0.1:0").unwrap();
        let free_addr = free_probe.local_addr().unwrap();
        drop(free_probe);

        let conflict = ensure_local_ports_free(&ProbeEndpoints {
            clash_api_addr: free_addr,
            mixed_addr: Some(occupied_addr),
            clash_api_secret: String::new(),
        });
        assert!(conflict.is_err());
        assert!(conflict.unwrap_err().contains("已被其他代理软件占用"));
        let _ = accept_thread.join();

        let ok = ensure_local_ports_free(&ProbeEndpoints {
            clash_api_addr: free_addr,
            mixed_addr: None,
            clash_api_secret: String::new(),
        });
        assert!(ok.is_ok());
    }

    #[test]
    fn item2_abnormal_exit_and_late_old_exit_isolation_and_proxy_preservation() {
        let dir = temp_runtime_dir("item2");
        let mgr = CoreManager::with_timeouts(Duration::from_millis(300), Duration::from_millis(10));
        let drv = Arc::new(FakeDriver::new(false, ""));

        // 第1轮连接：开启系统代理
        let res1 = tauri::async_runtime::block_on(mgr.apply_config_with_driver(
            &dir,
            drv.clone(),
            sample_req("v1", true, false),
            None,
        ));
        assert_eq!(res1.status, "applied");
        assert!(drv.state.lock().unwrap().proxy_enabled);

        // 重载换进程到第2轮：第1轮旧进程被 ReloadReplace 停掉
        let res2 = tauri::async_runtime::block_on(mgr.apply_config_with_driver(
            &dir,
            drv.clone(),
            sample_req("v2", true, true),
            None,
        ));
        assert_eq!(res2.status, "applied");

        // 模拟旧第1轮进程的 Terminated 迟到事件在新第2轮就绪之后才到达 -> 不得覆盖新会话与代理！
        drv.trigger_exit_for_index(0, "late old exit");
        assert!(mgr.is_running());
        assert!(drv.state.lock().unwrap().proxy_enabled);
        assert!(drv.state.lock().unwrap().exit_events.is_empty());

        // 模拟用户把系统代理切换到了其他软件 127.0.0.1:10809
        {
            let mut g = drv.state.lock().unwrap();
            g.proxy_enabled = true;
            g.proxy_server = "127.0.0.1:10809".to_string();
        }

        // 现在第2轮真实内核意外退出 -> 应清理连接与托盘，但绝不破坏用户的 127.0.0.1:10809，且保留下次连接的 sys_proxy 偏好
        drv.trigger_exit_for_index(1, "FATAL crash");
        assert!(!mgr.is_running());
        let g = drv.state.lock().unwrap();
        assert!(g.proxy_enabled);
        assert_eq!(g.proxy_server, "127.0.0.1:10809");
        assert_eq!(g.exit_events.len(), 1);
        let last_ui = g.ui_syncs.last().unwrap();
        assert!(!last_ui.connected);
        assert!(last_ui.sys_proxy); // 保留用户下次连接的代理偏好
        drop(g);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn item3_precheck_failure_keeps_old_core_and_running_config() {
        let dir = temp_runtime_dir("item3-precheck");
        let mgr = CoreManager::with_timeouts(Duration::from_millis(300), Duration::from_millis(10));
        let drv = Arc::new(FakeDriver::new(false, ""));

        let res1 = tauri::async_runtime::block_on(mgr.apply_config_with_driver(
            &dir,
            drv.clone(),
            sample_req("good-v1", true, false),
            None,
        ));
        assert_eq!(res1.status, "applied");
        let saved_before = fs::read_to_string(running_config_path(&dir)).unwrap();
        assert!(saved_before.contains("good-v1"));

        // 下一次候选配置预检失败 -> 旧进程（index 0）不应被停机、running-config.json 保持不变
        drv.state
            .lock()
            .unwrap()
            .precheck_results
            .push_back(PrecheckOutcome::Failed("syntax error".to_string()));
        let res2 = tauri::async_runtime::block_on(mgr.apply_config_with_driver(
            &dir,
            drv.clone(),
            sample_req("bad-v2", false, true),
            None,
        ));
        assert_eq!(res2.status, "rolled_back");
        assert_eq!(res2.failure_stage.as_deref(), Some("precheck"));
        assert!(res2.running_after);
        assert_eq!(drv.state.lock().unwrap().exit_callbacks.len(), 1); // 仅启动过1次
        assert!(drv.state.lock().unwrap().proxy_enabled);
        let saved_after = fs::read_to_string(running_config_path(&dir)).unwrap();
        assert_eq!(saved_before, saved_after);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn item3_startup_failure_rolls_back_and_both_failing_disconnects() {
        let dir = temp_runtime_dir("item3-rollback");
        let mgr = CoreManager::with_timeouts(Duration::from_millis(120), Duration::from_millis(10));
        let drv = Arc::new(FakeDriver::new(false, ""));

        // 1. 初始有效配置
        let ok1 = tauri::async_runtime::block_on(mgr.apply_config_with_driver(
            &dir,
            drv.clone(),
            sample_req("stable-v1", true, false),
            None,
        ));
        assert_eq!(ok1.status, "applied");

        // 2. 候选预检通过，但候选启动崩溃 -> 触发回滚到 stable-v1 且恢复代理
        {
            let mut g = drv.state.lock().unwrap();
            g.precheck_results.push_back(PrecheckOutcome::Passed);
            g.spawn_behaviors
                .push_back(SpawnBehavior::CrashBeforeReady("port in use".to_string()));
            g.spawn_behaviors.push_back(SpawnBehavior::Success);
        }
        let rb = tauri::async_runtime::block_on(mgr.apply_config_with_driver(
            &dir,
            drv.clone(),
            sample_req("broken-v2", false, true),
            None,
        ));
        assert_eq!(rb.status, "rolled_back");
        assert_eq!(rb.failure_stage.as_deref(), Some("startup"));
        assert!(rb.running_after);
        assert!(mgr.is_running());
        assert!(drv.state.lock().unwrap().proxy_enabled);
        assert!(fs::read_to_string(running_config_path(&dir))
            .unwrap()
            .contains("stable-v1"));

        // 3. 候选一直未就绪（超时），且回滚也失败 -> 转断开、解除 LayNet 代理、报告阶段错误
        {
            let mut g = drv.state.lock().unwrap();
            g.precheck_results.push_back(PrecheckOutcome::Passed);
            g.spawn_behaviors.push_back(SpawnBehavior::Success); // candidate hangs
            g.probe_behaviors.push_back(vec![false; 25]); // candidate never ready
            g.spawn_behaviors
                .push_back(SpawnBehavior::FailImmediate("rollback spawn err".to_string()));
        }
        let fail = tauri::async_runtime::block_on(mgr.apply_config_with_driver(
            &dir,
            drv.clone(),
            sample_req("broken-v3", false, true),
            None,
        ));
        assert_eq!(fail.status, "failed");
        assert_eq!(fail.failure_stage.as_deref(), Some("rollback"));
        assert!(fail.error.as_deref().unwrap().contains("就绪超时"));
        assert!(fail.rollback_error.as_deref().unwrap().contains("回滚失败"));
        assert!(!fail.running_after);
        assert!(!mgr.is_running());
        assert!(!drv.state.lock().unwrap().proxy_enabled);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn item3_concurrent_reload_cancelled_by_disconnect_never_reopens_proxy() {
        let dir = temp_runtime_dir("item3-cancel");
        let mgr = Arc::new(CoreManager::with_timeouts(
            Duration::from_millis(400),
            Duration::from_millis(10),
        ));
        let drv = Arc::new(FakeDriver::new(false, ""));

        // 先启动第1轮
        let ok1 = tauri::async_runtime::block_on(mgr.apply_config_with_driver(
            &dir,
            drv.clone(),
            sample_req("v1", true, false),
            None,
        ));
        assert_eq!(ok1.status, "applied");

        let (probe_started, resume_probe) = drv.pause_next_probe();

        let mgr_reload = mgr.clone();
        let drv_reload = drv.clone();
        let dir_reload = dir.clone();
        let reload_handle = std::thread::spawn(move || {
            tauri::async_runtime::block_on(mgr_reload.apply_config_with_driver(
                &dir_reload,
                drv_reload,
                sample_req("v2", true, true),
                None,
            ))
        });

        probe_started.recv_timeout(Duration::from_secs(5)).unwrap();
        tauri::async_runtime::block_on(resume_probe_after_intent(
            mgr.disconnect_with_driver(drv.clone(), false, false),
            resume_probe,
        ));

        let reload_res = reload_handle.join().unwrap();
        assert_eq!(reload_res.status, "cancelled");
        assert!(!mgr.is_running());
        assert!(!drv.state.lock().unwrap().proxy_enabled);
        assert!(!mgr.get_snapshot().connected);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn item2_abnormal_exit_when_proxy_originally_disabled_keeps_proxy_off_and_preserves_pref() {
        let dir = temp_runtime_dir("item2-noproxy");
        let mgr = CoreManager::with_timeouts(Duration::from_millis(200), Duration::from_millis(10));
        let drv = Arc::new(FakeDriver::new(false, ""));

        // 用户偏好系统代理关闭 (sys_proxy = false)
        let res = tauri::async_runtime::block_on(mgr.apply_config_with_driver(
            &dir,
            drv.clone(),
            sample_req("tun-only", false, false),
            None,
        ));
        assert_eq!(res.status, "applied");
        assert!(!drv.state.lock().unwrap().proxy_enabled);

        drv.trigger_exit_for_index(0, "unexpected signal");
        assert!(!mgr.is_running());
        let g = drv.state.lock().unwrap();
        assert!(!g.proxy_enabled);
        let last_ui = g.ui_syncs.last().unwrap();
        assert!(!last_ui.connected);
        assert!(!last_ui.sys_proxy);
        drop(g);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn item3_consecutive_reloads_supersede_first_and_apply_second() {
        let dir = temp_runtime_dir("item3-two-reloads");
        let mgr = Arc::new(CoreManager::with_timeouts(
            Duration::from_millis(400),
            Duration::from_millis(10),
        ));
        let drv = Arc::new(FakeDriver::new(false, ""));

        let ok0 = tauri::async_runtime::block_on(mgr.apply_config_with_driver(
            &dir,
            drv.clone(),
            sample_req("base", true, false),
            None,
        ));
        assert_eq!(ok0.status, "applied");

        let (probe_started, resume_probe) = drv.pause_next_probe();

        let m1 = mgr.clone();
        let d1 = drv.clone();
        let dir1 = dir.clone();
        let t1 = std::thread::spawn(move || {
            tauri::async_runtime::block_on(m1.apply_config_with_driver(
                &dir1,
                d1,
                sample_req("edit-1", false, true),
                None,
            ))
        });

        probe_started.recv_timeout(Duration::from_secs(5)).unwrap();
        let r2 = tauri::async_runtime::block_on(resume_probe_after_intent(
            mgr.apply_config_with_driver(&dir, drv.clone(), sample_req("edit-2", true, true), None),
            resume_probe,
        ));
        let r1 = t1.join().unwrap();

        assert_eq!(r1.status, "superseded");
        assert_eq!(r2.status, "applied");
        assert!(mgr.is_running());
        assert!(drv.state.lock().unwrap().proxy_enabled);
        assert!(fs::read_to_string(running_config_path(&dir))
            .unwrap()
            .contains("edit-2"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn item3_initial_connect_failure_leaves_no_core_and_reports_stage() {
        let dir = temp_runtime_dir("item3-first-fail");
        let mgr = CoreManager::with_timeouts(Duration::from_millis(80), Duration::from_millis(10));
        let drv = Arc::new(FakeDriver::new(false, ""));

        {
            let mut g = drv.state.lock().unwrap();
            g.precheck_results.push_back(PrecheckOutcome::Passed);
            g.spawn_behaviors
                .push_back(SpawnBehavior::FailImmediate("missing binary".to_string()));
        }

        let res = tauri::async_runtime::block_on(mgr.apply_config_with_driver(
            &dir,
            drv.clone(),
            sample_req("first", true, false),
            None,
        ));
        assert_eq!(res.status, "failed");
        assert_eq!(res.failure_stage.as_deref(), Some("startup"));
        assert!(!res.running_after);
        assert!(!mgr.is_running());
        assert!(!drv.state.lock().unwrap().proxy_enabled);
        // 首次连接失败也应保留用户下次想用系统代理的偏好
        assert!(mgr.get_snapshot().sys_proxy);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn saved_config_requires_current_policy() {
        let dir = std::env::temp_dir().join(format!(
            "laynet-policy-{}-{}",
            std::process::id(),
            SAVED_CONFIG_POLICY
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(running_config_path(&dir), "{\"legacy\":true}").unwrap();
        fs::write(config_policy_path(&dir), "cert-pin-v1").unwrap();
        assert!(saved_config_if_current(&dir).is_none());
        assert!(!saved_config_matches(&dir, "{\"legacy\":true}"));
        write_config_policy(&dir).unwrap();
        assert_eq!(
            saved_config_if_current(&dir).as_deref(),
            Some("{\"legacy\":true}")
        );
        assert!(saved_config_matches(&dir, "{\"legacy\":true}"));
        assert!(!saved_config_matches(&dir, "{\"fresh\":true}"));
        let _ = fs::remove_file(running_config_path(&dir));
        assert!(saved_config_if_current(&dir).is_none());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn core_exit_after_readiness_during_apply_or_rollback_does_not_enable_proxy() {
        let dir = temp_runtime_dir("exit-before-commit");
        let mgr = CoreManager::default();
        let driver = Arc::new(FakeDriver::new(false, ""));
        let apply = |label, allow_rollback| {
            tauri::async_runtime::block_on(mgr.apply_config_with_driver(
                &dir,
                driver.clone(),
                sample_req(label, true, allow_rollback),
                None,
            ))
        };
        driver.state.lock().unwrap().spawn_behaviors.push_back(SpawnBehavior::ExitBeforeCommit);
        let first = apply("first", false);
        assert_eq!(first.status, "failed");
        assert!(!mgr.is_running());
        assert!(driver.state.lock().unwrap().proxy_apply_log.is_empty());
        assert!(saved_config_if_current(&dir).is_none());

        assert_eq!(apply("previous", false).status, "applied");
        {
            let mut state = driver.state.lock().unwrap();
            state.proxy_apply_log.clear();
            state.spawn_behaviors.extend([
                SpawnBehavior::FailImmediate("candidate failed".to_string()),
                SpawnBehavior::ExitBeforeCommit,
            ]);
        }
        let result = apply("candidate", true);
        assert_eq!(result.status, "failed");
        assert_eq!(result.failure_stage.as_deref(), Some("rollback"));
        assert!(!mgr.is_running());
        let state = driver.state.lock().unwrap();
        assert!(!state.proxy_enabled);
        assert!(state.proxy_apply_log.is_empty());
        drop(state);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn proxy_apply_failure_reports_error_and_does_not_commit_startup() {
        let dir = temp_runtime_dir("proxy-apply-error");
        let mgr = CoreManager::default();
        let driver = Arc::new(FakeDriver::new(false, ""));
        driver.state.lock().unwrap().proxy_apply_error = Some("WinINet rejected change".to_string());
        let result = tauri::async_runtime::block_on(mgr.apply_config_with_driver(
            &dir,
            driver.clone(),
            sample_req("candidate", true, false),
            None,
        ));
        assert_eq!(result.status, "failed");
        assert_eq!(result.failure_stage.as_deref(), Some("proxy"));
        assert!(result.error.unwrap().contains("WinINet rejected change"));
        assert!(!mgr.is_running());
        assert!(!driver.state.lock().unwrap().proxy_enabled);
        assert!(saved_config_if_current(&dir).is_none());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn resolve_target_proxy_outbound_prefers_valid_tag_and_falls_back_to_default() {
        let cfg = r#"{
            "outbounds": [
                {
                    "type": "selector",
                    "tag": "proxy",
                    "outbounds": ["auto", "node-1", "node-2", "direct"],
                    "default": "auto"
                }
            ]
        }"#;

        assert_eq!(
            resolve_target_proxy_outbound(cfg, Some("node-2")).as_deref(),
            Some("node-2")
        );
        assert_eq!(
            resolve_target_proxy_outbound(cfg, Some("missing-node")).as_deref(),
            Some("auto")
        );
        assert_eq!(
            resolve_target_proxy_outbound(cfg, None).as_deref(),
            Some("auto")
        );
        assert_eq!(
            resolve_target_proxy_outbound(r#"{"outbounds":[]}"#, Some("node-1")),
            None
        );
    }

    #[test]
    fn clash_http_helpers_send_expected_mode_and_outbound_requests() {
        use std::net::TcpListener;

        fn spawn_one_shot_server(status_line: &'static str) -> (SocketAddr, std::thread::JoinHandle<String>) {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let handle = std::thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                let mut buf = Vec::new();
                let mut chunk = [0u8; 512];
                loop {
                    let n = stream.read(&mut chunk).unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                    if let Some(hdr_end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        let headers = String::from_utf8_lossy(&buf[..hdr_end]);
                        let content_len = headers
                            .lines()
                            .find_map(|line| {
                                let (k, v) = line.split_once(':')?;
                                if k.trim().eq_ignore_ascii_case("Content-Length") {
                                    v.trim().parse::<usize>().ok()
                                } else {
                                    None
                                }
                            })
                            .unwrap_or(0);
                        if buf.len() >= hdr_end + 4 + content_len {
                            break;
                        }
                    }
                }
                let resp = format!("{status_line}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                let _ = stream.write_all(resp.as_bytes());
                String::from_utf8_lossy(&buf).to_string()
            });
            (addr, handle)
        }

        let (addr1, h1) = spawn_one_shot_server("HTTP/1.1 204 No Content");
        let ep1 = ProbeEndpoints {
            clash_api_addr: addr1,
            mixed_addr: None,
            clash_api_secret: "abcdef0123456789".to_string(),
        };
        patch_clash_routing_mode(&ep1, "rule").unwrap();
        let req1 = h1.join().unwrap();
        assert!(req1.starts_with("PATCH /configs HTTP/1.1\r\n"));
        assert!(req1.contains("Authorization: Bearer abcdef0123456789\r\n"));
        assert!(req1.ends_with("\r\n\r\n{\"mode\":\"rule\"}"));

        let (addr2, h2) = spawn_one_shot_server("HTTP/1.1 204 No Content");
        let ep2 = ProbeEndpoints {
            clash_api_addr: addr2,
            mixed_addr: None,
            clash_api_secret: "abcdef0123456789".to_string(),
        };
        select_clash_proxy_outbound(&ep2, "node-1").unwrap();
        let req2 = h2.join().unwrap();
        assert!(req2.starts_with("PUT /proxies/proxy HTTP/1.1\r\n"));
        assert!(req2.contains("Authorization: Bearer abcdef0123456789\r\n"));
        assert!(req2.ends_with("\r\n\r\n{\"name\":\"node-1\"}"));

        assert!(patch_clash_routing_mode(&ep1, "invalid-mode").is_err());

        let (addr3, h3) = spawn_one_shot_server("HTTP/1.1 500 Internal Server Error");
        let ep3 = ProbeEndpoints {
            clash_api_addr: addr3,
            mixed_addr: None,
            clash_api_secret: String::new(),
        };
        assert!(patch_clash_routing_mode(&ep3, "global").is_err());
        let _ = h3.join().unwrap();
    }

    #[test]
    fn apply_and_rollback_sync_runtime_mode_and_outbound_before_enabling_proxy() {
        let dir = temp_runtime_dir("runtime-sync-order");
        let mgr = CoreManager::default();
        let driver = Arc::new(FakeDriver::new(false, ""));

        let make_cfg = |marker: &str, default_out: &str| {
            format!(
                "{{\"inbounds\":[{{\"type\":\"mixed\",\"tag\":\"mixed-in\",\"listen\":\"127.0.0.1\",\"listen_port\":7890}}],\"outbounds\":[{{\"type\":\"selector\",\"tag\":\"proxy\",\"outbounds\":[\"auto\",\"node-1\",\"node-2\",\"direct\"],\"default\":\"{}\"}}],\"experimental\":{{\"clash_api\":{{\"external_controller\":\"127.0.0.1:9090\"}}}},\"_marker\":\"{}\"}}",
                default_out, marker
            )
        };

        let first_res = tauri::async_runtime::block_on(mgr.apply_config_with_driver(
            &dir,
            driver.clone(),
            CoreApplyRequest {
                config_json: make_cfg("first", "auto"),
                sys_proxy: true,
                tun_mode: false,
                routing_mode: "global".to_string(),
                active_node: Some("Node 1".to_string()),
                selected_outbound_tag: Some("node-1".to_string()),
                vpn365_port: None,
                allow_rollback: false,
                leak_guard: false,
                exit_lock: false,
                strict_privacy: false,
            },
            None,
        ));
        assert_eq!(first_res.status, "applied");

        {
            let state = driver.state.lock().unwrap();
            assert_eq!(
                state.runtime_syncs,
                vec![("global".to_string(), Some("node-1".to_string()))]
            );
            assert_eq!(
                state.event_log,
                vec![
                    "sync:global:node-1".to_string(),
                    "proxy:true:7890".to_string()
                ]
            );
        }

        // Reload where candidate sync fails -> must roll back and re-sync previous mode & outbound
        {
            let mut state = driver.state.lock().unwrap();
            state.runtime_syncs.clear();
            state.event_log.clear();
            state.proxy_apply_log.clear();
            state.sync_results.push_back(Err("candidate Clash API error".to_string()));
            state.sync_results.push_back(Ok(()));
        }

        let reload_res = tauri::async_runtime::block_on(mgr.apply_config_with_driver(
            &dir,
            driver.clone(),
            CoreApplyRequest {
                config_json: make_cfg("second", "node-2"),
                sys_proxy: true,
                tun_mode: false,
                routing_mode: "rule".to_string(),
                active_node: Some("Node 2".to_string()),
                selected_outbound_tag: Some("node-2".to_string()),
                vpn365_port: None,
                allow_rollback: true,
                leak_guard: false,
                exit_lock: false,
                strict_privacy: false,
            },
            None,
        ));
        assert_eq!(reload_res.status, "rolled_back");
        assert_eq!(reload_res.failure_stage.as_deref(), Some("readiness"));
        assert!(mgr.is_running());

        let state = driver.state.lock().unwrap();
        assert_eq!(
            state.runtime_syncs,
            vec![
                ("rule".to_string(), Some("node-2".to_string())),
                ("global".to_string(), Some("node-1".to_string())),
            ]
        );
        assert_eq!(
            state.event_log,
            vec![
                "sync:rule:node-2".to_string(),
                "sync:global:node-1".to_string(),
                "proxy:true:7890".to_string(),
            ]
        );
        drop(state);
        let _ = fs::remove_dir_all(&dir);
    }

    fn apply(mgr: &CoreManager, dir: &Path, drv: &Arc<FakeDriver>, req: CoreApplyRequest) -> CoreApplyResult {
        tauri::async_runtime::block_on(mgr.apply_config_with_driver(dir, drv.clone(), req, None))
    }

    #[test]
    fn strict_privacy_rejects_downgrades_before_replacing_the_running_core() {
        let dir = temp_runtime_dir("strict-precheck");
        let mgr = CoreManager::with_timeouts(Duration::from_millis(200), Duration::from_millis(10));
        let drv = Arc::new(FakeDriver::new(false, ""));
        let mut req = guard_req("strict", true, true, false);
        let mut config: serde_json::Value = serde_json::from_str(&req.config_json).unwrap();
        config["outbounds"] = serde_json::json!([
            {"type": "selector", "tag": "proxy", "outbounds": ["node-a"], "default": "node-a"},
            {"type": "http", "tag": "node-a", "server": "127.0.0.1", "server_port": 18080}
        ]);
        req.config_json = config.to_string();
        req.strict_privacy = true;
        req.exit_lock = true;
        req.routing_mode = "global".to_string();
        assert_eq!(apply(&mgr, &dir, &drv, req.clone()).status, "applied");
        for invalid in [
            CoreApplyRequest {
                selected_outbound_tag: Some("365vpn".to_string()),
                strict_privacy: false,
                vpn365_port: Some(57777),
                ..req.clone()
            },
            CoreApplyRequest { leak_guard: false, ..req.clone() },
            CoreApplyRequest { tun_mode: false, ..req.clone() },
            CoreApplyRequest { sys_proxy: true, ..req.clone() },
            CoreApplyRequest { exit_lock: false, ..req.clone() },
            CoreApplyRequest { routing_mode: "direct".to_string(), ..req },
        ] {
            let result = apply(&mgr, &dir, &drv, invalid);
            assert_eq!(result.failure_stage.as_deref(), Some("precheck"));
            assert!(result.running_after);
        }
        let driver: Arc<dyn CoreDriver> = drv.clone();
        assert!(mgr.set_leak_guard_enabled(&driver, false).is_err());
        assert!(mgr.leak_guard_armed());
        assert!(!drv.guard_log().iter().any(|step| step == "terminate" || step == "disarm"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn armed_reload_arms_before_terminate_and_never_disarms() {
        let dir = temp_runtime_dir("guard-reload");
        let mgr = CoreManager::with_timeouts(Duration::from_millis(200), Duration::from_millis(10));
        let drv = Arc::new(FakeDriver::new(false, ""));
        let first = apply(&mgr, &dir, &drv, guard_req("v1", true, true, false));
        assert_eq!(first.status, "applied");
        let second = apply(&mgr, &dir, &drv, guard_req("v2", true, true, true));
        assert_eq!(second.status, "applied");
        let log = drv.guard_log();
        let terminate_at = log.iter().position(|item| item == "terminate").unwrap();
        let arm_before = log.iter().take(terminate_at).any(|item| item == "arm");
        assert!(arm_before);
        assert!(!log.iter().any(|item| item == "disarm"));
        assert!(mgr.leak_guard_armed());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn arm_failure_keeps_old_core_and_proxy() {
        let dir = temp_runtime_dir("guard-arm-fail");
        let mgr = CoreManager::with_timeouts(Duration::from_millis(200), Duration::from_millis(10));
        let drv = Arc::new(FakeDriver::new(true, "127.0.0.1:7890"));
        let ok = apply(&mgr, &dir, &drv, sample_req("v1", true, false));
        assert_eq!(ok.status, "applied");
        drv.fail_next_arm("leak_guard_access_denied");
        let mut next = guard_req("v2", true, true, true);
        next.sys_proxy = true;
        let failed = apply(&mgr, &dir, &drv, next);
        assert_eq!(failed.status, "failed");
        assert_eq!(failed.failure_stage.as_deref(), Some("leak_guard"));
        assert!(failed.running_after);
        assert!(mgr.is_running());
        let state = drv.state.lock().unwrap();
        assert!(state.proxy_enabled);
        assert_eq!(state.proxy_server, "127.0.0.1:7890");
        drop(state);
        assert_eq!(drv.guard_log().iter().filter(|item| *item == "terminate").count(), 0);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn failures_and_cancelled_disconnect_keep_the_guard_armed() {
        let dir = temp_runtime_dir("guard-keep");
        let mgr = Arc::new(CoreManager::with_timeouts(
            Duration::from_millis(200),
            Duration::from_millis(10),
        ));
        let drv = Arc::new(FakeDriver::new(false, ""));

        {
            let mut state = drv.state.lock().unwrap();
            state.spawn_behaviors.push_back(SpawnBehavior::FailImmediate("no core".into()));
        }
        let first = apply(&mgr, &dir, &drv, guard_req("first-fail", true, true, false));
        assert_eq!(first.status, "failed");
        assert!(mgr.leak_guard_armed());
        assert!(mgr.leak_guard_status().1);

        let armed = apply(&mgr, &dir, &drv, guard_req("up", true, true, false));
        assert_eq!(armed.status, "applied");
        drv.trigger_exit_for_index(0, "unexpected");
        assert!(!mgr.is_running());
        assert!(mgr.leak_guard_armed());

        let restored = apply(&mgr, &dir, &drv, guard_req("restored", true, true, false));
        assert_eq!(restored.status, "applied");
        {
            let mut state = drv.state.lock().unwrap();
            state.spawn_behaviors.push_back(SpawnBehavior::FailImmediate("candidate".into()));
            state.spawn_behaviors.push_back(SpawnBehavior::FailImmediate("rollback".into()));
        }
        let rolled = apply(&mgr, &dir, &drv, guard_req("bad", true, true, true));
        assert_eq!(rolled.failure_stage.as_deref(), Some("rollback"));
        assert!(mgr.leak_guard_armed());

        let (probe_started, resume_probe) = drv.pause_next_probe();
        let mgr_reload = mgr.clone();
        let drv_reload = drv.clone();
        let dir_reload = dir.clone();
        let reload = std::thread::spawn(move || {
            apply(&mgr_reload, &dir_reload, &drv_reload, guard_req("inflight", true, true, true))
        });
        probe_started.recv_timeout(Duration::from_secs(5)).unwrap();
        tauri::async_runtime::block_on(resume_probe_after_intent(
            mgr.disconnect_with_driver(drv.clone(), false, false),
            resume_probe,
        ));
        let cancelled = reload.join().unwrap();
        assert_eq!(cancelled.status, "cancelled");
        assert!(mgr.leak_guard_armed());
        assert!(!drv.guard_log().iter().any(|item| item == "disarm"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn turning_guard_off_disarms_only_after_commit() {
        let dir = temp_runtime_dir("guard-off");
        let mgr = CoreManager::with_timeouts(Duration::from_millis(200), Duration::from_millis(10));
        let drv = Arc::new(FakeDriver::new(false, ""));
        assert_eq!(apply(&mgr, &dir, &drv, guard_req("tun", true, true, false)).status, "applied");
        let switched = apply(&mgr, &dir, &drv, guard_req("sys", false, false, true));
        assert_eq!(switched.status, "applied");
        let log = drv.guard_log();
        let commit_at = log.iter().rposition(|item| item == "commit").unwrap();
        let disarm_at = log.iter().rposition(|item| item == "disarm").unwrap();
        assert!(disarm_at > commit_at);
        assert!(!mgr.leak_guard_armed());

        assert_eq!(apply(&mgr, &dir, &drv, guard_req("tun2", true, true, false)).status, "applied");
        {
            let mut state = drv.state.lock().unwrap();
            state.spawn_behaviors.push_back(SpawnBehavior::FailImmediate("down".into()));
        }
        let failed = apply(&mgr, &dir, &drv, guard_req("sys2", false, false, false));
        assert_eq!(failed.status, "failed");
        assert!(mgr.leak_guard_armed());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rollback_to_unarmed_session_disarms_after_that_commit() {
        let dir = temp_runtime_dir("guard-rollback-off");
        let mgr = CoreManager::with_timeouts(Duration::from_millis(200), Duration::from_millis(10));
        let drv = Arc::new(FakeDriver::new(false, ""));
        assert_eq!(apply(&mgr, &dir, &drv, guard_req("plain", false, true, false)).status, "applied");
        {
            let mut state = drv.state.lock().unwrap();
            state.spawn_behaviors.push_back(SpawnBehavior::FailImmediate("candidate".into()));
        }
        let rolled = apply(&mgr, &dir, &drv, guard_req("want-guard", true, true, true));
        assert_eq!(rolled.status, "rolled_back");
        assert!(!mgr.leak_guard_armed());
        let log = drv.guard_log();
        let disarm_at = log.iter().rposition(|item| item == "disarm").unwrap();
        let commit_at = log.iter().rposition(|item| item == "commit").unwrap();
        assert!(disarm_at > commit_at);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn disconnect_keep_or_release_and_shutdown_always_releases() {
        let dir = temp_runtime_dir("guard-disconnect");
        let mgr = CoreManager::with_timeouts(Duration::from_millis(200), Duration::from_millis(10));
        let drv = Arc::new(FakeDriver::new(false, ""));
        assert_eq!(apply(&mgr, &dir, &drv, guard_req("up", true, true, false)).status, "applied");
        tauri::async_runtime::block_on(mgr.disconnect_with_driver(drv.clone(), false, false));
        assert!(mgr.leak_guard_armed());
        assert!(mgr.leak_guard_status().1);
        assert_eq!(apply(&mgr, &dir, &drv, guard_req("up2", true, true, false)).status, "applied");
        tauri::async_runtime::block_on(mgr.disconnect_with_driver(drv.clone(), false, true));
        assert!(!mgr.leak_guard_armed());
        assert_eq!(apply(&mgr, &dir, &drv, guard_req("up3", true, true, false)).status, "applied");
        tauri::async_runtime::block_on(mgr.disconnect_with_driver(drv.clone(), true, false));
        assert!(!mgr.leak_guard_armed());
        mgr.set_leak_guard_armed(true);
        mgr.stop_owned_processes(StopReason::Shutdown, None);
        assert!(!mgr.leak_guard_armed());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn disabled_guard_never_arms_or_disarms() {
        let dir = temp_runtime_dir("guard-off-all");
        let mgr = Arc::new(CoreManager::with_timeouts(
            Duration::from_millis(200),
            Duration::from_millis(10),
        ));
        let drv = Arc::new(FakeDriver::new(true, "127.0.0.1:7890"));
        assert_eq!(apply(&mgr, &dir, &drv, sample_req("a", true, false)).status, "applied");
        assert_eq!(apply(&mgr, &dir, &drv, sample_req("b", true, true)).status, "applied");
        drv.trigger_exit_for_index(1, "gone");
        tauri::async_runtime::block_on(mgr.disconnect_with_driver(drv.clone(), true, true));
        let log = drv.guard_log();
        assert!(!log.iter().any(|item| item == "arm" || item == "disarm"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn exit_lock_failure_does_not_stop_the_old_core() {
        let dir = temp_runtime_dir("exit-lock");
        let mgr = CoreManager::with_timeouts(Duration::from_millis(200), Duration::from_millis(10));
        let drv = Arc::new(FakeDriver::new(false, ""));
        assert_eq!(apply(&mgr, &dir, &drv, guard_req("up", false, true, false)).status, "applied");
        let mut bad = guard_req("bad", false, true, true);
        bad.exit_lock = true;
        bad.selected_outbound_tag = Some("auto".to_string());
        let failed = apply(&mgr, &dir, &drv, bad);
        assert_eq!(failed.status, "failed");
        assert_eq!(failed.failure_stage.as_deref(), Some("exit_lock"));
        assert!(failed.running_after);
        assert!(mgr.is_running());
        assert_eq!(drv.guard_log().iter().filter(|item| *item == "terminate").count(), 0);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn headless_reconnect_carries_guard_preferences() {
        let snap = TraySyncPayload {
            connected: false,
            sys_proxy: false,
            tun_mode: true,
            routing_mode: "global".to_string(),
            active_node: Some("node".to_string()),
            selected_outbound_tag: Some("node-a".to_string()),
            terminal_shell: None,
            leak_guard: true,
            exit_lock: true,
            strict_privacy: true,
            leak_guard_armed: true,
        };
        let req = headless_reconnect_request("{}".to_string(), &snap);
        assert!(req.strict_privacy);
        assert!(req.leak_guard);
        assert!(req.exit_lock);
        assert!(req.tun_mode);
        assert_eq!(req.selected_outbound_tag.as_deref(), Some("node-a"));
    }

    #[test]
    fn fake_driver_apply_rollback_and_disconnect_never_call_real_orphan_cleanup() {
        reset_real_orphan_system_calls();
        let dir = temp_runtime_dir("orphan-isolation");
        let mgr = CoreManager::with_timeouts(Duration::from_millis(200), Duration::from_millis(10));
        let drv = Arc::new(FakeDriver::new(true, "127.0.0.1:7890"));

        let first = apply(&mgr, &dir, &drv, sample_req("live", true, false));
        assert_eq!(first.status, "applied");

        {
            let mut state = drv.state.lock().unwrap();
            state
                .spawn_behaviors
                .push_back(SpawnBehavior::FailImmediate("candidate down".into()));
        }
        let rolled = apply(&mgr, &dir, &drv, sample_req("reload", true, true));
        assert_eq!(rolled.status, "rolled_back");

        tauri::async_runtime::block_on(mgr.disconnect_with_driver(drv.clone(), false, false));

        let log = drv.guard_log();
        let fake_cleanups = log.iter().filter(|item| *item == "orphan-cleanup").count();
        assert!(
            fake_cleanups >= 2,
            "apply and rollback must reclaim orphans through FakeDriver, saw {fake_cleanups}"
        );
        assert!(
            !log.iter().any(|item| item == "orphan-present"),
            "apply/rollback/disconnect must not probe live processes"
        );
        assert_eq!(
            real_orphan_system_calls(),
            0,
            "FakeDriver flow invoked the real orphan cleanup"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn elevated_orphan_without_command_line_is_verified_by_exact_exe_path() {
        let expected_exes = vec![PathBuf::from(r"C:\Program Files\LayNet\laynet-core.exe")];
        let elevated_orphan = ProcessInfo {
            pid: 5555,
            name: "laynet-core.exe".to_string(),
            exe_path: Some(r"C:\Program Files\LayNet\laynet-core.exe".to_string()),
            command_line: None,
        };
        assert!(is_verified_laynet_orphan(
            &elevated_orphan,
            &expected_exes,
            None,
            None,
            &[],
        ));
    }
}
