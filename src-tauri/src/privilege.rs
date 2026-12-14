#[cfg(windows)]
use std::ptr::null_mut;

#[cfg(windows)]
use windows_sys::Win32::{
    Foundation::CloseHandle,
    System::Threading::{OpenProcess, WaitForSingleObject, PROCESS_SYNCHRONIZE},
    UI::Shell::{IsUserAnAdmin, ShellExecuteW},
    UI::WindowsAndMessaging::SW_SHOWNORMAL,
};

use std::path::{Path, PathBuf};
#[cfg(test)]
use std::sync::atomic::{AtomicU64, Ordering};

pub const SERVICE_NAME: &str = "LayNetService";
/// 与 `tauri-plugin-autostart` 使用的包名一致，才能关掉已经写过的 Run 项。
pub const RUN_VALUE_NAME: &str = "laynet";
const RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AutostartStep {
    EnsureTask,
    RebuildTask,
    DeleteTask,
    DeleteTaskNeedsElevation,
    EnableRunKey,
    DisableRunKey,
}

#[derive(Debug, Clone)]
pub struct AutostartObservation {
    pub portable: bool,
    pub is_admin: bool,
    pub tun_enabled: bool,
    pub run_key: bool,
    pub task_present: bool,
    pub task_exe_matches: bool,
    pub user_wants_enabled: bool,
    /// 用户刚点了开关。启动自检为 false。
    pub explicit: bool,
    /// 可执行文件在受保护的 Program Files 目录下，才允许建计划任务。
    pub allow_scheduled_task: bool,
}

pub const AUTOSTART_UAC_CANCELLED: &str = "uac_cancelled";
pub const AUTOSTART_ELEVATED_DELETE_FAILED: &str = "autostart_elevated_delete_failed";

pub fn escape_task_xml(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

/// 登录时以 HighestAvailable 启动 laynet.exe --silent。不是常驻服务。
pub fn render_logon_task_xml(user: &str, exe: &str) -> String {
    let user = escape_task_xml(user);
    let exe = escape_task_xml(exe);
    format!(
        r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Principals>
    <Principal id="Author">
      <UserId>{user}</UserId>
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Triggers>
    <LogonTrigger>
      <Enabled>true</Enabled>
      <UserId>{user}</UserId>
    </LogonTrigger>
  </Triggers>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>5</Priority>
    <Enabled>true</Enabled>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>{exe}</Command>
      <Arguments>--silent</Arguments>
    </Exec>
  </Actions>
</Task>"#
    )
}

pub fn plan_autostart(obs: &AutostartObservation) -> Vec<AutostartStep> {
    if !obs.user_wants_enabled {
        let mut steps = Vec::new();
        if obs.run_key {
            steps.push(AutostartStep::DisableRunKey);
        }
        if obs.task_present {
            steps.push(if obs.is_admin {
                AutostartStep::DeleteTask
            } else {
                AutostartStep::DeleteTaskNeedsElevation
            });
        }
        return steps;
    }

    let can_task = !obs.portable && obs.allow_scheduled_task;
    if obs.explicit {
        if can_task && obs.is_admin {
            let mut steps = Vec::new();
            if obs.task_present && !obs.task_exe_matches {
                steps.push(AutostartStep::RebuildTask);
            } else if !obs.task_present {
                steps.push(AutostartStep::EnsureTask);
            }
            if obs.run_key {
                steps.push(AutostartStep::DisableRunKey);
            }
            return steps;
        }
        if obs.portable {
            return if obs.run_key {
                Vec::new()
            } else {
                vec![AutostartStep::EnableRunKey]
            };
        }
        if obs.task_present || obs.run_key {
            return Vec::new();
        }
        return vec![AutostartStep::EnableRunKey];
    }

    if can_task && obs.is_admin {
        let mut steps = Vec::new();
        if obs.task_present && !obs.task_exe_matches {
            steps.push(AutostartStep::RebuildTask);
        } else if !obs.task_present && obs.run_key && obs.tun_enabled {
            steps.push(AutostartStep::EnsureTask);
        }
        if obs.run_key
            && (obs.task_present
                || steps.iter().any(|step| {
                    matches!(step, AutostartStep::EnsureTask | AutostartStep::RebuildTask)
                }))
        {
            steps.push(AutostartStep::DisableRunKey);
        }
        return steps;
    }

    if obs.run_key && obs.task_present {
        return vec![AutostartStep::DisableRunKey];
    }
    Vec::new()
}

/// 按路径段比较，且必须严格位于目录之下。`Program Files Evil` 不是 `Program Files`。
pub fn exe_is_under_protected_install(exe: &str, roots: &[&str]) -> bool {
    let exe_parts = split_install_path(exe);
    for root in roots {
        let root_parts = split_install_path(root);
        if root_parts.is_empty() {
            continue;
        }
        if exe_parts.len() > root_parts.len() && exe_parts[..root_parts.len()] == root_parts[..] {
            return true;
        }
    }
    false
}

fn split_install_path(value: &str) -> Vec<String> {
    value
        .trim()
        .trim_matches('"')
        .replace('/', "\\")
        .split('\\')
        .filter(|part| !part.is_empty())
        .map(|part| part.to_ascii_lowercase())
        .collect()
}

pub fn protected_install_roots() -> Vec<String> {
    ["ProgramFiles", "ProgramFiles(x86)", "ProgramW6432"]
        .into_iter()
        .filter_map(|key| std::env::var(key).ok())
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
        .collect()
}

pub fn current_exe_allows_scheduled_task(exe: &str) -> bool {
    let roots = protected_install_roots();
    let refs: Vec<&str> = roots.iter().map(String::as_str).collect();
    exe_is_under_protected_install(exe, &refs)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AutostartFacts {
    pub run_key: bool,
    pub task_present: bool,
    pub task_exe_matches: bool,
}

#[derive(Debug, Clone)]
pub struct AutostartContext {
    pub portable: bool,
    pub is_admin: bool,
    pub tun_enabled: bool,
    pub user_wants_enabled: bool,
    pub explicit: bool,
    pub allow_scheduled_task: bool,
    pub exe: String,
    pub user: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AutostartState {
    pub enabled: bool,
    pub scheduled_task: bool,
    pub portable: bool,
}

/// Run 项命令。路径加引号，空格（`Program Files`）不会被拆开。
pub fn run_key_command(exe: &str) -> String {
    format!("\"{exe}\" --silent")
}

pub fn schtasks_create_args(xml_path: &str) -> Vec<String> {
    vec![
        "/Create".to_string(),
        "/TN".to_string(),
        SERVICE_NAME.to_string(),
        "/XML".to_string(),
        xml_path.to_string(),
        "/F".to_string(),
    ]
}

pub fn schtasks_delete_args() -> Vec<String> {
    vec![
        "/Delete".to_string(),
        "/TN".to_string(),
        SERVICE_NAME.to_string(),
        "/F".to_string(),
    ]
}

pub fn schtasks_query_args() -> Vec<String> {
    vec![
        "/Query".to_string(),
        "/TN".to_string(),
        SERVICE_NAME.to_string(),
        "/XML".to_string(),
    ]
}

pub fn autostart_xml_temp_path(dir: &Path, pid: u32, nonce: u128) -> PathBuf {
    dir.join(format!("laynet-LayNetService-{pid}-{nonce}.xml"))
}

/// `schtasks /XML` 要求文件编码和 XML 声明一致。
pub fn task_xml_utf16_le_bom(xml: &str) -> Vec<u8> {
    let mut bytes = vec![0xFF, 0xFE];
    for unit in xml.encode_utf16() {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    bytes
}

pub fn system32_exe(name: &str) -> PathBuf {
    #[cfg(windows)]
    {
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
        PathBuf::from(root).join("System32").join(name)
    }
    #[cfg(not(windows))]
    {
        PathBuf::from(name)
    }
}

pub fn powershell_exe() -> PathBuf {
    #[cfg(windows)]
    {
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
        PathBuf::from(root)
            .join("System32")
            .join("WindowsPowerShell")
            .join("v1.0")
            .join("powershell.exe")
    }
    #[cfg(not(windows))]
    {
        PathBuf::from("powershell.exe")
    }
}

pub fn decode_schtasks_output(bytes: &[u8]) -> String {
    if bytes.len() >= 2 && bytes[0] == 0xFF && bytes[1] == 0xFE {
        let units: Vec<u16> = bytes[2..]
            .chunks_exact(2)
            .map(|chunk| u16::from_le_bytes([chunk[0], chunk[1]]))
            .collect();
        return String::from_utf16_lossy(&units);
    }
    if let Ok(text) = std::str::from_utf8(bytes) {
        return text.to_string();
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::Globalization::{MultiByteToWideChar, CP_OEMCP};
        if !bytes.is_empty() && bytes.len() <= i32::MAX as usize {
            unsafe {
                let needed = MultiByteToWideChar(
                    CP_OEMCP,
                    0,
                    bytes.as_ptr(),
                    bytes.len() as i32,
                    null_mut(),
                    0,
                );
                if needed > 0 {
                    let mut wide = vec![0u16; needed as usize];
                    let written = MultiByteToWideChar(
                        CP_OEMCP,
                        0,
                        bytes.as_ptr(),
                        bytes.len() as i32,
                        wide.as_mut_ptr(),
                        needed,
                    );
                    if written > 0 {
                        return String::from_utf16_lossy(&wide[..written as usize]);
                    }
                }
            }
        }
    }
    String::from_utf8_lossy(bytes).into_owned()
}

fn unescape_xml_text(value: &str) -> String {
    value
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&amp;", "&")
}

pub fn task_command_from_query_xml(text: &str) -> Option<String> {
    let lower = text.to_ascii_lowercase();
    let start = lower.find("<command>")? + "<command>".len();
    let rest = lower.get(start..)?;
    let end = start + rest.find("</command>")?;
    let value = text.get(start..end)?.trim();
    if value.is_empty() {
        None
    } else {
        Some(unescape_xml_text(value))
    }
}

pub fn exe_paths_match(command: &str, exe: &str) -> bool {
    fn norm(value: &str) -> String {
        value
            .trim()
            .trim_matches('"')
            .replace('/', "\\")
            .to_ascii_lowercase()
    }
    !exe.trim().is_empty() && norm(command) == norm(exe)
}

pub trait AutostartExecutor {
    fn facts(&self) -> Result<AutostartFacts, String>;
    fn enable_run_key(&self, command: &str) -> Result<(), String>;
    fn disable_run_key(&self) -> Result<(), String>;
    fn create_task(&self, xml: &str) -> Result<(), String>;
    fn delete_task(&self) -> Result<(), String>;
    fn delete_task_elevated(&self) -> Result<(), String>;
}

pub fn apply_autostart<E: AutostartExecutor>(
    exec: &E,
    ctx: &AutostartContext,
) -> Result<AutostartState, String> {
    let facts = exec.facts()?;
    let steps = plan_autostart(&AutostartObservation {
        portable: ctx.portable,
        is_admin: ctx.is_admin,
        tun_enabled: ctx.tun_enabled,
        run_key: facts.run_key,
        task_present: facts.task_present,
        task_exe_matches: facts.task_exe_matches,
        user_wants_enabled: ctx.user_wants_enabled,
        explicit: ctx.explicit,
        allow_scheduled_task: ctx.allow_scheduled_task,
    });
    for step in steps {
        match step {
            AutostartStep::EnsureTask | AutostartStep::RebuildTask => {
                let xml = render_logon_task_xml(&ctx.user, &ctx.exe);
                exec.create_task(&xml)?;
            }
            AutostartStep::DeleteTask => exec.delete_task()?,
            AutostartStep::DeleteTaskNeedsElevation => {
                if let Err(error) = exec.delete_task_elevated() {
                    return Err(match error.as_str() {
                        AUTOSTART_UAC_CANCELLED => "已取消提权，开机自启仍为开启".to_string(),
                        AUTOSTART_ELEVATED_DELETE_FAILED => {
                            "提权删除计划任务失败，开机自启仍为开启".to_string()
                        }
                        _ => error,
                    });
                }
                if exec.facts()?.task_present {
                    return Err("计划任务仍在，开机自启没有关闭".to_string());
                }
            }
            AutostartStep::EnableRunKey => {
                exec.enable_run_key(&run_key_command(&ctx.exe))?;
            }
            AutostartStep::DisableRunKey => exec.disable_run_key()?,
        }
    }
    state_from_facts(&exec.facts()?, ctx.portable, ctx.allow_scheduled_task)
}

pub fn reconcile_autostart<E: AutostartExecutor>(
    exec: &E,
    ctx: &AutostartContext,
) -> Result<AutostartState, String> {
    let facts = exec.facts()?;
    let mut ctx = ctx.clone();
    ctx.explicit = false;
    ctx.user_wants_enabled = facts.run_key || facts.task_present;
    apply_autostart(exec, &ctx)
}

pub fn observed_autostart_state<E: AutostartExecutor>(
    exec: &E,
    portable: bool,
    allow_scheduled_task: bool,
) -> Result<AutostartState, String> {
    state_from_facts(&exec.facts()?, portable, allow_scheduled_task)
}

fn state_from_facts(
    facts: &AutostartFacts,
    portable: bool,
    allow_scheduled_task: bool,
) -> Result<AutostartState, String> {
    Ok(AutostartState {
        enabled: facts.run_key || facts.task_present,
        scheduled_task: facts.task_present && allow_scheduled_task && !portable,
        portable,
    })
}

/// 测试构建里真实系统动作被调用的次数。正式构建里这个计数不存在。
#[cfg(test)]
static REAL_AUTOSTART_SYSTEM_CALLS: AtomicU64 = AtomicU64::new(0);

#[cfg(test)]
pub fn real_autostart_system_calls() -> u64 {
    REAL_AUTOSTART_SYSTEM_CALLS.load(Ordering::SeqCst)
}

#[cfg(test)]
pub fn reset_real_autostart_system_calls() {
    REAL_AUTOSTART_SYSTEM_CALLS.store(0, Ordering::SeqCst);
}

fn real_autostart_is_stub() -> bool {
    #[cfg(test)]
    {
        REAL_AUTOSTART_SYSTEM_CALLS.fetch_add(1, Ordering::SeqCst);
        true
    }
    #[cfg(not(test))]
    {
        false
    }
}

#[cfg(all(windows, not(test)))]
fn current_process_sid_string() -> Option<String> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
    use windows_sys::Win32::Security::{GetTokenInformation, TokenUser, TOKEN_QUERY, TOKEN_USER};
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    unsafe {
        let mut token = null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return None;
        }
        let mut needed = 0u32;
        GetTokenInformation(token, TokenUser, null_mut(), 0, &mut needed);
        if needed == 0 {
            CloseHandle(token);
            return None;
        }
        let mut buf = vec![0u8; needed as usize];
        let ok = GetTokenInformation(
            token,
            TokenUser,
            buf.as_mut_ptr() as *mut _,
            needed,
            &mut needed,
        );
        CloseHandle(token);
        if ok == 0 {
            return None;
        }
        let token_user = &*(buf.as_ptr() as *const TOKEN_USER);
        let mut sid_ptr: *mut u16 = null_mut();
        if ConvertSidToStringSidW(token_user.User.Sid, &mut sid_ptr) == 0 || sid_ptr.is_null() {
            return None;
        }
        let mut len = 0usize;
        while *sid_ptr.add(len) != 0 {
            len += 1;
        }
        let sid = String::from_utf16_lossy(std::slice::from_raw_parts(sid_ptr, len));
        LocalFree(sid_ptr as _);
        if sid.trim().is_empty() {
            None
        } else {
            Some(sid)
        }
    }
}

pub fn current_task_user() -> String {
    #[cfg(all(windows, not(test)))]
    if let Some(sid) = current_process_sid_string() {
        return sid;
    }
    let user = std::env::var("USERNAME").unwrap_or_default();
    let domain = std::env::var("USERDOMAIN").unwrap_or_default();
    if user.is_empty() {
        return String::new();
    }
    if domain.is_empty() {
        user
    } else {
        format!("{domain}\\{user}")
    }
}

#[derive(Debug, Default)]
pub struct WindowsAutostartExecutor;

impl AutostartExecutor for WindowsAutostartExecutor {
    fn facts(&self) -> Result<AutostartFacts, String> {
        if real_autostart_is_stub() {
            return Ok(AutostartFacts {
                run_key: false,
                task_present: false,
                task_exe_matches: false,
            });
        }
        #[cfg(all(windows, not(test)))]
        {
            return windows_autostart_facts();
        }
        #[cfg(not(all(windows, not(test))))]
        {
            Ok(AutostartFacts {
                run_key: false,
                task_present: false,
                task_exe_matches: false,
            })
        }
    }

    fn enable_run_key(&self, command: &str) -> Result<(), String> {
        if real_autostart_is_stub() {
            let _ = command;
            return Ok(());
        }
        #[cfg(all(windows, not(test)))]
        {
            return windows_enable_run_key(command);
        }
        #[cfg(not(all(windows, not(test))))]
        {
            let _ = command;
            Ok(())
        }
    }

    fn disable_run_key(&self) -> Result<(), String> {
        if real_autostart_is_stub() {
            return Ok(());
        }
        #[cfg(all(windows, not(test)))]
        {
            return windows_disable_run_key();
        }
        #[cfg(not(all(windows, not(test))))]
        {
            Ok(())
        }
    }

    fn create_task(&self, xml: &str) -> Result<(), String> {
        if real_autostart_is_stub() {
            let _ = xml;
            return Ok(());
        }
        #[cfg(all(windows, not(test)))]
        {
            return windows_create_task(xml);
        }
        #[cfg(not(all(windows, not(test))))]
        {
            let _ = xml;
            Ok(())
        }
    }

    fn delete_task(&self) -> Result<(), String> {
        if real_autostart_is_stub() {
            return Ok(());
        }
        #[cfg(all(windows, not(test)))]
        {
            return windows_delete_task();
        }
        #[cfg(not(all(windows, not(test))))]
        {
            Ok(())
        }
    }

    fn delete_task_elevated(&self) -> Result<(), String> {
        if real_autostart_is_stub() {
            return Ok(());
        }
        #[cfg(all(windows, not(test)))]
        {
            return windows_delete_task_elevated();
        }
        #[cfg(not(all(windows, not(test))))]
        {
            Ok(())
        }
    }
}

#[cfg(all(windows, not(test)))]
fn windows_autostart_facts() -> Result<AutostartFacts, String> {
    let run_key = windows_run_key_present()?;
    let command = windows_query_task_command()?;
    let exe = std::env::current_exe()
        .map(|path| path.display().to_string())
        .unwrap_or_default();
    Ok(AutostartFacts {
        run_key,
        task_present: command.is_some(),
        task_exe_matches: command
            .as_deref()
            .is_some_and(|value| exe_paths_match(value, &exe)),
    })
}

#[cfg(all(windows, not(test)))]
fn windows_create_task(xml: &str) -> Result<(), String> {
    use std::fs::OpenOptions;
    use std::io::Write;
    use std::time::{SystemTime, UNIX_EPOCH};

    let bytes = task_xml_utf16_le_bom(xml);
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_nanos())
        .unwrap_or(0);
    // 优先在受保护的安装目录创建 XML（`LayNetService` 仅在 Program Files 下提权创建），避免 %TEMP% TOCTOU
    let candidate_dirs = [
        std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(Path::to_path_buf)),
        Some(std::env::temp_dir()),
    ];
    let mut written_path: Option<PathBuf> = None;
    for dir in candidate_dirs.into_iter().flatten() {
        let path = autostart_xml_temp_path(&dir, std::process::id(), nonce);
        if let Ok(mut file) = OpenOptions::new().write(true).create_new(true).open(&path) {
            if file.write_all(&bytes).is_ok() {
                written_path = Some(path);
                break;
            }
            let _ = std::fs::remove_file(&path);
        }
    }
    let path = written_path.ok_or_else(|| "无法写入计划任务 XML".to_string())?;
    let path_text = path.display().to_string();
    let args = schtasks_create_args(&path_text);
    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let output = run_schtasks(&arg_refs);
    let _ = std::fs::remove_file(&path);
    finish_schtasks(output, "创建计划任务失败")
}

#[cfg(all(windows, not(test)))]
fn windows_delete_task() -> Result<(), String> {
    let args = schtasks_delete_args();
    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    finish_schtasks(run_schtasks(&arg_refs), "删除计划任务失败")
}

#[cfg(all(windows, not(test)))]
fn windows_query_task_command() -> Result<Option<String>, String> {
    let args = schtasks_query_args();
    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let output = run_schtasks(&arg_refs)?;
    if !output.status.success() {
        let combined = format!(
            "{} {}",
            decode_schtasks_output(&output.stderr),
            decode_schtasks_output(&output.stdout)
        );
        let lower = combined.to_ascii_lowercase();
        if lower.contains("access is denied")
            || lower.contains("access denied")
            || lower.contains("0x80070005")
            || combined.contains("拒绝访问")
        {
            return Ok(Some(String::new()));
        }
        return Ok(None);
    }
    let text = decode_schtasks_output(&output.stdout);
    Ok(Some(task_command_from_query_xml(&text).unwrap_or_default()))
}

#[cfg(all(windows, not(test)))]
fn windows_delete_task_elevated() -> Result<(), String> {
    use std::mem::size_of;
    use windows_sys::Win32::System::Threading::{GetExitCodeProcess, WaitForSingleObject};
    use windows_sys::Win32::UI::Shell::{ShellExecuteExW, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW};
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_HIDE;

    let file = to_wide(&schtasks_exe().display().to_string());
    let params = to_wide(&schtasks_delete_args().join(" "));
    let verb = to_wide("runas");
    let mut info: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
    info.cbSize = size_of::<SHELLEXECUTEINFOW>() as u32;
    info.fMask = SEE_MASK_NOCLOSEPROCESS;
    info.lpVerb = verb.as_ptr();
    info.lpFile = file.as_ptr();
    info.lpParameters = params.as_ptr();
    info.nShow = SW_HIDE;
    let started = unsafe { ShellExecuteExW(&mut info) };
    if started == 0 || (info.hInstApp as isize) <= 32 || info.hProcess.is_null() {
        return Err(AUTOSTART_UAC_CANCELLED.to_string());
    }
    unsafe {
        WaitForSingleObject(info.hProcess, 60_000);
    }
    let mut code = 1u32;
    unsafe {
        GetExitCodeProcess(info.hProcess, &mut code);
        CloseHandle(info.hProcess);
    }
    if code == 0 {
        Ok(())
    } else {
        Err(AUTOSTART_ELEVATED_DELETE_FAILED.to_string())
    }
}

#[cfg(all(windows, not(test)))]
fn schtasks_exe() -> PathBuf {
    system32_exe("schtasks.exe")
}

#[cfg(all(windows, not(test)))]
fn run_schtasks(args: &[&str]) -> Result<std::process::Output, String> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    std::process::Command::new(schtasks_exe())
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|_| "无法启动 schtasks.exe".to_string())
}

#[cfg(all(windows, not(test)))]
fn finish_schtasks(
    output: Result<std::process::Output, String>,
    failure: &str,
) -> Result<(), String> {
    let output = output?;
    if output.status.success() {
        Ok(())
    } else {
        let detail = decode_schtasks_output(&output.stderr);
        let detail = detail.trim();
        if detail.is_empty() {
            Err(failure.to_string())
        } else {
            Err(format!("{failure}: {detail}"))
        }
    }
}

#[cfg(all(windows, not(test)))]
fn windows_run_key_present() -> Result<bool, String> {
    use windows_sys::Win32::System::Registry::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};
    Ok(reg_value_exists(HKEY_CURRENT_USER, RUN_KEY, RUN_VALUE_NAME)?
        || reg_value_exists(HKEY_LOCAL_MACHINE, RUN_KEY, RUN_VALUE_NAME).unwrap_or(false))
}

#[cfg(all(windows, not(test)))]
fn windows_enable_run_key(command: &str) -> Result<(), String> {
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, RegSetValueExW, HKEY_CURRENT_USER, KEY_SET_VALUE, REG_SZ,
    };
    let subkey = to_wide(RUN_KEY);
    let name = to_wide(RUN_VALUE_NAME);
    let value = to_wide(command);
    unsafe {
        let mut key = null_mut();
        if RegOpenKeyExW(HKEY_CURRENT_USER, subkey.as_ptr(), 0, KEY_SET_VALUE, &mut key) != 0 {
            return Err("无法写入开机自启 Run 项".to_string());
        }
        let code = RegSetValueExW(
            key,
            name.as_ptr(),
            0,
            REG_SZ,
            value.as_ptr() as *const u8,
            (value.len() * 2) as u32,
        );
        RegCloseKey(key);
        if code != 0 {
            return Err("无法写入开机自启 Run 项".to_string());
        }
    }
    Ok(())
}

#[cfg(all(windows, not(test)))]
fn windows_disable_run_key() -> Result<(), String> {
    use windows_sys::Win32::System::Registry::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};
    delete_run_value(HKEY_CURRENT_USER)?;
    if reg_value_exists(HKEY_LOCAL_MACHINE, RUN_KEY, RUN_VALUE_NAME).unwrap_or(false) {
        delete_run_value(HKEY_LOCAL_MACHINE)?;
    }
    Ok(())
}

#[cfg(all(windows, not(test)))]
fn reg_value_exists(
    root: windows_sys::Win32::System::Registry::HKEY,
    subkey: &str,
    name: &str,
) -> Result<bool, String> {
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, RegQueryValueExW, KEY_QUERY_VALUE,
    };
    let subkey = to_wide(subkey);
    let name = to_wide(name);
    unsafe {
        let mut key = null_mut();
        let opened = RegOpenKeyExW(root, subkey.as_ptr(), 0, KEY_QUERY_VALUE, &mut key);
        if opened != 0 {
            return Ok(false);
        }
        let mut kind = 0u32;
        let mut size = 0u32;
        let code = RegQueryValueExW(key, name.as_ptr(), null_mut(), &mut kind, null_mut(), &mut size);
        RegCloseKey(key);
        Ok(code == 0)
    }
}

#[cfg(all(windows, not(test)))]
fn delete_run_value(root: windows_sys::Win32::System::Registry::HKEY) -> Result<(), String> {
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegDeleteValueW, RegOpenKeyExW, KEY_SET_VALUE,
    };
    let subkey = to_wide(RUN_KEY);
    let name = to_wide(RUN_VALUE_NAME);
    unsafe {
        let mut key = null_mut();
        let open_code = RegOpenKeyExW(root, subkey.as_ptr(), 0, KEY_SET_VALUE, &mut key);
        if open_code != 0 {
            if open_code == 2 {
                return Ok(());
            }
            return Err("无法删除开机自启 Run 项".to_string());
        }
        let code = RegDeleteValueW(key, name.as_ptr());
        RegCloseKey(key);
        if code == 0 || code == 2 {
            Ok(())
        } else {
            Err("无法删除开机自启 Run 项".to_string())
        }
    }
}

#[cfg(windows)]
fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// 检测当前进程是否拥有管理员权限（创建 LayTun Wintun 虚拟网卡必需）
pub fn is_admin() -> bool {
    #[cfg(windows)]
    unsafe {
        IsUserAnAdmin() != 0
    }
    #[cfg(not(windows))]
    {
        true
    }
}

/// 精确等待旧非管理员进程完全退出并释放 single-instance 互斥锁，彻底杜绝 UAC 提权重启撞锁闪退
pub fn wait_for_parent_exit(pid: u32, timeout_ms: u32) {
    #[cfg(windows)]
    unsafe {
        let handle = OpenProcess(PROCESS_SYNCHRONIZE, 0, pid);
        if !handle.is_null() {
            let _ = WaitForSingleObject(handle, timeout_ms);
            CloseHandle(handle);
        }
        // 给 Windows 释放命名互斥体与托盘句柄留出安全余量
        std::thread::sleep(std::time::Duration::from_millis(200));
    }

    #[cfg(not(windows))]
    {
        let _ = (pid, timeout_ms);
    }
}

/// 通过 UAC (`runas`) 请求管理员提权重新拉起 LayNet 并传入当前 PID 供新进程精确等待
pub fn request_uac_relaunch(extra_args: &[String]) -> Result<(), String> {
    #[cfg(windows)]
    unsafe {
        let exe = std::env::current_exe().map_err(|e| format!("无法获取当前程序路径: {}", e))?;
        let exe_str = exe.to_string_lossy().to_string();
        let dir_str = exe
            .parent()
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_default();

        let verb = to_wide("runas");
        let file = to_wide(&exe_str);
        let params = to_wide(&extra_args.join(" "));
        let dir = to_wide(&dir_str);

        let result = ShellExecuteW(
            null_mut(),
            verb.as_ptr(),
            file.as_ptr(),
            params.as_ptr(),
            dir.as_ptr(),
            SW_SHOWNORMAL,
        );

        if (result as isize) <= 32 {
            return Err("用户取消了 UAC 管理员提权请求或系统拒绝拉起".to_string());
        }
        Ok(())
    }

    #[cfg(not(windows))]
    {
        let _ = extra_args;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use super::*;

    #[test]
    fn logon_task_xml_escapes_paths_and_has_no_delay() {
        let xml = render_logon_task_xml(
            r"CORP\ay&co",
            r"C:\Program Files\LayNet\laynet.exe",
        );
        assert!(xml.contains("HighestAvailable"));
        assert!(xml.contains("IgnoreNew"));
        assert!(xml.contains("<DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>"));
        assert!(xml.contains("<StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>"));
        assert!(xml.contains("<ExecutionTimeLimit>PT0S</ExecutionTimeLimit>"));
        assert!(xml.contains("<Priority>5</Priority>"));
        assert!(xml.contains("<Arguments>--silent</Arguments>"));
        assert!(xml.contains("CORP\\ay&amp;co"));
        assert!(xml.contains("C:\\Program Files\\LayNet\\laynet.exe"));
        assert!(!xml.contains("<Delay>"));
        assert_eq!(escape_task_xml(r#"a<b>"c"&d"#), "a&lt;b&gt;&quot;c&quot;&amp;d");
    }

    #[test]
    fn autostart_mechanisms_are_mutually_exclusive_and_migrate() {
        let both = plan_autostart(&AutostartObservation {
            portable: false,
            is_admin: true,
            tun_enabled: true,
            run_key: true,
            task_present: true,
            task_exe_matches: true,
            user_wants_enabled: true,
            explicit: false,
            allow_scheduled_task: true,
        });
        assert_eq!(both, vec![AutostartStep::DisableRunKey]);

        let migrate = plan_autostart(&AutostartObservation {
            portable: false,
            is_admin: true,
            tun_enabled: true,
            run_key: true,
            task_present: false,
            task_exe_matches: false,
            user_wants_enabled: true,
            explicit: false,
            allow_scheduled_task: true,
        });
        assert_eq!(
            migrate,
            vec![AutostartStep::EnsureTask, AutostartStep::DisableRunKey]
        );

        let rebuild = plan_autostart(&AutostartObservation {
            portable: false,
            is_admin: true,
            tun_enabled: false,
            run_key: false,
            task_present: true,
            task_exe_matches: false,
            user_wants_enabled: true,
            explicit: false,
            allow_scheduled_task: true,
        });
        assert_eq!(rebuild, vec![AutostartStep::RebuildTask]);

        let portable = plan_autostart(&AutostartObservation {
            portable: true,
            is_admin: true,
            tun_enabled: true,
            run_key: false,
            task_present: false,
            task_exe_matches: false,
            user_wants_enabled: true,
            explicit: true,
            allow_scheduled_task: false,
        });
        assert_eq!(portable, vec![AutostartStep::EnableRunKey]);

        let unelevated_task = plan_autostart(&AutostartObservation {
            portable: false,
            is_admin: false,
            tun_enabled: true,
            run_key: true,
            task_present: true,
            task_exe_matches: true,
            user_wants_enabled: false,
            explicit: true,
            allow_scheduled_task: true,
        });
        assert!(unelevated_task.contains(&AutostartStep::DeleteTaskNeedsElevation));
        assert!(unelevated_task.contains(&AutostartStep::DisableRunKey));
    }

    #[test]
    fn task_xml_file_bytes_are_utf16_le_with_bom() {
        let xml = render_logon_task_xml(
            r"CORP\user",
            r"C:\Program Files\LayNet\laynet.exe",
        );
        assert!(xml.starts_with(r#"<?xml version="1.0" encoding="UTF-16"?>"#));
        let bytes = task_xml_utf16_le_bom(&xml);
        assert_eq!(&bytes[..2], &[0xFF, 0xFE]);
        let decoded = decode_schtasks_output(&bytes);
        assert!(decoded.contains(r"C:\Program Files\LayNet\laynet.exe"));
        assert!(decoded.contains("<Arguments>--silent</Arguments>"));
        assert_eq!(
            schtasks_create_args(r"C:\Temp\laynet-LayNetService.xml"),
            vec![
                "/Create",
                "/TN",
                "LayNetService",
                "/XML",
                r"C:\Temp\laynet-LayNetService.xml",
                "/F",
            ]
        );
        assert_eq!(
            schtasks_delete_args(),
            vec!["/Delete", "/TN", "LayNetService", "/F"]
        );
        assert_eq!(
            schtasks_query_args(),
            vec!["/Query", "/TN", "LayNetService", "/XML"]
        );
        assert_eq!(RUN_VALUE_NAME, "laynet");
        assert!(super::RUN_KEY.ends_with(r"\Run"));
        let temp = autostart_xml_temp_path(Path::new(r"C:\Temp"), 7, 9);
        assert_eq!(
            temp,
            PathBuf::from(r"C:\Temp\laynet-LayNetService-7-9.xml")
        );
        assert_eq!(
            run_key_command(r"C:\Program Files\LayNet\laynet.exe"),
            r#""C:\Program Files\LayNet\laynet.exe" --silent"#
        );
        assert!(exe_paths_match(
            r"C:\Program Files\LayNet\laynet.exe",
            r"c:\program files\laynet\laynet.exe"
        ));
        assert_eq!(
            task_command_from_query_xml("<Command>C:\\Program Files\\LayNet\\laynet.exe</Command>").as_deref(),
            Some(r"C:\Program Files\LayNet\laynet.exe")
        );
    }

    #[derive(Clone, Copy)]
    enum ElevatedDelete {
        RemovesTask,
        Cancelled,
        LeavesTask,
    }

    struct FakeAutostart {
        facts: std::sync::Mutex<AutostartFacts>,
        ops: std::sync::Mutex<Vec<String>>,
        elevated: ElevatedDelete,
    }

    impl FakeAutostart {
        fn new(facts: AutostartFacts, elevated: ElevatedDelete) -> Self {
            Self {
                facts: std::sync::Mutex::new(facts),
                ops: std::sync::Mutex::new(Vec::new()),
                elevated,
            }
        }

        fn ops(&self) -> Vec<String> {
            self.ops.lock().expect("ops").clone()
        }
    }

    impl AutostartExecutor for FakeAutostart {
        fn facts(&self) -> Result<AutostartFacts, String> {
            Ok(self.facts.lock().expect("facts").clone())
        }

        fn enable_run_key(&self, command: &str) -> Result<(), String> {
            self.ops.lock().expect("ops").push(format!("run:{command}"));
            self.facts.lock().expect("facts").run_key = true;
            Ok(())
        }

        fn disable_run_key(&self) -> Result<(), String> {
            self.ops.lock().expect("ops").push("disable-run".into());
            self.facts.lock().expect("facts").run_key = false;
            Ok(())
        }

        fn create_task(&self, xml: &str) -> Result<(), String> {
            self.ops.lock().expect("ops").push(format!("task:{xml}"));
            let mut facts = self.facts.lock().expect("facts");
            facts.task_present = true;
            facts.task_exe_matches = true;
            Ok(())
        }

        fn delete_task(&self) -> Result<(), String> {
            self.ops.lock().expect("ops").push("delete-task".into());
            let mut facts = self.facts.lock().expect("facts");
            facts.task_present = false;
            facts.task_exe_matches = false;
            Ok(())
        }

        fn delete_task_elevated(&self) -> Result<(), String> {
            self.ops.lock().expect("ops").push("delete-task-runas".into());
            match self.elevated {
                ElevatedDelete::RemovesTask => {
                    let mut facts = self.facts.lock().expect("facts");
                    facts.task_present = false;
                    facts.task_exe_matches = false;
                    Ok(())
                }
                ElevatedDelete::Cancelled => Err("uac_cancelled".into()),
                ElevatedDelete::LeavesTask => Ok(()),
            }
        }
    }

    fn ctx(admin: bool, tun: bool, wants: bool) -> AutostartContext {
        AutostartContext {
            portable: false,
            is_admin: admin,
            tun_enabled: tun,
            user_wants_enabled: wants,
            explicit: true,
            allow_scheduled_task: true,
            exe: r"C:\Program Files\LayNet\laynet.exe".to_string(),
            user: r"CORP\user".to_string(),
        }
    }

    fn absent() -> AutostartFacts {
        AutostartFacts {
            run_key: false,
            task_present: false,
            task_exe_matches: false,
        }
    }

    #[test]
    fn elevated_enable_creates_task_and_removes_run_key() {
        let fake = FakeAutostart::new(
            AutostartFacts {
                run_key: true,
                ..absent()
            },
            ElevatedDelete::RemovesTask,
        );
        let state = apply_autostart(&fake, &ctx(true, true, true)).unwrap();
        let ops = fake.ops();
        assert!(ops.iter().any(|item| item.starts_with("task:")));
        assert!(ops.iter().any(|item| item == "disable-run"));
        assert!(!ops.iter().any(|item| item.starts_with("run:")));
        let xml = ops.iter().find(|item| item.starts_with("task:")).unwrap();
        assert!(xml.contains(r"C:\Program Files\LayNet\laynet.exe"));
        assert!(xml.contains("<Arguments>--silent</Arguments>"));
        assert!(xml.contains("encoding=\"UTF-16\""));
        assert!(state.enabled);
        assert!(state.scheduled_task);
        assert!(!fake.facts().unwrap().run_key);
    }

    #[test]
    fn unelevated_enable_only_writes_the_run_key() {
        let fake = FakeAutostart::new(absent(), ElevatedDelete::RemovesTask);
        let state = apply_autostart(&fake, &ctx(false, true, true)).unwrap();
        assert_eq!(
            fake.ops(),
            vec![r#"run:"C:\Program Files\LayNet\laynet.exe" --silent"#.to_string()]
        );
        assert!(state.enabled);
        assert!(!state.scheduled_task);
    }

    #[test]
    fn disable_removes_both_mechanisms() {
        let fake = FakeAutostart::new(
            AutostartFacts {
                run_key: true,
                task_present: true,
                task_exe_matches: true,
            },
            ElevatedDelete::RemovesTask,
        );
        let state = apply_autostart(&fake, &ctx(true, true, false)).unwrap();
        assert_eq!(fake.ops(), vec!["disable-run".to_string(), "delete-task".to_string()]);
        assert!(!state.enabled);
        assert!(!state.scheduled_task);
    }

    #[test]
    fn unelevated_disable_stays_enabled_when_elevated_delete_fails() {
        let fake = FakeAutostart::new(
            AutostartFacts {
                run_key: true,
                task_present: true,
                task_exe_matches: true,
            },
            ElevatedDelete::Cancelled,
        );
        let err = apply_autostart(&fake, &ctx(false, false, false)).unwrap_err();
        assert_eq!(err, "已取消提权，开机自启仍为开启");
        let facts = fake.facts().unwrap();
        assert!(facts.run_key || facts.task_present);
        let still = FakeAutostart::new(
            AutostartFacts {
                run_key: false,
                task_present: true,
                task_exe_matches: true,
            },
            ElevatedDelete::LeavesTask,
        );
        let err = apply_autostart(&still, &ctx(false, false, false)).unwrap_err();
        assert_eq!(err, "计划任务仍在，开机自启没有关闭");
        assert!(still.facts().unwrap().task_present);
    }

    #[test]
    fn mismatched_task_path_rebuilds_the_task() {
        let fake = FakeAutostart::new(
            AutostartFacts {
                run_key: false,
                task_present: true,
                task_exe_matches: false,
            },
            ElevatedDelete::RemovesTask,
        );
        let state = apply_autostart(&fake, &ctx(true, false, true)).unwrap();
        assert_eq!(fake.ops().len(), 1);
        assert!(fake.ops()[0].starts_with("task:"));
        assert!(fake.ops()[0].contains(r"C:\Program Files\LayNet\laynet.exe"));
        assert!(state.enabled);
        assert!(state.scheduled_task);
    }

    #[test]
    fn startup_with_only_a_run_key_migrates_only_when_tun_is_on() {
        let off = plan_autostart(&AutostartObservation {
            portable: false,
            is_admin: true,
            tun_enabled: false,
            run_key: true,
            task_present: false,
            task_exe_matches: false,
            user_wants_enabled: true,
            explicit: false,
            allow_scheduled_task: true,
        });
        assert!(off.is_empty());

        let on = plan_autostart(&AutostartObservation {
            portable: false,
            is_admin: true,
            tun_enabled: true,
            run_key: true,
            task_present: false,
            task_exe_matches: false,
            user_wants_enabled: true,
            explicit: false,
            allow_scheduled_task: true,
        });
        assert_eq!(
            on,
            vec![AutostartStep::EnsureTask, AutostartStep::DisableRunKey]
        );
    }

    #[test]
    fn explicit_enable_creates_a_task_even_when_tun_is_off() {
        let steps = plan_autostart(&AutostartObservation {
            portable: false,
            is_admin: true,
            tun_enabled: false,
            run_key: false,
            task_present: false,
            task_exe_matches: false,
            user_wants_enabled: true,
            explicit: true,
            allow_scheduled_task: true,
        });
        assert_eq!(steps, vec![AutostartStep::EnsureTask]);
    }

    #[test]
    fn unelevated_reconcile_drops_the_run_key_when_a_task_also_exists() {
        let steps = plan_autostart(&AutostartObservation {
            portable: false,
            is_admin: false,
            tun_enabled: false,
            run_key: true,
            task_present: true,
            task_exe_matches: true,
            user_wants_enabled: true,
            explicit: false,
            allow_scheduled_task: true,
        });
        assert_eq!(steps, vec![AutostartStep::DisableRunKey]);
    }

    #[test]
    fn unprotected_install_dir_does_not_create_a_scheduled_task() {
        let steps = plan_autostart(&AutostartObservation {
            portable: false,
            is_admin: true,
            tun_enabled: true,
            run_key: false,
            task_present: false,
            task_exe_matches: false,
            user_wants_enabled: true,
            explicit: true,
            allow_scheduled_task: false,
        });
        assert_eq!(steps, vec![AutostartStep::EnableRunKey]);
        assert!(!steps
            .iter()
            .any(|step| matches!(step, AutostartStep::EnsureTask | AutostartStep::RebuildTask)));

        let reconcile = plan_autostart(&AutostartObservation {
            portable: false,
            is_admin: true,
            tun_enabled: true,
            run_key: true,
            task_present: false,
            task_exe_matches: false,
            user_wants_enabled: true,
            explicit: false,
            allow_scheduled_task: false,
        });
        assert!(reconcile.is_empty());
    }

    #[test]
    fn protected_install_path_requires_a_real_directory_prefix() {
        let roots = [
            r"C:\Program Files",
            r"C:\Program Files (x86)",
            r"C:\Program Files",
        ];
        assert!(exe_is_under_protected_install(
            r"C:\Program Files\LayNet\laynet.exe",
            &roots
        ));
        assert!(exe_is_under_protected_install(
            r"c:\program files (x86)\laynet\laynet.exe",
            &roots
        ));
        assert!(!exe_is_under_protected_install(
            r"C:\Program Files Evil\x.exe",
            &roots
        ));
        assert!(!exe_is_under_protected_install(
            r"D:\Code\LayNet\src-tauri\target\debug\laynet.exe",
            &roots
        ));
        assert!(!exe_is_under_protected_install(r"C:\Program Files", &roots));
    }

    #[test]
    fn startup_reconcile_drops_the_run_key_when_the_task_exists() {
        let both = FakeAutostart::new(
            AutostartFacts {
                run_key: true,
                task_present: true,
                task_exe_matches: true,
            },
            ElevatedDelete::RemovesTask,
        );
        let state = reconcile_autostart(&both, &ctx(true, true, false)).unwrap();
        assert_eq!(both.ops(), vec!["disable-run".to_string()]);
        assert!(state.enabled);
        assert!(state.scheduled_task);

        let migrate = FakeAutostart::new(
            AutostartFacts {
                run_key: true,
                task_present: false,
                task_exe_matches: false,
            },
            ElevatedDelete::RemovesTask,
        );
        let state = reconcile_autostart(&migrate, &ctx(true, true, false)).unwrap();
        assert!(migrate.ops().iter().any(|item| item.starts_with("task:")));
        assert!(migrate.ops().iter().any(|item| item == "disable-run"));
        assert!(state.scheduled_task);
        assert!(!migrate.facts().unwrap().run_key);
    }

    #[test]
    fn autostart_tests_do_not_call_the_real_executor() {
        reset_real_autostart_system_calls();
        let fake = FakeAutostart::new(absent(), ElevatedDelete::RemovesTask);
        let _ = apply_autostart(&fake, &ctx(true, true, true));
        let _ = reconcile_autostart(&fake, &ctx(true, true, false));
        let _ = observed_autostart_state(&fake, false, true);
        assert_eq!(
            real_autostart_system_calls(),
            0,
            "fake autostart flow invoked the real executor"
        );
    }

    #[test]
    fn query_xml_unescapes_entities() {
        let xml = r#"<Task><Actions><Exec><Command>&quot;C:\Program Files\LayNet &amp; Co\laynet.exe&quot;</Command></Exec></Actions></Task>"#;
        assert_eq!(
            task_command_from_query_xml(xml).as_deref(),
            Some(r#""C:\Program Files\LayNet & Co\laynet.exe""#)
        );
    }
}
