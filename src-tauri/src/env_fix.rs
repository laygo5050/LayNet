use serde::Serialize;
use serde_json::{Map, Value};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

#[cfg(windows)]
use std::os::windows::process::CommandExt;
#[cfg(windows)]
use std::ptr::null_mut;
#[cfg(windows)]
use windows_sys::Win32::{
    System::Registry::{
        RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_CURRENT_USER, KEY_READ,
        REG_MULTI_SZ, REG_SZ,
    },
    UI::WindowsAndMessaging::{
        SendMessageTimeoutW, HWND_BROADCAST, SMTO_ABORTIFHUNG, WM_SETTINGCHANGE,
    },
};

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x08000000;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SystemEnvInfo {
    pub windows_timezone: String,
    pub languages: Vec<String>,
    pub geo_id: Option<u32>,
    pub geo_country_code: Option<String>,
    pub locale_name: Option<String>,
    pub detected_browser: Option<String>,
    #[serde(default)]
    pub display_languages: Vec<String>,
    #[serde(default)]
    pub system_locale_name: Option<String>,
    #[serde(default)]
    pub ansi_code_page: Option<u32>,
    /// allow | deny | unknown
    #[serde(default = "unknown_status")]
    pub location_consent: String,
    /// enabled | disabled | unknown
    #[serde(default = "unknown_status")]
    pub auto_timezone: String,
    /// present | absent | unknown。不含地址。
    #[serde(default = "unknown_status")]
    pub physical_ipv6: String,
    #[serde(default)]
    pub physical_ipv6_aliases: Vec<String>,
}

#[allow(dead_code)]
fn unknown_status() -> String {
    "unknown".to_string()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdapterV6Probe {
    pub alias: String,
    pub if_type: u32,
    pub tunnel: bool,
    pub ipv6: Vec<[u8; 16]>,
}

pub fn classify_location_consent(system_value: Option<&str>, user_value: Option<&str>) -> &'static str {
    let token = user_value
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .or_else(|| system_value.map(str::trim).filter(|item| !item.is_empty()));
    match token.map(|item| item.to_ascii_lowercase()) {
        Some(value) if value == "allow" => "allow",
        Some(value) if value == "deny" => "deny",
        Some(_) => "unknown",
        None => "unknown",
    }
}

pub fn classify_auto_timezone(start: Option<u32>) -> &'static str {
    match start {
        Some(2) => "enabled",
        Some(3) | Some(4) => "disabled",
        _ => "unknown",
    }
}

pub fn is_global_unicast_ipv6(addr: &[u8; 16]) -> bool {
    if addr == &[0u8; 16] || addr == &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1] {
        return false;
    }
    let first = addr[0];
    if first & 0xfe == 0xfc || first == 0xfe || first == 0xff {
        return false;
    }
    (first & 0xe0) == 0x20
}

pub fn summarize_physical_ipv6(adapters: &[AdapterV6Probe]) -> (&'static str, Vec<String>) {
    let mut aliases = Vec::new();
    for adapter in adapters {
        let alias = adapter.alias.trim();
        if alias.is_empty() || alias.eq_ignore_ascii_case("LayTun") {
            continue;
        }
        if adapter.if_type == 24
            || adapter.if_type == 53
            || adapter.if_type == 131
            || adapter.tunnel
        {
            continue;
        }
        if adapter.ipv6.iter().any(|addr| is_global_unicast_ipv6(addr)) {
            aliases.push(alias.to_string());
        }
    }
    if aliases.is_empty() {
        ("absent", aliases)
    } else {
        ("present", aliases)
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProxyProbeResponse {
    pub body: String,
    pub server_date: Option<String>,
}

pub fn validate_geo_id(geo_id: u32) -> Result<u32, String> {
    if geo_id == 0 || geo_id > 65535 {
        return Err("无效的 Windows 国家/地区 GeoID".to_string());
    }
    Ok(geo_id)
}

pub fn validate_windows_timezone(tz: &str) -> Result<&str, String> {
    let trimmed = tz.trim();
    if trimmed.is_empty() || trimmed.len() > 64 {
        return Err("无效的 Windows 时区标识".to_string());
    }
    let valid = trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b' ' | b'+' | b'-' | b'.' | b'_' | b'(' | b')' | b'/'));
    if !valid {
        return Err("时区名称包含非法字符".to_string());
    }
    Ok(trimmed)
}

pub fn validate_language_tag(tag: &str) -> Result<&str, String> {
    let trimmed = tag.trim();
    if trimmed.is_empty() || trimmed.len() > 32 {
        return Err("无效的语言标签".to_string());
    }
    let mut parts = trimmed.split('-');
    let Some(primary) = parts.next() else {
        return Err("无效的语言标签".to_string());
    };
    if !(2..=3).contains(&primary.len()) || !primary.bytes().all(|b| b.is_ascii_alphabetic()) {
        return Err(format!("无效的语言主标签: {}", trimmed));
    }
    let rest: Vec<&str> = parts.collect();
    if rest.len() > 3 {
        return Err(format!("无效的语言标签: {}", trimmed));
    }
    for sub in rest {
        if !(1..=8).contains(&sub.len()) || !sub.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return Err(format!("无效的语言子标签: {}", trimmed));
        }
    }
    Ok(trimmed)
}

pub fn parse_reg_multi_sz(words: &[u16]) -> Vec<String> {
    let mut out = Vec::new();
    let mut start = 0;
    while start < words.len() {
        let rel_end = words[start..].iter().position(|&c| c == 0);
        let end = match rel_end {
            Some(pos) => start + pos,
            None => words.len(),
        };
        if end == start {
            break;
        }
        let item = String::from_utf16_lossy(&words[start..end]).trim().to_string();
        if !item.is_empty() {
            out.push(item);
        }
        start = end + 1;
    }
    out
}

pub fn merge_browser_preferences_json(raw_json: &str, accept_languages: &str) -> String {
    let mut root = serde_json::from_str::<Value>(raw_json)
        .ok()
        .and_then(|v| v.as_object().cloned())
        .unwrap_or_default();

    let mut intl_obj = root
        .get("intl")
        .and_then(|v| v.as_object())
        .cloned()
        .unwrap_or_else(Map::new);

    intl_obj.insert(
        "accept_languages".to_string(),
        Value::String(accept_languages.to_string()),
    );
    intl_obj.insert(
        "selected_languages".to_string(),
        Value::String(accept_languages.to_string()),
    );
    root.insert("intl".to_string(), Value::Object(intl_obj));

    let mut webrtc_obj = root
        .get("webrtc")
        .and_then(|v| v.as_object())
        .cloned()
        .unwrap_or_else(Map::new);
    webrtc_obj.insert(
        "ip_handling_policy".to_string(),
        Value::String("disable_non_proxied_udp".to_string()),
    );
    webrtc_obj.insert("multiple_routes_enabled".to_string(), Value::Bool(false));
    webrtc_obj.insert("nonproxied_udp_enabled".to_string(), Value::Bool(false));
    root.insert("webrtc".to_string(), Value::Object(webrtc_obj));

    let mut profile_obj = root
        .get("profile")
        .and_then(|v| v.as_object())
        .cloned()
        .unwrap_or_else(Map::new);
    let mut content_values = profile_obj
        .get("default_content_setting_values")
        .and_then(|v| v.as_object())
        .cloned()
        .unwrap_or_else(Map::new);
    content_values.insert("geolocation".to_string(), Value::from(2));
    profile_obj.insert(
        "default_content_setting_values".to_string(),
        Value::Object(content_values),
    );
    root.insert("profile".to_string(), Value::Object(profile_obj));

    serde_json::to_string_pretty(&Value::Object(root)).unwrap_or_else(|_| "{}".to_string())
}

#[cfg(windows)]
fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

#[cfg(windows)]
fn read_languages_from_registry() -> Option<Vec<String>> {
    unsafe {
        let subkey = to_wide("Control Panel\\International\\User Profile");
        let val_name = to_wide("Languages");
        let mut hkey: HKEY = null_mut();
        if RegOpenKeyExW(HKEY_CURRENT_USER, subkey.as_ptr(), 0, KEY_READ, &mut hkey) != 0 {
            return None;
        }
        let mut reg_type: u32 = 0;
        let mut size: u32 = 0;
        let query_rc = RegQueryValueExW(
            hkey,
            val_name.as_ptr(),
            null_mut(),
            &mut reg_type,
            null_mut(),
            &mut size,
        );
        if query_rc != 0 || size == 0 || reg_type != REG_MULTI_SZ {
            RegCloseKey(hkey);
            return None;
        }
        let word_len = (size as usize).div_ceil(2);
        let mut buf = vec![0u16; word_len + 1];
        let read_rc = RegQueryValueExW(
            hkey,
            val_name.as_ptr(),
            null_mut(),
            &mut reg_type,
            buf.as_mut_ptr() as *mut u8,
            &mut size,
        );
        RegCloseKey(hkey);
        if read_rc != 0 {
            return None;
        }
        let actual_words = (size as usize) / 2;
        let parsed = parse_reg_multi_sz(&buf[..actual_words.min(buf.len())]);
        if parsed.is_empty() {
            None
        } else {
            Some(parsed)
        }
    }
}

fn read_windows_timezone() -> Result<String, String> {
    #[cfg(windows)]
    {
        let out = Command::new(crate::privilege::system32_exe("tzutil.exe"))
            .arg("/g")
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|e| format!("读取系统时区失败: {}", e))?;
        if !out.status.success() {
            let msg = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(if msg.is_empty() {
                "tzutil 返回非零退出码".to_string()
            } else {
                msg
            });
        }
        let tz = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if tz.is_empty() {
            return Err("无法读取当前 Windows 时区".to_string());
        }
        Ok(tz)
    }
    #[cfg(not(windows))]
    {
        Ok("China Standard Time".to_string())
    }
}

fn read_windows_languages() -> Result<Vec<String>, String> {
    #[cfg(windows)]
    {
        if let Some(langs) = read_languages_from_registry() {
            return Ok(langs);
        }

        let out = Command::new(crate::privilege::powershell_exe())
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; foreach ($item in (Get-WinUserLanguageList)) { $item.LanguageTag }",
            ])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|e| format!("读取系统语言列表失败: {}", e))?;

        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(if err.is_empty() {
                "读取系统首选语言失败".to_string()
            } else {
                err
            });
        }

        let langs: Vec<String> = String::from_utf8_lossy(&out.stdout)
            .lines()
            .map(|l| l.trim().to_string())
            .filter(|l| !l.is_empty())
            .collect();
        Ok(langs)
    }
    #[cfg(not(windows))]
    {
        Ok(vec!["zh-Hans-CN".to_string()])
    }
}

pub fn detect_browser_binary() -> Option<(String, PathBuf)> {
    #[cfg(windows)]
    {
        let env_dirs = [
            std::env::var_os("ProgramFiles").map(PathBuf::from),
            std::env::var_os("ProgramFiles(x86)").map(PathBuf::from),
            std::env::var_os("LocalAppData").map(PathBuf::from),
        ];

        for base in env_dirs.iter().flatten() {
            let chrome = base.join("Google").join("Chrome").join("Application").join("chrome.exe");
            if chrome.is_file() {
                return Some(("Chrome".to_string(), chrome));
            }
        }

        let edge_dirs = [
            std::env::var_os("ProgramFiles(x86)").map(PathBuf::from),
            std::env::var_os("ProgramFiles").map(PathBuf::from),
        ];
        for base in edge_dirs.iter().flatten() {
            let edge = base.join("Microsoft").join("Edge").join("Application").join("msedge.exe");
            if edge.is_file() {
                return Some(("Edge".to_string(), edge));
            }
        }
        None
    }
    #[cfg(not(windows))]
    {
        None
    }
}

#[cfg(windows)]
fn read_hkcu_reg_sz(subkey: &str, value_name: &str) -> Option<String> {
    unsafe {
        let subkey_w = to_wide(subkey);
        let val_w = to_wide(value_name);
        let mut hkey: HKEY = null_mut();
        if RegOpenKeyExW(HKEY_CURRENT_USER, subkey_w.as_ptr(), 0, KEY_READ, &mut hkey) != 0 {
            return None;
        }
        let mut reg_type: u32 = 0;
        let mut size: u32 = 0;
        let query_rc = RegQueryValueExW(
            hkey,
            val_w.as_ptr(),
            null_mut(),
            &mut reg_type,
            null_mut(),
            &mut size,
        );
        if query_rc != 0 || size == 0 || reg_type != REG_SZ {
            RegCloseKey(hkey);
            return None;
        }
        let word_len = (size as usize).div_ceil(2);
        let mut buf = vec![0u16; word_len + 1];
        let read_rc = RegQueryValueExW(
            hkey,
            val_w.as_ptr(),
            null_mut(),
            &mut reg_type,
            buf.as_mut_ptr() as *mut u8,
            &mut size,
        );
        RegCloseKey(hkey);
        if read_rc != 0 {
            return None;
        }
        let actual_words = (size as usize) / 2;
        let slice = &buf[..actual_words.min(buf.len())];
        let nul_pos = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
        let text = String::from_utf16_lossy(&slice[..nul_pos]).trim().to_string();
        if text.is_empty() {
            None
        } else {
            Some(text)
        }
    }
}

#[cfg(windows)]
fn broadcast_setting_change(section: &'static str) {
    let _ = std::thread::spawn(move || unsafe {
        let section_wide = to_wide(section);
        let mut result: usize = 0;
        SendMessageTimeoutW(
            HWND_BROADCAST,
            WM_SETTINGCHANGE,
            0,
            section_wide.as_ptr() as isize,
            SMTO_ABORTIFHUNG,
            200,
            &mut result,
        );
    });
}

#[cfg(not(windows))]
fn broadcast_setting_change(_section: &'static str) {}

fn read_windows_geo() -> (Option<u32>, Option<String>) {
    #[cfg(windows)]
    {
        let geo_id = read_hkcu_reg_sz("Control Panel\\International\\Geo", "Nation")
            .and_then(|s| s.parse::<u32>().ok());
        let country_code = read_hkcu_reg_sz("Control Panel\\International\\Geo", "Name")
            .map(|s| s.to_ascii_uppercase());
        (geo_id, country_code)
    }
    #[cfg(not(windows))]
    {
        (Some(45), Some("CN".to_string()))
    }
}

fn read_windows_locale() -> Option<String> {
    #[cfg(windows)]
    {
        read_hkcu_reg_sz("Control Panel\\International", "LocaleName")
    }
    #[cfg(not(windows))]
    {
        Some("zh-CN".to_string())
    }
}

pub fn get_system_env_info() -> Result<SystemEnvInfo, String> {
    let windows_timezone = read_windows_timezone()?;
    let languages = read_windows_languages()?;
    let (geo_id, geo_country_code) = read_windows_geo();
    let locale_name = read_windows_locale();
    let detected_browser = detect_browser_binary().map(|(name, _)| name);
    let signals = read_readonly_env_signals();
    Ok(SystemEnvInfo {
        windows_timezone,
        languages,
        geo_id,
        geo_country_code,
        locale_name,
        detected_browser,
        display_languages: signals.display_languages,
        system_locale_name: signals.system_locale_name,
        ansi_code_page: signals.ansi_code_page,
        location_consent: signals.location_consent,
        auto_timezone: signals.auto_timezone,
        physical_ipv6: signals.physical_ipv6,
        physical_ipv6_aliases: signals.physical_ipv6_aliases,
    })
}

struct ReadonlyEnvSignals {
    display_languages: Vec<String>,
    system_locale_name: Option<String>,
    ansi_code_page: Option<u32>,
    location_consent: String,
    auto_timezone: String,
    physical_ipv6: String,
    physical_ipv6_aliases: Vec<String>,
}

fn read_readonly_env_signals() -> ReadonlyEnvSignals {
    #[cfg(windows)]
    {
        read_readonly_env_signals_windows()
    }
    #[cfg(not(windows))]
    {
        ReadonlyEnvSignals {
            display_languages: Vec::new(),
            system_locale_name: None,
            ansi_code_page: None,
            location_consent: "unknown".to_string(),
            auto_timezone: "unknown".to_string(),
            physical_ipv6: "unknown".to_string(),
            physical_ipv6_aliases: Vec::new(),
        }
    }
}

pub fn set_windows_timezone(tz_id: &str) -> Result<(), String> {
    let validated = validate_windows_timezone(tz_id)?;
    #[cfg(windows)]
    {
        let out = Command::new(crate::privilege::system32_exe("tzutil.exe"))
            .args(["/s", validated])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|e| format!("执行 tzutil 失败: {}", e))?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
            let combined = [stderr, stdout]
                .into_iter()
                .filter(|s| !s.is_empty())
                .collect::<Vec<_>>()
                .join(" ");
            let lower = combined.to_ascii_lowercase();
            if lower.contains("denied")
                || lower.contains("privilege")
                || lower.contains("access")
                || combined.contains("拒绝")
                || combined.contains("权限")
            {
                return Err("修改系统时区需要管理员权限（请在设置页点击「获取权限」提权后重试）".to_string());
            }
            return Err(if combined.is_empty() {
                format!("修改系统时区失败（退出码 {:?}）", out.status.code())
            } else {
                format!("修改系统时区失败: {}", combined)
            });
        }
        broadcast_setting_change("TimeZone");
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let _ = validated;
        Ok(())
    }
}

pub fn build_set_languages_ps_script(validated: &[&str], exact_restore: bool) -> String {
    let first_tag = validated.first().copied().unwrap_or("en-US");
    if exact_restore {
        let ps_tags = validated
            .iter()
            .map(|t| format!("'{}'", t))
            .collect::<Vec<_>>()
            .join(", ");
        format!(
            "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8\n\
             $OutputEncoding = [System.Text.Encoding]::UTF8\n\
             $ErrorActionPreference = 'Stop'\n\
             $targets = @({})\n\
             $current = Get-WinUserLanguageList\n\
             $next = New-WinUserLanguageList '{}'\n\
             $next.Clear()\n\
             $seen = @{{}}\n\
             foreach ($tag in $targets) {{\n\
               $key = $tag.ToLowerInvariant()\n\
               if ($seen.ContainsKey($key)) {{ continue }}\n\
               $seen[$key] = $true\n\
               $match = $null\n\
               foreach ($item in $current) {{\n\
                 if ($item.LanguageTag -ieq $tag) {{ $match = $item; break }}\n\
               }}\n\
               if ($null -ne $match) {{\n\
                 $next.Add($match)\n\
               }} else {{\n\
                 $created = New-WinUserLanguageList $tag\n\
                 if ($created.Count -gt 0) {{ $next.Add($created[0]) }}\n\
               }}\n\
             }}\n\
             if ($next.Count -gt 0) {{ Set-WinUserLanguageList $next -Force }}",
            ps_tags, first_tag
        )
    } else {
        format!(
            "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8\n\
             $OutputEncoding = [System.Text.Encoding]::UTF8\n\
             $ErrorActionPreference = 'Stop'\n\
             $primary = '{}'\n\
             $current = Get-WinUserLanguageList\n\
             $next = New-WinUserLanguageList $primary\n\
             $next.Clear()\n\
             $match = $null\n\
             foreach ($item in $current) {{\n\
               if ($item.LanguageTag -ieq $primary) {{ $match = $item; break }}\n\
             }}\n\
             if ($null -ne $match) {{\n\
               $next.Add($match)\n\
             }} else {{\n\
               $created = New-WinUserLanguageList $primary\n\
               if ($created.Count -gt 0) {{ $next.Add($created[0]) }}\n\
             }}\n\
             foreach ($item in $current) {{\n\
               if ($item.LanguageTag -ine $primary) {{ $next.Add($item) }}\n\
             }}\n\
             if ($next.Count -gt 0) {{ Set-WinUserLanguageList $next -Force }}",
            first_tag
        )
    }
}

pub fn set_windows_languages(languages: &[String], exact_restore: bool) -> Result<Vec<String>, String> {
    if languages.is_empty() || languages.len() > 10 {
        return Err("语言列表数量无效（需为 1~10 项）".to_string());
    }
    let mut validated: Vec<&str> = Vec::with_capacity(languages.len());
    for raw in languages {
        validated.push(validate_language_tag(raw)?);
    }

    #[cfg(windows)]
    {
        let script = build_set_languages_ps_script(&validated, exact_restore);

        let out = Command::new(crate::privilege::powershell_exe())
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-Command",
                &script,
            ])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|e| format!("执行语言修改脚本失败: {}", e))?;

        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(if err.is_empty() {
                "修改 Windows 首选语言失败".to_string()
            } else {
                format!("修改 Windows 首选语言失败: {}", err)
            });
        }

        broadcast_setting_change("intl");
        read_windows_languages()
    }
    #[cfg(not(windows))]
    {
        Ok(validated.into_iter().map(str::to_string).collect())
    }
}

pub fn set_windows_geo_id(geo_id: u32) -> Result<(), String> {
    let valid_id = validate_geo_id(geo_id)?;
    #[cfg(windows)]
    {
        let script = format!(
            "$ErrorActionPreference = 'Stop'; Set-WinHomeLocation -GeoId {}",
            valid_id
        );
        let out = Command::new(crate::privilege::powershell_exe())
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-Command",
                &script,
            ])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|e| format!("执行国家/地区修改脚本失败: {}", e))?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(if err.is_empty() {
                "修改 Windows 国家/地区失败".to_string()
            } else {
                format!("修改 Windows 国家/地区失败: {}", err)
            });
        }
        broadcast_setting_change("intl");
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let _ = valid_id;
        Ok(())
    }
}

pub fn set_windows_locale(locale_name: &str) -> Result<(), String> {
    let validated = validate_language_tag(locale_name)?;
    #[cfg(windows)]
    {
        let script = format!(
            "$ErrorActionPreference = 'Stop'; Set-Culture '{}'",
            validated
        );
        let out = Command::new(crate::privilege::powershell_exe())
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-Command",
                &script,
            ])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|e| format!("执行区域格式修改脚本失败: {}", e))?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(if err.is_empty() {
                "修改 Windows 区域格式失败".to_string()
            } else {
                format!("修改 Windows 区域格式失败: {}", err)
            });
        }
        broadcast_setting_change("intl");
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let _ = validated;
        Ok(())
    }
}

pub fn sync_windows_clock() -> Result<(), String> {
    #[cfg(windows)]
    {
        let run_resync = || {
            Command::new(crate::privilege::system32_exe("w32tm.exe"))
                .args(["/resync", "/force"])
                .creation_flags(CREATE_NO_WINDOW)
                .output()
        };

        let mut out = run_resync().map_err(|e| format!("调用时间同步服务失败: {}", e))?;
        let combine_output = |o: &std::process::Output| {
            let stderr = String::from_utf8_lossy(&o.stderr).trim().to_string();
            let stdout = String::from_utf8_lossy(&o.stdout).trim().to_string();
            [stderr, stdout]
                .into_iter()
                .filter(|s| !s.is_empty())
                .collect::<Vec<_>>()
                .join(" ")
        };

        if !out.status.success() {
            let combined = combine_output(&out);
            let lower = combined.to_ascii_lowercase();
            if lower.contains("not been started")
                || combined.contains("未启动")
                || combined.contains("1062")
            {
                let _ = Command::new(crate::privilege::system32_exe("net.exe"))
                    .args(["start", "w32time"])
                    .creation_flags(CREATE_NO_WINDOW)
                    .output();
                out = run_resync().map_err(|e| format!("重试时间同步失败: {}", e))?;
            }
        }

        if !out.status.success() {
            let combined = combine_output(&out);
            let lower = combined.to_ascii_lowercase();
            if lower.contains("denied")
                || lower.contains("privilege")
                || lower.contains("access")
                || lower.contains("0x80070005")
                || combined.contains("拒绝")
                || combined.contains("权限")
            {
                return Err(
                    "同步系统时钟需要管理员权限（请在设置页或右侧盾牌点击「获取权限」提权后重试）"
                        .to_string(),
                );
            }
            return Err(if combined.is_empty() {
                format!("同步系统时钟失败（退出码 {:?}）", out.status.code())
            } else {
                format!("同步系统时钟失败: {}", combined)
            });
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        Ok(())
    }
}

pub fn launch_localized_browser(
    profile_root: &Path,
    lang: &str,
    proxy_port: Option<u16>,
    url: Option<&str>,
) -> Result<String, String> {
    let valid_lang = validate_language_tag(lang)?;
    if let Some(u) = url {
        let lower = u.trim().to_ascii_lowercase();
        if !lower.starts_with("http://") && !lower.starts_with("https://") {
            return Err("仅支持 http:// 或 https:// 网址".to_string());
        }
    }

    let (browser_name, exe_path) = detect_browser_binary()
        .ok_or_else(|| "未检测到 Chrome 或 Microsoft Edge 浏览器".to_string())?;

    let profile_dir = profile_root.join("browser-profiles").join(valid_lang);
    let default_dir = profile_dir.join("Default");
    fs::create_dir_all(&default_dir)
        .map_err(|e| format!("创建隔离浏览器配置目录失败: {}", e))?;

    let primary_base = valid_lang.split('-').next().unwrap_or(valid_lang);
    let accept_langs = if primary_base.eq_ignore_ascii_case(valid_lang) {
        valid_lang.to_string()
    } else {
        format!("{},{}", valid_lang, primary_base)
    };

    let prefs_path = default_dir.join("Preferences");
    let raw_prefs = fs::read_to_string(&prefs_path).unwrap_or_default();
    let updated_prefs = merge_browser_preferences_json(&raw_prefs, &accept_langs);
    fs::write(&prefs_path, updated_prefs)
        .map_err(|e| format!("写入浏览器语言首选项失败: {}", e))?;

    let mut cmd = Command::new(&exe_path);
    cmd.arg(format!("--user-data-dir={}", profile_dir.display()))
        .arg(format!("--lang={}", valid_lang))
        .arg("--force-webrtc-ip-handling-policy=disable_non_proxied_udp")
        .arg("--no-first-run")
        .arg("--no-default-browser-check");
    if let Some(port) = proxy_port {
        cmd.arg(format!("--proxy-server=http://127.0.0.1:{}", port));
    }
    if let Some(u) = url {
        cmd.arg(u.trim());
    }

    cmd.spawn()
        .map_err(|e| format!("启动 {} 失败: {}", browser_name, e))?;

    Ok(browser_name)
}

pub fn extract_last_http_header(header_dump: &str, target_name: &str) -> Option<String> {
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
                if name.trim().eq_ignore_ascii_case(target_name) {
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

pub fn fetch_probe_via_proxy(url: &str, port: u16) -> Result<ProxyProbeResponse, String> {
    let trimmed = url.trim();
    let lower = trimmed.to_ascii_lowercase();
    if !lower.starts_with("http://") && !lower.starts_with("https://") {
        return Err("仅支持 http:// 或 https:// 探测地址".to_string());
    }

    #[cfg(windows)]
    {
        use std::sync::atomic::{AtomicU64, Ordering};
        static PROBE_SEQ: AtomicU64 = AtomicU64::new(1);
        let seq = PROBE_SEQ.fetch_add(1, Ordering::Relaxed);
        let header_path = std::env::temp_dir().join(format!(
            "laynet-env-probe-{}-{}-{}.txt",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0),
            seq
        ));
        let header_arg = header_path.to_string_lossy().to_string();
        let proxy_arg = format!("http://127.0.0.1:{}", port);
        let out = Command::new(crate::privilege::system32_exe("curl.exe"))
            .args([
                "-sSLg",
                "--fail",
                "--compressed",
                "--connect-timeout",
                "6",
                "--max-time",
                "10",
                "-A",
                "LayNet/0.1",
                "-D",
                &header_arg,
                "-x",
                &proxy_arg,
                "--",
                trimmed,
            ])
            .creation_flags(CREATE_NO_WINDOW)
            .output();
        let header_dump = fs::read_to_string(&header_path).unwrap_or_default();
        let _ = fs::remove_file(&header_path);

        let out = out.map_err(|e| format!("调用代理探测请求失败: {}", e))?;

        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(if err.is_empty() {
                format!("代理探测返回错误码 {:?}", out.status.code())
            } else {
                err
            });
        }
        Ok(ProxyProbeResponse {
            body: String::from_utf8_lossy(&out.stdout).to_string(),
            server_date: extract_last_http_header(&header_dump, "date"),
        })
    }

    #[cfg(not(windows))]
    {
        let _ = (trimmed, port);
        Err("当前平台未启用原生代理探测".to_string())
    }
}

pub fn fetch_text_via_proxy(url: &str, port: u16) -> Result<String, String> {
    fetch_probe_via_proxy(url, port).map(|res| res.body)
}

#[cfg(windows)]
fn read_readonly_env_signals_windows() -> ReadonlyEnvSignals {
    use std::ptr::null_mut;
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE,
        KEY_READ, REG_DWORD, REG_SZ,
    };

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn read_sz(root: HKEY, subkey: &str, name: &str) -> Option<String> {
        unsafe {
            let mut key: HKEY = null_mut();
            let path = wide(subkey);
            if RegOpenKeyExW(root, path.as_ptr(), 0, KEY_READ, &mut key) != 0 {
                return None;
            }
            let value_name = wide(name);
            let mut kind = 0u32;
            let mut size = 0u32;
            if RegQueryValueExW(
                key,
                value_name.as_ptr(),
                null_mut(),
                &mut kind,
                null_mut(),
                &mut size,
            ) != 0
                || kind != REG_SZ
                || size < 2
            {
                RegCloseKey(key);
                return None;
            }
            let mut buf = vec![0u16; (size as usize / 2) + 1];
            let status = RegQueryValueExW(
                key,
                value_name.as_ptr(),
                null_mut(),
                &mut kind,
                buf.as_mut_ptr() as *mut u8,
                &mut size,
            );
            RegCloseKey(key);
            if status != 0 {
                return None;
            }
            let end = buf.iter().position(|c| *c == 0).unwrap_or(buf.len());
            let text = String::from_utf16_lossy(&buf[..end]).trim().to_string();
            if text.is_empty() { None } else { Some(text) }
        }
    }

    fn read_dword(root: HKEY, subkey: &str, name: &str) -> Option<u32> {
        unsafe {
            let mut key: HKEY = null_mut();
            if RegOpenKeyExW(root, wide(subkey).as_ptr(), 0, KEY_READ, &mut key) != 0 {
                return None;
            }
            let mut kind = 0u32;
            let mut size = 4u32;
            let mut value = 0u32;
            let status = RegQueryValueExW(
                key,
                wide(name).as_ptr(),
                null_mut(),
                &mut kind,
                &mut value as *mut u32 as *mut u8,
                &mut size,
            );
            RegCloseKey(key);
            if status != 0 || kind != REG_DWORD {
                None
            } else {
                Some(value)
            }
        }
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetACP() -> u32;
        fn GetUserPreferredUILanguages(
            flags: u32,
            count: *mut u32,
            buffer: *mut u16,
            buffer_chars: *mut u32,
        ) -> i32;
        fn GetSystemDefaultLocaleName(name: *mut u16, chars: i32) -> i32;
    }

    let display_languages = unsafe {
        let mut count = 0u32;
        let mut chars = 0u32;
        let mut langs = Vec::new();
        if GetUserPreferredUILanguages(8, &mut count, null_mut(), &mut chars) != 0 && chars > 1 {
            let mut buf = vec![0u16; chars as usize];
            if GetUserPreferredUILanguages(8, &mut count, buf.as_mut_ptr(), &mut chars) != 0 {
                langs = parse_reg_multi_sz(&buf);
            }
        }
        langs
    };
    let system_locale_name = unsafe {
        let mut buf = [0u16; 85];
        if GetSystemDefaultLocaleName(buf.as_mut_ptr(), buf.len() as i32) > 0 {
            let end = buf.iter().position(|c| *c == 0).unwrap_or(buf.len());
            let text = String::from_utf16_lossy(&buf[..end]).trim().to_string();
            if text.is_empty() { None } else { Some(text) }
        } else {
            None
        }
    };
    let ansi_code_page = unsafe {
        let page = GetACP();
        if page == 0 { None } else { Some(page) }
    };
    let location_key = r"SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\location";
    let location_consent = classify_location_consent(
        read_sz(HKEY_LOCAL_MACHINE, location_key, "Value").as_deref(),
        read_sz(HKEY_CURRENT_USER, location_key, "Value").as_deref(),
    )
    .to_string();
    let auto_timezone = classify_auto_timezone(read_dword(
        HKEY_LOCAL_MACHINE,
        r"SYSTEM\CurrentControlSet\Services\tzautoupdate",
        "Start",
    ))
    .to_string();
    let (physical_ipv6, physical_ipv6_aliases) = read_physical_ipv6();
    ReadonlyEnvSignals {
        display_languages,
        system_locale_name,
        ansi_code_page,
        location_consent,
        auto_timezone,
        physical_ipv6,
        physical_ipv6_aliases,
    }
}

#[cfg(windows)]
fn read_physical_ipv6() -> (String, Vec<String>) {
    use std::ptr::null_mut;
    use windows_sys::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, ERROR_NO_DATA};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetAdaptersAddresses, IP_ADAPTER_ADDRESSES_LH,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::{IfOperStatusUp, TUNNEL_TYPE_NONE};
    use windows_sys::Win32::Networking::WinSock::{AF_INET6, AF_UNSPEC, SOCKADDR_IN6};

    unsafe {
        let mut size = 16_384u32;
        let mut words = vec![0u64; (size as usize).div_ceil(8)];
        let mut code = GetAdaptersAddresses(
            AF_UNSPEC as u32,
            0,
            null_mut(),
            words.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH,
            &mut size,
        );
        if code == ERROR_BUFFER_OVERFLOW {
            words.resize((size as usize).div_ceil(8), 0);
            code = GetAdaptersAddresses(
                AF_UNSPEC as u32,
                0,
                null_mut(),
                words.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH,
                &mut size,
            );
        }
        if code == ERROR_NO_DATA {
            return ("absent".to_string(), Vec::new());
        }
        if code != 0 {
            return ("unknown".to_string(), Vec::new());
        }
        let mut probes = Vec::new();
        let mut cursor = words.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
        for _ in 0..256 {
            if cursor.is_null() {
                break;
            }
            let adapter = &*cursor;
            if adapter.OperStatus == IfOperStatusUp {
                let mut ipv6 = Vec::new();
                let mut unicast = adapter.FirstUnicastAddress;
                for _ in 0..64 {
                    if unicast.is_null() {
                        break;
                    }
                    let uni = &*unicast;
                    let sockaddr = uni.Address.lpSockaddr;
                    let sock_len = uni.Address.iSockaddrLength;
                    if !sockaddr.is_null()
                        && sock_len >= std::mem::size_of::<SOCKADDR_IN6>() as i32
                        && (*sockaddr).sa_family == AF_INET6
                    {
                        let addr6 = &*(sockaddr as *const SOCKADDR_IN6);
                        ipv6.push(addr6.sin6_addr.u.Byte);
                    }
                    unicast = uni.Next;
                }
                let alias = if adapter.FriendlyName.is_null() {
                    String::new()
                } else {
                    let mut chars = Vec::new();
                    let mut index = 0usize;
                    while index < 256 {
                        let ch = *adapter.FriendlyName.add(index);
                        if ch == 0 {
                            break;
                        }
                        chars.push(ch);
                        index += 1;
                    }
                    String::from_utf16_lossy(&chars)
                };
                probes.push(AdapterV6Probe {
                    alias,
                    if_type: adapter.IfType,
                    tunnel: adapter.TunnelType != TUNNEL_TYPE_NONE,
                    ipv6,
                });
            }
            cursor = adapter.Next;
        }
        let (status, aliases) = summarize_physical_ipv6(&probes);
        (status.to_string(), aliases)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_readonly_env_signals_without_guessing() {
        assert_eq!(classify_location_consent(Some("Allow"), None), "allow");
        assert_eq!(classify_location_consent(Some("Allow"), Some("Deny")), "deny");
        assert_eq!(classify_location_consent(None, Some(" ")), "unknown");
        assert_eq!(classify_auto_timezone(Some(2)), "enabled");
        assert_eq!(classify_auto_timezone(Some(4)), "disabled");
        assert_eq!(classify_auto_timezone(None), "unknown");
        assert!(is_global_unicast_ipv6(&[0x20, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]));
        assert!(!is_global_unicast_ipv6(&[0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]));
        assert!(!is_global_unicast_ipv6(&[0xfc, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]));
        let (status, aliases) = summarize_physical_ipv6(&[
            AdapterV6Probe {
                alias: "LayTun".to_string(),
                if_type: 6,
                tunnel: false,
                ipv6: vec![[0x20, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]],
            },
            AdapterV6Probe {
                alias: "Ethernet".to_string(),
                if_type: 6,
                tunnel: false,
                ipv6: vec![[0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]],
            },
        ]);
        assert_eq!(status, "absent");
        assert!(aliases.is_empty());
        let (present, names) = summarize_physical_ipv6(&[AdapterV6Probe {
            alias: "Wi-Fi".to_string(),
            if_type: 71,
            tunnel: false,
            ipv6: vec![[0x20, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 8]],
        }]);
        assert_eq!(present, "present");
        assert_eq!(names, vec!["Wi-Fi".to_string()]);
    }

    #[test]
    fn validates_windows_timezone_safely() {
        assert_eq!(
            validate_windows_timezone("Pacific Standard Time").unwrap(),
            "Pacific Standard Time"
        );
        assert_eq!(
            validate_windows_timezone("UTC+08").unwrap(),
            "UTC+08"
        );
        assert!(validate_windows_timezone("").is_err());
        assert!(validate_windows_timezone("Pacific;whoami").is_err());
        assert!(validate_windows_timezone("Pacific & calc").is_err());
    }

    #[test]
    fn validates_bcp47_language_tags_strictly() {
        assert_eq!(validate_language_tag("en-US").unwrap(), "en-US");
        assert_eq!(validate_language_tag("zh-Hans-CN").unwrap(), "zh-Hans-CN");
        assert_eq!(validate_language_tag("ja-JP").unwrap(), "ja-JP");
        assert!(validate_language_tag("").is_err());
        assert!(validate_language_tag("en-US;calc").is_err());
        assert!(validate_language_tag("1-US").is_err());
        assert!(validate_language_tag("en-US-x-y-z").is_err());
    }

    #[test]
    fn parses_reg_multi_sz_utf16_blocks() {
        let raw: Vec<u16> = "zh-Hans-CN\0en-US\0\0".encode_utf16().collect();
        assert_eq!(parse_reg_multi_sz(&raw), vec!["zh-Hans-CN", "en-US"]);

        let empty: Vec<u16> = vec![0, 0];
        assert!(parse_reg_multi_sz(&empty).is_empty());
    }

    #[test]
    fn merges_browser_preferences_preserving_existing_keys() {
        let existing = r#"{"browser":{"show_home_button":true},"intl":{"custom_flag":42},"webrtc":{"custom_flag":"keep"},"profile":{"default_content_setting_values":{"cookies":1}}}"#;
        let updated = merge_browser_preferences_json(existing, "en-US,en");
        let parsed: Value = serde_json::from_str(&updated).unwrap();
        assert_eq!(parsed["browser"]["show_home_button"], true);
        assert_eq!(parsed["intl"]["custom_flag"], 42);
        assert_eq!(parsed["intl"]["accept_languages"], "en-US,en");
        assert_eq!(parsed["intl"]["selected_languages"], "en-US,en");
        assert_eq!(parsed["webrtc"]["custom_flag"], "keep");
        assert_eq!(
            parsed["webrtc"]["ip_handling_policy"],
            "disable_non_proxied_udp"
        );
        assert_eq!(parsed["webrtc"]["multiple_routes_enabled"], false);
        assert_eq!(parsed["webrtc"]["nonproxied_udp_enabled"], false);
        assert_eq!(
            parsed["profile"]["default_content_setting_values"]["cookies"],
            1
        );
        assert_eq!(
            parsed["profile"]["default_content_setting_values"]["geolocation"],
            2
        );

        let fresh = merge_browser_preferences_json("not json", "ja-JP,ja");
        let parsed_fresh: Value = serde_json::from_str(&fresh).unwrap();
        assert_eq!(parsed_fresh["intl"]["accept_languages"], "ja-JP,ja");
        assert_eq!(parsed_fresh["intl"]["selected_languages"], "ja-JP,ja");
        assert_eq!(
            parsed_fresh["webrtc"]["ip_handling_policy"],
            "disable_non_proxied_udp"
        );
        assert_eq!(
            parsed_fresh["profile"]["default_content_setting_values"]["geolocation"],
            2
        );
    }

    #[test]
    fn validates_geo_id_bounds() {
        assert_eq!(validate_geo_id(244).unwrap(), 244);
        assert_eq!(validate_geo_id(45).unwrap(), 45);
        assert!(validate_geo_id(0).is_err());
        assert!(validate_geo_id(65536).is_err());
    }

    #[test]
    fn extracts_final_http_header_across_redirects() {
        let dump = "HTTP/1.1 302 Found\r\nDate: Thu, 10 Dec 2026 00:00:00 GMT\r\n\r\nHTTP/1.1 200 OK\r\ndate: Fri, 11 Dec 2026 08:03:23 GMT\r\n\r\n";
        assert_eq!(
            extract_last_http_header(dump, "Date").as_deref(),
            Some("Fri, 11 Dec 2026 08:03:23 GMT")
        );
        assert_eq!(extract_last_http_header("HTTP/1.1 200 OK\r\n\r\n", "Date"), None);
    }

    #[test]
    fn builds_safe_powershell_language_scripts_without_array_wrapping() {
        let promote = build_set_languages_ps_script(&["en-US"], false);
        assert!(promote.contains("[Console]::OutputEncoding = [System.Text.Encoding]::UTF8"));
        assert!(!promote.contains("@(Get-WinUserLanguageList)"));
        assert!(!promote.contains("@(New-WinUserLanguageList"));
        assert!(!promote.contains("Where-Object"));
        assert!(promote.contains("$primary = 'en-US'"));
        assert!(promote.contains("Set-WinUserLanguageList $next -Force"));

        let restore = build_set_languages_ps_script(&["zh-Hans-CN", "en-US"], true);
        assert!(restore.contains("[Console]::OutputEncoding = [System.Text.Encoding]::UTF8"));
        assert!(!restore.contains("@(Get-WinUserLanguageList)"));
        assert!(restore.contains("$targets = @('zh-Hans-CN', 'en-US')"));
        assert!(restore.contains("Set-WinUserLanguageList $next -Force"));
    }
}
