//! 只读查询 365VPN 的 Windows 监听端口。历史设置只能作为线索，必须核实监听进程。
use serde::Serialize;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Endpoint {
    pub port: u16,
    process_path: String,
}

#[cfg(windows)]
fn desktop_port() -> Option<u16> {
    use std::{fs::File, io::Read, path::PathBuf};
    #[derive(serde::Deserialize)]
    struct Settings {
        last_proxy_port: u16,
    }
    let file = PathBuf::from(std::env::var_os("APPDATA")?)
        .join("365VPN")
        .join("desktop_settings.json");
    let settings: Settings = serde_json::from_reader(File::open(file).ok()?.take(16384)).ok()?;
    Some(settings.last_proxy_port)
}

#[cfg(windows)]
fn owner_path(pid: u32) -> Option<String> {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION};

    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if handle.is_null() {
        return None;
    }
    let path = crate::core_manager::query_process_image_path(handle);
    unsafe { CloseHandle(handle) };
    path
}

#[cfg(any(windows, test))]
fn installed_image(path: &str, root: &str) -> bool {
    [r"365VPN\365VPN.exe", r"365VPN\resources\365VPN.exe"]
        .iter()
        .any(|relative| path.eq_ignore_ascii_case(&format!(r"{root}\{relative}")))
}

#[cfg(windows)]
fn lookup() -> Option<Endpoint> {
    let state = crate::proxy::get_system_proxy_state();
    let system_port = state
        .server
        .trim()
        .rsplit_once(':')
        .and_then(|(_, port)| port.parse::<u16>().ok())
        .filter(|p| crate::proxy::is_laynet_proxy_server(&state.server, *p));
    let ports: Vec<_> = [system_port, desktop_port()]
        .into_iter()
        .flatten()
        .filter(|p| !matches!(*p, 0 | 7890 | 9090))
        .collect();
    if ports.is_empty() {
        return None;
    }
    let rows = crate::system_diagnostics::query_tcp_listeners_on(&ports).ok()?;
    for port in ports {
        let mut owners = rows.iter().filter(|row| {
            row.port == port
                && (row.addr == std::net::Ipv4Addr::LOCALHOST || row.addr.is_unspecified())
        });
        let Some(row) = owners.next() else { continue };
        if owners.any(|other| other.pid != row.pid) {
            continue;
        }
        let Some(path) = owner_path(row.pid) else {
            continue;
        };
        if ["ProgramFiles", "ProgramFiles(x86)", "ProgramW6432"]
            .iter()
            .filter_map(|key| std::env::var(key).ok())
            .any(|root| installed_image(&path, &root))
        {
            return Some(Endpoint {
                port,
                process_path: path,
            });
        }
    }
    None
}

#[tauri::command]
pub fn get_vpn365_endpoint() -> Option<Endpoint> {
    #[cfg(windows)]
    {
        lookup()
    }
    #[cfg(not(windows))]
    {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_accept_installed_365vpn_images() {
        let root = r"C:\Program Files";
        assert!(installed_image(r"C:\Program Files\365VPN\365vpn.exe", root));
        assert!(installed_image(
            r"C:\Program Files\365VPN\resources\365VPN.exe",
            root
        ));
        assert!(!installed_image(r"C:\Temp\365vpn.exe", root));
        assert!(!installed_image(
            r"C:\Program Files\365VPN\helper.exe",
            root
        ));
        assert!(!installed_image(
            r"C:\Program Files\365VPN\365VPN.exe.bak",
            root
        ));
    }
}
