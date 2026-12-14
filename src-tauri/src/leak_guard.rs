//! 断网保护的过滤器规格与 Windows Filtering Platform 会话。
//!
//! 规格函数不调用 WFP。实际下发只在 Windows 上、并且只放进
//! `FWPM_SESSION_FLAG_DYNAMIC` 会话：LayNet 进程结束时系统会删掉过滤器。
//! 不使用持久化过滤器。
//!
//! WFP 的 provider / sublayer 键在引擎内全局唯一，两个动态会话不能同时
//! 持有同一 GUID。因此刷新网段时在**同一个**动态会话的一个事务里先添加
//! 新过滤器再删除旧过滤器，提交前旧过滤器一直在。这不是更弱的持久化方案。

use std::net::Ipv4Addr;
use std::path::Path;
use std::sync::Mutex;

use serde_json::Value;

pub const FILTER_NAME_PREFIX: &str = "LayNet leak guard";
pub const LEAK_GUARD_NO_TUN: &str = "leak_guard_no_tun";
pub const LEAK_GUARD_ACCESS_DENIED: &str = "leak_guard_access_denied";
pub const LEAK_GUARD_BFE_UNAVAILABLE: &str = "leak_guard_bfe_unavailable";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilterFamily {
    V4,
    V6,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilterAction {
    Permit,
    Block,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    Udp,
    Tcp,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ipv4Net {
    pub octets: [u8; 4],
    pub prefix: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ipv6Net {
    pub octets: [u8; 16],
    pub prefix: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FilterMatch {
    AppId,
    Loopback,
    LocalTun(Ipv4Net),
    RemotePort { transport: Transport, port: u16 },
    RemoteV4(Ipv4Net),
    RemoteV6(Ipv6Net),
    DhcpV4,
    DhcpV6,
    Unconditional,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedFilter {
    pub weight: u8,
    pub family: FilterFamily,
    pub action: FilterAction,
    /// 普通 permit，不清除其他子层已有的阻断。
    pub clears_action_right: bool,
    pub match_kind: FilterMatch,
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeakGuardPlan {
    pub filters: Vec<PlannedFilter>,
    pub tun_cidrs: Vec<Ipv4Net>,
}

fn filter_name(detail: &str) -> String {
    format!("{FILTER_NAME_PREFIX} {detail}")
}

fn push_pair(
    filters: &mut Vec<PlannedFilter>,
    weight: u8,
    action: FilterAction,
    kind: FilterMatch,
    detail: &str,
) {
    for family in [FilterFamily::V4, FilterFamily::V6] {
        let family_label = match family {
            FilterFamily::V4 => "v4",
            FilterFamily::V6 => "v6",
        };
        filters.push(PlannedFilter {
            weight,
            family,
            action,
            clears_action_right: false,
            match_kind: kind.clone(),
            name: filter_name(&format!("{detail} {family_label}")),
        });
    }
}

/// 从候选配置只读 TUN 入站的 IPv4 网段。没有 TUN 入站或没有 IPv4 网段时失败。
pub fn parse_tun_ipv4_cidrs(config_json: &str) -> Result<Vec<Ipv4Net>, String> {
    let value: Value = serde_json::from_str(config_json)
        .map_err(|_| LEAK_GUARD_NO_TUN.to_string())?;
    let inbounds = value
        .get("inbounds")
        .and_then(|item| item.as_array())
        .ok_or_else(|| LEAK_GUARD_NO_TUN.to_string())?;
    let tun = inbounds
        .iter()
        .find(|item| item.get("type").and_then(|kind| kind.as_str()) == Some("tun"))
        .ok_or_else(|| LEAK_GUARD_NO_TUN.to_string())?;
    let addresses = tun
        .get("address")
        .and_then(|item| item.as_array())
        .ok_or_else(|| LEAK_GUARD_NO_TUN.to_string())?;
    let mut cidrs = Vec::new();
    for address in addresses {
        let Some(text) = address.as_str() else {
            continue;
        };
        if text.contains(':') {
            continue;
        }
        if let Some(net) = parse_ipv4_cidr(text) {
            cidrs.push(net);
        }
    }
    if cidrs.is_empty() {
        return Err(LEAK_GUARD_NO_TUN.to_string());
    }
    Ok(cidrs)
}

pub fn parse_ipv4_cidr(text: &str) -> Option<Ipv4Net> {
    let (addr, prefix_text) = text.trim().split_once('/')?;
    let prefix: u8 = prefix_text.parse().ok()?;
    if prefix > 32 {
        return None;
    }
    let ip: Ipv4Addr = addr.parse().ok()?;
    let raw = u32::from(ip);
    let mask = if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    };
    let network = Ipv4Addr::from(raw & mask);
    Some(Ipv4Net {
        octets: network.octets(),
        prefix,
    })
}

/// `FWP_V4_ADDR_AND_MASK` 的地址和掩码都是主机序数值。
/// 不是把这个 `u32` 的内存字节当作网络序。
pub fn fwp_v4_addr_and_mask(net: &Ipv4Net) -> (u32, u32) {
    let addr = u32::from_be_bytes(net.octets);
    let mask = if net.prefix == 0 {
        0
    } else {
        u32::MAX << (32 - net.prefix)
    };
    (addr, mask)
}

/// 回环标志字段用 `FWP_MATCH_FLAGS_ALL_SET`。其余条件用 `FWP_MATCH_EQUAL`。
pub fn filter_condition_match_type(kind: &FilterMatch) -> i32 {
    match kind {
        FilterMatch::Loopback => loopback_match_type(),
        _ => equal_match_type(),
    }
}

fn loopback_match_type() -> i32 {
    #[cfg(windows)]
    {
        wfp::FWP_MATCH_FLAGS_ALL_SET
    }
    #[cfg(not(windows))]
    {
        6
    }
}

fn equal_match_type() -> i32 {
    #[cfg(windows)]
    {
        wfp::FWP_MATCH_EQUAL
    }
    #[cfg(not(windows))]
    {
        0
    }
}

fn ipv4(octets: [u8; 4], prefix: u8) -> Ipv4Net {
    parse_ipv4_cidr(&format!(
        "{}.{}.{}.{}/{}",
        octets[0], octets[1], octets[2], octets[3], prefix
    ))
    .expect("static cidr")
}

fn ipv6(segments: [u16; 8], prefix: u8) -> Ipv6Net {
    let mut octets = [0u8; 16];
    for (index, segment) in segments.into_iter().enumerate() {
        let bytes = segment.to_be_bytes();
        octets[index * 2] = bytes[0];
        octets[index * 2 + 1] = bytes[1];
    }
    Ipv6Net { octets, prefix }
}

/// 规格 → 过滤器清单。顺序即同一 sublayer 内从高权重到低权重。
pub fn plan_leak_guard(config_json: &str) -> Result<LeakGuardPlan, String> {
    let tun_cidrs = parse_tun_ipv4_cidrs(config_json)?;
    let mut filters = Vec::new();

    push_pair(
        &mut filters,
        15,
        FilterAction::Permit,
        FilterMatch::AppId,
        "permit core",
    );
    push_pair(
        &mut filters,
        14,
        FilterAction::Permit,
        FilterMatch::Loopback,
        "permit loopback",
    );
    for cidr in &tun_cidrs {
        filters.push(PlannedFilter {
            weight: 13,
            family: FilterFamily::V4,
            action: FilterAction::Permit,
            clears_action_right: false,
            match_kind: FilterMatch::LocalTun(cidr.clone()),
            name: filter_name("permit tun v4"),
        });
    }
    for transport in [Transport::Udp, Transport::Tcp] {
        let label = match transport {
            Transport::Udp => "udp",
            Transport::Tcp => "tcp",
        };
        push_pair(
            &mut filters,
            12,
            FilterAction::Block,
            FilterMatch::RemotePort {
                transport,
                port: 53,
            },
            &format!("block dns {label}"),
        );
    }

    let private_v4 = [
        ipv4([10, 0, 0, 0], 8),
        ipv4([172, 16, 0, 0], 12),
        ipv4([192, 168, 0, 0], 16),
        ipv4([169, 254, 0, 0], 16),
        ipv4([224, 0, 0, 0], 4),
        ipv4([255, 255, 255, 255], 32),
    ];
    for net in private_v4 {
        filters.push(PlannedFilter {
            weight: 11,
            family: FilterFamily::V4,
            action: FilterAction::Permit,
            clears_action_right: false,
            match_kind: FilterMatch::RemoteV4(net),
            name: filter_name("permit private v4"),
        });
    }
    let private_v6 = [
        ipv6([0xfe80, 0, 0, 0, 0, 0, 0, 0], 10),
        ipv6([0xfc00, 0, 0, 0, 0, 0, 0, 0], 7),
        ipv6([0xff00, 0, 0, 0, 0, 0, 0, 0], 8),
    ];
    for net in private_v6 {
        filters.push(PlannedFilter {
            weight: 11,
            family: FilterFamily::V6,
            action: FilterAction::Permit,
            clears_action_right: false,
            match_kind: FilterMatch::RemoteV6(net),
            name: filter_name("permit private v6"),
        });
    }

    filters.push(PlannedFilter {
        weight: 10,
        family: FilterFamily::V4,
        action: FilterAction::Permit,
        clears_action_right: false,
        match_kind: FilterMatch::DhcpV4,
        name: filter_name("permit dhcp v4"),
    });
    filters.push(PlannedFilter {
        weight: 10,
        family: FilterFamily::V6,
        action: FilterAction::Permit,
        clears_action_right: false,
        match_kind: FilterMatch::DhcpV6,
        name: filter_name("permit dhcpv6 v6"),
    });
    push_pair(
        &mut filters,
        0,
        FilterAction::Block,
        FilterMatch::Unconditional,
        "block other",
    );

    Ok(LeakGuardPlan { filters, tun_cidrs })
}

pub fn map_engine_error(code: u32) -> String {
    const RPC_S_SERVER_UNAVAILABLE: u32 = 1722;
    const ERROR_SERVICE_NOT_ACTIVE: u32 = 1062;
    const FWP_E_TIMEOUT: u32 = 0x8032_0012;
    if code == 5 {
        return LEAK_GUARD_ACCESS_DENIED.to_string();
    }
    if code == RPC_S_SERVER_UNAVAILABLE || code == ERROR_SERVICE_NOT_ACTIVE || code == FWP_E_TIMEOUT
    {
        return LEAK_GUARD_BFE_UNAVAILABLE.to_string();
    }
    format!("leak_guard_wfp_{code:#x}")
}

struct EngineSlot {
    #[cfg(windows)]
    handle: usize,
    #[cfg(windows)]
    filter_ids: Vec<u64>,
    #[cfg(not(windows))]
    _private: (),
}

#[cfg(windows)]
unsafe impl Send for EngineSlot {}

fn engine_slot() -> &'static Mutex<EngineSlot> {
    use std::sync::OnceLock;
    static SLOT: OnceLock<Mutex<EngineSlot>> = OnceLock::new();
    SLOT.get_or_init(|| {
        Mutex::new(EngineSlot {
            #[cfg(windows)]
            handle: 0,
            #[cfg(windows)]
            filter_ids: Vec::new(),
            #[cfg(not(windows))]
            _private: (),
        })
    })
}

/// 按配置武装。失败时已有会话保持原样。
pub fn arm_from_config(config_json: &str, core_exe: &Path) -> Result<(), String> {
    let plan = plan_leak_guard(config_json)?;
    install_plan(&plan, core_exe)
}

pub fn disarm() -> Result<(), String> {
    #[cfg(windows)]
    {
        disarm_windows()
    }
    #[cfg(not(windows))]
    {
        Ok(())
    }
}

/// 供 PanicHook 使用的非阻塞解除：若 `engine_slot` 已被当前或其它线程持有，
/// 跳过显式关闭，让进程立即 abort 由操作系统回收动态 WFP 会话。
pub fn try_disarm() -> Result<(), String> {
    #[cfg(windows)]
    {
        use wfp::FwpmEngineClose0;
        let Ok(mut slot) = engine_slot().try_lock() else {
            return Ok(());
        };
        if slot.handle == 0 {
            return Ok(());
        }
        let handle = slot.handle as windows_sys::Win32::Foundation::HANDLE;
        slot.handle = 0;
        slot.filter_ids.clear();
        let code = unsafe { FwpmEngineClose0(handle) };
        if code != 0 && !is_stale_wfp_error(code) {
            return Err(map_engine_error(code));
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        Ok(())
    }
}

#[allow(dead_code)]
pub fn is_armed() -> bool {
    #[cfg(windows)]
    {
        engine_slot()
            .lock()
            .map(|slot| slot.handle != 0)
            .unwrap_or(false)
    }
    #[cfg(not(windows))]
    {
        false
    }
}

#[cfg(windows)]
fn is_stale_wfp_error(code: u32) -> bool {
    const ERROR_INVALID_HANDLE: u32 = 6;
    const RPC_S_SERVER_UNAVAILABLE: u32 = 1722;
    const RPC_S_CALL_FAILED: u32 = 1726;
    const RPC_S_CALL_FAILED_DNE: u32 = 1727;
    const FWP_E_SESSION_ABORTED: u32 = 0x8032_0001;
    const FWP_E_INVALID_HANDLE: u32 = 0x8032_0012;
    const FWP_E_NEVER_COMMITTED: u32 = 0x8032_0013;
    matches!(
        code,
        ERROR_INVALID_HANDLE
            | RPC_S_SERVER_UNAVAILABLE
            | RPC_S_CALL_FAILED
            | RPC_S_CALL_FAILED_DNE
            | FWP_E_SESSION_ABORTED
            | FWP_E_INVALID_HANDLE
            | FWP_E_NEVER_COMMITTED
    )
}

#[cfg(not(windows))]
fn install_plan(_plan: &LeakGuardPlan, _core_exe: &Path) -> Result<(), String> {
    Ok(())
}

/// 类型、联合体、常量和 fwpuclnt 入口都来自 windows-sys。
/// 该 crate 只把代码实际引用到的函数写进导入表；类型和常量不产生链接。
/// 测试进程此前在入口加载失败，是因为没有 comctl32 v6 清单（`TaskDialogIndirect`），
/// 不是 WFP 模块缺符号。`FwpmEngineOpen0` 还需要 `Win32_System_Rpc`，否则这个函数不会编进 crate。
#[cfg(windows)]
mod wfp {
    pub use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
        FwpmEngineClose0, FwpmEngineOpen0, FwpmFilterAdd0, FwpmFilterDeleteById0, FwpmFreeMemory0,
        FwpmGetAppIdFromFileName0, FwpmProviderAdd0, FwpmSubLayerAdd0, FwpmTransactionAbort0,
        FwpmTransactionBegin0, FwpmTransactionCommit0, FWPM_ACTION0, FWPM_CONDITION_ALE_APP_ID,
        FWPM_CONDITION_FLAGS, FWPM_CONDITION_IP_LOCAL_ADDRESS, FWPM_CONDITION_IP_LOCAL_PORT,
        FWPM_CONDITION_IP_PROTOCOL, FWPM_CONDITION_IP_REMOTE_ADDRESS, FWPM_CONDITION_IP_REMOTE_PORT,
        FWPM_DISPLAY_DATA0, FWPM_FILTER0, FWPM_FILTER_CONDITION0, FWPM_LAYER_ALE_AUTH_CONNECT_V4,
        FWPM_LAYER_ALE_AUTH_CONNECT_V6, FWPM_PROVIDER0, FWPM_SESSION0, FWPM_SESSION_FLAG_DYNAMIC,
        FWPM_SUBLAYER0, FWP_ACTION_BLOCK, FWP_ACTION_PERMIT, FWP_BYTE_BLOB, FWP_BYTE_BLOB_TYPE,
        FWP_CONDITION_FLAG_IS_LOOPBACK, FWP_CONDITION_VALUE0, FWP_MATCH_EQUAL,
        FWP_MATCH_FLAGS_ALL_SET, FWP_UINT16, FWP_UINT32, FWP_UINT8, FWP_V4_ADDR_AND_MASK,
        FWP_V4_ADDR_MASK, FWP_V6_ADDR_AND_MASK, FWP_V6_ADDR_MASK, FWP_VALUE0,
    };
    pub use windows_sys::Win32::System::Rpc::RPC_C_AUTHN_WINNT;
}

#[cfg(windows)]
fn install_plan(plan: &LeakGuardPlan, core_exe: &Path) -> Result<(), String> {
    use std::ptr::{null, null_mut};
    use windows_sys::core::GUID;
    use windows_sys::Win32::Foundation::HANDLE;
    use wfp::{
        FwpmEngineClose0, FwpmEngineOpen0, FwpmFilterDeleteById0, FwpmTransactionAbort0,
        FwpmTransactionBegin0, FwpmTransactionCommit0, FWPM_SESSION0, FWPM_SESSION_FLAG_DYNAMIC,
        RPC_C_AUTHN_WINNT,
    };

    const PROVIDER_GUID: GUID = GUID::from_u128(0x6e1a_0c31_4b7e_4a2d_9c55_4c61_794e_6574);
    const SUBLAYER_GUID: GUID = GUID::from_u128(0x6e1a_0c32_4b7e_4a2d_9c55_4c61_794e_6574);
    const FWP_E_ALREADY_EXISTS: u32 = 0x8032_0009;

    if !core_exe.is_file() {
        return Err("leak_guard_core_path".to_string());
    }

    let mut slot = engine_slot()
        .lock()
        .map_err(|_| "leak_guard_lock".to_string())?;

    let mut retried_stale = false;
    loop {
        let opened_now = slot.handle == 0;
        if opened_now {
            let mut session: FWPM_SESSION0 = unsafe { std::mem::zeroed() };
            session.flags = FWPM_SESSION_FLAG_DYNAMIC;
            let mut handle: HANDLE = null_mut();
            let code = unsafe {
                FwpmEngineOpen0(
                    null(),
                    RPC_C_AUTHN_WINNT,
                    null(),
                    &session,
                    &mut handle,
                )
            };
            if code != 0 {
                return Err(map_engine_error(code));
            }
            slot.handle = handle as usize;
            if let Err(error) = add_base_objects(handle, PROVIDER_GUID, SUBLAYER_GUID) {
                unsafe {
                    FwpmEngineClose0(handle);
                }
                slot.handle = 0;
                return Err(error);
            }
            let _ = FWP_E_ALREADY_EXISTS;
        }

        let handle = slot.handle as windows_sys::Win32::Foundation::HANDLE;
        let close_if_opened = |slot: &mut EngineSlot| {
            if opened_now && slot.handle != 0 {
                unsafe {
                    FwpmEngineClose0(slot.handle as windows_sys::Win32::Foundation::HANDLE);
                }
                slot.handle = 0;
                slot.filter_ids.clear();
            }
        };

        let app_id = match app_id_from_path(core_exe) {
            Ok(id) => id,
            Err(err) => {
                close_if_opened(&mut slot);
                return Err(err);
            }
        };
        let begin = unsafe { FwpmTransactionBegin0(handle, 0) };
        if begin != 0 {
            free_app_id(app_id);
            if !opened_now && !retried_stale && is_stale_wfp_error(begin) {
                unsafe {
                    FwpmEngineClose0(handle);
                }
                slot.handle = 0;
                slot.filter_ids.clear();
                retried_stale = true;
                continue;
            }
            close_if_opened(&mut slot);
            return Err(map_engine_error(begin));
        }

        let mut new_ids = Vec::with_capacity(plan.filters.len());
        let add_result = (|| {
            for spec in &plan.filters {
                let id = add_one_filter(handle, spec, SUBLAYER_GUID, app_id)?;
                new_ids.push(id);
            }
            Ok::<(), String>(())
        })();

        if let Err(error) = add_result {
            unsafe {
                FwpmTransactionAbort0(handle);
            }
            free_app_id(app_id);
            close_if_opened(&mut slot);
            return Err(error);
        }

        for id in &slot.filter_ids {
            let deleted = unsafe { FwpmFilterDeleteById0(handle, *id) };
            if deleted != 0 && deleted != 0x8032_0003 {
                unsafe {
                    FwpmTransactionAbort0(handle);
                }
                free_app_id(app_id);
                close_if_opened(&mut slot);
                return Err(map_engine_error(deleted));
            }
        }

        let committed = unsafe { FwpmTransactionCommit0(handle) };
        free_app_id(app_id);
        if committed != 0 {
            if !opened_now && !retried_stale && is_stale_wfp_error(committed) {
                unsafe {
                    FwpmEngineClose0(handle);
                }
                slot.handle = 0;
                slot.filter_ids.clear();
                retried_stale = true;
                continue;
            }
            close_if_opened(&mut slot);
            return Err(map_engine_error(committed));
        }
        slot.filter_ids = new_ids;
        return Ok(());
    }
}

#[cfg(windows)]
fn add_base_objects(
    handle: windows_sys::Win32::Foundation::HANDLE,
    provider: windows_sys::core::GUID,
    sublayer: windows_sys::core::GUID,
) -> Result<(), String> {
    use std::ptr::null_mut;
    use wfp::{
        FwpmProviderAdd0, FwpmSubLayerAdd0, FwpmTransactionAbort0, FwpmTransactionBegin0,
        FwpmTransactionCommit0, FWPM_DISPLAY_DATA0, FWPM_PROVIDER0, FWPM_SUBLAYER0, FWP_BYTE_BLOB,
    };

    let begin = unsafe { FwpmTransactionBegin0(handle, 0) };
    if begin != 0 {
        return Err(map_engine_error(begin));
    }
    let provider_name = wide("LayNet leak guard");
    let sublayer_name = wide("LayNet leak guard");
    let mut provider_obj: FWPM_PROVIDER0 = unsafe { std::mem::zeroed() };
    provider_obj.providerKey = provider;
    provider_obj.displayData = FWPM_DISPLAY_DATA0 {
        name: provider_name.as_ptr() as *mut u16,
        description: provider_name.as_ptr() as *mut u16,
    };
    provider_obj.providerData = FWP_BYTE_BLOB {
        size: 0,
        data: null_mut(),
    };
    let mut sublayer_obj: FWPM_SUBLAYER0 = unsafe { std::mem::zeroed() };
    sublayer_obj.subLayerKey = sublayer;
    sublayer_obj.displayData = FWPM_DISPLAY_DATA0 {
        name: sublayer_name.as_ptr() as *mut u16,
        description: sublayer_name.as_ptr() as *mut u16,
    };
    sublayer_obj.providerKey = &provider as *const _ as *mut _;
    sublayer_obj.providerData = FWP_BYTE_BLOB {
        size: 0,
        data: null_mut(),
    };
    // 高于多数普通放行，但 permit 不带 CLEAR_ACTION_RIGHT，盖不过已有阻断。
    sublayer_obj.weight = 0xF000;

    let provider_added = unsafe { FwpmProviderAdd0(handle, &provider_obj, null_mut()) };
    if provider_added != 0 && provider_added != 0x8032_0009 {
        unsafe { FwpmTransactionAbort0(handle) };
        return Err(map_engine_error(provider_added));
    }
    let sublayer_added = unsafe { FwpmSubLayerAdd0(handle, &sublayer_obj, null_mut()) };
    if sublayer_added != 0 && sublayer_added != 0x8032_0009 {
        unsafe { FwpmTransactionAbort0(handle) };
        return Err(map_engine_error(sublayer_added));
    }
    let committed = unsafe { FwpmTransactionCommit0(handle) };
    if committed != 0 {
        return Err(map_engine_error(committed));
    }
    Ok(())
}

#[cfg(windows)]
fn add_one_filter(
    handle: windows_sys::Win32::Foundation::HANDLE,
    spec: &PlannedFilter,
    sublayer: windows_sys::core::GUID,
    app_id: *mut wfp::FWP_BYTE_BLOB,
) -> Result<u64, String> {
    use std::ptr::null_mut;
    use wfp::{
        FwpmFilterAdd0, FWPM_ACTION0, FWPM_CONDITION_ALE_APP_ID, FWPM_CONDITION_FLAGS,
        FWPM_CONDITION_IP_LOCAL_ADDRESS, FWPM_CONDITION_IP_LOCAL_PORT,
        FWPM_CONDITION_IP_PROTOCOL, FWPM_CONDITION_IP_REMOTE_ADDRESS,
        FWPM_CONDITION_IP_REMOTE_PORT, FWPM_DISPLAY_DATA0, FWPM_FILTER0,
        FWPM_FILTER_CONDITION0, FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6,
        FWP_ACTION_BLOCK, FWP_ACTION_PERMIT, FWP_BYTE_BLOB, FWP_BYTE_BLOB_TYPE,
        FWP_CONDITION_FLAG_IS_LOOPBACK, FWP_CONDITION_VALUE0, FWP_MATCH_EQUAL, FWP_UINT16,
        FWP_UINT32, FWP_UINT8, FWP_V4_ADDR_AND_MASK, FWP_V4_ADDR_MASK, FWP_V6_ADDR_AND_MASK,
        FWP_V6_ADDR_MASK, FWP_VALUE0,
    };

    let name = wide(&spec.name);
    let layer = match spec.family {
        FilterFamily::V4 => FWPM_LAYER_ALE_AUTH_CONNECT_V4,
        FilterFamily::V6 => FWPM_LAYER_ALE_AUTH_CONNECT_V6,
    };
    let mut weight: FWP_VALUE0 = unsafe { std::mem::zeroed() };
    weight.r#type = FWP_UINT8;
    weight.Anonymous.uint8 = spec.weight;
    let mut action: FWPM_ACTION0 = unsafe { std::mem::zeroed() };
    action.r#type = match spec.action {
        FilterAction::Permit => FWP_ACTION_PERMIT,
        FilterAction::Block => FWP_ACTION_BLOCK,
    };

    let mut v4_masks: Vec<FWP_V4_ADDR_AND_MASK> = Vec::new();
    let mut v6_masks: Vec<FWP_V6_ADDR_AND_MASK> = Vec::new();
    let mut conditions: Vec<FWPM_FILTER_CONDITION0> = Vec::new();

    fn push_u8(
        conditions: &mut Vec<FWPM_FILTER_CONDITION0>,
        field: windows_sys::core::GUID,
        value: u8,
    ) {
        let mut condition_value: FWP_CONDITION_VALUE0 = unsafe { std::mem::zeroed() };
        condition_value.r#type = FWP_UINT8;
        condition_value.Anonymous.uint8 = value;
        conditions.push(FWPM_FILTER_CONDITION0 {
            fieldKey: field,
            matchType: FWP_MATCH_EQUAL,
            conditionValue: condition_value,
        });
    }
    fn push_u16(
        conditions: &mut Vec<FWPM_FILTER_CONDITION0>,
        field: windows_sys::core::GUID,
        value: u16,
    ) {
        let mut condition_value: FWP_CONDITION_VALUE0 = unsafe { std::mem::zeroed() };
        condition_value.r#type = FWP_UINT16;
        condition_value.Anonymous.uint16 = value;
        conditions.push(FWPM_FILTER_CONDITION0 {
            fieldKey: field,
            matchType: FWP_MATCH_EQUAL,
            conditionValue: condition_value,
        });
    }

    match &spec.match_kind {
        FilterMatch::AppId => {
            let mut condition_value: FWP_CONDITION_VALUE0 = unsafe { std::mem::zeroed() };
            condition_value.r#type = FWP_BYTE_BLOB_TYPE;
            condition_value.Anonymous.byteBlob = app_id;
            conditions.push(FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_ALE_APP_ID,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: condition_value,
            });
        }
        FilterMatch::Loopback => {
            let mut condition_value: FWP_CONDITION_VALUE0 = unsafe { std::mem::zeroed() };
            condition_value.r#type = FWP_UINT32;
            condition_value.Anonymous.uint32 = FWP_CONDITION_FLAG_IS_LOOPBACK;
            conditions.push(FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_FLAGS,
                matchType: filter_condition_match_type(&FilterMatch::Loopback),
                conditionValue: condition_value,
            });
        }
        FilterMatch::LocalTun(net) | FilterMatch::RemoteV4(net) => {
            // 地址和掩码都用主机序（FWP_V4_ADDR_AND_MASK）。
            let (addr, mask) = fwp_v4_addr_and_mask(net);
            v4_masks.push(FWP_V4_ADDR_AND_MASK { addr, mask });
            let field = match &spec.match_kind {
                FilterMatch::LocalTun(_) => FWPM_CONDITION_IP_LOCAL_ADDRESS,
                _ => FWPM_CONDITION_IP_REMOTE_ADDRESS,
            };
            let mut condition_value: FWP_CONDITION_VALUE0 = unsafe { std::mem::zeroed() };
            condition_value.r#type = FWP_V4_ADDR_MASK;
            condition_value.Anonymous.v4AddrMask = v4_masks.as_mut_ptr();
            conditions.push(FWPM_FILTER_CONDITION0 {
                fieldKey: field,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: condition_value,
            });
        }
        FilterMatch::RemoteV6(net) => {
            v6_masks.push(FWP_V6_ADDR_AND_MASK {
                addr: net.octets,
                prefixLength: net.prefix,
            });
            let mut condition_value: FWP_CONDITION_VALUE0 = unsafe { std::mem::zeroed() };
            condition_value.r#type = FWP_V6_ADDR_MASK;
            condition_value.Anonymous.v6AddrMask = v6_masks.as_mut_ptr();
            conditions.push(FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: condition_value,
            });
        }
        FilterMatch::RemotePort { transport, port } => {
            push_u8(
                &mut conditions,
                FWPM_CONDITION_IP_PROTOCOL,
                match transport {
                    Transport::Tcp => 6,
                    Transport::Udp => 17,
                },
            );
            push_u16(&mut conditions, FWPM_CONDITION_IP_REMOTE_PORT, *port);
        }
        FilterMatch::DhcpV4 => {
            push_u8(&mut conditions, FWPM_CONDITION_IP_PROTOCOL, 17);
            push_u16(&mut conditions, FWPM_CONDITION_IP_LOCAL_PORT, 68);
            push_u16(&mut conditions, FWPM_CONDITION_IP_REMOTE_PORT, 67);
        }
        FilterMatch::DhcpV6 => {
            push_u8(&mut conditions, FWPM_CONDITION_IP_PROTOCOL, 17);
            push_u16(&mut conditions, FWPM_CONDITION_IP_LOCAL_PORT, 546);
            push_u16(&mut conditions, FWPM_CONDITION_IP_REMOTE_PORT, 547);
        }
        FilterMatch::Unconditional => {}
    }

    if spec.clears_action_right {
        return Err("leak_guard_clear_action_right".to_string());
    }

    let mut filter: FWPM_FILTER0 = unsafe { std::mem::zeroed() };
    filter.displayData = FWPM_DISPLAY_DATA0 {
        name: name.as_ptr() as *mut u16,
        description: name.as_ptr() as *mut u16,
    };
    filter.flags = 0;
    filter.providerData = FWP_BYTE_BLOB {
        size: 0,
        data: null_mut(),
    };
    filter.layerKey = layer;
    filter.subLayerKey = sublayer;
    filter.weight = weight;
    filter.numFilterConditions = conditions.len() as u32;
    filter.filterCondition = if conditions.is_empty() {
        null_mut()
    } else {
        conditions.as_mut_ptr()
    };
    filter.action = action;

    let mut id = 0u64;
    let code = unsafe { FwpmFilterAdd0(handle, &filter, null_mut(), &mut id) };
    if code != 0 {
        return Err(map_engine_error(code));
    }
    Ok(id)
}

#[cfg(windows)]
fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

#[cfg(windows)]
fn app_id_from_path(
    core_exe: &Path,
) -> Result<*mut wfp::FWP_BYTE_BLOB, String> {
    use std::os::windows::ffi::OsStrExt;
    use std::ptr::null_mut;
    use wfp::FwpmGetAppIdFromFileName0;

    let wide_path: Vec<u16> = core_exe
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let mut app_id = null_mut();
    let code = unsafe { FwpmGetAppIdFromFileName0(wide_path.as_ptr(), &mut app_id) };
    if code != 0 || app_id.is_null() {
        return Err(map_engine_error(if code == 0 { 5 } else { code }));
    }
    Ok(app_id)
}

#[cfg(windows)]
fn free_app_id(app_id: *mut wfp::FWP_BYTE_BLOB) {
    use wfp::FwpmFreeMemory0;
    if !app_id.is_null() {
        let mut ptr = app_id as *mut core::ffi::c_void;
        unsafe { FwpmFreeMemory0(&mut ptr) };
    }
}

#[cfg(windows)]
fn disarm_windows() -> Result<(), String> {
    use wfp::FwpmEngineClose0;

    let mut slot = engine_slot()
        .lock()
        .map_err(|_| "leak_guard_lock".to_string())?;
    if slot.handle == 0 {
        return Ok(());
    }
    let handle = slot.handle as windows_sys::Win32::Foundation::HANDLE;
    slot.handle = 0;
    slot.filter_ids.clear();
    let code = unsafe { FwpmEngineClose0(handle) };
    if code != 0 && !is_stale_wfp_error(code) {
        return Err(map_engine_error(code));
    }
    Ok(())
}

/// 解析 `proxy` 选择组。锁定出口时要求 tag 就在候选里，且对应出站必须是具体代理出站。
pub fn selector_contains_tag(config_json: &str, tag: &str) -> bool {
    let Ok(value) = serde_json::from_str::<Value>(config_json) else {
        return false;
    };
    let Some(outbounds) = value.get("outbounds").and_then(|item| item.as_array()) else {
        return false;
    };
    let Some(selector) = outbounds.iter().find(|item| {
        item.get("type").and_then(|kind| kind.as_str()) == Some("selector")
            && item.get("tag").and_then(|name| name.as_str()) == Some("proxy")
    }) else {
        return false;
    };
    selector
        .get("outbounds")
        .and_then(|item| item.as_array())
        .is_some_and(|list| list.iter().any(|item| item.as_str() == Some(tag)))
}

pub fn validate_exit_lock(config_json: &str, selected_tag: Option<&str>) -> Result<(), String> {
    let tag = selected_tag.unwrap_or("").trim();
    if tag.is_empty() || tag == "auto" || tag == "direct" {
        return Err("exit_lock_not_concrete".to_string());
    }
    if !selector_contains_tag(config_json, tag) {
        return Err("exit_lock_missing_tag".to_string());
    }
    let Ok(value) = serde_json::from_str::<Value>(config_json) else {
        return Err("exit_lock_missing_tag".to_string());
    };
    let Some(outbounds) = value.get("outbounds").and_then(|item| item.as_array()) else {
        return Err("exit_lock_missing_tag".to_string());
    };
    let Some(target) = outbounds
        .iter()
        .find(|item| item.get("tag").and_then(|name| name.as_str()) == Some(tag))
    else {
        return Err("exit_lock_invalid_outbound".to_string());
    };
    let kind = target
        .get("type")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim();
    if kind.is_empty()
        || matches!(
            kind,
            "direct" | "selector" | "urltest" | "block" | "dns"
        )
    {
        return Err("exit_lock_invalid_outbound".to_string());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tun_config(address: &str) -> String {
        format!(
            r#"{{"inbounds":[{{"type":"mixed","listen":"127.0.0.1","listen_port":7890}},{{"type":"tun","address":[{address}]}}]}}"#
        )
    }

    #[test]
    fn filter_plan_orders_weights_and_blocks_both_families() {
        let plan = plan_leak_guard(&tun_config(r#""198.18.0.1/30""#)).unwrap();
        assert!(plan
            .filters
            .windows(2)
            .all(|pair| pair[0].weight >= pair[1].weight));
        assert!(plan.filters.iter().all(|item| item.name.starts_with(FILTER_NAME_PREFIX)));
        assert!(plan.filters.iter().all(|item| !item.clears_action_right));
        assert_eq!(plan.filters[0].weight, 15);
        assert_eq!(plan.filters[0].match_kind, FilterMatch::AppId);
        assert_eq!(plan.filters[0].family, FilterFamily::V4);
        assert_eq!(plan.filters[1].family, FilterFamily::V6);
        assert!(plan.filters.iter().any(|item| {
            item.weight == 12
                && item.action == FilterAction::Block
                && item.match_kind
                    == FilterMatch::RemotePort {
                        transport: Transport::Udp,
                        port: 53,
                    }
                && item.family == FilterFamily::V4
        }));
        assert!(plan.filters.iter().any(|item| {
            item.weight == 12
                && item.match_kind
                    == FilterMatch::RemotePort {
                        transport: Transport::Tcp,
                        port: 53,
                    }
                && item.family == FilterFamily::V6
        }));
        let blocks: Vec<_> = plan
            .filters
            .iter()
            .filter(|item| item.weight == 0)
            .collect();
        assert_eq!(blocks.len(), 2);
        assert_eq!(blocks[0].family, FilterFamily::V4);
        assert_eq!(blocks[1].family, FilterFamily::V6);
        assert!(blocks.iter().all(|item| item.action == FilterAction::Block
            && item.match_kind == FilterMatch::Unconditional));
        assert_eq!(plan.tun_cidrs.len(), 1);
        assert_eq!(plan.tun_cidrs[0].octets, [198, 18, 0, 0]);
        assert_eq!(plan.tun_cidrs[0].prefix, 30);
        assert!(plan.filters.iter().any(|item| {
            item.weight == 13
                && item.family == FilterFamily::V4
                && item.match_kind
                    == FilterMatch::LocalTun(Ipv4Net {
                        octets: [198, 18, 0, 0],
                        prefix: 30,
                    })
        }));
        assert!(plan.filters.iter().any(|item| matches!(
            &item.match_kind,
            FilterMatch::RemoteV4(net) if net.octets == [10, 0, 0, 0] && net.prefix == 8
        )));
        assert!(plan.filters.iter().any(|item| matches!(
            &item.match_kind,
            FilterMatch::RemoteV6(net) if net.prefix == 10 && net.octets[0] == 0xfe && net.octets[1] == 0x80
        )));
        assert!(plan.filters.iter().any(|item| item.match_kind == FilterMatch::DhcpV4));
        assert!(plan.filters.iter().any(|item| item.match_kind == FilterMatch::DhcpV6));
    }

    #[test]
    fn missing_tun_inbound_fails_the_plan() {
        let err = plan_leak_guard(r#"{"inbounds":[{"type":"mixed"}]}"#).unwrap_err();
        assert_eq!(err, LEAK_GUARD_NO_TUN);
        let ipv6_only = plan_leak_guard(&tun_config(r#""fd00::1/64""#)).unwrap_err();
        assert_eq!(ipv6_only, LEAK_GUARD_NO_TUN);
    }

    #[test]
    fn engine_errors_are_stable_codes_without_paths() {
        assert_eq!(map_engine_error(5), LEAK_GUARD_ACCESS_DENIED);
        assert_eq!(map_engine_error(1722), LEAK_GUARD_BFE_UNAVAILABLE);
        assert_eq!(map_engine_error(1062), LEAK_GUARD_BFE_UNAVAILABLE);
        let other = map_engine_error(0x8032_0001);
        assert!(other.starts_with("leak_guard_wfp_"));
        assert!(!other.contains('\\'));
        assert!(!other.contains("198.18"));
    }

    #[test]
    fn exit_lock_requires_a_concrete_selector_member() {
        let config = r#"{"outbounds":[{"type":"selector","tag":"proxy","outbounds":["auto","node-a","fake-direct","direct"],"default":"node-a"},{"type":"trojan","tag":"node-a"},{"type":"direct","tag":"fake-direct"}]}"#;
        assert!(validate_exit_lock(config, Some("node-a")).is_ok());
        assert!(validate_exit_lock(config, Some("auto")).is_err());
        assert!(validate_exit_lock(config, Some("direct")).is_err());
        assert_eq!(
            validate_exit_lock(config, Some("fake-direct")),
            Err("exit_lock_invalid_outbound".to_string())
        );
        assert!(validate_exit_lock(config, Some("missing")).is_err());
        assert!(validate_exit_lock(config, None).is_err());
    }

    #[test]
    fn fwp_v4_addr_and_mask_is_host_order() {
        let cases = [
            ([10u8, 0, 0, 0], 8u8, 0x0A00_0000u32, 0xFF00_0000u32),
            ([172, 16, 0, 0], 12, 0xAC10_0000, 0xFFF0_0000),
            ([192, 168, 0, 0], 16, 0xC0A8_0000, 0xFFFF_0000),
            ([169, 254, 0, 0], 16, 0xA9FE_0000, 0xFFFF_0000),
            ([224, 0, 0, 0], 4, 0xE000_0000, 0xF000_0000),
            ([198, 18, 0, 0], 30, 0xC612_0000, 0xFFFF_FFFC),
            ([255, 255, 255, 255], 32, 0xFFFF_FFFF, 0xFFFF_FFFF),
        ];
        for (octets, prefix, addr, mask) in cases {
            assert_eq!(
                fwp_v4_addr_and_mask(&Ipv4Net { octets, prefix }),
                (addr, mask)
            );
        }
        assert_eq!(
            fwp_v4_addr_and_mask(&Ipv4Net {
                octets: [1, 2, 3, 4],
                prefix: 0,
            })
            .1,
            0
        );
    }

    #[test]
    fn loopback_condition_uses_flags_all_set() {
        assert_eq!(filter_condition_match_type(&FilterMatch::Loopback), 6);
        assert_eq!(filter_condition_match_type(&FilterMatch::AppId), 0);
        assert_eq!(filter_condition_match_type(&FilterMatch::Unconditional), 0);
        assert_eq!(
            filter_condition_match_type(&FilterMatch::RemotePort {
                transport: Transport::Udp,
                port: 53,
            }),
            0
        );
        #[cfg(windows)]
        {
            assert_eq!(
                filter_condition_match_type(&FilterMatch::Loopback),
                super::wfp::FWP_MATCH_FLAGS_ALL_SET
            );
            assert_eq!(
                filter_condition_match_type(&FilterMatch::AppId),
                super::wfp::FWP_MATCH_EQUAL
            );
        }
    }
}
