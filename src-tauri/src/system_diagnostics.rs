use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

#[cfg(windows)]
use std::time::Duration;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

const MAX_CONCURRENT_GROUPS: usize = 2;
const MAX_HOSTS_BYTES: usize = 2 * 1024 * 1024;
const MAX_HOSTS_LINES: usize = 50_000;
const MAX_CONFLICT_LINES: usize = 50;
const MAX_ADAPTERS: usize = 64;
const MAX_DNS_PER_ADAPTER: usize = 16;
const MAX_LISTENERS: usize = 64;
const MAX_CERTS_PER_STORE: usize = 2_000;
const MAX_CERT_DER_BYTES: usize = 64 * 1024;
#[cfg(windows)]
const MAX_TOOL_OUTPUT_BYTES: u64 = 64 * 1024;
#[cfg(windows)]
const MAX_TABLE_RETRIES: usize = 4;
#[cfg(windows)]
const MAX_ADAPTER_BUF_BYTES: usize = 4 * 1024 * 1024;
#[cfg(windows)]
const MAX_TCP_TABLE_BUF_BYTES: usize = 8 * 1024 * 1024;
const TARGET_PORTS: [u16; 2] = [7890, 9090];

struct DiagLimiter {
    active_global: AtomicUsize,
    busy_flags: [AtomicBool; 8],
}

impl DiagLimiter {
    const fn new() -> Self {
        Self {
            active_global: AtomicUsize::new(0),
            busy_flags: [
                AtomicBool::new(false),
                AtomicBool::new(false),
                AtomicBool::new(false),
                AtomicBool::new(false),
                AtomicBool::new(false),
                AtomicBool::new(false),
                AtomicBool::new(false),
                AtomicBool::new(false),
            ],
        }
    }

    fn try_acquire(
        &self,
        group: DiagnosticGroup,
        max_global: usize,
    ) -> Result<GroupFlightGuard<'_>, DiagnosticReasonCode> {
        let idx = group.index();
        if self.busy_flags[idx]
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return Err(DiagnosticReasonCode::Busy);
        }

        let mut current = self.active_global.load(Ordering::SeqCst);
        loop {
            if current >= max_global {
                self.busy_flags[idx].store(false, Ordering::SeqCst);
                return Err(DiagnosticReasonCode::Busy);
            }
            match self.active_global.compare_exchange_weak(
                current,
                current + 1,
                Ordering::SeqCst,
                Ordering::SeqCst,
            ) {
                Ok(_) => {
                    return Ok(GroupFlightGuard {
                        limiter: self,
                        group,
                    });
                }
                Err(observed) => current = observed,
            }
        }
    }
}

static GLOBAL_LIMITER: DiagLimiter = DiagLimiter::new();

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DiagnosticGroup {
    Proxy,
    Ports,
    Adapters,
    Hosts,
    Time,
    Certs,
    System,
    Security,
}

impl DiagnosticGroup {
    fn index(self) -> usize {
        match self {
            Self::Proxy => 0,
            Self::Ports => 1,
            Self::Adapters => 2,
            Self::Hosts => 3,
            Self::Time => 4,
            Self::Certs => 5,
            Self::System => 6,
            Self::Security => 7,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum GroupReadStatus {
    Ok,
    Partial,
    Unavailable,
    #[cfg_attr(windows, allow(dead_code))]
    Unsupported,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DiagnosticReasonCode {
    AccessDenied,
    Timeout,
    Truncated,
    ParseError,
    SourceMissing,
    ServiceStopped,
    Busy,
    #[cfg_attr(windows, allow(dead_code))]
    UnsupportedPlatform,
    IoError,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DiagnosticGroupEnvelope {
    pub group: DiagnosticGroup,
    pub sampled_at: u64,
    pub read_status: GroupReadStatus,
    pub reason_code: Option<DiagnosticReasonCode>,
    pub summary: Option<serde_json::Value>,
    pub queue_wait_ms: u64,
    pub duration_ms: u64,
}

struct GroupFlightGuard<'a> {
    limiter: &'a DiagLimiter,
    group: DiagnosticGroup,
}

impl Drop for GroupFlightGuard<'_> {
    fn drop(&mut self) {
        self.limiter.active_global.fetch_sub(1, Ordering::SeqCst);
        self.limiter.busy_flags[self.group.index()].store(false, Ordering::SeqCst);
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn make_envelope<T: Serialize>(
    group: DiagnosticGroup,
    read_status: GroupReadStatus,
    reason_code: Option<DiagnosticReasonCode>,
    summary: Option<T>,
    queue_wait_ms: u64,
    duration_ms: u64,
) -> DiagnosticGroupEnvelope {
    let val = summary.and_then(|s| serde_json::to_value(s).ok());
    let (final_status, final_reason) = if val.is_none()
        && matches!(read_status, GroupReadStatus::Ok | GroupReadStatus::Partial)
    {
        (GroupReadStatus::Unavailable, Some(DiagnosticReasonCode::IoError))
    } else {
        (read_status, reason_code)
    };
    DiagnosticGroupEnvelope {
        group,
        sampled_at: now_ms(),
        read_status: final_status,
        reason_code: final_reason,
        summary: val,
        queue_wait_ms,
        duration_ms,
    }
}

// ---------- A2: Proxy ----------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProxyTargetKind {
    LaynetEndpoint,
    OtherLoopback,
    ExternalTarget,
    Unset,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProxySchemeCategory {
    Http,
    Https,
    Socks,
    Mixed,
    None,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProxyProtocolTarget {
    pub protocol: String,
    pub target_kind: ProxyTargetKind,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProxyEnvEntry {
    pub set: bool,
    pub target_kind: ProxyTargetKind,
    pub scheme_category: ProxySchemeCategory,
    pub has_credentials: bool,
    pub has_protocol_map: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NoProxyEnvEntry {
    pub set: bool,
    pub entry_count: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProxyEnvSummary {
    pub http_proxy: ProxyEnvEntry,
    pub https_proxy: ProxyEnvEntry,
    pub all_proxy: ProxyEnvEntry,
    pub no_proxy: NoProxyEnvEntry,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WininetSummary {
    pub status: GroupReadStatus,
    pub reason_code: Option<DiagnosticReasonCode>,
    pub flags_readable: bool,
    pub manual_enabled: Option<bool>,
    pub manual_target_kind: ProxyTargetKind,
    pub has_credentials: bool,
    pub has_protocol_map: bool,
    pub protocol_targets: Vec<ProxyProtocolTarget>,
    pub scheme_category: ProxySchemeCategory,
    pub bypass_present: Option<bool>,
    pub bypass_count: Option<u32>,
    pub pac_url_configured: Option<bool>,
    pub pac_flag_enabled: Option<bool>,
    pub auto_detect_enabled: Option<bool>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WinhttpSummary {
    pub status: GroupReadStatus,
    pub reason_code: Option<DiagnosticReasonCode>,
    pub access_type: String,
    pub target_kind: ProxyTargetKind,
    pub has_credentials: bool,
    pub has_protocol_map: bool,
    pub scheme_category: ProxySchemeCategory,
    pub bypass_present: Option<bool>,
    pub bypass_count: Option<u32>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UserEnvSummary {
    pub status: GroupReadStatus,
    pub reason_code: Option<DiagnosticReasonCode>,
    pub vars: ProxyEnvSummary,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProxyGroupSummary {
    pub wininet: WininetSummary,
    pub winhttp: WinhttpSummary,
    pub process_env: ProxyEnvSummary,
    pub user_env: UserEnvSummary,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ClassifiedProxy {
    pub target_kind: ProxyTargetKind,
    pub scheme_category: ProxySchemeCategory,
    pub has_credentials: bool,
    pub has_protocol_map: bool,
    pub protocol_targets: Vec<ProxyProtocolTarget>,
}

fn classify_single_endpoint(raw: &str, laynet_port: u16) -> (ProxyTargetKind, ProxySchemeCategory, bool) {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return (ProxyTargetKind::Unset, ProxySchemeCategory::None, false);
    }

    let (scheme, rest) = if let Some((sc, after)) = trimmed.split_once("://") {
        let sc_lower = sc.trim().to_ascii_lowercase();
        let cat = match sc_lower.as_str() {
            "http" => ProxySchemeCategory::Http,
            "https" => ProxySchemeCategory::Https,
            "socks" | "socks4" | "socks4a" | "socks5" | "socks5h" => ProxySchemeCategory::Socks,
            _ => ProxySchemeCategory::Unknown,
        };
        (cat, after)
    } else {
        (ProxySchemeCategory::Http, trimmed)
    };

    // Strip path/query/fragment before inspecting authority for credentials
    let authority = rest
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("")
        .trim();
    if authority.is_empty() {
        return (ProxyTargetKind::Unknown, scheme, false);
    }

    let (has_creds, hostport) = match authority.rsplit_once('@') {
        Some((_creds, hp)) => (true, hp.trim()),
        None => (false, authority),
    };
    if hostport.is_empty() {
        return (ProxyTargetKind::Unknown, scheme, has_creds);
    }

    let (host_lower, port_opt) = if let Some(after_bracket) = hostport.strip_prefix('[') {
        let Some((ipv6_host, tail)) = after_bracket.split_once(']') else {
            return (ProxyTargetKind::Unknown, scheme, has_creds);
        };
        let port = tail
            .strip_prefix(':')
            .and_then(|p| p.parse::<u16>().ok());
        (ipv6_host.trim().to_ascii_lowercase(), port)
    } else if let Some((h, p)) = hostport.rsplit_once(':') {
        if let Ok(port) = p.parse::<u16>() {
            (h.trim().to_ascii_lowercase(), Some(port))
        } else {
            (hostport.trim().to_ascii_lowercase(), None)
        }
    } else {
        (hostport.trim().to_ascii_lowercase(), None)
    };

    if host_lower.is_empty() {
        return (ProxyTargetKind::Unknown, scheme, has_creds);
    }

    // Exact LayNet proxy endpoint: only 127.0.0.1 or localhost (NOT 127.0.0.2 or [::1])
    let is_exact_laynet_host = host_lower == "localhost" || host_lower == "127.0.0.1";
    let is_loopback = is_exact_laynet_host
        || host_lower == "::1"
        || host_lower
            .parse::<Ipv4Addr>()
            .map(|ip| ip.is_loopback())
            .unwrap_or(false)
        || host_lower
            .parse::<Ipv6Addr>()
            .map(|ip| ip.is_loopback())
            .unwrap_or(false);

    let kind = if is_exact_laynet_host && port_opt == Some(laynet_port) {
        ProxyTargetKind::LaynetEndpoint
    } else if is_loopback {
        ProxyTargetKind::OtherLoopback
    } else {
        ProxyTargetKind::ExternalTarget
    };

    (kind, scheme, has_creds)
}

pub fn classify_proxy_value(raw: Option<&str>, laynet_port: u16) -> ClassifiedProxy {
    let Some(text) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return ClassifiedProxy {
            target_kind: ProxyTargetKind::Unset,
            scheme_category: ProxySchemeCategory::None,
            has_credentials: false,
            has_protocol_map: false,
            protocol_targets: Vec::new(),
        };
    };

    let is_proto_map = text.split(';').any(|part| {
        part.split_once('=').is_some_and(|(k, _)| {
            matches!(
                k.trim().to_ascii_lowercase().as_str(),
                "http" | "https" | "ftp" | "socks" | "socks4" | "socks5"
            )
        })
    });
    if is_proto_map {
        let mut protocol_targets = Vec::new();
        let mut has_creds = false;
        let mut distinct_kinds = BTreeSet::new();
        for part in text.split(';').map(str::trim).filter(|p| !p.is_empty()) {
            if let Some((proto_raw, addr_raw)) = part.split_once('=') {
                let p_lower = proto_raw.trim().to_ascii_lowercase();
                let proto_label = match p_lower.as_str() {
                    "http" => "http",
                    "https" => "https",
                    "ftp" => "ftp",
                    "socks" | "socks4" | "socks5" => "socks",
                    _ => "other",
                };
                let (kind, _scheme, creds) = classify_single_endpoint(addr_raw, laynet_port);
                has_creds |= creds;
                distinct_kinds.insert(match kind {
                    ProxyTargetKind::LaynetEndpoint => "laynet",
                    ProxyTargetKind::OtherLoopback => "loopback",
                    ProxyTargetKind::ExternalTarget => "external",
                    ProxyTargetKind::Unset => "unset",
                    ProxyTargetKind::Unknown => "unknown",
                });
                if protocol_targets.len() < 16 {
                    protocol_targets.push(ProxyProtocolTarget {
                        protocol: proto_label.to_string(),
                        target_kind: kind,
                    });
                }
            }
        }
        let target_kind = if protocol_targets.is_empty() {
            ProxyTargetKind::Unknown
        } else if distinct_kinds.len() == 1 {
            protocol_targets[0].target_kind
        } else if distinct_kinds.contains("external") {
            ProxyTargetKind::ExternalTarget
        } else if distinct_kinds.contains("loopback") {
            ProxyTargetKind::OtherLoopback
        } else {
            ProxyTargetKind::Unknown
        };
        return ClassifiedProxy {
            target_kind,
            scheme_category: ProxySchemeCategory::Mixed,
            has_credentials: has_creds,
            has_protocol_map: true,
            protocol_targets,
        };
    }

    let (target_kind, scheme_category, has_credentials) =
        classify_single_endpoint(text, laynet_port);
    ClassifiedProxy {
        target_kind,
        scheme_category,
        has_credentials,
        has_protocol_map: false,
        protocol_targets: Vec::new(),
    }
}

pub fn count_bypass_entries(raw: Option<&str>, sep: char) -> (bool, u32) {
    let Some(text) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return (false, 0);
    };
    let count = text
        .split(sep)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .count() as u32;
    (count > 0, count)
}

fn env_entry_from_raw(raw: Option<&str>) -> ProxyEnvEntry {
    let c = classify_proxy_value(raw, TARGET_PORTS[0]);
    ProxyEnvEntry {
        set: c.target_kind != ProxyTargetKind::Unset,
        target_kind: c.target_kind,
        scheme_category: c.scheme_category,
        has_credentials: c.has_credentials,
        has_protocol_map: c.has_protocol_map,
    }
}

fn no_proxy_from_raw(raw: Option<&str>) -> NoProxyEnvEntry {
    let (set, entry_count) = count_bypass_entries(raw, ',');
    NoProxyEnvEntry { set, entry_count }
}

fn empty_proxy_env_summary() -> ProxyEnvSummary {
    let unset = ProxyEnvEntry {
        set: false,
        target_kind: ProxyTargetKind::Unset,
        scheme_category: ProxySchemeCategory::None,
        has_credentials: false,
        has_protocol_map: false,
    };
    ProxyEnvSummary {
        http_proxy: unset.clone(),
        https_proxy: unset.clone(),
        all_proxy: unset,
        no_proxy: NoProxyEnvEntry {
            set: false,
            entry_count: 0,
        },
    }
}

// ---------- A3: Ports ----------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BindScope {
    Loopback,
    Unspecified,
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PortOwnerKind {
    ManagedCore,
    Foreign,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProcessAccessState {
    Ok,
    AccessDenied,
    Exited,
    PidChanged,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EndpointKind {
    Ipv4Localhost,
    Ipv4OtherLoopback,
    Ipv4Unspecified,
    Ipv4Other,
    Ipv6Loopback,
    Ipv6Unspecified,
    Ipv6Other,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PortListenerEntry {
    pub port: u16,
    pub family: String,
    pub bind_scope: BindScope,
    pub endpoint_kind: EndpointKind,
    pub is_target_endpoint: bool,
    pub owner_kind: PortOwnerKind,
    pub process_access: ProcessAccessState,
    pub process_name: Option<String>,
    pub stable_across_samples: Option<bool>,
    pub pid_changed_across_samples: bool,
}

pub fn classify_endpoint_kind(addr: IpAddr) -> (EndpointKind, BindScope, bool) {
    match addr {
        IpAddr::V4(v4) => {
            if v4 == Ipv4Addr::LOCALHOST {
                (EndpointKind::Ipv4Localhost, BindScope::Loopback, true)
            } else if v4.is_loopback() {
                (EndpointKind::Ipv4OtherLoopback, BindScope::Loopback, false)
            } else if v4.is_unspecified() {
                (EndpointKind::Ipv4Unspecified, BindScope::Unspecified, false)
            } else {
                (EndpointKind::Ipv4Other, BindScope::Other, false)
            }
        }
        IpAddr::V6(v6) => {
            if v6.is_loopback() {
                (EndpointKind::Ipv6Loopback, BindScope::Loopback, false)
            } else if v6.is_unspecified() {
                (EndpointKind::Ipv6Unspecified, BindScope::Unspecified, false)
            } else {
                (EndpointKind::Ipv6Other, BindScope::Other, false)
            }
        }
    }
}

#[derive(Debug, Clone)]
pub struct RawListenerRow {
    pub addr: IpAddr,
    pub port: u16,
    pub family: &'static str,
    pub pid: u32,
}

pub fn correlate_port_samples(
    rows1: Vec<RawListenerRow>,
    first_identities: &HashMap<u32, (ProcessAccessState, Option<String>, Option<u64>)>,
    v4_status: GroupReadStatus,
    v4_reason: Option<DiagnosticReasonCode>,
    v6_status: GroupReadStatus,
    v6_reason: Option<DiagnosticReasonCode>,
    second_sample: Option<(bool, bool, Vec<RawListenerRow>, HashMap<u32, (ProcessAccessState, Option<String>, Option<u64>)>)>,
    managed_running: bool,
    managed_pid: Option<u32>,
) -> (GroupReadStatus, Option<DiagnosticReasonCode>, PortsGroupSummary) {
    let resampled = second_sample.is_some();
    let (v4_ok2, v6_ok2, second_rows, second_identities) = match second_sample {
        Some(s) => s,
        None => (false, false, Vec::new(), HashMap::new()),
    };

    let truncated = rows1.len() > MAX_LISTENERS;
    let mut listeners = Vec::new();
    for r in rows1.into_iter().take(MAX_LISTENERS) {
        let (endpoint_kind, bind_scope, is_target_endpoint) = classify_endpoint_kind(r.addr);
        let (access1, name1, ctime1) = first_identities
            .get(&r.pid)
            .cloned()
            .unwrap_or((ProcessAccessState::Exited, None, None));

        let second_family_ok = if r.family == "ipv4" { v4_ok2 } else { v6_ok2 };
        let (final_access, stable, pid_changed) = if !resampled || !second_family_ok {
            (access1, None, false)
        } else {
            // Exact endpoint match: port + family + exact IP address (never merge 127.0.0.1 and 127.0.0.2!)
            let matching_endpoint: Vec<&RawListenerRow> = second_rows
                .iter()
                .filter(|r2| r2.port == r.port && r2.family == r.family && r2.addr == r.addr)
                .collect();
            if matching_endpoint.iter().any(|r2| r2.pid == r.pid) {
                let (access2, name2, ctime2) = second_identities
                    .get(&r.pid)
                    .cloned()
                    .unwrap_or((ProcessAccessState::Exited, None, None));
                if access1 != ProcessAccessState::Ok || access2 != ProcessAccessState::Ok {
                    (
                        if access2 != ProcessAccessState::Ok {
                            access2
                        } else {
                            access1
                        },
                        None,
                        false,
                    )
                } else {
                    match (ctime1, ctime2, name1.as_deref(), name2.as_deref()) {
                        (Some(t1), Some(t2), Some(n1), Some(n2)) => {
                            if t1 != t2 || !n1.eq_ignore_ascii_case(n2) {
                                (ProcessAccessState::PidChanged, Some(false), true)
                            } else {
                                (ProcessAccessState::Ok, Some(true), false)
                            }
                        }
                        // Missing creation time or process name in either sample: never claim stable from PID alone
                        _ => (ProcessAccessState::Ok, None, false),
                    }
                }
            } else if !matching_endpoint.is_empty() {
                (ProcessAccessState::PidChanged, Some(false), true)
            } else {
                (ProcessAccessState::Exited, Some(false), false)
            }
        };

        let owner_kind = match final_access {
            ProcessAccessState::Ok => {
                if managed_running && managed_pid.is_none() {
                    // Managed core is running but PID is unknown -> do not misattribute as foreign or managed
                    PortOwnerKind::Unknown
                } else if managed_pid == Some(r.pid)
                    && name1.as_deref().is_some_and(is_laynet_core_basename)
                {
                    PortOwnerKind::ManagedCore
                } else if name1.is_some() {
                    PortOwnerKind::Foreign
                } else {
                    PortOwnerKind::Unknown
                }
            }
            _ => PortOwnerKind::Unknown,
        };

        listeners.push(PortListenerEntry {
            port: r.port,
            family: r.family.to_string(),
            bind_scope,
            endpoint_kind,
            is_target_endpoint,
            owner_kind,
            process_access: final_access,
            process_name: if final_access == ProcessAccessState::Ok {
                name1
            } else {
                None
            },
            stable_across_samples: stable,
            pid_changed_across_samples: pid_changed,
        });
    }

    let second_table_incomplete = resampled && (!v4_ok2 || !v6_ok2);
    let any_stability_unconfirmed = resampled
        && listeners
            .iter()
            .any(|l| l.stable_across_samples.is_none());
    let (overall_status, overall_reason) = if v4_status == GroupReadStatus::Ok
        && v6_status == GroupReadStatus::Ok
        && !truncated
        && !second_table_incomplete
        && !any_stability_unconfirmed
    {
        (GroupReadStatus::Ok, None)
    } else if v4_status == GroupReadStatus::Unavailable && v6_status == GroupReadStatus::Unavailable
    {
        (GroupReadStatus::Unavailable, v4_reason.or(v6_reason))
    } else {
        (
            GroupReadStatus::Partial,
            if truncated {
                Some(DiagnosticReasonCode::Truncated)
            } else if second_table_incomplete {
                Some(DiagnosticReasonCode::IoError)
            } else if any_stability_unconfirmed {
                listeners
                    .iter()
                    .find(|l| l.process_access == ProcessAccessState::AccessDenied)
                    .map(|_| DiagnosticReasonCode::AccessDenied)
                    .or(v4_reason)
                    .or(v6_reason)
            } else {
                v4_reason.or(v6_reason)
            },
        )
    };

    (
        overall_status,
        overall_reason,
        PortsGroupSummary {
            managed_core_running: managed_running,
            managed_core_pid_known: managed_pid.is_some(),
            ipv4_table_status: v4_status,
            ipv4_table_reason: v4_reason,
            ipv6_table_status: v6_status,
            ipv6_table_reason: v6_reason,
            resampled_for_stability: resampled,
            listeners,
            truncated,
        },
    )
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PortsGroupSummary {
    pub managed_core_running: bool,
    pub managed_core_pid_known: bool,
    pub ipv4_table_status: GroupReadStatus,
    pub ipv4_table_reason: Option<DiagnosticReasonCode>,
    pub ipv6_table_status: GroupReadStatus,
    pub ipv6_table_reason: Option<DiagnosticReasonCode>,
    pub resampled_for_stability: bool,
    pub listeners: Vec<PortListenerEntry>,
    pub truncated: bool,
}

pub fn port_from_win32_dword(raw: u32) -> u16 {
    u16::from_be((raw & 0xFFFF) as u16)
}

#[cfg(test)]
pub fn classify_ipv4_bind_scope(addr: Ipv4Addr) -> BindScope {
    if addr.is_loopback() {
        BindScope::Loopback
    } else if addr.is_unspecified() {
        BindScope::Unspecified
    } else {
        BindScope::Other
    }
}

#[cfg(test)]
pub fn classify_ipv6_bind_scope(addr: Ipv6Addr) -> BindScope {
    if addr.is_loopback() {
        BindScope::Loopback
    } else if addr.is_unspecified() {
        BindScope::Unspecified
    } else {
        BindScope::Other
    }
}

pub fn sanitize_exe_basename(raw_path: &str) -> Option<String> {
    let base = raw_path
        .trim()
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or("")
        .trim();
    if base.is_empty() || base.len() > 64 {
        return None;
    }
    let cleaned: String = base
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '(' | ')' | ' '))
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() || trimmed.len() > 64 {
        None
    } else {
        Some(trimmed.to_string())
    }
}

fn is_laynet_core_basename(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    lower == "laynet-core.exe" || lower == "laynet-core-x86_64-pc-windows-msvc.exe"
}

// ---------- A4: Adapters & DNS ----------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AdapterKind {
    Laytun,
    Loopback,
    Physical,
    VirtualOther,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DnsAddressCategory {
    Loopback,
    PrivateLan,
    LinkLocal,
    CgnatOrVirtual,
    PublicUnicast,
    Ula,
    Unknown,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AdapterDnsEntry {
    pub order: u32,
    pub ref_id: String,
    pub family: String,
    pub category: DnsAddressCategory,
    pub masked: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AdapterDiagEntry {
    pub index: u32,
    pub kind: AdapterKind,
    pub oper_status: String,
    pub has_ipv4: bool,
    pub has_ipv6: bool,
    pub dns_count: u32,
    pub dns_truncated: bool,
    pub dns_entries: Vec<AdapterDnsEntry>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AdaptersGroupSummary {
    pub adapter_count: u32,
    pub up_adapter_count: u32,
    pub truncated: bool,
    pub retries_used: u32,
    pub adapters: Vec<AdapterDiagEntry>,
}

pub fn classify_adapter_kind(
    if_type: u32,
    tunnel: bool,
    friendly_name: &str,
    description: &str,
) -> AdapterKind {
    let f_lower = friendly_name.trim().to_ascii_lowercase();
    let d_lower = description.trim().to_ascii_lowercase();
    if f_lower == "laytun" || d_lower.contains("laytun") {
        return AdapterKind::Laytun;
    }
    if if_type == 24 {
        return AdapterKind::Loopback;
    }
    if if_type == 53 || if_type == 131 || tunnel {
        return AdapterKind::VirtualOther;
    }
    let virtual_keywords = [
        "hyper-v",
        "vmware",
        "vmnet",
        "virtualbox",
        "vbox",
        "vethernet",
        "wsl",
        "wintun",
        "wireguard",
        "tailscale",
        "zerotier",
        "tap-",
        "vpn",
        "teredo",
        "isatap",
        "6to4",
        "wan miniport",
        "npcap",
        "bluetooth",
        "pseudo",
        "loopback",
        "virtual",
    ];
    if virtual_keywords
        .iter()
        .any(|kw| f_lower.contains(kw) || d_lower.contains(kw))
    {
        return AdapterKind::VirtualOther;
    }
    if if_type == 6 || if_type == 71 {
        return AdapterKind::Physical;
    }
    AdapterKind::Unknown
}

pub fn classify_dns_ip(addr: IpAddr) -> (&'static str, DnsAddressCategory, &'static str) {
    match addr {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            let category = if v4.is_loopback() {
                DnsAddressCategory::Loopback
            } else if v4.is_private() {
                DnsAddressCategory::PrivateLan
            } else if v4.is_link_local() {
                DnsAddressCategory::LinkLocal
            } else if (octets[0] == 100 && (64..=127).contains(&octets[1]))
                || (octets[0] == 198 && (18..=19).contains(&octets[1]))
            {
                DnsAddressCategory::CgnatOrVirtual
            } else {
                DnsAddressCategory::PublicUnicast
            };
            ("ipv4", category, "IPv4 *.*.*.*")
        }
        IpAddr::V6(v6) => {
            let b = v6.octets();
            let category = if v6.is_loopback() {
                DnsAddressCategory::Loopback
            } else if b[0] == 0xfe && (b[1] & 0xc0) == 0x80 {
                DnsAddressCategory::LinkLocal
            } else if (b[0] & 0xfe) == 0xfc {
                DnsAddressCategory::Ula
            } else if b[0] == 0x20 && b[1] == 0x01 && b[2] == 0x00 && b[3] == 0x02 && b[4] == 0x00 && b[5] == 0x00 {
                DnsAddressCategory::CgnatOrVirtual
            } else if (b[0] & 0xe0) == 0x20 {
                DnsAddressCategory::PublicUnicast
            } else {
                DnsAddressCategory::Unknown
            };
            ("ipv6", category, "IPv6 *::*")
        }
    }
}

pub struct RawAdapterRecord {
    pub kind: AdapterKind,
    pub oper_status: &'static str,
    pub has_ipv4: bool,
    pub has_ipv6: bool,
    pub dns_ips: Vec<IpAddr>,
    pub dns_list_truncated: bool,
}

pub fn summarize_adapters(raw: &[RawAdapterRecord], retries_used: u32, outer_truncated: bool) -> AdaptersGroupSummary {
    let mut ref_map: HashMap<IpAddr, String> = HashMap::new();
    let mut next_ref = 1u32;
    let mut truncated = outer_truncated;
    let mut adapters = Vec::new();
    let mut up_count = 0u32;

    for (i, rec) in raw.iter().enumerate() {
        if rec.oper_status == "up" {
            up_count += 1;
        }
        if i >= MAX_ADAPTERS {
            truncated = true;
            continue;
        }
        let mut dns_truncated = rec.dns_list_truncated;
        let mut dns_entries = Vec::new();
        for (idx, ip) in rec.dns_ips.iter().enumerate() {
            if idx >= MAX_DNS_PER_ADAPTER {
                dns_truncated = true;
                truncated = true;
                break;
            }
            let canon = ip.to_canonical();
            let ref_id = ref_map
                .entry(canon)
                .or_insert_with(|| {
                    let id = format!("D{}", next_ref);
                    next_ref += 1;
                    id
                })
                .clone();
            let (family, category, masked) = classify_dns_ip(canon);
            dns_entries.push(AdapterDnsEntry {
                order: (idx + 1) as u32,
                ref_id,
                family: family.to_string(),
                category,
                masked: masked.to_string(),
            });
        }
        if dns_truncated {
            truncated = true;
        }
        adapters.push(AdapterDiagEntry {
            index: (i + 1) as u32,
            kind: rec.kind,
            oper_status: rec.oper_status.to_string(),
            has_ipv4: rec.has_ipv4,
            has_ipv6: rec.has_ipv6,
            dns_count: rec.dns_ips.len() as u32,
            dns_truncated,
            dns_entries,
        });
    }

    AdaptersGroupSummary {
        adapter_count: raw.len() as u32,
        up_adapter_count: up_count,
        truncated,
        retries_used,
        adapters,
    }
}

// ---------- A5: Hosts ----------

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HostsGroupSummary {
    pub file_empty: bool,
    pub mapping_count: u32,
    pub localhost_mapping_count: u32,
    pub comment_line_count: u32,
    pub invalid_line_count: u32,
    pub multi_address_group_count: u32,
    pub conflict_line_numbers: Vec<u32>,
    pub conflict_lines_truncated: bool,
    pub truncated: bool,
}

pub fn parse_hosts_bytes(bytes: &[u8]) -> Result<HostsGroupSummary, DiagnosticReasonCode> {
    if bytes.len() > MAX_HOSTS_BYTES {
        return Err(DiagnosticReasonCode::Truncated);
    }
    if bytes.is_empty() {
        return Ok(HostsGroupSummary {
            file_empty: true,
            mapping_count: 0,
            localhost_mapping_count: 0,
            comment_line_count: 0,
            invalid_line_count: 0,
            multi_address_group_count: 0,
            conflict_line_numbers: Vec::new(),
            conflict_lines_truncated: false,
            truncated: false,
        });
    }

    let without_bom = bytes
        .strip_prefix(&[0xEF, 0xBB, 0xBF])
        .unwrap_or(bytes);
    let text = std::str::from_utf8(without_bom).map_err(|_| DiagnosticReasonCode::ParseError)?;
    let normalized = text.replace("\r\n", "\n").replace('\r', "\n");

    let mut unique_mappings: HashSet<(String, bool, IpAddr)> = HashSet::new();
    let mut localhost_mappings: HashSet<(bool, IpAddr)> = HashSet::new();
    let mut groups: BTreeMap<(String, bool), BTreeMap<IpAddr, Vec<u32>>> = BTreeMap::new();
    let mut comment_line_count = 0u32;
    let mut invalid_line_count = 0u32;
    let mut truncated = false;

    for (idx, raw_line) in normalized.split('\n').enumerate() {
        if idx >= MAX_HOSTS_LINES {
            truncated = true;
            break;
        }
        let line_no = (idx + 1) as u32;
        let trimmed_full = raw_line.trim();
        if trimmed_full.is_empty() {
            continue;
        }
        if trimmed_full.starts_with('#') {
            comment_line_count += 1;
            continue;
        }
        let code_part = trimmed_full.split('#').next().unwrap_or("").trim();
        if code_part.is_empty() {
            continue;
        }
        let mut tokens = code_part.split_ascii_whitespace();
        let Some(ip_tok) = tokens.next() else {
            continue;
        };
        let Ok(ip) = ip_tok.parse::<IpAddr>() else {
            invalid_line_count += 1;
            continue;
        };
        let canon_ip = ip.to_canonical();
        let is_v6 = matches!(canon_ip, IpAddr::V6(_));
        let mut had_alias = false;
        for alias in tokens {
            let norm_host = alias.trim().trim_end_matches('.').to_ascii_lowercase();
            if norm_host.is_empty() {
                continue;
            }
            had_alias = true;
            unique_mappings.insert((norm_host.clone(), is_v6, canon_ip));
            if norm_host == "localhost" {
                localhost_mappings.insert((is_v6, canon_ip));
            } else {
                groups
                    .entry((norm_host, is_v6))
                    .or_default()
                    .entry(canon_ip)
                    .or_default()
                    .push(line_no);
            }
        }
        if !had_alias {
            invalid_line_count += 1;
        }
    }

    let mut multi_address_group_count = 0u32;
    let mut conflict_lines: BTreeSet<u32> = BTreeSet::new();
    for ip_map in groups.values() {
        if ip_map.len() > 1 {
            multi_address_group_count += 1;
            for lines in ip_map.values() {
                for &ln in lines {
                    conflict_lines.insert(ln);
                }
            }
        }
    }
    let conflict_lines_truncated = conflict_lines.len() > MAX_CONFLICT_LINES;
    let conflict_line_numbers: Vec<u32> = conflict_lines
        .into_iter()
        .take(MAX_CONFLICT_LINES)
        .collect();

    Ok(HostsGroupSummary {
        file_empty: false,
        mapping_count: unique_mappings.len() as u32,
        localhost_mapping_count: localhost_mappings.len() as u32,
        comment_line_count,
        invalid_line_count,
        multi_address_group_count,
        conflict_line_numbers,
        conflict_lines_truncated,
        truncated,
    })
}

// ---------- B1: Windows Time ----------

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NtpConfigSummary {
    pub configured: bool,
    pub server_count: u32,
    pub category: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TimeGroupSummary {
    pub sync_type: String,
    pub ntp_config: NtpConfigSummary,
    pub service_start: String,
    pub service_status: GroupReadStatus,
    pub service_reason: Option<DiagnosticReasonCode>,
    pub service_runtime: String,
    pub current_source_category: String,
    pub last_sync_status: String,
    pub last_sync_iso: Option<String>,
    pub last_sync_time_kind: String,
    pub last_sync_display: Option<String>,
}

pub fn classify_time_sync_type(raw: Option<&str>) -> &'static str {
    match raw.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
        Some("ntp") => "ntp",
        Some("nt5ds") => "nt5ds",
        Some("allsync") => "all_sync",
        Some("nosync") => "no_sync",
        _ => "unknown",
    }
}

pub fn classify_ntp_servers(raw: Option<&str>) -> NtpConfigSummary {
    let Some(text) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return NtpConfigSummary {
            configured: false,
            server_count: 0,
            category: "unset".to_string(),
        };
    };
    let servers: Vec<&str> = text
        .split_ascii_whitespace()
        .map(|tok| tok.split(',').next().unwrap_or("").trim())
        .filter(|tok| !tok.is_empty())
        .collect();
    if servers.is_empty() {
        return NtpConfigSummary {
            configured: false,
            server_count: 0,
            category: "unset".to_string(),
        };
    }
    let all_ms = servers
        .iter()
        .all(|s| s.eq_ignore_ascii_case("time.windows.com"));
    let any_internal = servers.iter().any(|s| {
        let low = s.to_ascii_lowercase();
        low.ends_with(".local")
            || low.ends_with(".lan")
            || low.ends_with(".internal")
            || low.ends_with(".corp")
            || !low.contains('.')
            || low
                .parse::<IpAddr>()
                .map(|ip| match ip {
                    IpAddr::V4(v4) => v4.is_private() || v4.is_loopback(),
                    IpAddr::V6(v6) => v6.is_loopback() || (v6.octets()[0] & 0xfe) == 0xfc,
                })
                .unwrap_or(false)
    });
    let category = if all_ms {
        "microsoft_default"
    } else if any_internal {
        "domain_or_internal"
    } else {
        "custom_or_public"
    };
    NtpConfigSummary {
        configured: true,
        server_count: servers.len().min(64) as u32,
        category: category.to_string(),
    }
}

pub fn classify_service_start(start: Option<u32>) -> &'static str {
    match start {
        Some(2) => "auto",
        Some(3) => "manual",
        Some(4) => "disabled",
        _ => "unknown",
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedW32tmStatus {
    pub service_status: GroupReadStatus,
    pub service_reason: Option<DiagnosticReasonCode>,
    pub service_runtime: &'static str,
    pub current_source_category: &'static str,
    pub last_sync_status: &'static str,
    pub last_sync_iso: Option<String>,
    pub last_sync_time_kind: &'static str,
    pub last_sync_display: Option<String>,
}

fn classify_w32tm_source(value: &str) -> &'static str {
    let trimmed = value.trim();
    let lower = trimmed.to_ascii_lowercase();
    if trimmed.is_empty()
        || lower.contains("unspecified")
        || trimmed.contains("未指定")
    {
        return "unspecified";
    }
    if lower.contains("local cmos") || trimmed.contains("本地 cmos") || trimmed.contains("本地 CMOS") {
        return "local_cmos";
    }
    if lower.contains("free-running") || trimmed.contains("自由运行") {
        return "free_running";
    }
    if lower.contains("vm ic") || trimmed.contains("虚拟机") {
        return "vm_ic";
    }
    if lower.contains("domain") || lower.contains("nt5ds") || trimmed.contains("域层次") {
        return "domain_hierarchy";
    }
    if lower.contains("time.windows.com")
        || lower.contains("ntp")
        || lower.contains(",0x")
        || trimmed.contains('.')
        || trimmed.contains(':')
    {
        return "ntp_server";
    }
    "unknown"
}

fn is_valid_ymd(year: u32, month: u32, day: u32) -> bool {
    if !(1970..=9999).contains(&year) || !(1..=12).contains(&month) || day == 0 {
        return false;
    }
    let leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return false,
    };
    day <= max_day
}

fn parse_ascii_u32(s: &str) -> Option<u32> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse::<u32>().ok()
}

fn parse_hms_with_meridiem(time_part: &str, meridiem: Option<&str>) -> Option<(u32, u32, u32)> {
    let trimmed = time_part.trim();
    let (base, frac_opt) = match trimmed.split_once('.') {
        Some((b, f)) => (b, Some(f)),
        None => (trimmed, None),
    };
    if let Some(frac) = frac_opt {
        if frac.is_empty() || frac.len() > 9 || !frac.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
    }
    let mut parts = base.split(':');
    let h_raw = parse_ascii_u32(parts.next()?)?;
    let m = parse_ascii_u32(parts.next()?)?;
    let s = parse_ascii_u32(parts.next()?)?;
    if parts.next().is_some() || m >= 60 || s >= 60 {
        return None;
    }
    let h = match meridiem {
        Some(tag) => {
            let low = tag.trim().to_ascii_lowercase();
            let is_am = low == "am" || tag.trim() == "上午";
            let is_pm = low == "pm" || tag.trim() == "下午";
            if !is_am && !is_pm {
                return None;
            }
            if !(1..=12).contains(&h_raw) {
                return None;
            }
            if is_am {
                if h_raw == 12 { 0 } else { h_raw }
            } else if h_raw == 12 {
                12
            } else {
                h_raw + 12
            }
        }
        None => {
            if h_raw >= 24 {
                return None;
            }
            h_raw
        }
    };
    Some((h, m, s))
}

fn parse_w32tm_last_sync(
    value: &str,
) -> (&'static str, &'static str, Option<String>, Option<String>) {
    let trimmed = value.trim();
    let lower = trimmed.to_ascii_lowercase();
    if trimmed.is_empty() || lower.contains("unspecified") || trimmed.contains("未指定") {
        return ("unspecified", "none", None, None);
    }

    // 1. Explicit ISO-8601 UTC or numeric offset: YYYY-MM-DD[T ]HH:MM:SS(.fff)?(Z|[+-]HH:MM)
    let normalized_iso = trimmed.replace(' ', "T");
    if let Some((date_s, rest)) = normalized_iso.split_once('T') {
        let mut d_parts = date_s.split('-');
        if let (Some(ys), Some(ms), Some(ds), None) =
            (d_parts.next(), d_parts.next(), d_parts.next(), d_parts.next())
        {
            if ys.len() == 4 && ms.len() == 2 && ds.len() == 2 {
                if let (Ok(y), Ok(mo), Ok(d)) = (
                    ys.parse::<u32>(),
                    ms.parse::<u32>(),
                    ds.parse::<u32>(),
                ) {
                    if let Some(core_time) = rest.strip_suffix('Z') {
                        if is_valid_ymd(y, mo, d) {
                            if let Some((h, mi, s)) = parse_hms_with_meridiem(core_time, None) {
                                let iso = format!("{y:04}-{mo:02}-{d:02}T{h:02}:{mi:02}:{s:02}Z");
                                return ("ok", "utc", Some(iso.clone()), Some(iso));
                            }
                        }
                        return ("parse_error", "none", None, None);
                    }
                    if let Some(split_at) = rest.len().checked_sub(6) {
                        if split_at > 0 && rest.is_char_boundary(split_at) {
                            let offset_s = &rest[split_at..];
                            let ob = offset_s.as_bytes();
                            if ob.len() == 6
                                && (ob[0] == b'+' || ob[0] == b'-')
                                && ob[3] == b':'
                                && ob[1].is_ascii_digit()
                                && ob[2].is_ascii_digit()
                                && ob[4].is_ascii_digit()
                                && ob[5].is_ascii_digit()
                            {
                                let core_time = &rest[..split_at];
                                if let (Some(oh), Some(om)) = (
                                    parse_ascii_u32(&offset_s[1..3]),
                                    parse_ascii_u32(&offset_s[4..6]),
                                ) {
                                    if is_valid_ymd(y, mo, d) && oh < 24 && om < 60 {
                                        if let Some((h, mi, s)) = parse_hms_with_meridiem(core_time, None) {
                                            let iso = format!(
                                                "{y:04}-{mo:02}-{d:02}T{h:02}:{mi:02}:{s:02}{offset_s}"
                                            );
                                            return ("ok", "offset", Some(iso.clone()), Some(iso));
                                        }
                                    }
                                    return ("parse_error", "none", None, None);
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // 2. Common localized Windows formats (ALWAYS marked as `local`, NEVER fabricated UTC `Z`!)
    // Examples:
    //   "12/27/2026 1:20:30 AM"
    //   "2026/12/27 01:20:30"
    //   "2026-12-27 下午 1:20:30"
    //   "27/12/2026 01:20:30"
    //   "03/04/2026 1:20:30 AM" -> ambiguous!
    let tokens: Vec<&str> = trimmed.split_whitespace().collect();
    if tokens.len() < 2 || tokens.len() > 3 {
        return ("parse_error", "none", None, None);
    }

    let date_tok = tokens[0];
    let (meridiem, time_tok) = if tokens.len() == 2 {
        (None, tokens[1])
    } else if matches!(tokens[1], "上午" | "下午") {
        (Some(tokens[1]), tokens[2])
    } else if matches!(tokens[2].to_ascii_lowercase().as_str(), "am" | "pm")
        || matches!(tokens[2], "上午" | "下午")
    {
        (Some(tokens[2]), tokens[1])
    } else {
        return ("parse_error", "none", None, None);
    };

    let d_nums: Vec<u32> = date_tok
        .split(['/', '-', '.'])
        .filter_map(parse_ascii_u32)
        .collect();
    let d_seg_count = date_tok.split(['/', '-', '.']).count();
    if d_seg_count != 3 || d_nums.len() != 3 {
        return ("parse_error", "none", None, None);
    }

    let (year, month, day) = if date_tok.split(['/', '-', '.']).next().is_some_and(|p| p.len() == 4) {
        (d_nums[0], d_nums[1], d_nums[2])
    } else if date_tok.split(['/', '-', '.']).nth(2).is_some_and(|p| p.len() == 4) {
        let a = d_nums[0];
        let b = d_nums[1];
        let y = d_nums[2];
        if a > 12 && b <= 12 {
            (y, b, a) // unambiguous DMY
        } else if b > 12 && a <= 12 {
            (y, a, b) // unambiguous MDY
        } else if a == b && (1..=12).contains(&a) {
            (y, a, b)
        } else if (1..=12).contains(&a) && (1..=12).contains(&b) {
            return ("ambiguous", "none", None, None);
        } else {
            return ("parse_error", "none", None, None);
        }
    } else {
        return ("parse_error", "none", None, None);
    };

    if !is_valid_ymd(year, month, day) {
        return ("parse_error", "none", None, None);
    }
    let Some((hour, minute, second)) = parse_hms_with_meridiem(time_tok, meridiem) else {
        return ("parse_error", "none", None, None);
    };
    let display = format!("{year:04}-{month:02}-{day:02} {hour:02}:{minute:02}:{second:02}");
    ("ok", "local", None, Some(display))
}

pub fn parse_w32tm_status(text: &str, exit_ok: bool) -> ParsedW32tmStatus {
    let lower = text.to_ascii_lowercase();
    if !exit_ok {
        if lower.contains("0x80070426")
            || lower.contains("has not been started")
            || lower.contains("not running")
            || text.contains("尚未启动")
            || text.contains("未启动")
            || text.contains("1062")
        {
            return ParsedW32tmStatus {
                service_status: GroupReadStatus::Unavailable,
                service_reason: Some(DiagnosticReasonCode::ServiceStopped),
                service_runtime: "stopped",
                current_source_category: "unknown",
                last_sync_status: "unavailable",
                last_sync_iso: None,
                last_sync_time_kind: "none",
                last_sync_display: None,
            };
        }
        if lower.contains("0x80070005")
            || lower.contains("access is denied")
            || lower.contains("access denied")
            || text.contains("拒绝访问")
        {
            return ParsedW32tmStatus {
                service_status: GroupReadStatus::Unavailable,
                service_reason: Some(DiagnosticReasonCode::AccessDenied),
                service_runtime: "unknown",
                current_source_category: "unknown",
                last_sync_status: "unavailable",
                last_sync_iso: None,
                last_sync_time_kind: "none",
                last_sync_display: None,
            };
        }
        return ParsedW32tmStatus {
            service_status: GroupReadStatus::Unavailable,
            service_reason: Some(DiagnosticReasonCode::ParseError),
            service_runtime: "unknown",
            current_source_category: "unknown",
            last_sync_status: "unavailable",
            last_sync_iso: None,
            last_sync_time_kind: "none",
            last_sync_display: None,
        };
    }

    let mut source_cat: Option<&'static str> = None;
    let mut last_sync_status = "unavailable";
    let mut last_sync_iso = None;
    let mut last_sync_time_kind = "none";
    let mut last_sync_display = None;

    for line in text.lines() {
        let trimmed = line.trim();
        let Some(pos) = [trimmed.find(':'), trimmed.find('：')].into_iter().flatten().min() else {
            continue;
        };
        let (k, rest) = trimmed.split_at(pos);
        let sep_len = if rest.starts_with('：') { '：'.len_utf8() } else { 1 };
        let v = &rest[sep_len..];
        let key_trim = k.trim();
        let key_low = key_trim.to_ascii_lowercase();
        let val_trim = v.trim();
        if key_low == "source" || key_trim == "源" {
            source_cat = Some(classify_w32tm_source(val_trim));
        } else if key_low == "last successful sync time" || key_trim == "上次成功同步时间" {
            let (st, kind, iso, disp) = parse_w32tm_last_sync(val_trim);
            last_sync_status = st;
            last_sync_time_kind = kind;
            last_sync_iso = iso;
            last_sync_display = disp;
        }
    }

    let Some(source) = source_cat else {
        return ParsedW32tmStatus {
            service_status: GroupReadStatus::Partial,
            service_reason: Some(DiagnosticReasonCode::ParseError),
            service_runtime: "running",
            current_source_category: "unknown",
            last_sync_status,
            last_sync_iso,
            last_sync_time_kind,
            last_sync_display,
        };
    };

    let (service_status, service_reason) =
        if matches!(last_sync_status, "ambiguous" | "parse_error") {
            (GroupReadStatus::Partial, Some(DiagnosticReasonCode::ParseError))
        } else {
            (GroupReadStatus::Ok, None)
        };

    ParsedW32tmStatus {
        service_status,
        service_reason,
        service_runtime: "running",
        current_source_category: source,
        last_sync_status,
        last_sync_iso,
        last_sync_time_kind,
        last_sync_display,
    }
}

// ---------- B2: Root Certs ----------

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CertsGroupSummary {
    pub current_user_count: Option<u32>,
    pub current_user_status: GroupReadStatus,
    pub current_user_reason: Option<DiagnosticReasonCode>,
    pub local_machine_count: Option<u32>,
    pub local_machine_status: GroupReadStatus,
    pub local_machine_reason: Option<DiagnosticReasonCode>,
    pub deduplicated_total: Option<u32>,
    pub overlap_count: Option<u32>,
    pub public_root_baseline_status: String,
    pub truncated: bool,
}

pub fn summarize_root_stores(
    user: (GroupReadStatus, Option<DiagnosticReasonCode>, Option<HashSet<Vec<u8>>>, bool),
    machine: (GroupReadStatus, Option<DiagnosticReasonCode>, Option<HashSet<Vec<u8>>>, bool),
) -> (GroupReadStatus, Option<DiagnosticReasonCode>, CertsGroupSummary) {
    let (u_status, u_reason, u_set, u_trunc) = user;
    let (m_status, m_reason, m_set, m_trunc) = machine;
    let truncated = u_trunc || m_trunc;
    let u_count = u_set.as_ref().map(|s| s.len() as u32);
    let m_count = m_set.as_ref().map(|s| s.len() as u32);

    let (dedup_total, overlap_count) = match (&u_set, &m_set) {
        (Some(us), Some(ms)) if u_status == GroupReadStatus::Ok && m_status == GroupReadStatus::Ok && !truncated => {
            let overlap = us.intersection(ms).count() as u32;
            let total = (us.len() + ms.len()) as u32 - overlap;
            (Some(total), Some(overlap))
        }
        _ => (None, None),
    };

    let (overall_status, overall_reason) = if u_status == GroupReadStatus::Ok && m_status == GroupReadStatus::Ok && !truncated {
        (GroupReadStatus::Ok, None)
    } else if u_count.is_some() || m_count.is_some() {
        let reason = if truncated {
            Some(DiagnosticReasonCode::Truncated)
        } else {
            u_reason.or(m_reason)
        };
        (GroupReadStatus::Partial, reason)
    } else {
        (GroupReadStatus::Unavailable, u_reason.or(m_reason).or(Some(DiagnosticReasonCode::IoError)))
    };

    (
        overall_status,
        overall_reason,
        CertsGroupSummary {
            current_user_count: u_count,
            current_user_status: u_status,
            current_user_reason: u_reason,
            local_machine_count: m_count,
            local_machine_status: m_status,
            local_machine_reason: m_reason,
            deduplicated_total: dedup_total,
            overlap_count,
            public_root_baseline_status: "unverified".to_string(),
            truncated,
        },
    )
}

// ---------- B3: System & Remote Session ----------

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SystemGroupSummary {
    pub os_family: String,
    pub os_display_version: Option<String>,
    pub build_number: Option<u32>,
    pub session_type: String,
    pub rdp_setting: String,
}

pub fn format_windows_version(
    major: Option<u32>,
    minor: Option<u32>,
    build: Option<u32>,
    ubr: Option<u32>,
    display_version: Option<&str>,
) -> Option<String> {
    let build_num = build?;
    let maj = major.unwrap_or(10);
    let min = minor.unwrap_or(0);
    let edition = if maj >= 10 && build_num >= 22_000 {
        "Windows 11"
    } else if maj == 10 {
        "Windows 10"
    } else {
        "Windows"
    };
    let safe_dv = display_version
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= 16 && s.bytes().all(|b| b.is_ascii_alphanumeric()));
    let ver_part = match ubr {
        Some(u) => format!("{}.{}.{}.{}", maj, min, build_num, u),
        None => format!("{}.{}.{}", maj, min, build_num),
    };
    let text = match safe_dv {
        Some(dv) => format!("{} {} ({})", edition, dv, ver_part),
        None => format!("{} ({})", edition, ver_part),
    };
    if text.len() <= 96 {
        Some(text)
    } else {
        None
    }
}

// ---------- B4: Security (Optional) ----------

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SecureBootSummary {
    pub status: GroupReadStatus,
    pub reason_code: Option<DiagnosticReasonCode>,
    pub state: String,
    pub source: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DefenderSummary {
    pub status: GroupReadStatus,
    pub reason_code: Option<DiagnosticReasonCode>,
    pub config_state: String,
    pub service_start: String,
    pub realtime_state: String,
    pub source: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BitlockerSummary {
    pub status: GroupReadStatus,
    pub reason_code: Option<DiagnosticReasonCode>,
    pub protection_state: String,
    pub source: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SecurityGroupSummary {
    pub secure_boot: SecureBootSummary,
    pub defender: DefenderSummary,
    pub bitlocker: BitlockerSummary,
}

pub fn parse_manage_bde_status(text: &str, exit_ok: bool) -> (GroupReadStatus, Option<DiagnosticReasonCode>, &'static str) {
    let lower = text.to_ascii_lowercase();
    if !exit_ok {
        if lower.contains("0x80070005")
            || lower.contains("access denied")
            || lower.contains("access is denied")
            || text.contains("拒绝访问")
        {
            return (GroupReadStatus::Unavailable, Some(DiagnosticReasonCode::AccessDenied), "unknown");
        }
        return (GroupReadStatus::Unavailable, Some(DiagnosticReasonCode::ParseError), "unknown");
    }
    if lower.contains("protection on") || text.contains("保护已打开") {
        (GroupReadStatus::Ok, None, "on")
    } else if lower.contains("protection off") || text.contains("保护已关闭") {
        (GroupReadStatus::Ok, None, "off")
    } else {
        (GroupReadStatus::Unavailable, Some(DiagnosticReasonCode::ParseError), "unknown")
    }
}

// ---------- Entry Point ----------

pub fn run_diagnostic_group(
    group: DiagnosticGroup,
    managed_core_identity: (bool, Option<u32>),
) -> DiagnosticGroupEnvelope {
    let queue_start = Instant::now();
    let _guard = match GLOBAL_LIMITER.try_acquire(group, MAX_CONCURRENT_GROUPS) {
        Ok(g) => g,
        Err(reason) => {
            return make_envelope::<serde_json::Value>(
                group,
                GroupReadStatus::Unavailable,
                Some(reason),
                None,
                queue_start.elapsed().as_millis() as u64,
                0,
            );
        }
    };
    let queue_wait_ms = queue_start.elapsed().as_millis() as u64;
    let exec_start = Instant::now();

    #[cfg(windows)]
    {
        let mut env = match group {
            DiagnosticGroup::Proxy => collect_proxy_windows(),
            DiagnosticGroup::Ports => collect_ports_windows(managed_core_identity),
            DiagnosticGroup::Adapters => collect_adapters_windows(),
            DiagnosticGroup::Hosts => collect_hosts_windows(),
            DiagnosticGroup::Time => collect_time_windows(),
            DiagnosticGroup::Certs => collect_certs_windows(),
            DiagnosticGroup::System => collect_system_windows(),
            DiagnosticGroup::Security => collect_security_windows(),
        };
        env.queue_wait_ms = queue_wait_ms;
        env.duration_ms = exec_start.elapsed().as_millis() as u64;
        env
    }

    #[cfg(not(windows))]
    {
        let _ = managed_core_identity;
        make_envelope::<serde_json::Value>(
            group,
            GroupReadStatus::Unsupported,
            Some(DiagnosticReasonCode::UnsupportedPlatform),
            None,
            queue_wait_ms,
            exec_start.elapsed().as_millis() as u64,
        )
    }
}

// ---------- Windows Implementation ----------

#[cfg(windows)]
fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

#[cfg(windows)]
fn win32_err_to_reason(code: u32) -> DiagnosticReasonCode {
    use windows_sys::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND};
    match code {
        ERROR_ACCESS_DENIED => DiagnosticReasonCode::AccessDenied,
        ERROR_FILE_NOT_FOUND | 3 => DiagnosticReasonCode::SourceMissing,
        _ => DiagnosticReasonCode::IoError,
    }
}

#[cfg(windows)]
fn open_reg_key_read(
    root: windows_sys::Win32::System::Registry::HKEY,
    subkey: &str,
) -> Result<windows_sys::Win32::System::Registry::HKEY, DiagnosticReasonCode> {
    use windows_sys::Win32::System::Registry::{RegOpenKeyExW, HKEY, KEY_READ};
    let w = to_wide(subkey);
    let mut hkey: HKEY = std::ptr::null_mut();
    let rc = unsafe { RegOpenKeyExW(root, w.as_ptr(), 0, KEY_READ, &mut hkey) };
    if rc == 0 {
        Ok(hkey)
    } else {
        Err(win32_err_to_reason(rc))
    }
}

#[cfg(windows)]
fn read_reg_sz_typed(
    hkey: windows_sys::Win32::System::Registry::HKEY,
    name: &str,
) -> Result<Option<String>, DiagnosticReasonCode> {
    use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA};
    use windows_sys::Win32::System::Registry::{RegQueryValueExW, REG_EXPAND_SZ, REG_SZ};

    let wname = to_wide(name);
    let mut reg_type = 0u32;
    let mut size = 0u32;
    let rc = unsafe {
        RegQueryValueExW(
            hkey,
            wname.as_ptr(),
            std::ptr::null_mut(),
            &mut reg_type,
            std::ptr::null_mut(),
            &mut size,
        )
    };
    if rc == ERROR_FILE_NOT_FOUND {
        return Ok(None);
    }
    if rc != 0 && rc != ERROR_MORE_DATA {
        return Err(win32_err_to_reason(rc));
    }
    if size == 0 || (reg_type != REG_SZ && reg_type != REG_EXPAND_SZ) {
        return Ok(None);
    }
    if size > 64 * 1024 {
        return Err(DiagnosticReasonCode::Truncated);
    }
    let mut buf = vec![0u16; (size as usize).div_ceil(2) + 1];
    let rc2 = unsafe {
        RegQueryValueExW(
            hkey,
            wname.as_ptr(),
            std::ptr::null_mut(),
            &mut reg_type,
            buf.as_mut_ptr() as *mut u8,
            &mut size,
        )
    };
    if rc2 != 0 {
        return Err(win32_err_to_reason(rc2));
    }
    let actual_words = (size as usize) / 2;
    let slice = &buf[..actual_words.min(buf.len())];
    let end = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
    let text = String::from_utf16_lossy(&slice[..end]).trim().to_string();
    if text.is_empty() {
        Ok(None)
    } else {
        Ok(Some(text))
    }
}

#[cfg(windows)]
fn read_reg_dword_typed(
    hkey: windows_sys::Win32::System::Registry::HKEY,
    name: &str,
) -> Result<Option<u32>, DiagnosticReasonCode> {
    use windows_sys::Win32::Foundation::ERROR_FILE_NOT_FOUND;
    use windows_sys::Win32::System::Registry::{RegQueryValueExW, REG_DWORD};

    let wname = to_wide(name);
    let mut reg_type = 0u32;
    let mut value = 0u32;
    let mut size = std::mem::size_of::<u32>() as u32;
    let rc = unsafe {
        RegQueryValueExW(
            hkey,
            wname.as_ptr(),
            std::ptr::null_mut(),
            &mut reg_type,
            &mut value as *mut u32 as *mut u8,
            &mut size,
        )
    };
    if rc == ERROR_FILE_NOT_FOUND {
        return Ok(None);
    }
    if rc != 0 {
        return Err(win32_err_to_reason(rc));
    }
    if reg_type != REG_DWORD {
        return Err(DiagnosticReasonCode::ParseError);
    }
    Ok(Some(value))
}

#[cfg(windows)]
unsafe fn wide_ptr_to_string(ptr: *const u16, max_chars: usize) -> Option<String> {
    if ptr.is_null() {
        return None;
    }
    let mut out = Vec::new();
    for i in 0..max_chars {
        let ch = unsafe { *ptr.add(i) };
        if ch == 0 {
            break;
        }
        out.push(ch);
    }
    let s = String::from_utf16_lossy(&out).trim().to_string();
    if s.is_empty() { None } else { Some(s) }
}

#[cfg(windows)]
fn run_system_tool_bounded(
    exe_path: std::path::PathBuf,
    args: &[&str],
    timeout: Duration,
) -> Result<(bool, String), DiagnosticReasonCode> {
    use std::io::Read;
    use std::os::windows::process::CommandExt;
    use std::process::{Command, Stdio};

    let mut child = Command::new(exe_path)
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|_| DiagnosticReasonCode::IoError)?;

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    let out_thread = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(pipe) = stdout_pipe {
            let _ = pipe.take(MAX_TOOL_OUTPUT_BYTES).read_to_end(&mut buf);
        }
        buf
    });
    let err_thread = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(pipe) = stderr_pipe {
            let _ = pipe.take(MAX_TOOL_OUTPUT_BYTES).read_to_end(&mut buf);
        }
        buf
    });

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break Some(st),
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
        }
    };

    let stdout_bytes = out_thread.join().unwrap_or_default();
    let stderr_bytes = err_thread.join().unwrap_or_default();

    let Some(st) = status else {
        return Err(DiagnosticReasonCode::Timeout);
    };

    let combined = format!(
        "{}\n{}",
        crate::privilege::decode_schtasks_output(&stdout_bytes),
        crate::privilege::decode_schtasks_output(&stderr_bytes)
    );
    Ok((st.success(), combined))
}

#[cfg(windows)]
fn collect_proxy_windows() -> DiagnosticGroupEnvelope {
    use windows_sys::Win32::Foundation::{GetLastError, GlobalFree};
    use windows_sys::Win32::Networking::WinHttp::{
        WinHttpGetDefaultProxyConfiguration, WinHttpGetIEProxyConfigForCurrentUser,
        WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
        WINHTTP_ACCESS_TYPE_NAMED_PROXY, WINHTTP_ACCESS_TYPE_NO_PROXY,
        WINHTTP_CURRENT_USER_IE_PROXY_CONFIG, WINHTTP_PROXY_INFO,
    };
    use windows_sys::Win32::Networking::WinInet::{
        InternetQueryOptionW, INTERNET_OPTION_PER_CONNECTION_OPTION, INTERNET_PER_CONN_FLAGS,
        INTERNET_PER_CONN_OPTIONW, INTERNET_PER_CONN_OPTIONW_0, INTERNET_PER_CONN_OPTION_LISTW,
        PROXY_TYPE_AUTO_DETECT, PROXY_TYPE_AUTO_PROXY_URL, PROXY_TYPE_PROXY,
    };
    use windows_sys::Win32::System::Registry::{RegCloseKey, HKEY_CURRENT_USER};

    // 1. WinINet flags (read-only query; never touch saved backup keys)
    let mut wi_flags: Option<u32> = None;
    let mut wi_reason: Option<DiagnosticReasonCode> = None;
    unsafe {
        let mut opts = [INTERNET_PER_CONN_OPTIONW {
            dwOption: INTERNET_PER_CONN_FLAGS,
            Value: INTERNET_PER_CONN_OPTIONW_0 { dwValue: 0 },
        }];
        let mut list = INTERNET_PER_CONN_OPTION_LISTW {
            dwSize: std::mem::size_of::<INTERNET_PER_CONN_OPTION_LISTW>() as u32,
            pszConnection: std::ptr::null_mut(),
            dwOptionCount: opts.len() as u32,
            dwOptionError: 0,
            pOptions: opts.as_mut_ptr(),
        };
        let mut size = list.dwSize;
        if InternetQueryOptionW(
            std::ptr::null(),
            INTERNET_OPTION_PER_CONNECTION_OPTION,
            &mut list as *mut INTERNET_PER_CONN_OPTION_LISTW as *mut core::ffi::c_void,
            &mut size,
        ) != 0
        {
            wi_flags = Some(opts[0].Value.dwValue);
        } else {
            wi_reason = Some(win32_err_to_reason(GetLastError()));
        }
    }

    // 2. WinINet registry (Internet Settings)
    let mut reg_enable: Option<bool> = None;
    let mut reg_server: Option<String> = None;
    let mut reg_bypass: Option<String> = None;
    let mut reg_bypass_err: Option<DiagnosticReasonCode> = None;
    let mut reg_pac: Option<String> = None;
    let mut reg_partial_err: Option<DiagnosticReasonCode> = None;
    let mut reg_ok = false;
    match open_reg_key_read(
        HKEY_CURRENT_USER,
        "Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings",
    ) {
        Ok(hkey) => {
            reg_ok = true;
            match read_reg_dword_typed(hkey, "ProxyEnable") {
                Ok(v) => reg_enable = v.map(|n| n == 1),
                Err(rc) => reg_partial_err = reg_partial_err.or(Some(rc)),
            }
            match read_reg_sz_typed(hkey, "ProxyServer") {
                Ok(v) => reg_server = v,
                Err(rc) => reg_partial_err = reg_partial_err.or(Some(rc)),
            }
            match read_reg_sz_typed(hkey, "ProxyOverride") {
                Ok(v) => reg_bypass = v,
                Err(rc) => {
                    reg_bypass_err = Some(rc);
                    reg_partial_err = reg_partial_err.or(Some(rc));
                }
            }
            match read_reg_sz_typed(hkey, "AutoConfigURL") {
                Ok(v) => reg_pac = v,
                Err(rc) => reg_partial_err = reg_partial_err.or(Some(rc)),
            }
            unsafe { RegCloseKey(hkey) };
            if wi_reason.is_none() {
                wi_reason = reg_partial_err;
            }
        }
        Err(rc) => {
            if wi_reason.is_none() {
                wi_reason = Some(rc);
            }
        }
    }

    // Cross-read WinHttpGetIEProxyConfigForCurrentUser without fetching PAC
    let mut ie_pac_present: Option<bool> = None;
    let mut ie_auto_detect: Option<bool> = None;
    let mut ie_proxy_raw: Option<String> = None;
    let mut ie_bypass_raw: Option<String> = None;
    unsafe {
        let mut ie_cfg: WINHTTP_CURRENT_USER_IE_PROXY_CONFIG = std::mem::zeroed();
        if WinHttpGetIEProxyConfigForCurrentUser(&mut ie_cfg) != 0 {
            ie_auto_detect = Some(ie_cfg.fAutoDetect != 0);
            ie_pac_present = Some(wide_ptr_to_string(ie_cfg.lpszAutoConfigUrl, 2048).is_some());
            ie_proxy_raw = wide_ptr_to_string(ie_cfg.lpszProxy, 4096);
            ie_bypass_raw = wide_ptr_to_string(ie_cfg.lpszProxyBypass, 8192);
            if !ie_cfg.lpszAutoConfigUrl.is_null() {
                GlobalFree(ie_cfg.lpszAutoConfigUrl as *mut _);
            }
            if !ie_cfg.lpszProxy.is_null() {
                GlobalFree(ie_cfg.lpszProxy as *mut _);
            }
            if !ie_cfg.lpszProxyBypass.is_null() {
                GlobalFree(ie_cfg.lpszProxyBypass as *mut _);
            }
        }
    }

    let server_for_classify = reg_server.as_deref().or(ie_proxy_raw.as_deref());
    let bypass_for_count = reg_bypass.as_deref().or(ie_bypass_raw.as_deref());
    let classified_wi = classify_proxy_value(server_for_classify, TARGET_PORTS[0]);
    let (bypass_present, bypass_count) = if reg_bypass_err.is_some() && ie_bypass_raw.is_none() {
        (None, None)
    } else if reg_ok || ie_bypass_raw.is_some() {
        let (p, c) = count_bypass_entries(bypass_for_count, ';');
        (Some(p), Some(c))
    } else {
        (None, None)
    };
    let flags_readable = wi_flags.is_some();
    let manual_enabled = match wi_flags {
        Some(f) => Some(f & PROXY_TYPE_PROXY != 0),
        None => reg_enable,
    };
    let pac_url_configured = if reg_ok {
        Some(reg_pac.is_some() || ie_pac_present == Some(true))
    } else {
        ie_pac_present
    };
    let pac_flag_enabled = wi_flags.map(|f| f & PROXY_TYPE_AUTO_PROXY_URL != 0);
    let auto_detect_enabled = wi_flags
        .map(|f| f & PROXY_TYPE_AUTO_DETECT != 0)
        .or(ie_auto_detect);

    let (wi_status, wi_final_reason) = if flags_readable && reg_ok && reg_partial_err.is_none() {
        (GroupReadStatus::Ok, None)
    } else if flags_readable || reg_ok {
        (GroupReadStatus::Partial, wi_reason)
    } else {
        (
            GroupReadStatus::Unavailable,
            wi_reason.or(Some(DiagnosticReasonCode::IoError)),
        )
    };

    let wininet = WininetSummary {
        status: wi_status,
        reason_code: wi_final_reason,
        flags_readable,
        manual_enabled,
        manual_target_kind: classified_wi.target_kind,
        has_credentials: classified_wi.has_credentials,
        has_protocol_map: classified_wi.has_protocol_map,
        protocol_targets: classified_wi.protocol_targets,
        scheme_category: classified_wi.scheme_category,
        bypass_present,
        bypass_count,
        pac_url_configured,
        pac_flag_enabled,
        auto_detect_enabled,
    };

    // 3. WinHTTP default config
    let winhttp = unsafe {
        let mut info: WINHTTP_PROXY_INFO = std::mem::zeroed();
        if WinHttpGetDefaultProxyConfiguration(&mut info) != 0 {
            let proxy_raw = wide_ptr_to_string(info.lpszProxy, 4096);
            let bypass_raw = wide_ptr_to_string(info.lpszProxyBypass, 8192);
            if !info.lpszProxy.is_null() {
                GlobalFree(info.lpszProxy as *mut _);
            }
            if !info.lpszProxyBypass.is_null() {
                GlobalFree(info.lpszProxyBypass as *mut _);
            }
            let access_type = match info.dwAccessType {
                WINHTTP_ACCESS_TYPE_DEFAULT_PROXY => "default",
                WINHTTP_ACCESS_TYPE_NO_PROXY => "no_proxy",
                WINHTTP_ACCESS_TYPE_NAMED_PROXY => "named_proxy",
                WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY => "automatic",
                _ => "unknown",
            };
            let classified = classify_proxy_value(proxy_raw.as_deref(), TARGET_PORTS[0]);
            let (bp, bc) = count_bypass_entries(bypass_raw.as_deref(), ';');
            WinhttpSummary {
                status: GroupReadStatus::Ok,
                reason_code: None,
                access_type: access_type.to_string(),
                target_kind: classified.target_kind,
                has_credentials: classified.has_credentials,
                has_protocol_map: classified.has_protocol_map,
                scheme_category: classified.scheme_category,
                bypass_present: Some(bp),
                bypass_count: Some(bc),
            }
        } else {
            WinhttpSummary {
                status: GroupReadStatus::Unavailable,
                reason_code: Some(win32_err_to_reason(GetLastError())),
                access_type: "unknown".to_string(),
                target_kind: ProxyTargetKind::Unknown,
                has_credentials: false,
                has_protocol_map: false,
                scheme_category: ProxySchemeCategory::Unknown,
                bypass_present: None,
                bypass_count: None,
            }
        }
    };

    // 4. Current LayNet process env
    let read_proc_env = |upper: &str, lower: &str| {
        std::env::var(upper)
            .ok()
            .filter(|v| !v.trim().is_empty())
            .or_else(|| std::env::var(lower).ok().filter(|v| !v.trim().is_empty()))
    };
    let process_env = ProxyEnvSummary {
        http_proxy: env_entry_from_raw(read_proc_env("HTTP_PROXY", "http_proxy").as_deref()),
        https_proxy: env_entry_from_raw(read_proc_env("HTTPS_PROXY", "https_proxy").as_deref()),
        all_proxy: env_entry_from_raw(read_proc_env("ALL_PROXY", "all_proxy").as_deref()),
        no_proxy: no_proxy_from_raw(read_proc_env("NO_PROXY", "no_proxy").as_deref()),
    };

    // 5. Persisted HKCU\Environment
    let user_env = match open_reg_key_read(HKEY_CURRENT_USER, "Environment") {
        Ok(hkey) => {
            let mut env_err: Option<DiagnosticReasonCode> = None;
            let hp = read_reg_sz_typed(hkey, "HTTP_PROXY").unwrap_or_else(|e| {
                env_err = env_err.or(Some(e));
                None
            });
            let hsp = read_reg_sz_typed(hkey, "HTTPS_PROXY").unwrap_or_else(|e| {
                env_err = env_err.or(Some(e));
                None
            });
            let ap = read_reg_sz_typed(hkey, "ALL_PROXY").unwrap_or_else(|e| {
                env_err = env_err.or(Some(e));
                None
            });
            let np = read_reg_sz_typed(hkey, "NO_PROXY").unwrap_or_else(|e| {
                env_err = env_err.or(Some(e));
                None
            });
            unsafe { RegCloseKey(hkey) };
            UserEnvSummary {
                status: if env_err.is_some() {
                    GroupReadStatus::Partial
                } else {
                    GroupReadStatus::Ok
                },
                reason_code: env_err,
                vars: ProxyEnvSummary {
                    http_proxy: env_entry_from_raw(hp.as_deref()),
                    https_proxy: env_entry_from_raw(hsp.as_deref()),
                    all_proxy: env_entry_from_raw(ap.as_deref()),
                    no_proxy: no_proxy_from_raw(np.as_deref()),
                },
            }
        }
        Err(rc) => UserEnvSummary {
            status: GroupReadStatus::Unavailable,
            reason_code: Some(rc),
            vars: empty_proxy_env_summary(),
        },
    };

    let (overall_status, overall_reason) = if wininet.status == GroupReadStatus::Ok
        && winhttp.status == GroupReadStatus::Ok
        && user_env.status == GroupReadStatus::Ok
    {
        (GroupReadStatus::Ok, None)
    } else if wininet.status == GroupReadStatus::Unavailable
        && winhttp.status == GroupReadStatus::Unavailable
        && user_env.status == GroupReadStatus::Unavailable
    {
        (
            GroupReadStatus::Unavailable,
            wininet.reason_code.or(winhttp.reason_code).or(user_env.reason_code),
        )
    } else {
        (
            GroupReadStatus::Partial,
            wininet.reason_code.or(winhttp.reason_code).or(user_env.reason_code),
        )
    };

    make_envelope(
        DiagnosticGroup::Proxy,
        overall_status,
        overall_reason,
        Some(ProxyGroupSummary {
            wininet,
            winhttp,
            process_env,
            user_env,
        }),
        0,
        0,
    )
}

#[cfg(windows)]
fn query_tcp_listeners_v4() -> Result<Vec<RawListenerRow>, DiagnosticReasonCode> {
    query_tcp_listeners_on(&TARGET_PORTS)
}

#[cfg(windows)]
pub(crate) fn query_tcp_listeners_on(ports: &[u16]) -> Result<Vec<RawListenerRow>, DiagnosticReasonCode> {
    use windows_sys::Win32::Foundation::ERROR_INSUFFICIENT_BUFFER;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, MIB_TCPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_LISTENER,
    };
    use windows_sys::Win32::Networking::WinSock::AF_INET;

    let mut size: u32 = 16 * 1024;
    for _ in 0..MAX_TABLE_RETRIES {
        if size as usize > MAX_TCP_TABLE_BUF_BYTES {
            return Err(DiagnosticReasonCode::Truncated);
        }
        let mut buf = vec![0u64; (size as usize).div_ceil(8)];
        let rc = unsafe {
            GetExtendedTcpTable(
                buf.as_mut_ptr() as *mut core::ffi::c_void,
                &mut size,
                0,
                AF_INET as u32,
                TCP_TABLE_OWNER_PID_LISTENER,
                0,
            )
        };
        if rc == ERROR_INSUFFICIENT_BUFFER {
            continue;
        }
        if rc != 0 {
            return Err(win32_err_to_reason(rc));
        }
        let table = unsafe { &*(buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID) };
        let max_rows = (buf.len() * std::mem::size_of::<u64>())
            .saturating_sub(std::mem::size_of::<u32>())
            / std::mem::size_of::<windows_sys::Win32::NetworkManagement::IpHelper::MIB_TCPROW_OWNER_PID>();
        let count = (table.dwNumEntries as usize).min(max_rows);
        let rows = unsafe { std::slice::from_raw_parts(table.table.as_ptr(), count) };
        let mut out = Vec::new();
        for r in rows {
            let port = port_from_win32_dword(r.dwLocalPort);
            if ports.contains(&port) {
                let ip = Ipv4Addr::from(r.dwLocalAddr.to_ne_bytes());
                out.push(RawListenerRow {
                    addr: IpAddr::V4(ip),
                    port,
                    family: "ipv4",
                    pid: r.dwOwningPid,
                });
            }
        }
        return Ok(out);
    }
    Err(DiagnosticReasonCode::Truncated)
}

#[cfg(windows)]
fn query_tcp_listeners_v6() -> Result<Vec<RawListenerRow>, DiagnosticReasonCode> {
    use windows_sys::Win32::Foundation::ERROR_INSUFFICIENT_BUFFER;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, MIB_TCP6TABLE_OWNER_PID, TCP_TABLE_OWNER_PID_LISTENER,
    };
    use windows_sys::Win32::Networking::WinSock::AF_INET6;

    let mut size: u32 = 16 * 1024;
    for _ in 0..MAX_TABLE_RETRIES {
        if size as usize > MAX_TCP_TABLE_BUF_BYTES {
            return Err(DiagnosticReasonCode::Truncated);
        }
        let mut buf = vec![0u64; (size as usize).div_ceil(8)];
        let rc = unsafe {
            GetExtendedTcpTable(
                buf.as_mut_ptr() as *mut core::ffi::c_void,
                &mut size,
                0,
                AF_INET6 as u32,
                TCP_TABLE_OWNER_PID_LISTENER,
                0,
            )
        };
        if rc == ERROR_INSUFFICIENT_BUFFER {
            continue;
        }
        if rc != 0 {
            return Err(win32_err_to_reason(rc));
        }
        let table = unsafe { &*(buf.as_ptr() as *const MIB_TCP6TABLE_OWNER_PID) };
        let max_rows = (buf.len() * std::mem::size_of::<u64>())
            .saturating_sub(std::mem::size_of::<u32>())
            / std::mem::size_of::<windows_sys::Win32::NetworkManagement::IpHelper::MIB_TCP6ROW_OWNER_PID>();
        let count = (table.dwNumEntries as usize).min(max_rows);
        let rows = unsafe { std::slice::from_raw_parts(table.table.as_ptr(), count) };
        let mut out = Vec::new();
        for r in rows {
            let port = port_from_win32_dword(r.dwLocalPort);
            if TARGET_PORTS.contains(&port) {
                let ip = Ipv6Addr::from(r.ucLocalAddr);
                out.push(RawListenerRow {
                    addr: IpAddr::V6(ip),
                    port,
                    family: "ipv6",
                    pid: r.dwOwningPid,
                });
            }
        }
        return Ok(out);
    }
    Err(DiagnosticReasonCode::Truncated)
}

#[cfg(windows)]
fn read_process_identity_win(pid: u32) -> (ProcessAccessState, Option<String>, Option<u64>) {
    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, ERROR_ACCESS_DENIED, FILETIME,
    };
    use windows_sys::Win32::System::Threading::{
        GetProcessTimes, OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    if pid == 0 {
        return (ProcessAccessState::AccessDenied, None, None);
    }
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if handle.is_null() {
        let err = unsafe { GetLastError() };
        return if err == ERROR_ACCESS_DENIED {
            (ProcessAccessState::AccessDenied, None, None)
        } else {
            (ProcessAccessState::Exited, None, None)
        };
    }

    let mut path_buf = vec![0u16; 1024];
    let mut path_len = path_buf.len() as u32;
    let short_name = if unsafe {
        QueryFullProcessImageNameW(handle, 0, path_buf.as_mut_ptr(), &mut path_len)
    } != 0
        && path_len > 0
    {
        let full = String::from_utf16_lossy(&path_buf[..path_len as usize]);
        sanitize_exe_basename(&full)
    } else {
        None
    };

    let mut ctime: FILETIME = unsafe { std::mem::zeroed() };
    let mut etime: FILETIME = unsafe { std::mem::zeroed() };
    let mut ktime: FILETIME = unsafe { std::mem::zeroed() };
    let mut utime: FILETIME = unsafe { std::mem::zeroed() };
    let creation_key = if unsafe {
        GetProcessTimes(handle, &mut ctime, &mut etime, &mut ktime, &mut utime)
    } != 0
    {
        Some(((ctime.dwHighDateTime as u64) << 32) | (ctime.dwLowDateTime as u64))
    } else {
        None
    };

    unsafe { CloseHandle(handle) };
    (ProcessAccessState::Ok, short_name, creation_key)
}

#[cfg(windows)]
fn collect_ports_windows(managed_core_identity: (bool, Option<u32>)) -> DiagnosticGroupEnvelope {
    let (managed_running, managed_pid) = managed_core_identity;
    let (v4_status, v4_reason, mut rows1) = match query_tcp_listeners_v4() {
        Ok(rows) => (GroupReadStatus::Ok, None, rows),
        Err(rc) => (GroupReadStatus::Unavailable, Some(rc), Vec::new()),
    };
    let (v6_status, v6_reason, rows1_v6) = match query_tcp_listeners_v6() {
        Ok(rows) => (GroupReadStatus::Ok, None, rows),
        Err(rc) => (GroupReadStatus::Unavailable, Some(rc), Vec::new()),
    };
    rows1.extend(rows1_v6);

    let first_identities: HashMap<u32, (ProcessAccessState, Option<String>, Option<u64>)> = rows1
        .iter()
        .map(|r| (r.pid, read_process_identity_win(r.pid)))
        .collect();

    // Resample briefly whenever any listener is present so identity stability is verified across 2 snapshots
    let second_sample = if !rows1.is_empty() {
        std::thread::sleep(Duration::from_millis(120));
        let (ok4, mut r2) = match query_tcp_listeners_v4() {
            Ok(rows) => (true, rows),
            Err(_) => (false, Vec::new()),
        };
        let (ok6, r2_v6) = match query_tcp_listeners_v6() {
            Ok(rows) => (true, rows),
            Err(_) => (false, Vec::new()),
        };
        r2.extend(r2_v6);
        let ids2: HashMap<u32, (ProcessAccessState, Option<String>, Option<u64>)> = r2
            .iter()
            .map(|r| (r.pid, read_process_identity_win(r.pid)))
            .collect();
        Some((ok4, ok6, r2, ids2))
    } else {
        None
    };

    let (overall_status, overall_reason, summary) = correlate_port_samples(
        rows1,
        &first_identities,
        v4_status,
        v4_reason,
        v6_status,
        v6_reason,
        second_sample,
        managed_running,
        managed_pid,
    );

    make_envelope(
        DiagnosticGroup::Ports,
        overall_status,
        overall_reason,
        Some(summary),
        0,
        0,
    )
}

#[cfg(windows)]
fn collect_adapters_windows() -> DiagnosticGroupEnvelope {
    use windows_sys::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, ERROR_NO_DATA};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetAdaptersAddresses, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_MULTICAST,
        IP_ADAPTER_ADDRESSES_LH,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::{
        IfOperStatusDown, IfOperStatusUp, TUNNEL_TYPE_NONE,
    };
    use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR_IN, SOCKADDR_IN6};

    let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST;
    let mut size: u32 = 32 * 1024;
    let mut words: Vec<u64>;
    let mut retries_used = 0u32;

    let code = loop {
        if size as usize > MAX_ADAPTER_BUF_BYTES {
            return make_envelope::<AdaptersGroupSummary>(
                DiagnosticGroup::Adapters,
                GroupReadStatus::Unavailable,
                Some(DiagnosticReasonCode::Truncated),
                None,
                0,
                0,
            );
        }
        words = vec![0u64; (size as usize).div_ceil(8)];
        let rc = unsafe {
            GetAdaptersAddresses(
                AF_UNSPEC as u32,
                flags,
                std::ptr::null_mut(),
                words.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH,
                &mut size,
            )
        };
        if rc == ERROR_BUFFER_OVERFLOW && retries_used < MAX_TABLE_RETRIES as u32 {
            retries_used += 1;
            continue;
        }
        break rc;
    };

    if code == ERROR_NO_DATA {
        let summary = summarize_adapters(&[], retries_used, false);
        return make_envelope(DiagnosticGroup::Adapters, GroupReadStatus::Ok, None, Some(summary), 0, 0);
    }
    if code != 0 {
        let reason = if code == ERROR_BUFFER_OVERFLOW {
            DiagnosticReasonCode::Truncated
        } else {
            win32_err_to_reason(code)
        };
        return make_envelope::<AdaptersGroupSummary>(
            DiagnosticGroup::Adapters,
            GroupReadStatus::Unavailable,
            Some(reason),
            None,
            0,
            0,
        );
    }

    let mut raw_records = Vec::new();
    let mut outer_truncated = false;
    unsafe {
        let mut cursor = words.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
        let mut visited = 0usize;
        while !cursor.is_null() {
            if visited >= 256 {
                outer_truncated = true;
                break;
            }
            visited += 1;
            let adapter = &*cursor;
            let friendly = wide_ptr_to_string(adapter.FriendlyName, 256).unwrap_or_default();
            let desc = wide_ptr_to_string(adapter.Description, 256).unwrap_or_default();
            let kind = classify_adapter_kind(
                adapter.IfType,
                adapter.TunnelType != TUNNEL_TYPE_NONE,
                &friendly,
                &desc,
            );
            let oper_status = if adapter.OperStatus == IfOperStatusUp {
                "up"
            } else if adapter.OperStatus == IfOperStatusDown {
                "down"
            } else {
                "other"
            };

            let mut has_ipv4 = false;
            let mut has_ipv6 = false;
            let mut uni = adapter.FirstUnicastAddress;
            let mut uni_count = 0usize;
            while !uni.is_null() && uni_count < 64 {
                uni_count += 1;
                let u = &*uni;
                if !u.Address.lpSockaddr.is_null() {
                    let family = (*u.Address.lpSockaddr).sa_family;
                    if family == AF_INET {
                        has_ipv4 = true;
                    } else if family == AF_INET6 {
                        has_ipv6 = true;
                    }
                }
                uni = u.Next;
            }

            let mut dns_ips = Vec::new();
            let mut dns_list_truncated = false;
            let mut dns = adapter.FirstDnsServerAddress;
            let mut dns_seen = 0usize;
            while !dns.is_null() {
                if dns_seen >= 64 {
                    dns_list_truncated = true;
                    break;
                }
                dns_seen += 1;
                let d = &*dns;
                let sa = d.Address.lpSockaddr;
                let sa_len = d.Address.iSockaddrLength;
                if !sa.is_null() {
                    if (*sa).sa_family == AF_INET && sa_len >= std::mem::size_of::<SOCKADDR_IN>() as i32 {
                        let sin = &*(sa as *const SOCKADDR_IN);
                        let addr = Ipv4Addr::from(sin.sin_addr.S_un.S_addr.to_ne_bytes());
                        dns_ips.push(IpAddr::V4(addr));
                    } else if (*sa).sa_family == AF_INET6 && sa_len >= std::mem::size_of::<SOCKADDR_IN6>() as i32 {
                        let sin6 = &*(sa as *const SOCKADDR_IN6);
                        let addr = Ipv6Addr::from(sin6.sin6_addr.u.Byte);
                        dns_ips.push(IpAddr::V6(addr));
                    }
                }
                dns = d.Next;
            }

            raw_records.push(RawAdapterRecord {
                kind,
                oper_status,
                has_ipv4,
                has_ipv6,
                dns_ips,
                dns_list_truncated,
            });
            cursor = adapter.Next;
        }
    }

    let summary = summarize_adapters(&raw_records, retries_used, outer_truncated);
    let (status, reason) = if summary.truncated {
        (GroupReadStatus::Partial, Some(DiagnosticReasonCode::Truncated))
    } else {
        (GroupReadStatus::Ok, None)
    };
    make_envelope(DiagnosticGroup::Adapters, status, reason, Some(summary), 0, 0)
}

#[cfg(windows)]
fn collect_hosts_windows() -> DiagnosticGroupEnvelope {
    use std::fs::File;
    use std::io::Read;

    let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
    let path = std::path::PathBuf::from(root)
        .join("System32")
        .join("drivers")
        .join("etc")
        .join("hosts");

    let file = match File::open(&path) {
        Ok(f) => f,
        Err(e) => {
            let reason = match e.kind() {
                std::io::ErrorKind::NotFound => DiagnosticReasonCode::SourceMissing,
                std::io::ErrorKind::PermissionDenied => DiagnosticReasonCode::AccessDenied,
                _ => DiagnosticReasonCode::IoError,
            };
            return make_envelope::<HostsGroupSummary>(
                DiagnosticGroup::Hosts,
                GroupReadStatus::Unavailable,
                Some(reason),
                None,
                0,
                0,
            );
        }
    };

    let mut bytes = Vec::new();
    if file
        .take((MAX_HOSTS_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .is_err()
    {
        return make_envelope::<HostsGroupSummary>(
            DiagnosticGroup::Hosts,
            GroupReadStatus::Unavailable,
            Some(DiagnosticReasonCode::IoError),
            None,
            0,
            0,
        );
    }

    match parse_hosts_bytes(&bytes) {
        Ok(summary) => {
            let (status, reason) = if summary.truncated {
                (GroupReadStatus::Partial, Some(DiagnosticReasonCode::Truncated))
            } else if summary.invalid_line_count > 0 {
                (GroupReadStatus::Partial, Some(DiagnosticReasonCode::ParseError))
            } else {
                (GroupReadStatus::Ok, None)
            };
            make_envelope(DiagnosticGroup::Hosts, status, reason, Some(summary), 0, 0)
        }
        Err(reason) => make_envelope::<HostsGroupSummary>(
            DiagnosticGroup::Hosts,
            GroupReadStatus::Unavailable,
            Some(reason),
            None,
            0,
            0,
        ),
    }
}

#[cfg(windows)]
fn collect_time_windows() -> DiagnosticGroupEnvelope {
    use windows_sys::Win32::System::Registry::{RegCloseKey, HKEY_LOCAL_MACHINE};

    let mut sync_type = "unknown";
    let mut ntp_config = classify_ntp_servers(None);
    let mut reg_read_ok = false;
    if let Ok(hkey) = open_reg_key_read(
        HKEY_LOCAL_MACHINE,
        r"SYSTEM\CurrentControlSet\Services\W32Time\Parameters",
    ) {
        reg_read_ok = true;
        if let Ok(val) = read_reg_sz_typed(hkey, "Type") {
            sync_type = classify_time_sync_type(val.as_deref());
        }
        if let Ok(val) = read_reg_sz_typed(hkey, "NtpServer") {
            ntp_config = classify_ntp_servers(val.as_deref());
        }
        unsafe { RegCloseKey(hkey) };
    }

    let mut service_start = "unknown";
    if let Ok(hkey) = open_reg_key_read(
        HKEY_LOCAL_MACHINE,
        r"SYSTEM\CurrentControlSet\Services\W32Time",
    ) {
        reg_read_ok = true;
        if let Ok(val) = read_reg_dword_typed(hkey, "Start") {
            service_start = classify_service_start(val);
        }
        unsafe { RegCloseKey(hkey) };
    }

    let parsed = match run_system_tool_bounded(
        crate::privilege::system32_exe("w32tm.exe"),
        &["/query", "/status"],
        Duration::from_millis(2500),
    ) {
        Ok((ok, text)) => parse_w32tm_status(&text, ok),
        Err(reason) => ParsedW32tmStatus {
            service_status: GroupReadStatus::Unavailable,
            service_reason: Some(reason),
            service_runtime: "unknown",
            current_source_category: "unknown",
            last_sync_status: "unavailable",
            last_sync_iso: None,
            last_sync_time_kind: "none",
            last_sync_display: None,
        },
    };

    let (overall_status, overall_reason) = if parsed.service_status == GroupReadStatus::Ok && reg_read_ok {
        (GroupReadStatus::Ok, None)
    } else if reg_read_ok || parsed.service_status == GroupReadStatus::Partial {
        (GroupReadStatus::Partial, parsed.service_reason)
    } else {
        (
            GroupReadStatus::Unavailable,
            parsed.service_reason.or(Some(DiagnosticReasonCode::IoError)),
        )
    };

    make_envelope(
        DiagnosticGroup::Time,
        overall_status,
        overall_reason,
        Some(TimeGroupSummary {
            sync_type: sync_type.to_string(),
            ntp_config,
            service_start: service_start.to_string(),
            service_status: parsed.service_status,
            service_reason: parsed.service_reason,
            service_runtime: parsed.service_runtime.to_string(),
            current_source_category: parsed.current_source_category.to_string(),
            last_sync_status: parsed.last_sync_status.to_string(),
            last_sync_iso: parsed.last_sync_iso,
            last_sync_time_kind: parsed.last_sync_time_kind.to_string(),
            last_sync_display: parsed.last_sync_display,
        }),
        0,
        0,
    )
}

#[cfg(windows)]
fn read_root_store_ders_windows(
    location_flag: u32,
) -> (GroupReadStatus, Option<DiagnosticReasonCode>, Option<HashSet<Vec<u8>>>, bool) {
    use windows_sys::Win32::Foundation::GetLastError;
    use windows_sys::Win32::Security::Cryptography::{
        CertCloseStore, CertEnumCertificatesInStore, CertFreeCertificateContext, CertOpenStore,
        CERT_CONTEXT, CERT_STORE_OPEN_EXISTING_FLAG, CERT_STORE_PROV_SYSTEM_W,
        CERT_STORE_READONLY_FLAG, PKCS_7_ASN_ENCODING, X509_ASN_ENCODING,
    };

    let store_name = to_wide("ROOT");
    let flags = CERT_STORE_READONLY_FLAG | CERT_STORE_OPEN_EXISTING_FLAG | location_flag;
    let store = unsafe {
        CertOpenStore(
            CERT_STORE_PROV_SYSTEM_W,
            X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
            0,
            flags,
            store_name.as_ptr() as *const core::ffi::c_void,
        )
    };
    if store.is_null() {
        let err = unsafe { GetLastError() };
        return (GroupReadStatus::Unavailable, Some(win32_err_to_reason(err)), None, false);
    }

    let mut ders: HashSet<Vec<u8>> = HashSet::new();
    let mut truncated = false;
    let mut seen = 0usize;
    unsafe {
        let mut ctx: *const CERT_CONTEXT = std::ptr::null();
        loop {
            ctx = CertEnumCertificatesInStore(store, ctx);
            if ctx.is_null() {
                break;
            }
            seen += 1;
            if seen > MAX_CERTS_PER_STORE {
                truncated = true;
                CertFreeCertificateContext(ctx);
                break;
            }
            let c = &*ctx;
            let len = c.cbCertEncoded as usize;
            if len == 0 || len > MAX_CERT_DER_BYTES || c.pbCertEncoded.is_null() {
                truncated = true;
                continue;
            }
            let slice = std::slice::from_raw_parts(c.pbCertEncoded, len);
            ders.insert(slice.to_vec());
        }
        CertCloseStore(store, 0);
    }

    let status = if truncated {
        GroupReadStatus::Partial
    } else {
        GroupReadStatus::Ok
    };
    let reason = if truncated {
        Some(DiagnosticReasonCode::Truncated)
    } else {
        None
    };
    (status, reason, Some(ders), truncated)
}

#[cfg(windows)]
fn collect_certs_windows() -> DiagnosticGroupEnvelope {
    use windows_sys::Win32::Security::Cryptography::{
        CERT_SYSTEM_STORE_CURRENT_USER_ID, CERT_SYSTEM_STORE_LOCAL_MACHINE_ID,
        CERT_SYSTEM_STORE_LOCATION_SHIFT,
    };
    let user_flag = CERT_SYSTEM_STORE_CURRENT_USER_ID << CERT_SYSTEM_STORE_LOCATION_SHIFT;
    let machine_flag = CERT_SYSTEM_STORE_LOCAL_MACHINE_ID << CERT_SYSTEM_STORE_LOCATION_SHIFT;
    let user = read_root_store_ders_windows(user_flag);
    let machine = read_root_store_ders_windows(machine_flag);
    let (status, reason, summary) = summarize_root_stores(user, machine);
    make_envelope(DiagnosticGroup::Certs, status, reason, Some(summary), 0, 0)
}

#[cfg(windows)]
fn collect_system_windows() -> DiagnosticGroupEnvelope {
    use windows_sys::Win32::System::Registry::{RegCloseKey, HKEY_LOCAL_MACHINE};
    use windows_sys::Win32::UI::WindowsAndMessaging::{GetSystemMetrics, SM_REMOTESESSION};

    let mut major = None;
    let mut minor = None;
    let mut build = None;
    let mut ubr = None;
    let mut dv = None;
    let mut ver_ok = false;
    if let Ok(hkey) = open_reg_key_read(
        HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion",
    ) {
        ver_ok = true;
        major = read_reg_dword_typed(hkey, "CurrentMajorVersionNumber").ok().flatten();
        minor = read_reg_dword_typed(hkey, "CurrentMinorVersionNumber").ok().flatten();
        build = read_reg_sz_typed(hkey, "CurrentBuildNumber")
            .ok()
            .flatten()
            .and_then(|s| s.parse::<u32>().ok());
        ubr = read_reg_dword_typed(hkey, "UBR").ok().flatten();
        dv = read_reg_sz_typed(hkey, "DisplayVersion")
            .ok()
            .flatten()
            .or_else(|| read_reg_sz_typed(hkey, "ReleaseId").ok().flatten());
        unsafe { RegCloseKey(hkey) };
    }

    let os_display_version = format_windows_version(major, minor, build, ubr, dv.as_deref());
    let session_type = if unsafe { GetSystemMetrics(SM_REMOTESESSION) } != 0 {
        "remote"
    } else {
        "local"
    };

    let mut rdp_setting = "unknown";
    if let Ok(hkey) = open_reg_key_read(
        HKEY_LOCAL_MACHINE,
        r"SYSTEM\CurrentControlSet\Control\Terminal Server",
    ) {
        if let Ok(Some(deny)) = read_reg_dword_typed(hkey, "fDenyTSConnections") {
            rdp_setting = if deny == 0 { "enabled" } else { "disabled" };
        }
        unsafe { RegCloseKey(hkey) };
    }

    let (status, reason) = if ver_ok && os_display_version.is_some() {
        (GroupReadStatus::Ok, None)
    } else {
        (GroupReadStatus::Partial, Some(DiagnosticReasonCode::IoError))
    };

    make_envelope(
        DiagnosticGroup::System,
        status,
        reason,
        Some(SystemGroupSummary {
            os_family: "windows".to_string(),
            os_display_version,
            build_number: build,
            session_type: session_type.to_string(),
            rdp_setting: rdp_setting.to_string(),
        }),
        0,
        0,
    )
}

#[cfg(windows)]
fn collect_security_windows() -> DiagnosticGroupEnvelope {
    use windows_sys::Win32::System::Registry::{RegCloseKey, HKEY_LOCAL_MACHINE};

    // 1. Secure Boot (registry config snapshot)
    let secure_boot = match open_reg_key_read(
        HKEY_LOCAL_MACHINE,
        r"SYSTEM\CurrentControlSet\Control\SecureBoot\State",
    ) {
        Ok(hkey) => {
            let val = read_reg_dword_typed(hkey, "UEFISecureBootEnabled");
            unsafe { RegCloseKey(hkey) };
            match val {
                Ok(Some(1)) => SecureBootSummary {
                    status: GroupReadStatus::Ok,
                    reason_code: None,
                    state: "enabled".to_string(),
                    source: "registry_config".to_string(),
                },
                Ok(Some(0)) => SecureBootSummary {
                    status: GroupReadStatus::Ok,
                    reason_code: None,
                    state: "disabled".to_string(),
                    source: "registry_config".to_string(),
                },
                Ok(Some(_)) => SecureBootSummary {
                    status: GroupReadStatus::Unavailable,
                    reason_code: Some(DiagnosticReasonCode::ParseError),
                    state: "unknown".to_string(),
                    source: "registry_config".to_string(),
                },
                Ok(None) => SecureBootSummary {
                    status: GroupReadStatus::Unavailable,
                    reason_code: Some(DiagnosticReasonCode::SourceMissing),
                    state: "unknown".to_string(),
                    source: "registry_config".to_string(),
                },
                Err(rc) => SecureBootSummary {
                    status: GroupReadStatus::Unavailable,
                    reason_code: Some(rc),
                    state: "unknown".to_string(),
                    source: "registry_config".to_string(),
                },
            }
        }
        Err(rc) => SecureBootSummary {
            status: GroupReadStatus::Unavailable,
            reason_code: Some(rc),
            state: "unknown".to_string(),
            source: "registry_config".to_string(),
        },
    };

    // 2. Defender (registry config snapshot ONLY — never infer live realtime status or unprotected!)
    let mut def_config_ok = false;
    let mut def_reason = None;
    let mut anti_spyware_disabled: Option<bool> = None;
    let mut rt_disabled: Option<bool> = None;
    match open_reg_key_read(HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows Defender") {
        Ok(hkey) => {
            def_config_ok = true;
            anti_spyware_disabled = read_reg_dword_typed(hkey, "DisableAntiSpyware")
                .ok()
                .flatten()
                .map(|v| v == 1);
            unsafe { RegCloseKey(hkey) };
        }
        Err(rc) => def_reason = Some(rc),
    }
    if let Ok(hkey) = open_reg_key_read(
        HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Microsoft\Windows Defender\Real-Time Protection",
    ) {
        def_config_ok = true;
        rt_disabled = read_reg_dword_typed(hkey, "DisableRealtimeMonitoring")
            .ok()
            .flatten()
            .map(|v| v == 1);
        unsafe { RegCloseKey(hkey) };
    }
    let def_start = open_reg_key_read(
        HKEY_LOCAL_MACHINE,
        r"SYSTEM\CurrentControlSet\Services\WinDefend",
    )
    .ok()
    .map(|hkey| {
        let s = classify_service_start(read_reg_dword_typed(hkey, "Start").ok().flatten());
        unsafe { RegCloseKey(hkey) };
        s
    })
    .unwrap_or("unknown");

    let defender_config_state = if anti_spyware_disabled == Some(true) {
        "antispyware_disabled_in_config"
    } else if rt_disabled == Some(true) {
        "realtime_disabled_in_config"
    } else if def_config_ok {
        "realtime_not_disabled_in_config"
    } else {
        "unknown"
    };
    let defender = DefenderSummary {
        status: if def_config_ok {
            GroupReadStatus::Ok
        } else {
            GroupReadStatus::Unavailable
        },
        reason_code: if def_config_ok { None } else { def_reason },
        config_state: defender_config_state.to_string(),
        service_start: def_start.to_string(),
        realtime_state: "unknown".to_string(),
        source: "registry_config".to_string(),
    };

    // 3. BitLocker: only query when already elevated (never trigger UAC)
    let bitlocker = if !crate::privilege::is_admin() {
        BitlockerSummary {
            status: GroupReadStatus::Unavailable,
            reason_code: Some(DiagnosticReasonCode::AccessDenied),
            protection_state: "unknown".to_string(),
            source: "unavailable".to_string(),
        }
    } else {
        let sys_drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".to_string());
        let valid_drive = if sys_drive.len() == 2
            && sys_drive.as_bytes()[0].is_ascii_alphabetic()
            && sys_drive.as_bytes()[1] == b':'
        {
            sys_drive
        } else {
            "C:".to_string()
        };
        match run_system_tool_bounded(
            crate::privilege::system32_exe("manage-bde.exe"),
            &["-status", &valid_drive],
            Duration::from_millis(2500),
        ) {
            Ok((ok, text)) => {
                let (st, rc, prot) = parse_manage_bde_status(&text, ok);
                BitlockerSummary {
                    status: st,
                    reason_code: rc,
                    protection_state: prot.to_string(),
                    source: "manage_bde_system_volume".to_string(),
                }
            }
            Err(rc) => BitlockerSummary {
                status: GroupReadStatus::Unavailable,
                reason_code: Some(rc),
                protection_state: "unknown".to_string(),
                source: "unavailable".to_string(),
            },
        }
    };

    let all_ok = secure_boot.status == GroupReadStatus::Ok
        && defender.status == GroupReadStatus::Ok
        && bitlocker.status == GroupReadStatus::Ok;
    let all_unavailable = secure_boot.status == GroupReadStatus::Unavailable
        && defender.status == GroupReadStatus::Unavailable
        && bitlocker.status == GroupReadStatus::Unavailable;
    let (status, reason) = if all_ok {
        (GroupReadStatus::Ok, None)
    } else if all_unavailable {
        (
            GroupReadStatus::Unavailable,
            secure_boot
                .reason_code
                .or(defender.reason_code)
                .or(bitlocker.reason_code),
        )
    } else {
        (
            GroupReadStatus::Partial,
            bitlocker
                .reason_code
                .or(secure_boot.reason_code)
                .or(defender.reason_code),
        )
    };

    make_envelope(
        DiagnosticGroup::Security,
        status,
        reason,
        Some(SecurityGroupSummary {
            secure_boot,
            defender,
            bitlocker,
        }),
        0,
        0,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proxy_classifier_redacts_credentials_and_handles_split_protocols() {
        let laynet = classify_proxy_value(Some("http://127.0.0.1:7890"), 7890);
        assert_eq!(laynet.target_kind, ProxyTargetKind::LaynetEndpoint);
        assert_eq!(laynet.scheme_category, ProxySchemeCategory::Http);
        assert!(!laynet.has_credentials);

        let cred = classify_proxy_value(Some("http://alice:supersecret@proxy.corp.local:8080/pac"), 7890);
        assert_eq!(cred.target_kind, ProxyTargetKind::ExternalTarget);
        assert!(cred.has_credentials);
        let json = serde_json::to_string(&cred).unwrap();
        assert!(!json.contains("alice"));
        assert!(!json.contains("supersecret"));
        assert!(!json.contains("proxy.corp.local"));

        let split = classify_proxy_value(Some("http=127.0.0.1:7890;https=127.0.0.1:10809"), 7890);
        assert!(split.has_protocol_map);
        assert_eq!(split.scheme_category, ProxySchemeCategory::Mixed);
        assert_eq!(split.target_kind, ProxyTargetKind::OtherLoopback);
        assert_eq!(split.protocol_targets.len(), 2);

        let split_scheme = classify_proxy_value(
            Some("http=http://alice:pw@proxy.corp.local:8080;https=https://127.0.0.1:7890"),
            7890,
        );
        assert!(split_scheme.has_protocol_map);
        assert!(split_scheme.has_credentials);
        assert_eq!(split_scheme.target_kind, ProxyTargetKind::ExternalTarget);
        assert!(!serde_json::to_string(&split_scheme).unwrap().contains("alice"));

        let query_url = classify_proxy_value(Some("http://127.0.0.1:7890/?mode=1"), 7890);
        assert!(!query_url.has_protocol_map);
        assert_eq!(query_url.target_kind, ProxyTargetKind::LaynetEndpoint);

        let ipv6 = classify_proxy_value(Some("socks5://[::1]:7890"), 7890);
        assert_eq!(ipv6.target_kind, ProxyTargetKind::OtherLoopback);
        assert_eq!(ipv6.scheme_category, ProxySchemeCategory::Socks);

        let loop2 = classify_proxy_value(Some("http://127.0.0.2:7890"), 7890);
        assert_eq!(loop2.target_kind, ProxyTargetKind::OtherLoopback);

        let localhost = classify_proxy_value(Some("http://localhost:7890"), 7890);
        assert_eq!(localhost.target_kind, ProxyTargetKind::LaynetEndpoint);

        let (bp, bc) = count_bypass_entries(Some("localhost;127.*; ;<local>"), ';');
        assert!(bp);
        assert_eq!(bc, 3);
        assert_eq!(count_bypass_entries(Some("   "), ';'), (false, 0));
    }

    #[test]
    fn ports_helpers_decode_be_port_bind_scope_and_basename_safely() {
        assert_eq!(port_from_win32_dword(0xD21E), 7890);
        assert_eq!(port_from_win32_dword(0x8223), 9090);
        assert_eq!(classify_ipv4_bind_scope(Ipv4Addr::LOCALHOST), BindScope::Loopback);
        assert_eq!(classify_ipv4_bind_scope(Ipv4Addr::UNSPECIFIED), BindScope::Unspecified);
        assert_eq!(classify_ipv4_bind_scope(Ipv4Addr::new(192, 168, 1, 2)), BindScope::Other);
        assert_eq!(classify_ipv6_bind_scope(Ipv6Addr::LOCALHOST), BindScope::Loopback);
        assert_eq!(classify_ipv6_bind_scope(Ipv6Addr::UNSPECIFIED), BindScope::Unspecified);
        assert_eq!(
            sanitize_exe_basename(r"C:\Users\Alice\AppData\Local\LayNet\laynet-core.exe").as_deref(),
            Some("laynet-core.exe")
        );
        let safe = sanitize_exe_basename(r"C:\Users\Alice\secret.exe").unwrap();
        assert!(!safe.contains("Alice"));
        assert!(!safe.contains('\\'));
        assert!(!safe.contains(':'));
    }

    #[test]
    fn adapters_classify_all_types_anonymize_dns_and_respect_exact_limits() {
        assert_eq!(classify_adapter_kind(53, false, "LayTun", "Wintun"), AdapterKind::Laytun);
        assert_eq!(classify_adapter_kind(24, false, "Loopback", ""), AdapterKind::Loopback);
        assert_eq!(classify_adapter_kind(6, false, "Ethernet", "Realtek PCIe"), AdapterKind::Physical);
        assert_eq!(classify_adapter_kind(6, false, "vEthernet (WSL)", "Hyper-V Virtual Ethernet"), AdapterKind::VirtualOther);
        assert_eq!(classify_adapter_kind(131, true, "Tunnel", ""), AdapterKind::VirtualOther);

        let dns1: IpAddr = "203.0.113.53".parse().unwrap();
        let dns2: IpAddr = "192.168.1.1".parse().unwrap();
        let raw = vec![
            RawAdapterRecord {
                kind: AdapterKind::Physical,
                oper_status: "up",
                has_ipv4: true,
                has_ipv6: false,
                dns_ips: vec![dns1, dns2],
                dns_list_truncated: false,
            },
            RawAdapterRecord {
                kind: AdapterKind::VirtualOther,
                oper_status: "up",
                has_ipv4: true,
                has_ipv6: true,
                dns_ips: vec![dns1],
                dns_list_truncated: false,
            },
        ];
        let summary = summarize_adapters(&raw, 1, false);
        assert!(!summary.truncated);
        assert_eq!(summary.adapters[0].dns_entries[0].ref_id, "D1");
        assert_eq!(summary.adapters[0].dns_entries[1].ref_id, "D2");
        assert_eq!(summary.adapters[1].dns_entries[0].ref_id, "D1");
        let serialized = serde_json::to_string(&summary).unwrap();
        assert!(!serialized.contains("203.0.113.53"));
        assert!(!serialized.contains("192.168.1.1"));

        // Exact DNS limit vs limit + 1
        let exact_dns: Vec<IpAddr> = (1..=MAX_DNS_PER_ADAPTER)
            .map(|i| IpAddr::V4(Ipv4Addr::new(10, 0, 0, i as u8)))
            .collect();
        let exact_sum = summarize_adapters(
            &[RawAdapterRecord {
                kind: AdapterKind::Physical,
                oper_status: "up",
                has_ipv4: true,
                has_ipv6: false,
                dns_ips: exact_dns,
                dns_list_truncated: false,
            }],
            0,
            false,
        );
        assert!(!exact_sum.truncated);

        let over_dns: Vec<IpAddr> = (1..=(MAX_DNS_PER_ADAPTER + 1))
            .map(|i| IpAddr::V4(Ipv4Addr::new(10, 0, 0, i as u8)))
            .collect();
        let over_sum = summarize_adapters(
            &[RawAdapterRecord {
                kind: AdapterKind::Physical,
                oper_status: "up",
                has_ipv4: true,
                has_ipv6: false,
                dns_ips: over_dns,
                dns_list_truncated: false,
            }],
            0,
            false,
        );
        assert!(over_sum.truncated);
        assert!(over_sum.adapters[0].dns_truncated);
    }

    #[test]
    fn hosts_parser_handles_bom_crlf_comments_dual_stack_dedup_invalid_utf8_and_limits() {
        assert!(parse_hosts_bytes(&[]).unwrap().file_empty);

        let sample = "\u{feff}# header comment\r\n\
            127.0.0.1 localhost\r\n\
            ::1 localhost\r\n\
            198.51.100.10 Example.COM. alias.example. # inline comment\r\n\
            198.51.100.10 example.com\r\n\
            198.51.100.20 api.example.com\r\n\
            198.51.100.21 api.example.com.\r\n\
            2001:db8::10 api.example.com\r\n\
            bad-ip nope.example\r\n";
        let res = parse_hosts_bytes(sample.as_bytes()).unwrap();
        assert!(!res.file_empty);
        assert_eq!(res.comment_line_count, 1);
        assert_eq!(res.localhost_mapping_count, 2);
        assert_eq!(res.multi_address_group_count, 1); // only IPv4 api.example.com
        assert_eq!(res.conflict_line_numbers, vec![6, 7]);
        assert_eq!(res.invalid_line_count, 1);
        assert!(!res.truncated);
        let serialized = serde_json::to_string(&res).unwrap();
        assert!(!serialized.contains("example.com"));
        assert!(!serialized.contains("198.51.100"));
        assert!(!serialized.contains("bad-ip"));

        // Invalid UTF-8
        assert_eq!(
            parse_hosts_bytes(&[0xFF, 0xFE, 0xFD]),
            Err(DiagnosticReasonCode::ParseError)
        );

        // Exact byte cap vs byte cap + 1
        let exact = vec![b'#'; MAX_HOSTS_BYTES];
        assert!(parse_hosts_bytes(&exact).is_ok());
        let over = vec![b'#'; MAX_HOSTS_BYTES + 1];
        assert_eq!(
            parse_hosts_bytes(&over),
            Err(DiagnosticReasonCode::Truncated)
        );

        // Exact line cap vs line cap + 1
        let exact_lines = "\n".repeat(MAX_HOSTS_LINES - 1);
        assert!(!parse_hosts_bytes(exact_lines.as_bytes()).unwrap().truncated);
        let over_lines = "\n".repeat(MAX_HOSTS_LINES);
        assert!(parse_hosts_bytes(over_lines.as_bytes()).unwrap().truncated);

        // Exact conflict line cap vs cap + 1
        let mut exact_conflict = String::new();
        for i in 1..=(MAX_CONFLICT_LINES / 2) {
            exact_conflict.push_str(&format!("198.51.100.1 h{i}.example\n198.51.100.2 h{i}.example\n"));
        }
        let ec = parse_hosts_bytes(exact_conflict.as_bytes()).unwrap();
        assert_eq!(ec.conflict_line_numbers.len(), MAX_CONFLICT_LINES);
        assert!(!ec.conflict_lines_truncated);

        exact_conflict.push_str("198.51.100.1 extra.example\n198.51.100.2 extra.example\n");
        let oc = parse_hosts_bytes(exact_conflict.as_bytes()).unwrap();
        assert_eq!(oc.conflict_line_numbers.len(), MAX_CONFLICT_LINES);
        assert!(oc.conflict_lines_truncated);
    }

    #[test]
    fn adapters_exact_count_cap_and_overflow_truncation() {
        let make_rec = || RawAdapterRecord {
            kind: AdapterKind::Physical,
            oper_status: "up",
            has_ipv4: true,
            has_ipv6: false,
            dns_ips: Vec::new(),
            dns_list_truncated: false,
        };
        let exact: Vec<RawAdapterRecord> = (0..MAX_ADAPTERS).map(|_| make_rec()).collect();
        assert!(!summarize_adapters(&exact, 0, false).truncated);
        let over: Vec<RawAdapterRecord> = (0..=MAX_ADAPTERS).map(|_| make_rec()).collect();
        let over_sum = summarize_adapters(&over, 0, false);
        assert!(over_sum.truncated);
        assert_eq!(over_sum.adapters.len(), MAX_ADAPTERS);
        assert_eq!(over_sum.adapter_count, (MAX_ADAPTERS + 1) as u32);
    }

    #[test]
    fn time_cert_system_and_security_parsers_handle_zh_en_and_degrade_safely() {
        // w32tm EN & ZH
        let en = "Leap Indicator: 0(no warning)\nSource: Local CMOS Clock\nLast Successful Sync Time: unspecified\n";
        let pe = parse_w32tm_status(en, true);
        assert_eq!(pe.service_status, GroupReadStatus::Ok);
        assert_eq!(pe.current_source_category, "local_cmos");
        assert_eq!(pe.last_sync_status, "unspecified");

        let zh = "闰秒指示符: 0(无警告)\n源: time.windows.com,0x9\n上次成功同步时间: 未指定\n";
        let pz = parse_w32tm_status(zh, true);
        assert_eq!(pz.service_status, GroupReadStatus::Ok);
        assert_eq!(pz.current_source_category, "ntp_server");
        assert_eq!(pz.last_sync_status, "unspecified");

        let stopped = parse_w32tm_status("发生下列错误: 服务尚未启动。 (0x80070426)", false);
        assert_eq!(stopped.service_reason, Some(DiagnosticReasonCode::ServiceStopped));
        assert_eq!(stopped.service_runtime, "stopped");

        let denied = parse_w32tm_status("Access is denied. (0x80070005)", false);
        assert_eq!(denied.service_reason, Some(DiagnosticReasonCode::AccessDenied));

        let unknown_fmt = parse_w32tm_status("garbled output", true);
        assert_eq!(unknown_fmt.service_status, GroupReadStatus::Partial);
        assert_eq!(unknown_fmt.service_reason, Some(DiagnosticReasonCode::ParseError));

        // Cert overlap deduplication
        let a = vec![1u8, 2, 3];
        let b = vec![4u8, 5, 6];
        let c = vec![7u8, 8, 9];
        let mut us = HashSet::new();
        us.insert(a.clone());
        us.insert(b);
        let mut ms = HashSet::new();
        ms.insert(a);
        ms.insert(c);
        let (st, reason, sum) = summarize_root_stores(
            (GroupReadStatus::Ok, None, Some(us), false),
            (GroupReadStatus::Ok, None, Some(ms), false),
        );
        assert_eq!(st, GroupReadStatus::Ok);
        assert_eq!(reason, None);
        assert_eq!(sum.deduplicated_total, Some(3));
        assert_eq!(sum.overlap_count, Some(1));
        assert_eq!(sum.public_root_baseline_status, "unverified");

        // Partial cert failure does not report bogus total
        let (pst, _, psum) = summarize_root_stores(
            (GroupReadStatus::Ok, None, Some(HashSet::new()), false),
            (GroupReadStatus::Unavailable, Some(DiagnosticReasonCode::AccessDenied), None, false),
        );
        assert_eq!(pst, GroupReadStatus::Partial);
        assert_eq!(psum.deduplicated_total, None);

        // Windows version
        assert_eq!(
            format_windows_version(Some(10), Some(0), Some(26100), Some(2894), Some("24H2")).as_deref(),
            Some("Windows 11 24H2 (10.0.26100.2894)")
        );

        // manage-bde EN & ZH
        assert_eq!(parse_manage_bde_status("Protection Status: Protection On", true).2, "on");
        assert_eq!(parse_manage_bde_status("保护状态: 保护已关闭", true).2, "off");
        assert_eq!(
            parse_manage_bde_status("ERROR 0x80070005: Access denied", false).1,
            Some(DiagnosticReasonCode::AccessDenied)
        );
    }

    #[test]
    fn concurrency_limiter_enforces_single_flight_per_group_and_global_cap() {
        let limiter = DiagLimiter::new();
        let g1 = limiter.try_acquire(DiagnosticGroup::Proxy, 2).unwrap();
        // Same group rejected while in flight
        assert_eq!(
            limiter.try_acquire(DiagnosticGroup::Proxy, 2).err(),
            Some(DiagnosticReasonCode::Busy)
        );
        let g2 = limiter.try_acquire(DiagnosticGroup::Ports, 2).unwrap();
        // 3rd group rejected at cap=2
        assert_eq!(
            limiter.try_acquire(DiagnosticGroup::Hosts, 2).err(),
            Some(DiagnosticReasonCode::Busy)
        );
        drop(g1);
        let g3 = limiter.try_acquire(DiagnosticGroup::Hosts, 2).unwrap();
        drop(g2);
        drop(g3);
        assert_eq!(limiter.active_global.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn ports_correlate_matches_exact_address_and_guards_unknown_managed_pid() {
        let mut ids = HashMap::new();
        ids.insert(100u32, (ProcessAccessState::Ok, Some("laynet-core.exe".to_string()), Some(111)));
        ids.insert(200u32, (ProcessAccessState::Ok, Some("other.exe".to_string()), Some(222)));

        let r_127_1 = RawListenerRow {
            addr: IpAddr::V4(Ipv4Addr::LOCALHOST),
            port: 7890,
            family: "ipv4",
            pid: 100,
        };
        let r_127_2 = RawListenerRow {
            addr: IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)),
            port: 7890,
            family: "ipv4",
            pid: 200,
        };
        let r_v6 = RawListenerRow {
            addr: IpAddr::V6(Ipv6Addr::LOCALHOST),
            port: 7890,
            family: "ipv6",
            pid: 200,
        };

        // 127.0.0.1, 127.0.0.2, and [::1] on same port remain distinct endpoints across 2 samples
        let (st, reason, summary) = correlate_port_samples(
            vec![r_127_1.clone(), r_127_2.clone(), r_v6.clone()],
            &ids,
            GroupReadStatus::Ok,
            None,
            GroupReadStatus::Ok,
            None,
            Some((true, true, vec![r_127_1.clone(), r_127_2.clone(), r_v6], ids.clone())),
            true,
            Some(100),
        );
        assert_eq!(st, GroupReadStatus::Ok);
        assert_eq!(reason, None);
        assert_eq!(summary.listeners.len(), 3);
        assert_eq!(summary.listeners[0].endpoint_kind, EndpointKind::Ipv4Localhost);
        assert!(summary.listeners[0].is_target_endpoint);
        assert_eq!(summary.listeners[0].owner_kind, PortOwnerKind::ManagedCore);
        assert_eq!(summary.listeners[1].endpoint_kind, EndpointKind::Ipv4OtherLoopback);
        assert!(!summary.listeners[1].is_target_endpoint);
        assert_eq!(summary.listeners[1].owner_kind, PortOwnerKind::Foreign);
        assert_eq!(summary.listeners[1].stable_across_samples, Some(true));
        assert!(!summary.listeners[1].pid_changed_across_samples);
        assert_eq!(summary.listeners[2].endpoint_kind, EndpointKind::Ipv6Loopback);
        assert!(!summary.listeners[2].is_target_endpoint);
        // Raw non-target loopback IP must not leak in serialized summary
        let json = serde_json::to_string(&summary).unwrap();
        assert!(!json.contains("127.0.0.2"));

        // Sample 1 on 127.0.0.1 vs sample 2 on 127.0.0.2 (same PID) must NOT match as same endpoint!
        let moved = RawListenerRow {
            addr: IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)),
            port: 7890,
            family: "ipv4",
            pid: 100,
        };
        let (_, _, moved_sum) = correlate_port_samples(
            vec![r_127_1.clone()],
            &ids,
            GroupReadStatus::Ok,
            None,
            GroupReadStatus::Ok,
            None,
            Some((true, true, vec![moved], ids.clone())),
            true,
            Some(100),
        );
        assert_eq!(moved_sum.listeners[0].process_access, ProcessAccessState::Exited);
        assert_eq!(moved_sum.listeners[0].stable_across_samples, Some(false));

        // Managed core running with UNKNOWN PID must NOT mark listener as Foreign
        let (_, _, unk_sum) = correlate_port_samples(
            vec![r_127_1.clone()],
            &ids,
            GroupReadStatus::Ok,
            None,
            GroupReadStatus::Ok,
            None,
            Some((true, true, vec![r_127_1.clone()], ids.clone())),
            true,
            None,
        );
        assert_eq!(unk_sum.listeners[0].owner_kind, PortOwnerKind::Unknown);

        // True foreign conflict on exact 127.0.0.1:7890 with known managed PID
        let foreign_target = RawListenerRow {
            addr: IpAddr::V4(Ipv4Addr::LOCALHOST),
            port: 7890,
            family: "ipv4",
            pid: 200,
        };
        let (_, _, conflict_sum) = correlate_port_samples(
            vec![foreign_target.clone()],
            &ids,
            GroupReadStatus::Ok,
            None,
            GroupReadStatus::Ok,
            None,
            Some((true, true, vec![foreign_target], ids.clone())),
            true,
            Some(100),
        );
        assert!(conflict_sum.listeners[0].is_target_endpoint);
        assert_eq!(conflict_sum.listeners[0].owner_kind, PortOwnerKind::Foreign);
        assert_eq!(conflict_sum.listeners[0].stable_across_samples, Some(true));
    }

    #[test]
    fn w32tm_parses_en_zh_local_iso_and_degrades_ambiguous_or_invalid() {
        let us = parse_w32tm_status(
            "Source: time.windows.com,0x9\nLast Successful Sync Time: 12/27/2026 1:20:30 AM\n",
            true,
        );
        assert_eq!(us.service_status, GroupReadStatus::Ok);
        assert_eq!(us.last_sync_status, "ok");
        assert_eq!(us.last_sync_time_kind, "local");
        assert_eq!(us.last_sync_iso, None);
        assert_eq!(us.last_sync_display.as_deref(), Some("2026-12-27 01:20:30"));

        let pm = parse_w32tm_status(
            "Source: time.windows.com,0x9\nLast Successful Sync Time: 12/27/2026 1:20:30 PM\n",
            true,
        );
        assert_eq!(pm.last_sync_display.as_deref(), Some("2026-12-27 13:20:30"));
        assert_eq!(pm.last_sync_iso, None);

        let midnight = parse_w32tm_status(
            "Source: time.windows.com,0x9\nLast Successful Sync Time: 12/27/2026 12:05:00 AM\n",
            true,
        );
        assert_eq!(midnight.last_sync_display.as_deref(), Some("2026-12-27 00:05:00"));

        let noon = parse_w32tm_status(
            "Source: time.windows.com,0x9\nLast Successful Sync Time: 12/27/2026 12:05:00 PM\n",
            true,
        );
        assert_eq!(noon.last_sync_display.as_deref(), Some("2026-12-27 12:05:00"));

        let zh = parse_w32tm_status(
            "源: time.windows.com,0x9\n上次成功同步时间: 2026/12/27 01:20:30\n",
            true,
        );
        assert_eq!(zh.service_status, GroupReadStatus::Ok);
        assert_eq!(zh.last_sync_status, "ok");
        assert_eq!(zh.last_sync_time_kind, "local");
        assert_eq!(zh.last_sync_iso, None);
        assert_eq!(zh.last_sync_display.as_deref(), Some("2026-12-27 01:20:30"));

        let zh_pm = parse_w32tm_status(
            "源：time.windows.com,0x9\n上次成功同步时间：2026-12-27 下午 1:20:30\n",
            true,
        );
        assert_eq!(zh_pm.last_sync_display.as_deref(), Some("2026-12-27 13:20:30"));
        assert_eq!(zh_pm.last_sync_time_kind, "local");

        let utc = parse_w32tm_status(
            "Source: time.windows.com,0x9\nLast Successful Sync Time: 2026-12-27T01:20:30Z\n",
            true,
        );
        assert_eq!(utc.last_sync_time_kind, "utc");
        assert_eq!(utc.last_sync_iso.as_deref(), Some("2026-12-27T01:20:30Z"));

        let offset = parse_w32tm_status(
            "Source: time.windows.com,0x9\nLast Successful Sync Time: 2026-12-27T09:20:30+08:00\n",
            true,
        );
        assert_eq!(offset.last_sync_time_kind, "offset");
        assert_eq!(offset.last_sync_iso.as_deref(), Some("2026-12-27T09:20:30+08:00"));

        let ambig = parse_w32tm_status(
            "Source: time.windows.com,0x9\nLast Successful Sync Time: 03/04/2026 1:20:30 AM\n",
            true,
        );
        assert_eq!(ambig.last_sync_status, "ambiguous");
        assert_eq!(ambig.service_status, GroupReadStatus::Partial);
        assert_eq!(ambig.service_reason, Some(DiagnosticReasonCode::ParseError));
        assert_eq!(ambig.last_sync_iso, None);
        assert_eq!(ambig.last_sync_display, None);

        let bad_date = parse_w32tm_status(
            "Source: time.windows.com,0x9\nLast Successful Sync Time: 2026/02/30 01:20:30\n",
            true,
        );
        assert_eq!(bad_date.last_sync_status, "parse_error");
        assert_eq!(bad_date.service_status, GroupReadStatus::Partial);
        assert_eq!(bad_date.service_reason, Some(DiagnosticReasonCode::ParseError));

        let bad_12h = parse_w32tm_status(
            "Source: time.windows.com,0x9\nLast Successful Sync Time: 2026/12/27 13:20:30 AM\n",
            true,
        );
        assert_eq!(bad_12h.last_sync_status, "parse_error");
        assert_eq!(bad_12h.service_status, GroupReadStatus::Partial);

        // Regression ①: Unicode text must NEVER panic on byte slicing; full-width colon splits at earliest colon; bad fractional seconds rejected
        for sample in [
            "上次成功同步时间: 2026-12-27 12时34分56秒",
            "上次成功同步时间：2026-12-27 12时34分56秒",
            "Last Successful Sync Time: 2026-12-27T01:20:30.abcZ",
            "Last Successful Sync Time: 2026-12-27T01:20:30.Z",
            "Last Successful Sync Time: 2026-12-27T01:20:30.12x+08:00",
            "Last Successful Sync Time: 2026-12-27T一二三四五六",
            "上次成功同步时间：2026-12-27 😀😀",
        ] {
            let text = format!("源：time.windows.com,0x9\n{sample}\n");
            let parsed = parse_w32tm_status(&text, true);
            assert_eq!(parsed.last_sync_status, "parse_error", "sample={sample}");
            assert_eq!(parsed.last_sync_iso, None, "sample={sample}");
            assert_eq!(parsed.last_sync_display, None, "sample={sample}");
            assert_eq!(parsed.service_status, GroupReadStatus::Partial, "sample={sample}");
            assert_eq!(parsed.service_reason, Some(DiagnosticReasonCode::ParseError), "sample={sample}");
        }

        let zh_colon_slash = parse_w32tm_status(
            "源：time.windows.com,0x9\n上次成功同步时间：2026/12/27 01:20:30\n",
            true,
        );
        assert_eq!(zh_colon_slash.service_status, GroupReadStatus::Ok);
        assert_eq!(zh_colon_slash.last_sync_status, "ok");
        assert_eq!(zh_colon_slash.last_sync_time_kind, "local");
        assert_eq!(zh_colon_slash.last_sync_iso, None);
        assert_eq!(zh_colon_slash.last_sync_display.as_deref(), Some("2026-12-27 01:20:30"));

        let valid_frac = parse_w32tm_status(
            "Source: time.windows.com,0x9\nLast Successful Sync Time: 2026-12-27T01:20:30.123Z\n",
            true,
        );
        assert_eq!(valid_frac.service_status, GroupReadStatus::Ok);
        assert_eq!(valid_frac.last_sync_status, "ok");
        assert_eq!(valid_frac.last_sync_time_kind, "utc");
        assert_eq!(valid_frac.last_sync_iso.as_deref(), Some("2026-12-27T01:20:30Z"));
    }

    #[test]
    fn ports_correlate_rejects_stability_on_missing_ctime_failed_identity_or_failed_resample() {
        let r_target = RawListenerRow {
            addr: IpAddr::V4(Ipv4Addr::LOCALHOST),
            port: 7890,
            family: "ipv4",
            pid: 100,
        };

        // Case A: creation time missing in sample 1 (or sample 2) -> must NOT mark stable=Some(true)
        for (c1, c2) in [(None, Some(111)), (Some(111), None), (None, None)] {
            let mut ids1 = HashMap::new();
            ids1.insert(100u32, (ProcessAccessState::Ok, Some("laynet-core.exe".to_string()), c1));
            let mut ids2 = HashMap::new();
            ids2.insert(100u32, (ProcessAccessState::Ok, Some("laynet-core.exe".to_string()), c2));
            let (st, reason, sum) = correlate_port_samples(
                vec![r_target.clone()],
                &ids1,
                GroupReadStatus::Ok,
                None,
                GroupReadStatus::Ok,
                None,
                Some((true, true, vec![r_target.clone()], ids2)),
                true,
                Some(100),
            );
            assert_eq!(sum.listeners[0].stable_across_samples, None, "c1={c1:?} c2={c2:?}");
            assert_eq!(st, GroupReadStatus::Partial, "c1={c1:?} c2={c2:?}");
            assert_eq!(reason, None, "c1={c1:?} c2={c2:?}");
        }

        // Case B: identity recheck failed (access denied) in sample 2 -> must NOT mark stable=Some(true) or ManagedCore
        let mut ids1_ok = HashMap::new();
        ids1_ok.insert(100u32, (ProcessAccessState::Ok, Some("laynet-core.exe".to_string()), Some(111)));
        let mut ids2_denied = HashMap::new();
        ids2_denied.insert(100u32, (ProcessAccessState::AccessDenied, None, None));
        let (st_b, reason_b, sum_b) = correlate_port_samples(
            vec![r_target.clone()],
            &ids1_ok,
            GroupReadStatus::Ok,
            None,
            GroupReadStatus::Ok,
            None,
            Some((true, true, vec![r_target.clone()], ids2_denied)),
            true,
            Some(100),
        );
        assert_eq!(st_b, GroupReadStatus::Partial);
        assert_eq!(reason_b, Some(DiagnosticReasonCode::AccessDenied));
        assert_eq!(sum_b.listeners[0].stable_across_samples, None);
        assert_eq!(sum_b.listeners[0].owner_kind, PortOwnerKind::Unknown);

        // Case C: exe basename changed for same PID (PID reused) -> PidChanged & stable=Some(false)
        let mut ids2_other = HashMap::new();
        ids2_other.insert(100u32, (ProcessAccessState::Ok, Some("other.exe".to_string()), Some(111)));
        let (_, _, sum_c) = correlate_port_samples(
            vec![r_target.clone()],
            &ids1_ok,
            GroupReadStatus::Ok,
            None,
            GroupReadStatus::Ok,
            None,
            Some((true, true, vec![r_target.clone()], ids2_other)),
            true,
            Some(100),
        );
        assert_eq!(sum_c.listeners[0].process_access, ProcessAccessState::PidChanged);
        assert_eq!(sum_c.listeners[0].stable_across_samples, Some(false));
        assert!(sum_c.listeners[0].pid_changed_across_samples);

        // Case D: second listening table read failed -> overall status MUST be Partial, stable=None
        let (st_d, reason_d, sum_d) = correlate_port_samples(
            vec![r_target.clone()],
            &ids1_ok,
            GroupReadStatus::Ok,
            None,
            GroupReadStatus::Ok,
            None,
            Some((false, true, Vec::new(), HashMap::new())),
            true,
            Some(100),
        );
        assert_eq!(st_d, GroupReadStatus::Partial);
        assert_eq!(reason_d, Some(DiagnosticReasonCode::IoError));
        assert_eq!(sum_d.listeners[0].stable_across_samples, None);
    }
}
