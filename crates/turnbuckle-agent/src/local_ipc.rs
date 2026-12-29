//! TurnBuckle Local IPC Specification (v1) — Open, Read-Only, Opt-In Local IPC Server.
//!
//! - Windows Named Pipe: `\\.\pipe\TurnBuckle\v1\ipc` (explicit DACL, `PIPE_REJECT_REMOTE_CLIENTS`)
//! - Linux / macOS Unix Domain Socket: `/run/turnbuckle/v1/ipc.sock` (mode `0660`, root + configured group)
//! - Disabled = Absent: when `ipc.enabled` is false, the pipe/socket MUST NOT be created.
//! - Strictly read-only: no command can connect, disconnect, change routes, or expose secrets/keys.
//! - Wire framing: UTF-8 NDJSON with strict 256 KiB (262144 byte) line-length guard.

use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{broadcast, watch, RwLock, Semaphore};
use tokio::time::timeout;
#[cfg(unix)]
use tracing::{debug, info, warn};
#[cfg(not(unix))]
use tracing::{info, warn};
use turnbuckle_proto::{FqdnTargetRoute, LocalIpcConfig, PrivateDnsRecord};

pub const PROTOCOL_VERSION: u32 = 1;
pub const MAX_LINE_BYTES: usize = 262_144; // 256 KiB hard line-length guard
const LINK_QUALITY_DEBOUNCE: Duration = Duration::from_millis(1500);
const RTT_DELTA_THRESHOLD_MS: f64 = 10.0;
const BDP_RTT_BOUNDARY_MS: f64 = 45.0;
const CHECK_TARGET_TIMEOUT: Duration = Duration::from_secs(2);
const CLIENT_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
const CLIENT_WRITE_TIMEOUT: Duration = Duration::from_secs(5);
const CHECK_TARGET_MAX_PER_SEC: u32 = 10;

/// Public read-only status snapshot exposed over Local IPC v1 (minimal information disclosure).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ExternalIpcStatus {
    pub state: String, // disconnected | connecting | connected | reconnecting | error
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub profile_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tenant_id: Option<String>,
    pub transport_mode: String, // direct | relay | unknown
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rtt_ms: Option<f64>,
    pub is_metered: bool,
    pub tunnel_ip: String,
    pub routes: Vec<String>,
    pub timestamp_unix_ms: i64,
}

impl Default for ExternalIpcStatus {
    fn default() -> Self {
        Self {
            state: "disconnected".to_string(),
            error: None,
            profile_name: String::new(),
            tenant_id: None,
            transport_mode: "unknown".to_string(),
            rtt_ms: None,
            is_metered: false,
            tunnel_ip: String::new(),
            routes: vec![],
            timestamp_unix_ms: now_unix_ms(),
        }
    }
}

/// Internal routing index used solely to evaluate `check_target.routed` (never exposed verbatim).
#[derive(Debug, Clone, Default)]
pub struct TargetRouteIndex {
    pub cidrs: Vec<IpNet>,
    pub fqdn_targets: Vec<FqdnTargetRoute>,
    pub custom_records: Vec<PrivateDnsRecord>,
    pub mesh_domain_suffix: String,
    pub has_default_route: bool,
}

#[derive(Debug, Clone)]
pub struct ExternalIpcEvent {
    pub event: &'static str, // state_changed | route_changed | link_quality_changed | disconnected
    pub status: ExternalIpcStatus,
}

/// Thread-safe runtime state + debounced event publisher shared between the agent loop and IPC server.
#[derive(Clone)]
pub struct ExternalIpcHub {
    status: Arc<RwLock<ExternalIpcStatus>>,
    route_index: Arc<RwLock<TargetRouteIndex>>,
    events_tx: broadcast::Sender<ExternalIpcEvent>,
    last_quality_emit: Arc<RwLock<Option<(Instant, String, bool, Option<f64>)>>>,
}

impl Default for ExternalIpcHub {
    fn default() -> Self {
        Self::new()
    }
}

impl ExternalIpcHub {
    pub fn new() -> Self {
        let (events_tx, _) = broadcast::channel(64);
        Self {
            status: Arc::new(RwLock::new(ExternalIpcStatus::default())),
            route_index: Arc::new(RwLock::new(TargetRouteIndex::default())),
            events_tx,
            last_quality_emit: Arc::new(RwLock::new(None)),
        }
    }

    pub async fn get_status(&self) -> ExternalIpcStatus {
        let mut s = self.status.read().await.clone();
        s.timestamp_unix_ms = now_unix_ms();
        s
    }

    pub fn subscribe(&self) -> broadcast::Receiver<ExternalIpcEvent> {
        self.events_tx.subscribe()
    }

    /// Updates state and emits `state_changed`, `route_changed`, and/or debounced `link_quality_changed`.
    pub async fn update_status(&self, mut next: ExternalIpcStatus, index: Option<TargetRouteIndex>) {
        next.timestamp_unix_ms = now_unix_ms();
        next.routes = normalize_routes(&next.routes);

        let prev = {
            let mut guard = self.status.write().await;
            let old = guard.clone();
            *guard = next.clone();
            old
        };
        if let Some(idx) = index {
            *self.route_index.write().await = idx;
        }

        if prev.state != next.state || prev.error != next.error {
            let _ = self.events_tx.send(ExternalIpcEvent {
                event: "state_changed",
                status: next.clone(),
            });
        }
        if prev.routes != next.routes {
            let _ = self.events_tx.send(ExternalIpcEvent {
                event: "route_changed",
                status: next.clone(),
            });
        }

        let quality_changed = prev.transport_mode != next.transport_mode
            || prev.is_metered != next.is_metered
            || rtt_meaningfully_changed(prev.rtt_ms, next.rtt_ms);
        if quality_changed {
            let now = Instant::now();
            let mut last = self.last_quality_emit.write().await;
            let should_emit = match &*last {
                None => true,
                Some((ts, prev_mode, prev_metered, prev_rtt)) => {
                    // Always emit immediately on transport_mode or metered flip; debounce pure RTT jitter
                    *prev_mode != next.transport_mode
                        || *prev_metered != next.is_metered
                        || (now.duration_since(*ts) >= LINK_QUALITY_DEBOUNCE
                            && rtt_meaningfully_changed(*prev_rtt, next.rtt_ms))
                }
            };
            if should_emit {
                *last = Some((now, next.transport_mode.clone(), next.is_metered, next.rtt_ms));
                let _ = self.events_tx.send(ExternalIpcEvent {
                    event: "link_quality_changed",
                    status: next,
                });
            }
        }
    }

    /// Emits `disconnected` to all active subscribers (e.g., daemon shutdown or admin kill-switch).
    pub async fn emit_disconnected(&self) {
        let mut s = self.status.write().await;
        s.state = "disconnected".to_string();
        s.timestamp_unix_ms = now_unix_ms();
        let snap = s.clone();
        drop(s);
        let _ = self.events_tx.send(ExternalIpcEvent {
            event: "disconnected",
            status: snap,
        });
    }

    pub async fn is_target_routed(&self, host: &str) -> bool {
        if self.status.read().await.state != "connected" {
            return false;
        }
        let idx = self.route_index.read().await;
        let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
        if let Ok(ip) = h.parse::<IpAddr>() {
            if idx.cidrs.iter().any(|net| net.contains(&ip)) {
                return true;
            }
            return idx.has_default_route;
        }
        if !idx.mesh_domain_suffix.is_empty() {
            let suf = idx.mesh_domain_suffix.trim().trim_end_matches('.').to_ascii_lowercase();
            if h == suf || h.ends_with(&format!(".{suf}")) {
                return true;
            }
        }
        if idx
            .custom_records
            .iter()
            .any(|r| r.hostname.trim_end_matches('.').eq_ignore_ascii_case(&h))
        {
            return true;
        }
        for target in &idx.fqdn_targets {
            let pat = target.fqdn_pattern.trim().trim_end_matches('.').to_ascii_lowercase();
            if pat == h {
                return true;
            }
            if let Some(suffix) = pat.strip_prefix("*.") {
                if !suffix.is_empty() && h.ends_with(&format!(".{suffix}")) {
                    return true;
                }
            }
        }
        idx.has_default_route
    }
}

pub fn normalize_transport_mode(raw: Option<&str>) -> String {
    match raw.unwrap_or("").trim().to_ascii_lowercase().as_str() {
        "direct" | "direct_p2p" | "p2p" => "direct".to_string(),
        "relay" | "turn_relay" | "wss_relay" | "derp" | "turn" => "relay".to_string(),
        _ => "unknown".to_string(),
    }
}

pub fn normalize_routes(routes: &[String]) -> Vec<String> {
    let mut set = BTreeSet::new();
    for r in routes {
        let trimmed = r.trim();
        if trimmed.parse::<IpNet>().is_ok() {
            set.insert(trimmed.to_string());
        }
    }
    set.into_iter().collect()
}

fn rtt_meaningfully_changed(prev: Option<f64>, next: Option<f64>) -> bool {
    match (prev, next) {
        (None, None) => false,
        (Some(_), None) | (None, Some(_)) => true,
        (Some(a), Some(b)) => {
            let crossed_45 = (a <= BDP_RTT_BOUNDARY_MS) != (b <= BDP_RTT_BOUNDARY_MS);
            crossed_45 || (a - b).abs() >= RTT_DELTA_THRESHOLD_MS
        }
    }
}

pub fn now_unix_ms() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

/// Spawns the Local IPC v1 manager watching `config_rx`.
/// When `cfg.enabled` is false, no pipe/socket is created; when toggled false at runtime,
/// active subscribers receive `disconnected` and the endpoint is removed cleanly.
pub fn spawn_local_ipc_manager(
    hub: ExternalIpcHub,
    mut config_rx: watch::Receiver<LocalIpcConfig>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut active_stop: Option<watch::Sender<bool>> = None;
        let mut active_cfg: Option<LocalIpcConfig> = None;

        loop {
            let cfg = config_rx.borrow_and_update().clone();
            let needs_restart = match &active_cfg {
                None => cfg.enabled,
                Some(prev) => {
                    prev.enabled != cfg.enabled
                        || prev.pipe_name != cfg.pipe_name
                        || prev.socket_path != cfg.socket_path
                        || prev.allowed_groups != cfg.allowed_groups
                        || prev.unix_group != cfg.unix_group
                        || prev.allow_check_target != cfg.allow_check_target
                        || prev.max_clients != cfg.max_clients
                }
            };

            if needs_restart {
                if let Some(stop_tx) = active_stop.take() {
                    hub.emit_disconnected().await;
                    let _ = stop_tx.send(true);
                    tokio::time::sleep(Duration::from_millis(40)).await;
                }
                if cfg.enabled {
                    let (stop_tx, stop_rx) = watch::channel(false);
                    let hub_c = hub.clone();
                    let cfg_c = cfg.clone();
                    tokio::spawn(async move {
                        if let Err(e) = run_platform_ipc_server(hub_c, cfg_c, stop_rx).await {
                            warn!("Local IPC v1 server exited with error: {e}");
                        }
                    });
                    active_stop = Some(stop_tx);
                } else {
                    info!("Local IPC v1 disabled; endpoint is absent.");
                }
                active_cfg = Some(cfg);
            }

            if config_rx.changed().await.is_err() {
                break;
            }
        }

        if let Some(stop_tx) = active_stop.take() {
            hub.emit_disconnected().await;
            let _ = stop_tx.send(true);
        }
    })
}

#[cfg(unix)]
async fn run_platform_ipc_server(
    hub: ExternalIpcHub,
    cfg: LocalIpcConfig,
    mut stop_rx: watch::Receiver<bool>,
) -> anyhow::Result<()> {
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};
    use std::path::Path;
    use tokio::net::UnixListener;

    let sock_path = Path::new(&cfg.socket_path);
    if let Some(parent) = sock_path.parent() {
        std::fs::create_dir_all(parent)?;
        let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o750));
        try_set_unix_group(parent, &cfg.unix_group);
    }
    if let Ok(meta) = std::fs::symlink_metadata(sock_path) {
        if meta.file_type().is_socket() {
            let _ = std::fs::remove_file(sock_path);
        } else {
            anyhow::bail!("Refusing to unlink non-socket file at {}", sock_path.display());
        }
    }

    let listener = UnixListener::bind(sock_path)?;
    std::fs::set_permissions(sock_path, std::fs::Permissions::from_mode(0o660))?;
    try_set_unix_group(sock_path, &cfg.unix_group);
    info!("Local IPC v1 Unix socket listening at {} (mode 0660)", sock_path.display());

    let sem = Arc::new(Semaphore::new(cfg.max_clients.clamp(1, 256) as usize));
    let allow_check_target = cfg.allow_check_target;

    loop {
        tokio::select! {
            _ = stop_rx.changed() => {
                if *stop_rx.borrow() {
                    break;
                }
            }
            res = listener.accept() => {
                match res {
                    Ok((stream, _)) => {
                        let Ok(permit) = sem.clone().try_acquire_owned() else {
                            drop(stream);
                            continue;
                        };
                        let hub_c = hub.clone();
                        let mut client_stop = stop_rx.clone();
                        tokio::spawn(async move {
                            let _permit = permit;
                            let _ = handle_client_stream(stream, hub_c, allow_check_target, &mut client_stop).await;
                        });
                    }
                    Err(e) => {
                        warn!("Local IPC v1 accept error: {e}");
                        tokio::time::sleep(Duration::from_millis(25)).await;
                    }
                }
            }
        }
    }

    let _ = std::fs::remove_file(sock_path);
    info!("Local IPC v1 Unix socket removed cleanly.");
    Ok(())
}

#[cfg(unix)]
fn try_set_unix_group(path: &std::path::Path, group_name: &str) {
    let trimmed = group_name.trim();
    if trimmed.is_empty() {
        return;
    }
    let Ok(c_group) = std::ffi::CString::new(trimmed) else {
        return;
    };
    let Ok(c_path) = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()) else {
        return;
    };
    unsafe {
        let grp = libc::getgrnam(c_group.as_ptr());
        if grp.is_null() {
            debug!("Local IPC v1 Unix group '{trimmed}' not found; keeping process default group.");
            return;
        }
        let gid = (*grp).gr_gid;
        if libc::chown(c_path.as_ptr(), u32::MAX, gid) != 0 {
            debug!("Could not chown Local IPC v1 socket to group '{trimmed}' (likely non-root).");
        }
    }
}

#[cfg(windows)]
async fn run_platform_ipc_server(
    hub: ExternalIpcHub,
    cfg: LocalIpcConfig,
    mut stop_rx: watch::Receiver<bool>,
) -> anyhow::Result<()> {
    use tokio::net::windows::named_pipe::{PipeMode, ServerOptions};

    let pipe_name = cfg.pipe_name.clone();
    let max_instances = cfg.max_clients.clamp(16, 254) as usize;
    let allow_check_target = cfg.allow_check_target;
    let sem = Arc::new(Semaphore::new(cfg.max_clients.clamp(1, 256) as usize));
    let sddl = build_windows_pipe_sddl(&cfg.allowed_groups);

    let create_pipe = |first: bool| -> anyhow::Result<tokio::net::windows::named_pipe::NamedPipeServer> {
        let mut opts = ServerOptions::new();
        opts.first_pipe_instance(first)
            .pipe_mode(PipeMode::Byte)
            .reject_remote_clients(true)
            .max_instances(max_instances);

        let pipe = unsafe {
            let mut sa = windows_sys::Win32::Security::SECURITY_ATTRIBUTES {
                nLength: std::mem::size_of::<windows_sys::Win32::Security::SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: std::ptr::null_mut(),
                bInheritHandle: 0,
            };
            let wide_sddl: Vec<u16> = sddl.encode_utf16().chain(std::iter::once(0)).collect();
            let mut sd: *mut std::ffi::c_void = std::ptr::null_mut();
            let ok = windows_sys::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide_sddl.as_ptr(),
                1, // SDDL_REVISION_1
                &mut sd,
                std::ptr::null_mut(),
            );
            if ok == 0 || sd.is_null() {
                anyhow::bail!("Failed to create Windows Named Pipe SECURITY_DESCRIPTOR");
            }
            sa.lpSecurityDescriptor = sd;
            let res = opts.create_with_security_attributes_raw(
                &pipe_name,
                (&mut sa as *mut windows_sys::Win32::Security::SECURITY_ATTRIBUTES).cast(),
            );
            windows_sys::Win32::Foundation::LocalFree(sd);
            res?
        };
        Ok(pipe)
    };

    let mut server = create_pipe(true)?;
    info!("Local IPC v1 Windows Named Pipe listening at {pipe_name}");

    loop {
        tokio::select! {
            _ = stop_rx.changed() => {
                if *stop_rx.borrow() {
                    break;
                }
            }
            res = server.connect() => {
                if let Err(e) = res {
                    warn!("Local IPC v1 named pipe connect error: {e}");
                    server = create_pipe(false)?;
                    tokio::time::sleep(Duration::from_millis(25)).await;
                    continue;
                }
                let connected = server;
                server = create_pipe(false)?;
                let Ok(permit) = sem.clone().try_acquire_owned() else {
                    drop(connected);
                    continue;
                };
                let hub_c = hub.clone();
                let mut client_stop = stop_rx.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    let _ = handle_client_stream(connected, hub_c, allow_check_target, &mut client_stop).await;
                });
            }
        }
    }
    info!("Local IPC v1 Windows Named Pipe stopped.");
    Ok(())
}

#[cfg(any(windows, test))]
fn is_valid_sid_str(s: &str) -> bool {
    let Some(rest) = s.strip_prefix("S-1-") else {
        return false;
    };
    !rest.is_empty()
        && rest
            .split('-')
            .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
}

#[cfg(windows)]
fn build_windows_pipe_sddl(allowed_groups: &[String]) -> String {
    // SY (LocalSystem) & BA (Built-in Administrators): Generic All (full control)
    // Configured allowed_groups: FILE_GENERIC_READ | FILE_WRITE_DATA | FILE_WRITE_ATTRIBUTES | FILE_WRITE_EA (0x0012019B)
    // — allows SetNamedPipeHandleState while denying FILE_CREATE_PIPE_INSTANCE, WRITE_DAC, WRITE_OWNER.
    let mut sddl = String::from("D:P(A;;GA;;;SY)(A;;GA;;;BA)");
    for g in allowed_groups {
        let trimmed = g.trim();
        let sid = match trimmed.to_ascii_lowercase().as_str() {
            "authenticated users" | "au" => Some("AU"),
            "users" | "bu" | "builtin\\users" => Some("BU"),
            "interactive" | "iu" => Some("IU"),
            "administrators" | "ba" | "builtin\\administrators" => Some("BA"),
            "system" | "sy" | "local system" => Some("SY"),
            _ if is_valid_sid_str(trimmed) => Some(trimmed),
            _ => None,
        };
        if let Some(s) = sid {
            sddl.push_str(&format!("(A;;0x0012019B;;;{s})"));
        }
    }
    sddl
}

/// Reads a single UTF-8 NDJSON line bounded strictly to `MAX_LINE_BYTES` (256 KiB).
/// Returns `Ok(None)` on EOF, `Err` if line exceeds 256 KiB or invalid UTF-8 / timeout.
async fn read_bounded_line<R: AsyncRead + Unpin>(
    reader: &mut R,
    pending: &mut Vec<u8>,
    idle_timeout: Option<Duration>,
) -> anyhow::Result<Option<String>> {
    let mut chunk = [0u8; 4096];
    loop {
        if let Some(pos) = pending.iter().position(|&b| b == b'\n') {
            let mut line_bytes: Vec<u8> = pending.drain(..=pos).collect();
            if line_bytes.ends_with(b"\n") {
                line_bytes.pop();
            }
            if line_bytes.ends_with(b"\r") {
                line_bytes.pop();
            }
            if line_bytes.len() > MAX_LINE_BYTES {
                anyhow::bail!("line_too_long");
            }
            let text = String::from_utf8(line_bytes)?;
            return Ok(Some(text));
        }
        if pending.len() > MAX_LINE_BYTES {
            anyhow::bail!("line_too_long");
        }
        let n = match idle_timeout {
            Some(dur) => timeout(dur, reader.read(&mut chunk)).await??,
            None => reader.read(&mut chunk).await?,
        };
        if n == 0 {
            return Ok(None);
        }
        if pending.len() + n > MAX_LINE_BYTES + 1 {
            // Check if a newline fits inside the allowed window before rejecting
            if let Some(pos) = chunk[..n].iter().position(|&b| b == b'\n') {
                if pending.len() + pos <= MAX_LINE_BYTES {
                    pending.extend_from_slice(&chunk[..n]);
                    continue;
                }
            }
            anyhow::bail!("line_too_long");
        }
        pending.extend_from_slice(&chunk[..n]);
    }
}

async fn write_ndjson<W: AsyncWrite + Unpin>(writer: &mut W, val: &Value) -> anyhow::Result<()> {
    let mut bytes = serde_json::to_vec(val)?;
    bytes.push(b'\n');
    timeout(CLIENT_WRITE_TIMEOUT, writer.write_all(&bytes)).await??;
    Ok(())
}

fn error_frame(id: Option<Value>, code: &str, message: &str) -> Value {
    let mut obj = json!({
        "type": "error",
        "code": code,
        "message": message
    });
    if let Some(id_val) = id {
        obj["id"] = id_val;
    }
    obj
}

fn status_to_value(id: Option<Value>, event: Option<&str>, s: &ExternalIpcStatus) -> Value {
    let mut obj = json!({
        "type": if event.is_some() { "event" } else { "status" },
        "protocol_version": PROTOCOL_VERSION,
        "turnbuckle_version": env!("CARGO_PKG_VERSION"),
        "state": s.state,
        "profile_name": s.profile_name,
        "transport_mode": s.transport_mode,
        "is_metered": s.is_metered,
        "tunnel_ip": s.tunnel_ip,
        "routes": s.routes,
        "timestamp_unix_ms": s.timestamp_unix_ms
    });
    if let Some(id_val) = id {
        obj["id"] = id_val;
    }
    if let Some(ev) = event {
        obj["event"] = json!(ev);
    }
    if let Some(ref tid) = s.tenant_id {
        obj["tenant_id"] = json!(tid);
    }
    if let Some(rtt) = s.rtt_ms {
        obj["rtt_ms"] = json!(rtt);
    }
    if let Some(ref err) = s.error {
        obj["error"] = json!(err);
    }
    obj
}

async fn handle_client_stream<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    hub: ExternalIpcHub,
    allow_check_target: bool,
    stop_rx: &mut watch::Receiver<bool>,
) -> anyhow::Result<()> {
    let (mut reader, mut writer) = tokio::io::split(stream);
    let mut pending = Vec::with_capacity(1024);
    let mut hello_done = false;
    let mut subscribed = false;
    let mut events_rx = hub.subscribe();
    let mut check_window = Instant::now();
    let mut check_count = 0u32;

    loop {
        tokio::select! {
            _ = stop_rx.changed() => {
                if *stop_rx.borrow() {
                    if subscribed {
                        while let Ok(ev) = events_rx.try_recv() {
                            let frame = status_to_value(None, Some(ev.event), &ev.status);
                            if write_ndjson(&mut writer, &frame).await.is_err() {
                                break;
                            }
                        }
                    }
                    break;
                }
            }
            ev_res = events_rx.recv(), if subscribed => {
                match ev_res {
                    Ok(ev) => {
                        let frame = status_to_value(None, Some(ev.event), &ev.status);
                        if write_ndjson(&mut writer, &frame).await.is_err() {
                            break;
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => {
                        let s = hub.get_status().await;
                        let frame = status_to_value(None, Some("state_changed"), &s);
                        if write_ndjson(&mut writer, &frame).await.is_err() {
                            break;
                        }
                    }
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
            line_res = read_bounded_line(&mut reader, &mut pending, if subscribed { None } else { Some(CLIENT_IDLE_TIMEOUT) }) => {
                let line = match line_res {
                    Ok(Some(l)) => l,
                    Ok(None) => break,
                    Err(_) => break,
                };
                if line.trim().is_empty() {
                    continue;
                }
                let parsed: Value = match serde_json::from_str::<Value>(&line) {
                    Ok(v) if v.is_object() => v,
                    _ => {
                        let _ = write_ndjson(&mut writer, &error_frame(None, "bad_request", "malformed JSON object")).await;
                        continue;
                    }
                };
                let id = parsed.get("id").cloned();
                let Some(msg_type) = parsed.get("type").and_then(|v| v.as_str()) else {
                    let _ = write_ndjson(&mut writer, &error_frame(id, "bad_request", "missing 'type' field")).await;
                    continue;
                };

                if !hello_done {
                    if msg_type != "hello" {
                        let _ = write_ndjson(&mut writer, &error_frame(id, "bad_request", "first message must be 'hello'")).await;
                        continue;
                    }
                    let ver = parsed.get("protocol_version").and_then(|v| v.as_u64());
                    if ver != Some(PROTOCOL_VERSION as u64) {
                        let _ = write_ndjson(&mut writer, &error_frame(id, "unsupported_version", "only protocol_version 1 is supported")).await;
                        break;
                    }
                    hello_done = true;
                    let mut reply = json!({
                        "type": "hello_ok",
                        "protocol_version": PROTOCOL_VERSION,
                        "turnbuckle_version": env!("CARGO_PKG_VERSION")
                    });
                    if let Some(id_val) = id {
                        reply["id"] = id_val;
                    }
                    if write_ndjson(&mut writer, &reply).await.is_err() {
                        break;
                    }
                    continue;
                }

                let reply = match msg_type {
                    "hello" => {
                        let mut r = json!({
                            "type": "hello_ok",
                            "protocol_version": PROTOCOL_VERSION,
                            "turnbuckle_version": env!("CARGO_PKG_VERSION")
                        });
                        if let Some(id_val) = id {
                            r["id"] = id_val;
                        }
                        r
                    }
                    "get_status" => {
                        let s = hub.get_status().await;
                        status_to_value(id, None, &s)
                    }
                    "subscribe" => {
                        subscribed = true;
                        events_rx = hub.subscribe();
                        let s = hub.get_status().await;
                        status_to_value(id, None, &s)
                    }
                    "unsubscribe" => {
                        subscribed = false;
                        let mut r = json!({ "type": "pong", "timestamp_unix_ms": now_unix_ms() });
                        if let Some(id_val) = id {
                            r["id"] = id_val;
                        }
                        r
                    }
                    "ping" => {
                        let mut r = json!({
                            "type": "pong",
                            "timestamp_unix_ms": now_unix_ms()
                        });
                        if let Some(id_val) = id {
                            r["id"] = id_val;
                        }
                        r
                    }
                    "check_target" => {
                        if !allow_check_target {
                            error_frame(id, "forbidden", "check_target is disabled by admin policy")
                        } else {
                            if check_window.elapsed() >= Duration::from_secs(1) {
                                check_window = Instant::now();
                                check_count = 0;
                            }
                            check_count += 1;
                            if check_count > CHECK_TARGET_MAX_PER_SEC {
                                error_frame(id, "forbidden", "check_target rate limit exceeded")
                            } else {
                                let host = parsed.get("host").and_then(|v| v.as_str()).map(str::trim).unwrap_or("");
                                let port = parsed.get("port").and_then(|v| v.as_u64()).filter(|&p| (1..=65535).contains(&p));
                                if host.is_empty()
                                    || host.len() > 253
                                    || host.chars().any(|c| c.is_control() || c.is_whitespace())
                                    || port.is_none()
                                {
                                    error_frame(id, "bad_request", "invalid 'host' or 'port'")
                                } else {
                                    let port = port.unwrap() as u16;
                                    let routed = hub.is_target_routed(host).await;
                                    let start = Instant::now();
                                    let (reachable, rtt_ms, reason) = match timeout(
                                        CHECK_TARGET_TIMEOUT,
                                        tokio::net::TcpStream::connect((host, port)),
                                    )
                                    .await
                                    {
                                        Ok(Ok(_)) => (true, Some(start.elapsed().as_secs_f64() * 1000.0), String::new()),
                                        Ok(Err(e)) => (false, None, e.to_string()),
                                        Err(_) => (false, None, "connection timed out".to_string()),
                                    };
                                    let mut r = json!({
                                        "type": "target_status",
                                        "host": host,
                                        "port": port,
                                        "routed": routed,
                                        "reachable": reachable,
                                        "reason": reason
                                    });
                                    if let Some(id_val) = id {
                                        r["id"] = id_val;
                                    }
                                    if let Some(rtt) = rtt_ms {
                                        r["rtt_ms"] = json!((rtt * 10.0).round() / 10.0);
                                    }
                                    r
                                }
                            }
                        }
                    }
                    _ => error_frame(id, "unknown_type", "unrecognized request type"),
                };

                if write_ndjson(&mut writer, &reply).await.is_err() {
                    break;
                }
            }
        }
    }
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use tokio::net::{TcpListener, UnixStream};

    fn temp_sock_path(name: &str) -> String {
        format!("/tmp/tb-ipc-test-{}-{name}.sock", uuid::Uuid::new_v4())
    }

    async fn read_json_line<R: AsyncRead + Unpin>(r: &mut R, buf: &mut Vec<u8>) -> Value {
        let line = read_bounded_line(r, buf, Some(CLIENT_IDLE_TIMEOUT)).await.unwrap().expect("expected JSON line");
        serde_json::from_str(&line).unwrap()
    }

    #[tokio::test]
    async fn test_golden_vectors_and_security_guards() {
        // Vector #4: Disabled IPC -> socket MUST NOT exist (ENOENT)
        let disabled_path = temp_sock_path("disabled");
        let disabled_cfg = LocalIpcConfig {
            enabled: false,
            socket_path: disabled_path.clone(),
            ..Default::default()
        };
        let hub = ExternalIpcHub::new();
        let (_cfg_tx, cfg_rx) = watch::channel(disabled_cfg);
        let _mgr = spawn_local_ipc_manager(hub.clone(), cfg_rx);
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert!(UnixStream::connect(&disabled_path).await.is_err());

        // Enable IPC on test socket
        let sock_path = temp_sock_path("enabled");
        let cfg = LocalIpcConfig {
            enabled: true,
            socket_path: sock_path.clone(),
            allow_check_target: true,
            max_clients: 4,
            ..Default::default()
        };
        let (cfg_tx, cfg_rx) = watch::channel(cfg.clone());
        let _mgr2 = spawn_local_ipc_manager(hub.clone(), cfg_rx);
        tokio::time::sleep(Duration::from_millis(80)).await;

        let stream = UnixStream::connect(&sock_path).await.expect("socket should exist when enabled");
        let (mut r, mut w) = tokio::io::split(stream);
        let mut rbuf = Vec::new();

        // Pre-hello request must be rejected
        write_ndjson(&mut w, &json!({"id": 99, "type": "get_status"})).await.unwrap();
        let pre = read_json_line(&mut r, &mut rbuf).await;
        assert_eq!(pre["type"], "error");
        assert_eq!(pre["code"], "bad_request");

        // Vector #1: Client Hello -> hello_ok
        write_ndjson(
            &mut w,
            &json!({"id":1,"type":"hello","protocol_version":1,"client_name":"SyncCrest","client_version":"2.0.0"}),
        )
        .await
        .unwrap();
        let hello_ok = read_json_line(&mut r, &mut rbuf).await;
        assert_eq!(hello_ok["id"], 1);
        assert_eq!(hello_ok["type"], "hello_ok");
        assert_eq!(hello_ok["protocol_version"], 1);

        // Vector #2: Subscribe + Relay Transition Event
        write_ndjson(&mut w, &json!({"id":3,"type":"subscribe"})).await.unwrap();
        let _sub_ack = read_json_line(&mut r, &mut rbuf).await;

        hub.update_status(
            ExternalIpcStatus {
                state: "connected".to_string(),
                profile_name: "Corp-Prod".to_string(),
                tenant_id: Some("acme".to_string()),
                transport_mode: "relay".to_string(),
                rtt_ms: Some(112.4),
                is_metered: true,
                tunnel_ip: "100.64.0.12".to_string(),
                routes: vec!["10.20.0.0/16".to_string()],
                ..Default::default()
            },
            Some(TargetRouteIndex {
                cidrs: vec!["127.0.0.1/32".parse().unwrap()],
                ..Default::default()
            }),
        )
        .await;

        let ev1 = read_json_line(&mut r, &mut rbuf).await;
        let ev2 = read_json_line(&mut r, &mut rbuf).await;
        let ev3 = read_json_line(&mut r, &mut rbuf).await;
        let events = [ev1, ev2, ev3];
        assert!(events.iter().any(|e| e["event"] == "state_changed" && e["state"] == "connected"));
        assert!(events.iter().any(|e| e["event"] == "route_changed"));
        assert!(events.iter().any(|e| {
            e["event"] == "link_quality_changed"
                && e["transport_mode"] == "relay"
                && e["is_metered"] == true
        }));

        // Vector #3: Target Check against ephemeral local TCP listener
        let tcp_srv = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = tcp_srv.local_addr().unwrap().port();
        write_ndjson(&mut w, &json!({"id":5,"type":"check_target","host":"127.0.0.1","port":port}))
            .await
            .unwrap();
        let tstat = read_json_line(&mut r, &mut rbuf).await;
        assert_eq!(tstat["id"], 5);
        assert_eq!(tstat["type"], "target_status");
        assert_eq!(tstat["routed"], true);
        assert_eq!(tstat["reachable"], true);

        // Ping -> Pong
        write_ndjson(&mut w, &json!({"id":6,"type":"ping"})).await.unwrap();
        let pong = read_json_line(&mut r, &mut rbuf).await;
        assert_eq!(pong["id"], 6);
        assert_eq!(pong["type"], "pong");

        // Unknown type
        write_ndjson(&mut w, &json!({"id":7,"type":"disconnect_vpn"})).await.unwrap();
        let unk = read_json_line(&mut r, &mut rbuf).await;
        assert_eq!(unk["id"], 7);
        assert_eq!(unk["type"], "error");
        assert_eq!(unk["code"], "unknown_type");

        // 256 KiB line-length guard
        let stream_big = UnixStream::connect(&sock_path).await.unwrap();
        let (mut rb, mut wb) = tokio::io::split(stream_big);
        let huge = vec![b'a'; MAX_LINE_BYTES + 1024];
        let _ = wb.write_all(&huge).await;
        let _ = wb.write_all(b"\n").await;
        let mut out_tmp = [0u8; 16];
        assert_eq!(rb.read(&mut out_tmp).await.unwrap_or(0), 0);

        // Live disable -> emits disconnected and removes socket file
        let mut off_cfg = cfg.clone();
        off_cfg.enabled = false;
        cfg_tx.send(off_cfg).unwrap();
        let disc = read_json_line(&mut r, &mut rbuf).await;
        assert_eq!(disc["type"], "event");
        assert_eq!(disc["event"], "disconnected");
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert!(!std::path::Path::new(&sock_path).exists());

        // Unsupported protocol version & check_target forbidden policy guard
        let policy_path = temp_sock_path("policy");
        let policy_cfg = LocalIpcConfig {
            enabled: true,
            socket_path: policy_path.clone(),
            allow_check_target: false,
            max_clients: 4,
            ..Default::default()
        };
        let (_ptx, prx) = watch::channel(policy_cfg);
        let _mgr3 = spawn_local_ipc_manager(hub.clone(), prx);
        tokio::time::sleep(Duration::from_millis(80)).await;

        let s_ver = UnixStream::connect(&policy_path).await.unwrap();
        let (mut rv, mut wv) = tokio::io::split(s_ver);
        let mut bv = Vec::new();
        write_ndjson(&mut wv, &json!({"id":1,"type":"hello","protocol_version":2})).await.unwrap();
        let err_ver = read_json_line(&mut rv, &mut bv).await;
        assert_eq!(err_ver["type"], "error");
        assert_eq!(err_ver["code"], "unsupported_version");

        let s_forb = UnixStream::connect(&policy_path).await.unwrap();
        let (mut rf, mut wf) = tokio::io::split(s_forb);
        let mut bf = Vec::new();
        write_ndjson(&mut wf, &json!({"id":1,"type":"hello","protocol_version":1})).await.unwrap();
        let _ = read_json_line(&mut rf, &mut bf).await;
        write_ndjson(&mut wf, &json!({"id":2,"type":"check_target","host":"127.0.0.1","port":80})).await.unwrap();
        let err_forb = read_json_line(&mut rf, &mut bf).await;
        assert_eq!(err_forb["id"], 2);
        assert_eq!(err_forb["type"], "error");
        assert_eq!(err_forb["code"], "forbidden");

        // Dot-boundary matching in is_target_routed & strict SID validator
        assert!(is_valid_sid_str("S-1-5-32-545"));
        assert!(!is_valid_sid_str("S-1-5-32-545)(A;;GA;;;WD"));
        assert!(!is_valid_sid_str("Authenticated Users"));

        hub.update_status(
            ExternalIpcStatus {
                state: "connected".to_string(),
                ..Default::default()
            },
            Some(TargetRouteIndex {
                mesh_domain_suffix: "turnbuckle.internal".to_string(),
                fqdn_targets: vec![FqdnTargetRoute {
                    resource_id: uuid::Uuid::new_v4(),
                    fqdn_pattern: "*.corp.local".to_string(),
                    ports: vec!["443".to_string()],
                    escape_device_id: uuid::Uuid::new_v4(),
                    escape_overlay_ip: "100.64.0.1".to_string(),
                }],
                ..Default::default()
            }),
        )
        .await;
        assert!(hub.is_target_routed("app.turnbuckle.internal").await);
        assert!(!hub.is_target_routed("evilturnbuckle.internal").await);
        assert!(hub.is_target_routed("files.corp.local").await);
        assert!(!hub.is_target_routed("evilcorp.local").await);
        hub.emit_disconnected().await;
        assert!(!hub.is_target_routed("files.corp.local").await);
    }
}
