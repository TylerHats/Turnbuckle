#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]
//! Cross-platform white-labeled system tray for Turnbuckle (`turnbuckle-tray`).
//! Syncs live icon, product name, OS/Admin Light/Dark theme, Tenant Switcher, Exit Nodes,
//! Smart DNS bypass status, and Browser Login/Re-Auth from `turnbuckle-agent` over local IPC.

mod ipc_client;

use clap::Parser;
use std::path::PathBuf;
#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::sync::Arc;
use std::sync::Mutex;
use tracing::info;
use turnbuckle_proto::{AgentIpcRequest, AgentStatusSnapshot, DeviceState, ThemeMode};

use ipc_client::{default_state_dir, open_url_in_browser, send_ipc};

const DEFAULT_TRAY_LIGHT_PNG: &[u8] = include_bytes!("../../../branding/tray-light.png");
const DEFAULT_TRAY_DARK_PNG: &[u8] = include_bytes!("../../../branding/tray-dark.png");

#[derive(Parser, Debug)]
#[command(name = "turnbuckle-tray", about = "Turnbuckle White-Labeled System Tray")]
struct Args {
    #[arg(long)]
    state_dir: Option<PathBuf>,
}

#[cfg(target_os = "linux")]
fn load_tray_argb_icon(state_dir: &std::path::Path, theme_mode: ThemeMode) -> (i32, i32, Vec<u8>) {
    let use_dark_icon_on_light_panel = match theme_mode {
        ThemeMode::Light => true,
        ThemeMode::Dark => false,
        ThemeMode::System => false, // Most Linux/Windows dark panels look sharpest with light glyph; overridden live by Admin or OS check
    };
    let custom_path = state_dir.join("branding").join(if use_dark_icon_on_light_panel {
        "tray-light.png"
    } else {
        "tray-dark.png"
    });
    let bytes = std::fs::read(&custom_path).unwrap_or_else(|_| {
        if use_dark_icon_on_light_panel {
            DEFAULT_TRAY_LIGHT_PNG.to_vec()
        } else {
            DEFAULT_TRAY_DARK_PNG.to_vec()
        }
    });
    if let Ok(img) = image::load_from_memory(&bytes) {
        let rgba = img.to_rgba8();
        let (w, h) = rgba.dimensions();
        // ksni expects ARGB32 network byte order
        let mut argb = Vec::with_capacity((w * h * 4) as usize);
        for px in rgba.pixels() {
            argb.push(px[3]);
            argb.push(px[0]);
            argb.push(px[1]);
            argb.push(px[2]);
        }
        return (w as i32, h as i32, argb);
    }
    (1, 1, vec![255, 37, 99, 235])
}

fn format_status_label(s: &AgentStatusSnapshot) -> String {
    match s.device_state {
        DeviceState::FloatingUnassigned => "Status: Awaiting Sign-In".to_string(),
        DeviceState::PendingApproval => "Status: Pending Admin Approval".to_string(),
        DeviceState::PausedReauth => "Status: Sign-In Required".to_string(),
        DeviceState::PausedPosture => "Status: Compliance Check Required".to_string(),
        DeviceState::Revoked => "Status: Revoked".to_string(),
        DeviceState::Active if s.trusted_network_paused_reason.is_some() => {
            format!("Paused ({})", s.trusted_network_paused_reason.as_deref().unwrap_or("Trusted LAN"))
        }
        DeviceState::Active if s.tunnel_up => {
            format!("Connected · {} ({} peers)", s.overlay_ip.as_deref().unwrap_or("-"), s.peer_count)
        }
        _ => "Disconnected".to_string(),
    }
}

fn format_header_label(s: &AgentStatusSnapshot) -> String {
    let status = format_status_label(s);
    let tmpl = s.branding.tray_design.header_template.trim();
    if tmpl.is_empty() || !tmpl.contains('{') {
        if !tmpl.is_empty() {
            return format!("{tmpl} · {status}");
        }
        return format!("{} — {status}", s.branding.app_name);
    }
    let tenant = s
        .active_tenant
        .as_ref()
        .map(|t| t.tenant_name.as_str())
        .unwrap_or("Workspace");
    let user = s.user_email.as_deref().unwrap_or("User");
    tmpl.replace("{app_name}", &s.branding.app_name)
        .replace("{status}", &status)
        .replace("{tenant}", tenant)
        .replace("{user}", user)
}

fn format_bytes_short(b: u64) -> String {
    if b >= 1024 * 1024 * 1024 {
        format!("{:.1} GB", b as f64 / (1024.0 * 1024.0 * 1024.0))
    } else if b >= 1024 * 1024 {
        format!("{:.1} MB", b as f64 / (1024.0 * 1024.0))
    } else if b >= 1024 {
        format!("{:.0} KB", b as f64 / 1024.0)
    } else {
        format!("{b} B")
    }
}

fn format_telemetry_line(s: &AgentStatusSnapshot) -> Option<String> {
    if !s.branding.tray_design.show_telemetry {
        return None;
    }
    let mode = match s.transport_mode.as_deref() {
        Some("direct_p2p") => "Direct P2P",
        Some("turn_relay") => "TURN Relay",
        Some("wss_relay") => "HTTPS/WSS Relay",
        _ if s.tunnel_up => "WireGuard",
        _ => return None,
    };
    let mut line = format!(
        "{mode} · ↓{} ↑{}",
        format_bytes_short(s.rx_bytes),
        format_bytes_short(s.tx_bytes)
    );
    if let Some(age) = s.wg_handshake_age_secs {
        line.push_str(&format!(" · HS {age}s"));
    }
    Some(line)
}

fn session_notice_for_snapshot(s: &AgentStatusSnapshot) -> Option<String> {
    if let Some(w) = &s.session_warning {
        return Some(w.clone());
    }
    match s.device_state {
        DeviceState::PausedReauth => Some("VPN session expired. Sign in to reconnect.".to_string()),
        DeviceState::PausedPosture => Some("Device compliance check required before reconnecting.".to_string()),
        _ => None,
    }
}

#[cfg(not(target_os = "windows"))]
fn send_os_notification(app_name: &str, title: &str, body: &str) {
    #[cfg(target_os = "linux")]
    {
        let _ = std::process::Command::new("notify-send")
            .arg("--")
            .arg(format!("{app_name}: {title}"))
            .arg(body)
            .spawn();
    }
    #[cfg(target_os = "macos")]
    {
        let esc = |v: &str| v.replace('\\', "\\\\").replace('"', "\\\"");
        let script = format!(
            "display notification \"{}\" with title \"{}: {}\"",
            esc(body),
            esc(app_name),
            esc(title)
        );
        let _ = std::process::Command::new("osascript")
            .args(["-e", &script])
            .spawn();
    }
}

#[cfg(target_os = "linux")]
mod linux_tray {
    use super::*;
    use ksni::{menu::{StandardItem, Submenu}, MenuItem, Tray, TrayMethods};

    pub struct TbTray {
        pub state_dir: PathBuf,
        pub rt: tokio::runtime::Handle,
        pub latest: Arc<Mutex<Option<AgentStatusSnapshot>>>,
    }

    impl Tray for TbTray {
        fn id(&self) -> String {
            "turnbuckle-tray".to_string()
        }

        fn title(&self) -> String {
            let guard = self.latest.lock().unwrap();
            guard
                .as_ref()
                .map(|s| s.branding.app_name.clone())
                .unwrap_or_else(|| "Turnbuckle".to_string())
        }

        fn icon_pixmap(&self) -> Vec<ksni::Icon> {
            let theme = self
                .latest
                .lock()
                .unwrap()
                .as_ref()
                .map(|s| s.branding.theme_mode)
                .unwrap_or(ThemeMode::System);
            let (width, height, data) = load_tray_argb_icon(&self.state_dir, theme);
            vec![ksni::Icon { width, height, data }]
        }

        fn menu(&self) -> Vec<MenuItem<Self>> {
            let snap = self.latest.lock().unwrap().clone();
            let mut items: Vec<MenuItem<Self>> = Vec::new();

            if let Some(s) = snap {
                let status_label = format_header_label(&s);
                items.push(StandardItem {
                    label: status_label,
                    enabled: false,
                    ..Default::default()
                }.into());

                if let Some(tele) = format_telemetry_line(&s) {
                    items.push(StandardItem {
                        label: tele,
                        enabled: false,
                        ..Default::default()
                    }.into());
                }

                if let Some(reason) = s.dns_bypassed_reason {
                    items.push(StandardItem {
                        label: format!("DNS Bypassed: {reason}"),
                        enabled: false,
                        ..Default::default()
                    }.into());
                }

                items.push(MenuItem::Separator);

                if s.tunnel_up {
                    items.push(StandardItem {
                        label: "Disconnect".to_string(),
                        activate: Box::new(|this: &mut Self, _| {
                            let sd = this.state_dir.clone();
                            this.rt.spawn(async move {
                                let _ = send_ipc(&sd, AgentIpcRequest::Disconnect).await;
                            });
                        }),
                        ..Default::default()
                    }.into());
                } else {
                    items.push(StandardItem {
                        label: "Connect".to_string(),
                        activate: Box::new(|this: &mut Self, _| {
                            let sd = this.state_dir.clone();
                            this.rt.spawn(async move {
                                let _ = send_ipc(&sd, AgentIpcRequest::Connect).await;
                            });
                        }),
                        ..Default::default()
                    }.into());
                }

                items.push(StandardItem {
                    label: "Sign In / Re-Authenticate".to_string(),
                    activate: Box::new(|this: &mut Self, _| {
                        let sd = this.state_dir.clone();
                        this.rt.spawn(async move {
                            let _ = send_ipc(&sd, AgentIpcRequest::StartLogin { tenant_slug: None }).await;
                        });
                    }),
                    ..Default::default()
                }.into());

                if s.branding.tray_design.show_tenant_switcher && !s.available_tenants.is_empty() {
                    let sub = s
                        .available_tenants
                        .iter()
                        .map(|t| {
                            let tid = t.tenant_id;
                            StandardItem {
                                label: if t.active { format!("● {}", t.tenant_name) } else { t.tenant_name.clone() },
                                activate: Box::new(move |this: &mut Self, _| {
                                    let sd = this.state_dir.clone();
                                    this.rt.spawn(async move {
                                        let _ = send_ipc(&sd, AgentIpcRequest::SwitchTenant { tenant_id: tid }).await;
                                    });
                                }),
                                ..Default::default()
                            }.into()
                        })
                        .collect();
                    items.push(Submenu {
                        label: "Switch Tenant".to_string(),
                        submenu: sub,
                        ..Default::default()
                    }.into());
                }

                if s.branding.tray_design.show_exit_nodes && !s.available_exit_nodes.is_empty() {
                    let mut sub: Vec<MenuItem<Self>> = vec![StandardItem {
                        label: if s.selected_exit_node_id.is_none() { "● None (Direct Internet)".to_string() } else { "None (Direct Internet)".to_string() },
                        activate: Box::new(|this: &mut Self, _| {
                            let sd = this.state_dir.clone();
                            this.rt.spawn(async move {
                                let _ = send_ipc(&sd, AgentIpcRequest::SelectExitNode { device_id: None }).await;
                            });
                        }),
                        ..Default::default()
                    }.into()];
                    for ex in &s.available_exit_nodes {
                        let eid = ex.device_id;
                        let sel = s.selected_exit_node_id == Some(eid);
                        sub.push(StandardItem {
                            label: if sel { format!("● {}", ex.name) } else { ex.name.clone() },
                            activate: Box::new(move |this: &mut Self, _| {
                                let sd = this.state_dir.clone();
                                this.rt.spawn(async move {
                                    let _ = send_ipc(&sd, AgentIpcRequest::SelectExitNode { device_id: Some(eid) }).await;
                                });
                            }),
                            ..Default::default()
                        }.into());
                    }
                    items.push(Submenu {
                        label: "Exit Node (Internet Redirect)".to_string(),
                        submenu: sub,
                        ..Default::default()
                    }.into());
                }

                if s.branding.tray_design.show_portal_link && !s.server_url.is_empty() {
                    let portal_url = s.server_url.clone();
                    items.push(StandardItem {
                        label: format!("Open {} Portal", s.branding.app_name),
                        activate: Box::new(move |_, _| open_url_in_browser(&portal_url)),
                        ..Default::default()
                    }.into());
                }
                for link in &s.branding.tray_design.custom_links {
                    let link_url = link.url.clone();
                    items.push(StandardItem {
                        label: link.label.clone(),
                        activate: Box::new(move |_, _| open_url_in_browser(&link_url)),
                        ..Default::default()
                    }.into());
                }
            } else {
                items.push(StandardItem {
                    label: "Connecting to VPN service...".to_string(),
                    enabled: false,
                    ..Default::default()
                }.into());
            }

            items.push(MenuItem::Separator);
            items.push(StandardItem {
                label: "Quit Tray".to_string(),
                activate: Box::new(|_, _| std::process::exit(0)),
                ..Default::default()
            }.into());
            items
        }
    }

    pub fn run(state_dir: PathBuf, rt: tokio::runtime::Runtime) {
        let latest = Arc::new(Mutex::new(None));
        let tray = TbTray {
            state_dir: state_dir.clone(),
            rt: rt.handle().clone(),
            latest: latest.clone(),
        };
        rt.block_on(async move {
            let Ok(handle) = tray.spawn().await else {
                tracing::warn!("Could not register D-Bus StatusNotifierItem tray (no session bus?)");
                return;
            };
            let mut tick = tokio::time::interval(std::time::Duration::from_secs(3));
            let mut last_notice: Option<String> = None;
            loop {
                tick.tick().await;
                if let Ok(resp) = send_ipc(&state_dir, AgentIpcRequest::GetStatus).await {
                    if let Some(snap) = resp.snapshot {
                        let notice = session_notice_for_snapshot(&snap);
                        if let Some(ref msg) = notice {
                            if last_notice.as_deref() != Some(msg.as_str()) {
                                send_os_notification(&snap.branding.app_name, "Session Notice", msg);
                            }
                        }
                        last_notice = notice;
                        *latest.lock().unwrap() = Some(snap);
                        let _ = handle.update(|_| {}).await;
                    }
                }
            }
        });
    }
}

#[cfg(target_os = "windows")]
mod windows_tray {
    use super::*;
    use std::ptr::{null, null_mut};
    use std::sync::OnceLock;
    use windows_sys::Win32::Foundation::{HMODULE, HWND, LPARAM, LRESULT, POINT, WPARAM};
    use windows_sys::Win32::Graphics::Gdi::{
        CreateBitmap, CreateDIBSection, DeleteObject, GetDC, ReleaseDC, BITMAPINFO,
        BITMAPV5HEADER, BI_BITFIELDS, DIB_RGB_COLORS, HBITMAP,
    };
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::System::Registry::{RegGetValueW, HKEY_CURRENT_USER, RRF_RT_REG_DWORD};
    use windows_sys::Win32::UI::Shell::{
        Shell_NotifyIconW, NIF_ICON, NIF_INFO, NIF_MESSAGE, NIF_TIP, NIIF_INFO, NIM_ADD,
        NIM_DELETE, NIM_MODIFY, NOTIFYICONDATAW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        AppendMenuW, CreateIconIndirect, CreatePopupMenu, CreateWindowExW, DefWindowProcW,
        DestroyIcon, DestroyMenu, DispatchMessageW, GetCursorPos, GetMessageW, LoadIconW,
        PostMessageW, PostQuitMessage, RegisterClassW, SetForegroundWindow, TrackPopupMenu,
        TranslateMessage, HICON, ICONINFO, IDI_APPLICATION, MF_GRAYED, MF_POPUP, MF_SEPARATOR,
        MF_STRING, MSG, TPM_BOTTOMALIGN, TPM_LEFTALIGN, WM_APP, WM_COMMAND, WM_DESTROY,
        WM_LBUTTONUP, WM_RBUTTONUP, WNDCLASSW,
    };

    const WM_TRAY_ICON: u32 = WM_APP + 1;
    const WM_STATUS_REFRESH: u32 = WM_APP + 2;
    const CMD_CONNECT: usize = 1001;
    const CMD_DISCONNECT: usize = 1002;
    const CMD_LOGIN: usize = 1003;
    const CMD_PORTAL: usize = 1004;
    const CMD_EXIT: usize = 1005;
    const CMD_TENANT_BASE: usize = 2000;
    const CMD_EXIT_NONE: usize = 3000;
    const CMD_EXIT_BASE: usize = 3001;
    const CMD_LINK_BASE: usize = 4000;

    struct WinTrayState {
        state_dir: PathBuf,
        rt: tokio::runtime::Handle,
        latest: Mutex<Option<AgentStatusSnapshot>>,
        tenant_cmds: Mutex<Vec<uuid::Uuid>>,
        exit_cmds: Mutex<Vec<uuid::Uuid>>,
        link_cmds: Mutex<Vec<String>>,
        active_hicon: Mutex<Option<isize>>,
        pending_notice: Mutex<Option<(String, String)>>,
    }

    static TRAY_STATE: OnceLock<WinTrayState> = OnceLock::new();

    fn to_wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn is_windows_taskbar_light() -> bool {
        let subkey = to_wide("Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize");
        let valname = to_wide("SystemUsesLightTheme");
        let mut val: u32 = 0;
        let mut size: u32 = std::mem::size_of::<u32>() as u32;
        unsafe {
            let rc = RegGetValueW(
                HKEY_CURRENT_USER,
                subkey.as_ptr(),
                valname.as_ptr(),
                RRF_RT_REG_DWORD,
                null_mut(),
                (&mut val as *mut u32).cast(),
                &mut size,
            );
            rc == 0 && val != 0
        }
    }

    fn hicon_from_png_bytes(png_bytes: &[u8]) -> HICON {
        let Ok(img) = image::load_from_memory(png_bytes) else {
            return null_mut();
        };
        let rgba = img
            .resize_exact(32, 32, image::imageops::FilterType::Lanczos3)
            .to_rgba8();

        unsafe {
            let mut bi: BITMAPV5HEADER = std::mem::zeroed();
            bi.bV5Size = std::mem::size_of::<BITMAPV5HEADER>() as u32;
            bi.bV5Width = 32;
            bi.bV5Height = -32; // Top-down DIB
            bi.bV5Planes = 1;
            bi.bV5BitCount = 32;
            bi.bV5Compression = BI_BITFIELDS;
            bi.bV5RedMask = 0x00FF_0000;
            bi.bV5GreenMask = 0x0000_FF00;
            bi.bV5BlueMask = 0x0000_00FF;
            bi.bV5AlphaMask = 0xFF00_0000;
            bi.bV5CSType = 0x7352_4742; // LCS_sRGB
            bi.bV5Intent = 4;

            let hdc = GetDC(null_mut());
            let mut bits_ptr: *mut core::ffi::c_void = null_mut();
            let hbm_color: HBITMAP = CreateDIBSection(
                hdc,
                (&bi as *const BITMAPV5HEADER).cast::<BITMAPINFO>(),
                DIB_RGB_COLORS,
                &mut bits_ptr,
                null_mut(),
                0,
            );
            ReleaseDC(null_mut(), hdc);
            if hbm_color.is_null() || bits_ptr.is_null() {
                return null_mut();
            }

            let dst = std::slice::from_raw_parts_mut(bits_ptr.cast::<u8>(), 32 * 32 * 4);
            for (i, px) in rgba.pixels().enumerate() {
                dst[i * 4] = px[2];     // B
                dst[i * 4 + 1] = px[1]; // G
                dst[i * 4 + 2] = px[0]; // R
                dst[i * 4 + 3] = px[3]; // A
            }

            let mask_bits = [0u8; 32 * 4];
            let hbm_mask: HBITMAP = CreateBitmap(32, 32, 1, 1, mask_bits.as_ptr().cast());
            let ii = ICONINFO {
                fIcon: 1,
                xHotspot: 0,
                yHotspot: 0,
                hbmMask: hbm_mask,
                hbmColor: hbm_color,
            };
            let hicon = CreateIconIndirect(&ii);
            DeleteObject(hbm_color.cast());
            if !hbm_mask.is_null() {
                DeleteObject(hbm_mask.cast());
            }
            hicon
        }
    }

    fn load_hicon(hinst: HMODULE, state: &WinTrayState, theme: ThemeMode) -> HICON {
        let dark_panel = match theme {
            ThemeMode::Light => false,
            ThemeMode::Dark => true,
            ThemeMode::System => !is_windows_taskbar_light(),
        };
        let custom_path = state.state_dir.join("branding").join(if dark_panel {
            "tray-dark.png"
        } else {
            "tray-light.png"
        });
        let png_bytes = std::fs::read(&custom_path).unwrap_or_else(|_| {
            if dark_panel {
                DEFAULT_TRAY_DARK_PNG.to_vec()
            } else {
                DEFAULT_TRAY_LIGHT_PNG.to_vec()
            }
        });
        let dib_icon = hicon_from_png_bytes(&png_bytes);
        if !dib_icon.is_null() {
            return dib_icon;
        }
        unsafe {
            let res_icon = LoadIconW(hinst, 1usize as *const u16);
            if !res_icon.is_null() {
                return res_icon;
            }
            LoadIconW(null_mut(), IDI_APPLICATION)
        }
    }

    fn build_tooltip(snap: Option<&AgentStatusSnapshot>) -> String {
        let Some(s) = snap else {
            return "VPN Client — Connecting...".to_string();
        };
        format_header_label(s)
    }

    unsafe fn refresh_tray_icon(hwnd: HWND) {
        let Some(st) = TRAY_STATE.get() else {
            return;
        };
        let snap = st.latest.lock().unwrap().clone();
        let theme = snap
            .as_ref()
            .map(|s| s.branding.theme_mode)
            .unwrap_or(ThemeMode::Dark);
        let tip = build_tooltip(snap.as_ref());
        let hinst = GetModuleHandleW(null());
        let hicon = load_hicon(hinst, st, theme);

        let mut nid: NOTIFYICONDATAW = std::mem::zeroed();
        nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
        nid.hWnd = hwnd;
        nid.uID = 1;
        nid.uFlags = NIF_ICON | NIF_TIP;
        nid.hIcon = hicon;
        let tip_w = to_wide(&tip);
        let copy_len = tip_w.len().min(nid.szTip.len().saturating_sub(1));
        nid.szTip[..copy_len].copy_from_slice(&tip_w[..copy_len]);
        nid.szTip[nid.szTip.len() - 1] = 0;
        if let Some((title, body)) = st.pending_notice.lock().unwrap().take() {
            nid.uFlags |= NIF_INFO;
            nid.dwInfoFlags = NIIF_INFO;
            let title_w = to_wide(&title);
            let body_w = to_wide(&body);
            let tlen = title_w.len().min(nid.szInfoTitle.len());
            let blen = body_w.len().min(nid.szInfo.len());
            nid.szInfoTitle[..tlen].copy_from_slice(&title_w[..tlen]);
            nid.szInfo[..blen].copy_from_slice(&body_w[..blen]);
        }
        Shell_NotifyIconW(NIM_MODIFY, &nid);

        let mut guard = st.active_hicon.lock().unwrap();
        if let Some(prev) = guard.replace(hicon as isize) {
            if prev != hicon as isize {
                DestroyIcon(prev as HICON);
            }
        }
    }

    unsafe fn show_context_menu(hwnd: HWND) {
        let Some(st) = TRAY_STATE.get() else {
            return;
        };
        let snap = st.latest.lock().unwrap().clone();
        let menu = CreatePopupMenu();

        if let Some(s) = snap {
            let hdr = to_wide(&format_header_label(&s));
            AppendMenuW(menu, MF_STRING | MF_GRAYED, 0, hdr.as_ptr());

            if let Some(tele) = format_telemetry_line(&s) {
                let tele_w = to_wide(&tele);
                AppendMenuW(menu, MF_STRING | MF_GRAYED, 0, tele_w.as_ptr());
            }

            if let Some(reason) = s.dns_bypassed_reason.as_deref() {
                let dns_lbl = to_wide(&format!("DNS Bypassed: {reason}"));
                AppendMenuW(menu, MF_STRING | MF_GRAYED, 0, dns_lbl.as_ptr());
            }
            AppendMenuW(menu, MF_SEPARATOR, 0, null());

            if s.tunnel_up {
                let d_lbl = to_wide("Disconnect");
                AppendMenuW(menu, MF_STRING, CMD_DISCONNECT, d_lbl.as_ptr());
            } else {
                let c_lbl = to_wide("Connect");
                AppendMenuW(menu, MF_STRING, CMD_CONNECT, c_lbl.as_ptr());
            }

            let l_lbl = to_wide("Sign In / Re-Authenticate");
            AppendMenuW(menu, MF_STRING, CMD_LOGIN, l_lbl.as_ptr());

            if s.branding.tray_design.show_tenant_switcher && !s.available_tenants.is_empty() {
                let sub = CreatePopupMenu();
                let mut tids = Vec::with_capacity(s.available_tenants.len());
                for (idx, t) in s.available_tenants.iter().enumerate() {
                    tids.push(t.tenant_id);
                    let lbl = to_wide(&if t.active {
                        format!("● {}", t.tenant_name)
                    } else {
                        t.tenant_name.clone()
                    });
                    AppendMenuW(sub, MF_STRING, CMD_TENANT_BASE + idx, lbl.as_ptr());
                }
                *st.tenant_cmds.lock().unwrap() = tids;
                let st_lbl = to_wide("Switch Tenant");
                AppendMenuW(menu, MF_POPUP, sub as usize, st_lbl.as_ptr());
            }

            if s.branding.tray_design.show_exit_nodes && !s.available_exit_nodes.is_empty() {
                let sub = CreatePopupMenu();
                let none_lbl = to_wide(if s.selected_exit_node_id.is_none() {
                    "● None (Direct Internet)"
                } else {
                    "None (Direct Internet)"
                });
                AppendMenuW(sub, MF_STRING, CMD_EXIT_NONE, none_lbl.as_ptr());
                let mut eids = Vec::with_capacity(s.available_exit_nodes.len());
                for (idx, ex) in s.available_exit_nodes.iter().enumerate() {
                    eids.push(ex.device_id);
                    let lbl = to_wide(&if s.selected_exit_node_id == Some(ex.device_id) {
                        format!("● {}", ex.name)
                    } else {
                        ex.name.clone()
                    });
                    AppendMenuW(sub, MF_STRING, CMD_EXIT_BASE + idx, lbl.as_ptr());
                }
                *st.exit_cmds.lock().unwrap() = eids;
                let ex_lbl = to_wide("Exit Node (Internet Redirect)");
                AppendMenuW(menu, MF_POPUP, sub as usize, ex_lbl.as_ptr());
            }

            if s.branding.tray_design.show_portal_link && !s.server_url.is_empty() {
                let p_lbl = to_wide(&format!("Open {} Portal", s.branding.app_name));
                AppendMenuW(menu, MF_STRING, CMD_PORTAL, p_lbl.as_ptr());
            }
            let mut lurls = Vec::with_capacity(s.branding.tray_design.custom_links.len());
            for (idx, lnk) in s.branding.tray_design.custom_links.iter().enumerate() {
                lurls.push(lnk.url.clone());
                let w = to_wide(&lnk.label);
                AppendMenuW(menu, MF_STRING, CMD_LINK_BASE + idx, w.as_ptr());
            }
            *st.link_cmds.lock().unwrap() = lurls;
        } else {
            let w_lbl = to_wide("Connecting to VPN service...");
            AppendMenuW(menu, MF_STRING | MF_GRAYED, 0, w_lbl.as_ptr());
        }

        AppendMenuW(menu, MF_SEPARATOR, 0, null());
        let q_lbl = to_wide("Quit Tray");
        AppendMenuW(menu, MF_STRING, CMD_EXIT, q_lbl.as_ptr());

        let mut pt = POINT { x: 0, y: 0 };
        GetCursorPos(&mut pt);
        SetForegroundWindow(hwnd);
        TrackPopupMenu(
            menu,
            TPM_LEFTALIGN | TPM_BOTTOMALIGN,
            pt.x,
            pt.y,
            0,
            hwnd,
            null(),
        );
        DestroyMenu(menu);
    }

    unsafe extern "system" fn wnd_proc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        match msg {
            WM_TRAY_ICON if (lparam as u32) == WM_RBUTTONUP || (lparam as u32) == WM_LBUTTONUP => {
                show_context_menu(hwnd);
                0
            }
            WM_STATUS_REFRESH => {
                refresh_tray_icon(hwnd);
                0
            }
            WM_COMMAND => {
                let cmd = wparam & 0xFFFF;
                if let Some(st) = TRAY_STATE.get() {
                    let sd = st.state_dir.clone();
                    match cmd {
                        CMD_CONNECT => {
                            st.rt.spawn(async move {
                                let _ = send_ipc(&sd, AgentIpcRequest::Connect).await;
                            });
                        }
                        CMD_DISCONNECT => {
                            st.rt.spawn(async move {
                                let _ = send_ipc(&sd, AgentIpcRequest::Disconnect).await;
                            });
                        }
                        CMD_LOGIN => {
                            st.rt.spawn(async move {
                                let _ = send_ipc(&sd, AgentIpcRequest::StartLogin { tenant_slug: None }).await;
                            });
                        }
                        CMD_PORTAL => {
                            let url = st
                                .latest
                                .lock()
                                .unwrap()
                                .as_ref()
                                .map(|s| s.server_url.clone())
                                .unwrap_or_else(|| "http://127.0.0.1:8080".to_string());
                            open_url_in_browser(&url);
                        }
                        CMD_EXIT_NONE => {
                            st.rt.spawn(async move {
                                let _ = send_ipc(&sd, AgentIpcRequest::SelectExitNode { device_id: None }).await;
                            });
                        }
                        CMD_EXIT => {
                            PostQuitMessage(0);
                        }
                        c if (CMD_TENANT_BASE..CMD_EXIT_NONE).contains(&c) => {
                            let idx = c - CMD_TENANT_BASE;
                            if let Some(&tid) = st.tenant_cmds.lock().unwrap().get(idx) {
                                st.rt.spawn(async move {
                                    let _ = send_ipc(&sd, AgentIpcRequest::SwitchTenant { tenant_id: tid }).await;
                                });
                            }
                        }
                        c if c >= CMD_EXIT_BASE && c < CMD_LINK_BASE => {
                            let idx = c - CMD_EXIT_BASE;
                            if let Some(&eid) = st.exit_cmds.lock().unwrap().get(idx) {
                                st.rt.spawn(async move {
                                    let _ = send_ipc(&sd, AgentIpcRequest::SelectExitNode { device_id: Some(eid) }).await;
                                });
                            }
                        }
                        c if c >= CMD_LINK_BASE => {
                            let idx = c - CMD_LINK_BASE;
                            if let Some(url) = st.link_cmds.lock().unwrap().get(idx).cloned() {
                                open_url_in_browser(&url);
                            }
                        }
                        _ => {}
                    }
                }
                0
            }
            WM_DESTROY => {
                PostQuitMessage(0);
                0
            }
            _ => DefWindowProcW(hwnd, msg, wparam, lparam),
        }
    }

    pub fn run(state_dir: PathBuf, rt: tokio::runtime::Runtime) {
        let initial_snap = rt
            .block_on(send_ipc(&state_dir, AgentIpcRequest::GetStatus))
            .ok()
            .and_then(|r| r.snapshot);

        let _ = TRAY_STATE.set(WinTrayState {
            state_dir: state_dir.clone(),
            rt: rt.handle().clone(),
            latest: Mutex::new(initial_snap.clone()),
            tenant_cmds: Mutex::new(Vec::new()),
            exit_cmds: Mutex::new(Vec::new()),
            link_cmds: Mutex::new(Vec::new()),
            active_hicon: Mutex::new(None),
            pending_notice: Mutex::new(None),
        });

        let st = TRAY_STATE.get().expect("tray state");
        let brand_name = initial_snap
            .as_ref()
            .map(|s| s.branding.app_name.clone())
            .unwrap_or_else(|| "Turnbuckle".to_string());
        let theme = initial_snap
            .as_ref()
            .map(|s| s.branding.theme_mode)
            .unwrap_or(ThemeMode::Dark);
        let init_tip = build_tooltip(initial_snap.as_ref());

        unsafe {
            let hinst = GetModuleHandleW(null());
            let hicon = load_hicon(hinst, st, theme);
            *st.active_hicon.lock().unwrap() = Some(hicon as isize);

            let cls_name = to_wide("TurnbuckleTrayClass");
            let wc = WNDCLASSW {
                style: 0,
                lpfnWndProc: Some(wnd_proc),
                cbClsExtra: 0,
                cbWndExtra: 0,
                hInstance: hinst,
                hIcon: hicon,
                hCursor: null_mut(),
                hbrBackground: null_mut(),
                lpszMenuName: null(),
                lpszClassName: cls_name.as_ptr(),
            };
            RegisterClassW(&wc);
            let hwnd = CreateWindowExW(
                0,
                cls_name.as_ptr(),
                to_wide(&brand_name).as_ptr(),
                0,
                0,
                0,
                0,
                0,
                null_mut(),
                null_mut(),
                hinst,
                null(),
            );

            let mut nid: NOTIFYICONDATAW = std::mem::zeroed();
            nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
            nid.hWnd = hwnd;
            nid.uID = 1;
            nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
            nid.uCallbackMessage = WM_TRAY_ICON;
            nid.hIcon = hicon;
            let tip_w = to_wide(&init_tip);
            let copy_len = tip_w.len().min(nid.szTip.len().saturating_sub(1));
            nid.szTip[..copy_len].copy_from_slice(&tip_w[..copy_len]);
            nid.szTip[nid.szTip.len() - 1] = 0;
            let added = Shell_NotifyIconW(NIM_ADD, &nid);
            if added == 0 {
                tracing::warn!("Shell_NotifyIconW(NIM_ADD) failed");
            }

            let hwnd_raw = hwnd as isize;
            rt.spawn(async move {
                let mut tick = tokio::time::interval(std::time::Duration::from_secs(3));
                let mut last_notice: Option<String> = None;
                loop {
                    tick.tick().await;
                    let Some(st) = TRAY_STATE.get() else {
                        break;
                    };
                    if let Ok(resp) = send_ipc(&st.state_dir, AgentIpcRequest::GetStatus).await {
                        if let Some(snap) = resp.snapshot {
                            let notice = session_notice_for_snapshot(&snap);
                            if let Some(ref msg) = notice {
                                if last_notice.as_deref() != Some(msg.as_str()) {
                                    *st.pending_notice.lock().unwrap() = Some((
                                        format!("{} Session Notice", snap.branding.app_name),
                                        msg.clone(),
                                    ));
                                }
                            }
                            last_notice = notice;
                            *st.latest.lock().unwrap() = Some(snap);
                            PostMessageW(hwnd_raw as HWND, WM_STATUS_REFRESH, 0, 0);
                        }
                    }
                }
            });

            let mut msg: MSG = std::mem::zeroed();
            while GetMessageW(&mut msg, null_mut(), 0, 0) > 0 {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
            Shell_NotifyIconW(NIM_DELETE, &nid);
        }
    }
}

#[cfg(target_os = "macos")]
mod macos_tray {
    use super::*;
    use objc2::rc::Retained;
    use objc2::runtime::AnyObject;
    use objc2::{define_class, msg_send, sel, DefinedClass};
    use objc2_app_kit::{
        NSApplication, NSApplicationActivationPolicy, NSImage, NSMenu, NSMenuItem, NSStatusBar,
        NSStatusItem,
    };
    use objc2_foundation::{MainThreadMarker, NSData, NSObject, NSObjectProtocol, NSSize, NSString};
    use std::cell::RefCell;

    #[derive(Clone)]
    enum TrayAction {
        Connect,
        Disconnect,
        StartLogin,
        SwitchTenant(uuid::Uuid),
        SelectExitNode(Option<uuid::Uuid>),
        OpenPortal(String),
        Quit,
    }

    struct HandlerIvars {
        actions: RefCell<Vec<TrayAction>>,
        state_dir: PathBuf,
        rt_handle: tokio::runtime::Handle,
        latest: Arc<Mutex<Option<AgentStatusSnapshot>>>,
        status_item: Retained<NSStatusItem>,
        last_signature: RefCell<String>,
    }

    define_class!(
        #[unsafe(super(NSObject))]
        #[ivars = HandlerIvars]
        struct TrayMenuHandler;

        unsafe impl NSObjectProtocol for TrayMenuHandler {}

        impl TrayMenuHandler {
            #[unsafe(method(onAction:))]
            fn on_action(&self, sender: &NSMenuItem) {
                let tag = sender.tag();
                if tag < 0 {
                    return;
                }
                let act = self.ivars().actions.borrow().get(tag as usize).cloned();
                let Some(act) = act else {
                    return;
                };
                let sd = self.ivars().state_dir.clone();
                let rt = self.ivars().rt_handle.clone();
                match act {
                    TrayAction::Connect => {
                        rt.spawn(async move { let _ = send_ipc(&sd, AgentIpcRequest::Connect).await; });
                    }
                    TrayAction::Disconnect => {
                        rt.spawn(async move { let _ = send_ipc(&sd, AgentIpcRequest::Disconnect).await; });
                    }
                    TrayAction::StartLogin => {
                        rt.spawn(async move {
                            let _ = send_ipc(&sd, AgentIpcRequest::StartLogin { tenant_slug: None }).await;
                        });
                    }
                    TrayAction::SwitchTenant(tid) => {
                        rt.spawn(async move {
                            let _ = send_ipc(&sd, AgentIpcRequest::SwitchTenant { tenant_id: tid }).await;
                        });
                    }
                    TrayAction::SelectExitNode(eid) => {
                        rt.spawn(async move {
                            let _ = send_ipc(&sd, AgentIpcRequest::SelectExitNode { device_id: eid }).await;
                        });
                    }
                    TrayAction::OpenPortal(url) => open_url_in_browser(&url),
                    TrayAction::Quit => std::process::exit(0),
                }
            }

            #[unsafe(method(onRefresh:))]
            fn on_refresh(&self, _timer: &AnyObject) {
                let Some(mtm) = MainThreadMarker::new() else {
                    return;
                };
                self.rebuild_ui(mtm, false);
            }
        }
    );

    impl TrayMenuHandler {
        fn new(
            mtm: MainThreadMarker,
            state_dir: PathBuf,
            rt_handle: tokio::runtime::Handle,
            latest: Arc<Mutex<Option<AgentStatusSnapshot>>>,
            status_item: Retained<NSStatusItem>,
        ) -> Retained<Self> {
            let this = mtm.alloc::<Self>().set_ivars(HandlerIvars {
                actions: RefCell::new(Vec::new()),
                state_dir,
                rt_handle,
                latest,
                status_item,
                last_signature: RefCell::new(String::new()),
            });
            unsafe { msg_send![super(this), init] }
        }

        fn rebuild_ui(&self, mtm: MainThreadMarker, force: bool) {
            let snap = self.ivars().latest.lock().unwrap().clone();
            let sig = snap
                .as_ref()
                .map(|s| {
                    format!(
                        "{:?}:{}:{}:{}:{}:{}:{}:{}",
                        s.device_state,
                        s.tunnel_up,
                        s.branding.revision,
                        s.rx_bytes,
                        s.tx_bytes,
                        s.peer_count,
                        s.available_tenants.len(),
                        s.available_exit_nodes.len(),
                    )
                })
                .unwrap_or_else(|| "none".to_string());
            if !force && *self.ivars().last_signature.borrow() == sig {
                return;
            }
            *self.ivars().last_signature.borrow_mut() = sig;

            let brand_name = snap
                .as_ref()
                .map(|s| s.branding.app_name.clone())
                .unwrap_or_else(|| "Turnbuckle".to_string());
            let tooltip = snap
                .as_ref()
                .map(format_header_label)
                .unwrap_or_else(|| "VPN Client — Connecting...".to_string());

            if let Some(btn) = self.ivars().status_item.button(mtm) {
                let fname = match snap.as_ref().map(|s| s.branding.theme_mode) {
                    Some(ThemeMode::Dark) => "tray-dark.png",
                    _ => "tray-light.png",
                };
                let custom_path = self.ivars().state_dir.join("branding").join(fname);
                let png_bytes = std::fs::read(&custom_path).unwrap_or_else(|_| DEFAULT_TRAY_LIGHT_PNG.to_vec());
                let data = NSData::with_bytes(&png_bytes);
                if let Some(img) = NSImage::initWithData(mtm.alloc(), &data) {
                    img.setSize(NSSize::new(18.0, 18.0));
                    img.setTemplate(true);
                    btn.setImage(Some(&img));
                } else {
                    btn.setTitle(&NSString::from_str(&brand_name));
                }
                btn.setToolTip(Some(&NSString::from_str(&tooltip)));
            }

            let mut actions = Vec::new();
            let menu = NSMenu::new(mtm);

            let status_lbl = snap
                .as_ref()
                .map(format_header_label)
                .unwrap_or_else(|| "Connecting to VPN service...".to_string());
            menu.addItem(&make_item(mtm, &status_lbl, false, None, &mut actions, None));

            if let Some(ref s) = snap {
                if let Some(tele) = format_telemetry_line(s) {
                    menu.addItem(&make_item(mtm, &tele, false, None, &mut actions, None));
                }
                if let Some(reason) = s.dns_bypassed_reason.as_deref() {
                    menu.addItem(&make_item(
                        mtm,
                        &format!("DNS Bypassed: {reason}"),
                        false,
                        None,
                        &mut actions,
                        None,
                    ));
                }
            }
            menu.addItem(&NSMenuItem::separatorItem(mtm));

            if snap.as_ref().map(|s| s.tunnel_up).unwrap_or(false) {
                menu.addItem(&make_item(mtm, "Disconnect", true, Some(self), &mut actions, Some(TrayAction::Disconnect)));
            } else {
                menu.addItem(&make_item(mtm, "Connect", true, Some(self), &mut actions, Some(TrayAction::Connect)));
            }
            menu.addItem(&make_item(mtm, "Sign In / Re-Authenticate", true, Some(self), &mut actions, Some(TrayAction::StartLogin)));

            if let Some(ref s) = snap {
                if s.branding.tray_design.show_tenant_switcher && !s.available_tenants.is_empty() {
                    let parent = make_item(mtm, "Switch Tenant", true, None, &mut actions, None);
                    let sub = NSMenu::new(mtm);
                    for t in &s.available_tenants {
                        let lbl = if t.active { format!("● {}", t.tenant_name) } else { t.tenant_name.clone() };
                        sub.addItem(&make_item(mtm, &lbl, true, Some(self), &mut actions, Some(TrayAction::SwitchTenant(t.tenant_id))));
                    }
                    parent.setSubmenu(Some(&sub));
                    menu.addItem(&parent);
                }
                if s.branding.tray_design.show_exit_nodes && !s.available_exit_nodes.is_empty() {
                    let parent = make_item(mtm, "Exit Node (Internet Redirect)", true, None, &mut actions, None);
                    let sub = NSMenu::new(mtm);
                    let none_lbl = if s.selected_exit_node_id.is_none() { "● None (Direct Internet)" } else { "None (Direct Internet)" };
                    sub.addItem(&make_item(mtm, none_lbl, true, Some(self), &mut actions, Some(TrayAction::SelectExitNode(None))));
                    for ex in &s.available_exit_nodes {
                        let lbl = if s.selected_exit_node_id == Some(ex.device_id) { format!("● {}", ex.name) } else { ex.name.clone() };
                        sub.addItem(&make_item(mtm, &lbl, true, Some(self), &mut actions, Some(TrayAction::SelectExitNode(Some(ex.device_id)))));
                    }
                    parent.setSubmenu(Some(&sub));
                    menu.addItem(&parent);
                }
                if s.branding.tray_design.show_portal_link && !s.server_url.is_empty() {
                    let portal_lbl = format!("Open {brand_name} Portal");
                    menu.addItem(&make_item(mtm, &portal_lbl, true, Some(self), &mut actions, Some(TrayAction::OpenPortal(s.server_url.clone()))));
                }
                for lnk in &s.branding.tray_design.custom_links {
                    menu.addItem(&make_item(mtm, &lnk.label, true, Some(self), &mut actions, Some(TrayAction::OpenPortal(lnk.url.clone()))));
                }
            }

            menu.addItem(&NSMenuItem::separatorItem(mtm));
            menu.addItem(&make_item(mtm, "Quit Tray", true, Some(self), &mut actions, Some(TrayAction::Quit)));

            *self.ivars().actions.borrow_mut() = actions;
            self.ivars().status_item.setMenu(Some(&menu));
        }
    }

    fn make_item(
        mtm: MainThreadMarker,
        title: &str,
        enabled: bool,
        handler: Option<&TrayMenuHandler>,
        actions: &mut Vec<TrayAction>,
        act: Option<TrayAction>,
    ) -> Retained<NSMenuItem> {
        let ns_title = NSString::from_str(title);
        let empty = NSString::from_str("");
        let item = unsafe {
            NSMenuItem::initWithTitle_action_keyEquivalent(
                mtm.alloc(),
                &ns_title,
                if act.is_some() { Some(sel!(onAction:)) } else { None },
                &empty,
            )
        };
        item.setEnabled(enabled);
        if let (Some(h), Some(a)) = (handler, act) {
            let tag = actions.len() as isize;
            actions.push(a);
            item.setTag(tag);
            unsafe { item.setTarget(Some(h)) };
        }
        item
    }

    pub fn run(state_dir: PathBuf, rt: tokio::runtime::Runtime) {
        let Some(mtm) = MainThreadMarker::new() else {
            tracing::error!("macOS tray must initialize on the main thread");
            return;
        };
        let app = NSApplication::sharedApplication(mtm);
        app.setActivationPolicy(NSApplicationActivationPolicy::Accessory);

        let initial_snap = rt
            .block_on(send_ipc(&state_dir, AgentIpcRequest::GetStatus))
            .ok()
            .and_then(|r| r.snapshot);
        let latest = Arc::new(Mutex::new(initial_snap));

        let status_bar = NSStatusBar::systemStatusBar();
        let status_item = status_bar.statusItemWithLength(-1.0); // NSVariableStatusItemLength
        let handler = TrayMenuHandler::new(
            mtm,
            state_dir.clone(),
            rt.handle().clone(),
            latest.clone(),
            status_item,
        );
        handler.rebuild_ui(mtm, true);

        let poll_dir = state_dir.clone();
        let poll_latest = latest.clone();
        rt.spawn(async move {
            let mut tick = tokio::time::interval(std::time::Duration::from_secs(3));
            let mut last_notice: Option<String> = None;
            loop {
                tick.tick().await;
                if let Ok(resp) = send_ipc(&poll_dir, AgentIpcRequest::GetStatus).await {
                    if let Some(snap) = resp.snapshot {
                        let notice = session_notice_for_snapshot(&snap);
                        if let Some(ref msg) = notice {
                            if last_notice.as_deref() != Some(msg.as_str()) {
                                send_os_notification(&snap.branding.app_name, "Session Notice", msg);
                            }
                        }
                        last_notice = notice;
                        *poll_latest.lock().unwrap() = Some(snap);
                    }
                }
            }
        });

        unsafe {
            let timer_cls = objc2::class!(NSTimer);
            let _timer: Retained<AnyObject> = msg_send![
                timer_cls,
                scheduledTimerWithTimeInterval: 3.0_f64,
                target: &*handler,
                selector: sel!(onRefresh:),
                userInfo: std::ptr::null::<AnyObject>(),
                repeats: true
            ];
            let _ = _timer;
        }
        app.run();
    }
}

fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt().init();
    let args = Args::parse();
    let state_dir = args.state_dir.unwrap_or_else(default_state_dir);
    let rt = tokio::runtime::Runtime::new()?;
    info!("Starting Turnbuckle Tray (state_dir={})", state_dir.display());

    #[cfg(target_os = "linux")]
    linux_tray::run(state_dir, rt);

    #[cfg(target_os = "windows")]
    windows_tray::run(state_dir, rt);

    #[cfg(target_os = "macos")]
    macos_tray::run(state_dir, rt);

    #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
    {
        rt.block_on(async move {
            loop {
                if let Ok(resp) = send_ipc(&state_dir, AgentIpcRequest::GetStatus).await {
                    if let Some(s) = resp.snapshot {
                        info!("{} Tray Status: {:?}", s.branding.app_name, s.device_state);
                    }
                }
                tokio::time::sleep(std::time::Duration::from_secs(10)).await;
            }
        });
    }

    Ok(())
}
