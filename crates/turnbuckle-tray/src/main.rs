//! Cross-platform white-labeled system tray for Turnbuckle (`turnbuckle-tray`).
//! Syncs live icon, product name, OS/Admin Light/Dark theme, Tenant Switcher, Exit Nodes,
//! Smart DNS bypass status, and Browser Login/Re-Auth from `turnbuckle-agent` over local IPC.

mod ipc_client;

use clap::Parser;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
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

fn load_tray_argb_icon(state_dir: &PathBuf, theme_mode: ThemeMode) -> (i32, i32, Vec<u8>) {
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

#[cfg(target_os = "linux")]
mod linux_tray {
    use super::*;
    use ksni::{menu::{StandardItem, SubMenu}, MenuItem, Tray, TrayMethods};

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
                let status_label = match s.device_state {
                    DeviceState::FloatingUnassigned => "Status: Floating (Sign In Required)".to_string(),
                    DeviceState::PendingApproval => "Status: Pending Admin Approval".to_string(),
                    DeviceState::PausedReauth => "Status: Session Expired (Re-Auth Needed)".to_string(),
                    DeviceState::PausedPosture => "Status: Posture Quarantine".to_string(),
                    DeviceState::Revoked => "Status: Revoked".to_string(),
                    DeviceState::Active if s.trusted_network_paused_reason.is_some() => {
                        format!("Paused ({})", s.trusted_network_paused_reason.as_deref().unwrap_or("Trusted LAN"))
                    }
                    DeviceState::Active if s.tunnel_up => {
                        format!("Connected · {} ({} peers)", s.overlay_ip.as_deref().unwrap_or("-"), s.peer_count)
                    }
                    _ => "Disconnected".to_string(),
                };
                items.push(StandardItem {
                    label: status_label,
                    enabled: false,
                    ..Default::default()
                }.into());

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
                        activate: Box::new(|this: &mut Self| {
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
                        activate: Box::new(|this: &mut Self| {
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
                    activate: Box::new(|this: &mut Self| {
                        let sd = this.state_dir.clone();
                        this.rt.spawn(async move {
                            let _ = send_ipc(&sd, AgentIpcRequest::StartLogin { tenant_slug: None }).await;
                        });
                    }),
                    ..Default::default()
                }.into());

                if !s.available_tenants.is_empty() {
                    let sub = s
                        .available_tenants
                        .iter()
                        .map(|t| {
                            let tid = t.tenant_id;
                            StandardItem {
                                label: if t.active { format!("● {}", t.tenant_name) } else { t.tenant_name.clone() },
                                activate: Box::new(move |this: &mut Self| {
                                    let sd = this.state_dir.clone();
                                    this.rt.spawn(async move {
                                        let _ = send_ipc(&sd, AgentIpcRequest::SwitchTenant { tenant_id: tid }).await;
                                    });
                                }),
                                ..Default::default()
                            }.into()
                        })
                        .collect();
                    items.push(SubMenu {
                        label: "Switch Tenant".to_string(),
                        submenu: sub,
                        ..Default::default()
                    }.into());
                }

                if !s.available_exit_nodes.is_empty() {
                    let mut sub: Vec<MenuItem<Self>> = vec![StandardItem {
                        label: if s.selected_exit_node_id.is_none() { "● None (Direct Internet)".to_string() } else { "None (Direct Internet)".to_string() },
                        activate: Box::new(|this: &mut Self| {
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
                            activate: Box::new(move |this: &mut Self| {
                                let sd = this.state_dir.clone();
                                this.rt.spawn(async move {
                                    let _ = send_ipc(&sd, AgentIpcRequest::SelectExitNode { device_id: Some(eid) }).await;
                                });
                            }),
                            ..Default::default()
                        }.into());
                    }
                    items.push(SubMenu {
                        label: "Exit Node (Internet Redirect)".to_string(),
                        submenu: sub,
                        ..Default::default()
                    }.into());
                }

                let portal_url = s.server_url.clone();
                items.push(StandardItem {
                    label: format!("Open {} Portal", s.branding.app_name),
                    activate: Box::new(move |_| open_url_in_browser(&portal_url)),
                    ..Default::default()
                }.into());
            } else {
                items.push(StandardItem {
                    label: "Waiting for Turnbuckle Agent Daemon...".to_string(),
                    enabled: false,
                    ..Default::default()
                }.into());
            }

            items.push(MenuItem::Separator);
            items.push(StandardItem {
                label: "Quit Tray".to_string(),
                activate: Box::new(|_| std::process::exit(0)),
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
            loop {
                tick.tick().await;
                if let Ok(resp) = send_ipc(&state_dir, AgentIpcRequest::GetStatus).await {
                    if let Some(snap) = resp.snapshot {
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
    use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, WPARAM};
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::UI::Shell::{
        Shell_NotifyIconW, NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD, NIM_DELETE, NOTIFYICONDATAW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        AppendMenuW, CreatePopupMenu, CreateWindowExW, DefWindowProcW, DestroyMenu,
        GetCursorPos, LoadIconW, PostQuitMessage, RegisterClassW, SetForegroundWindow,
        TrackPopupMenu, DispatchMessageW, GetMessageW, TranslateMessage, IDI_APPLICATION,
        MF_STRING, MSG, TPM_BOTTOMALIGN, TPM_LEFTALIGN, WM_APP, WM_COMMAND, WM_DESTROY,
        WM_RBUTTONUP, WNDCLASSW,
    };

    const WM_TRAY_ICON: u32 = WM_APP + 1;
    const CMD_CONNECT: usize = 1001;
    const CMD_DISCONNECT: usize = 1002;
    const CMD_LOGIN: usize = 1003;
    const CMD_PORTAL: usize = 1004;
    const CMD_EXIT: usize = 1005;

    static mut STATE_DIR_PTR: *const PathBuf = null();
    static mut PORTAL_URL_PTR: *const String = null();

    fn to_wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    unsafe extern "system" fn wnd_proc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        match msg {
            WM_TRAY_ICON if (lparam as u32) == WM_RBUTTONUP => {
                let menu = CreatePopupMenu();
                let c_lbl = to_wide("Connect");
                let d_lbl = to_wide("Disconnect");
                let l_lbl = to_wide("Sign In / Re-Authenticate");
                let p_lbl = to_wide("Open Portal");
                let q_lbl = to_wide("Quit Tray");
                AppendMenuW(menu, MF_STRING, CMD_CONNECT, c_lbl.as_ptr());
                AppendMenuW(menu, MF_STRING, CMD_DISCONNECT, d_lbl.as_ptr());
                AppendMenuW(menu, MF_STRING, CMD_LOGIN, l_lbl.as_ptr());
                AppendMenuW(menu, MF_STRING, CMD_PORTAL, p_lbl.as_ptr());
                AppendMenuW(menu, MF_STRING, CMD_EXIT, q_lbl.as_ptr());
                let mut pt = POINT { x: 0, y: 0 };
                GetCursorPos(&mut pt);
                SetForegroundWindow(hwnd);
                TrackPopupMenu(menu, TPM_LEFTALIGN | TPM_BOTTOMALIGN, pt.x, pt.y, 0, hwnd, null());
                DestroyMenu(menu);
                0
            }
            WM_COMMAND => {
                let cmd = wparam & 0xFFFF;
                let sd = if !STATE_DIR_PTR.is_null() {
                    (*STATE_DIR_PTR).clone()
                } else {
                    default_state_dir()
                };
                match cmd {
                    CMD_CONNECT => {
                        std::thread::spawn(move || {
                            if let Ok(rt) = tokio::runtime::Runtime::new() {
                                let _ = rt.block_on(send_ipc(&sd, AgentIpcRequest::Connect));
                            }
                        });
                    }
                    CMD_DISCONNECT => {
                        std::thread::spawn(move || {
                            if let Ok(rt) = tokio::runtime::Runtime::new() {
                                let _ = rt.block_on(send_ipc(&sd, AgentIpcRequest::Disconnect));
                            }
                        });
                    }
                    CMD_LOGIN => {
                        std::thread::spawn(move || {
                            if let Ok(rt) = tokio::runtime::Runtime::new() {
                                let _ = rt.block_on(send_ipc(&sd, AgentIpcRequest::StartLogin { tenant_slug: None }));
                            }
                        });
                    }
                    CMD_PORTAL => {
                        if !PORTAL_URL_PTR.is_null() {
                            open_url_in_browser(&(*PORTAL_URL_PTR));
                        }
                    }
                    CMD_EXIT => {
                        PostQuitMessage(0);
                    }
                    _ => {}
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
        let snap = rt
            .block_on(send_ipc(&state_dir, AgentIpcRequest::GetStatus))
            .ok()
            .and_then(|r| r.snapshot);
        let brand_name = snap
            .as_ref()
            .map(|s| s.branding.app_name.clone())
            .unwrap_or_else(|| "Turnbuckle".to_string());
        let portal_url = snap
            .as_ref()
            .map(|s| s.server_url.clone())
            .unwrap_or_else(|| "http://127.0.0.1:8080".to_string());

        let boxed_sd = Box::leak(Box::new(state_dir));
        let boxed_url = Box::leak(Box::new(portal_url));

        unsafe {
            STATE_DIR_PTR = boxed_sd;
            PORTAL_URL_PTR = boxed_url;
            let hinst = GetModuleHandleW(null());
            let cls_name = to_wide("TurnbuckleTrayClass");
            let wc = WNDCLASSW {
                style: 0,
                lpfnWndProc: Some(wnd_proc),
                cbClsExtra: 0,
                cbWndExtra: 0,
                hInstance: hinst,
                hIcon: LoadIconW(null_mut(), IDI_APPLICATION),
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
            nid.hIcon = LoadIconW(null_mut(), IDI_APPLICATION);
            let tip_w = to_wide(&brand_name);
            let copy_len = tip_w.len().min(nid.szTip.len());
            nid.szTip[..copy_len].copy_from_slice(&tip_w[..copy_len]);
            Shell_NotifyIconW(NIM_ADD, &nid);

            let mut msg: MSG = std::mem::zeroed();
            while GetMessageW(&mut msg, null_mut(), 0, 0) > 0 {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
            Shell_NotifyIconW(NIM_DELETE, &nid);
        }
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

    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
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
