//! Authenticated local loopback JSON-RPC IPC server between `turnbuckle-agent` and `turnbuckle-tray`.

use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, RwLock, Semaphore};
use tokio::time::{timeout, Duration};
use turnbuckle_crypto::constant_time_eq_str;
use turnbuckle_proto::{AgentIpcRequest, AgentStatusSnapshot};

use crate::config::write_ipc_info;

const MAX_TRAY_IPC_LINE: usize = 65_536;
const MAX_TRAY_IPC_CONNS: usize = 16;
const TRAY_IPC_IO_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Serialize, Deserialize)]
pub struct IpcEnvelope {
    pub token: String,
    pub request: AgentIpcRequest,
}

#[derive(Serialize, Deserialize)]
pub struct IpcResponse {
    pub ok: bool,
    pub error: Option<String>,
    pub snapshot: Option<AgentStatusSnapshot>,
    pub detail: Option<serde_json::Value>,
}

pub async fn start_ipc_server(
    state_dir: PathBuf,
    status_rx: Arc<RwLock<AgentStatusSnapshot>>,
    cmd_tx: mpsc::Sender<(AgentIpcRequest, tokio::sync::oneshot::Sender<IpcResponse>)>,
) -> anyhow::Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let token = write_ipc_info(&state_dir, port)?;
    let token_arc = Arc::new(token);
    let sem = Arc::new(Semaphore::new(MAX_TRAY_IPC_CONNS));

    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let Ok(permit) = sem.clone().try_acquire_owned() else {
                drop(stream);
                continue;
            };
            let st = status_rx.clone();
            let tx = cmd_tx.clone();
            let tok = token_arc.clone();
            tokio::spawn(async move {
                let _permit = permit;
                let (mut reader, mut writer) = stream.into_split();
                let mut buf = Vec::with_capacity(1024);
                let mut chunk = [0u8; 2048];
                let line = loop {
                    if buf.len() > MAX_TRAY_IPC_LINE {
                        return;
                    }
                    match timeout(TRAY_IPC_IO_TIMEOUT, reader.read(&mut chunk)).await {
                        Ok(Ok(0)) | Err(_) | Ok(Err(_)) => return,
                        Ok(Ok(n)) => {
                            if let Some(pos) = chunk[..n].iter().position(|&b| b == b'\n') {
                                if buf.len() + pos > MAX_TRAY_IPC_LINE {
                                    return;
                                }
                                buf.extend_from_slice(&chunk[..pos]);
                                break String::from_utf8(buf).ok();
                            }
                            buf.extend_from_slice(&chunk[..n]);
                        }
                    }
                };
                if let Some(line) = line {
                    let resp = match serde_json::from_str::<IpcEnvelope>(&line) {
                        Ok(env) if constant_time_eq_str(&env.token, &tok) => match env.request {
                            AgentIpcRequest::GetStatus => IpcResponse {
                                ok: true,
                                error: None,
                                snapshot: Some(st.read().await.clone()),
                                detail: None,
                            },
                            other => {
                                let (otx, orx) = tokio::sync::oneshot::channel();
                                if tx.send((other, otx)).await.is_ok() {
                                    timeout(TRAY_IPC_IO_TIMEOUT, orx)
                                        .await
                                        .ok()
                                        .and_then(|r| r.ok())
                                        .unwrap_or(IpcResponse {
                                            ok: false,
                                            error: Some("ipc_timeout".to_string()),
                                            snapshot: None,
                                            detail: None,
                                        })
                                } else {
                                    IpcResponse {
                                        ok: false,
                                        error: Some("daemon_unavailable".to_string()),
                                        snapshot: None,
                                        detail: None,
                                    }
                                }
                            }
                        },
                        _ => IpcResponse {
                            ok: false,
                            error: Some("unauthorized_ipc".to_string()),
                            snapshot: None,
                            detail: None,
                        },
                    };
                    if let Ok(mut out) = serde_json::to_string(&resp) {
                        out.push('\n');
                        let _ = timeout(TRAY_IPC_IO_TIMEOUT, writer.write_all(out.as_bytes())).await;
                    }
                }
            });
        }
    });
    Ok(())
}
