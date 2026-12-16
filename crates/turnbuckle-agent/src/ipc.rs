//! Authenticated local loopback JSON-RPC IPC server between `turnbuckle-agent` and `turnbuckle-tray`.

use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, RwLock};
use turnbuckle_proto::{AgentIpcRequest, AgentStatusSnapshot};

use crate::config::write_ipc_info;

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

    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let st = status_rx.clone();
            let tx = cmd_tx.clone();
            let tok = token_arc.clone();
            tokio::spawn(async move {
                let (reader, mut writer) = stream.into_split();
                let mut lines = BufReader::new(reader).lines();
                if let Ok(Some(line)) = lines.next_line().await {
                    let resp = match serde_json::from_str::<IpcEnvelope>(&line) {
                        Ok(env) if env.token == *tok => match env.request {
                            AgentIpcRequest::GetStatus => IpcResponse {
                                ok: true,
                                error: None,
                                snapshot: Some(st.read().await.clone()),
                                detail: None,
                            },
                            other => {
                                let (otx, orx) = tokio::sync::oneshot::channel();
                                if tx.send((other, otx)).await.is_ok() {
                                    orx.await.unwrap_or(IpcResponse {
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
                        let _ = writer.write_all(out.as_bytes()).await;
                    }
                }
            });
        }
    });
    Ok(())
}
