use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::time::{timeout, Duration};
use turnbuckle_proto::{AgentIpcRequest, AgentStatusSnapshot};

const IPC_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Deserialize)]
struct IpcConnectionFile {
    pub port: u16,
    pub token: String,
}

#[derive(Serialize)]
struct IpcEnvelope {
    pub token: String,
    pub request: AgentIpcRequest,
}

#[derive(Deserialize)]
pub struct IpcResponse {
    #[allow(dead_code)]
    pub ok: bool,
    #[allow(dead_code)]
    pub error: Option<String>,
    pub snapshot: Option<AgentStatusSnapshot>,
}

pub fn default_state_dir() -> PathBuf {
    if let Ok(env_dir) = std::env::var("TURNBUCKLE_AGENT_DIR") {
        if !env_dir.trim().is_empty() {
            return PathBuf::from(env_dir);
        }
    }
    #[cfg(target_os = "windows")]
    {
        if let Some(pd) = std::env::var_os("ProgramData") {
            return PathBuf::from(pd).join("Turnbuckle");
        }
    }
    if let Some(base) = dirs::data_local_dir() {
        return base.join("turnbuckle");
    }
    PathBuf::from("/etc/turnbuckle")
}

pub async fn send_ipc(state_dir: &std::path::Path, req: AgentIpcRequest) -> anyhow::Result<IpcResponse> {
    let raw = std::fs::read_to_string(state_dir.join("ipc.json"))?;
    let info: IpcConnectionFile = serde_json::from_str(&raw)?;
    let mut stream = timeout(IPC_TIMEOUT, TcpStream::connect(("127.0.0.1", info.port))).await??;
    let mut line = serde_json::to_string(&IpcEnvelope {
        token: info.token,
        request: req,
    })?;
    line.push('\n');
    timeout(IPC_TIMEOUT, stream.write_all(line.as_bytes())).await??;
    let mut lines = BufReader::new(stream).lines();
    let resp_line = timeout(IPC_TIMEOUT, lines.next_line())
        .await??
        .ok_or_else(|| anyhow::anyhow!("Empty IPC reply"))?;
    Ok(serde_json::from_str(&resp_line)?)
}

pub fn open_url_in_browser(url: &str) {
    let trimmed = url.trim();
    if trimmed.chars().any(|c| c.is_control()) {
        return;
    }
    if !(trimmed.starts_with("https://") || trimmed.starts_with("http://")) {
        return;
    }
    #[cfg(target_os = "linux")]
    let _ = std::process::Command::new("xdg-open").arg(trimmed).spawn();
    #[cfg(target_os = "windows")]
    {
        // Use Explorer/rundll32 URL handler instead of `cmd.exe /C start` to avoid shell injection
        let _ = std::process::Command::new("rundll32.exe")
            .args(["url.dll,FileProtocolHandler", trimmed])
            .spawn();
    }
    #[cfg(target_os = "macos")]
    let _ = std::process::Command::new("open").arg(trimmed).spawn();
}
