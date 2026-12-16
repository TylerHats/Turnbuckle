use clap::Parser;
use std::net::SocketAddr;
use std::path::PathBuf;
use tracing::info;
use tracing_subscriber::EnvFilter;
use turnbuckle_server::{build_app_state, build_router, spawn_background_workers, ServerConfig};

#[derive(Parser, Debug)]
#[command(name = "turnbuckle-server", about = "Turnbuckle Multi-Tenant Enterprise WireGuard Control Plane")]
struct Args {
    #[arg(long, env = "TURNBUCKLE_BIND", default_value = "127.0.0.1")]
    bind: String,
    #[arg(long, env = "TURNBUCKLE_PORT", default_value_t = 8080)]
    port: u16,
    #[arg(long, env = "DATABASE_URL")]
    database_url: Option<String>,
    #[arg(long, env = "TURNBUCKLE_DATA_DIR", default_value = "./data")]
    data_dir: PathBuf,
    #[arg(long, env = "TURNBUCKLE_BRANDING_DIR", default_value = "./branding")]
    branding_dir: PathBuf,
    #[arg(long, env = "TURNBUCKLE_WEB_DIR", default_value = "./web/dist")]
    web_dir: PathBuf,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| EnvFilter::new("turnbuckle_server=info,turnbuckle_relay=info,warn")),
        )
        .init();

    let args = Args::parse();
    let cfg = ServerConfig {
        bind_addr: args.bind.clone(),
        http_port: args.port,
        database_url: args.database_url,
        data_dir: args.data_dir,
        branding_dir: args.branding_dir,
        web_dir: args.web_dir.clone(),
    };

    let state = build_app_state(&cfg).await?;
    spawn_background_workers(state.clone());

    let app = build_router(state, cfg.web_dir);
    let addr: SocketAddr = format!("{}:{}", args.bind, args.port).parse()?;
    info!("Turnbuckle control plane listening on http://{addr}");
    let listener = tokio::net::TcpListener::bind(addr).await?;
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await?;
    Ok(())
}
