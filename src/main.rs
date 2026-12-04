use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};
use tracing_subscriber::EnvFilter;

use rustsbc::config::BootstrapConfig;
use rustsbc::sip::SbcEngine;
use rustsbc::state::AppState;
use rustsbc::storage::Storage;
use rustsbc::web;

#[derive(Parser)]
#[command(
    name = "rustsbc",
    version,
    about = "Single-binary Rust Session Border Controller with embedded Web Console"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// 启动 RustSBC 服务（SIP / Media / 内嵌 Web 管理台）
    Serve {
        /// 引导配置文件路径（rustsbc.toml）
        #[arg(short, long)]
        config: Option<PathBuf>,
    },
    /// 重置 Web 管理员密码
    ResetPassword {
        #[arg(short, long)]
        config: Option<PathBuf>,
        #[arg(long, default_value = "admin")]
        username: String,
        #[arg(long)]
        password: String,
    },
    /// 导出当前生效业务配置为 TOML
    ExportConfig {
        #[arg(short, long)]
        config: Option<PathBuf>,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    // 统一安装 rustls ring provider，避免全局 CryptoProvider 未初始化 panic
    let _ = rustls::crypto::ring::default_provider().install_default();

    let cli = Cli::parse();
    match cli.command {
        Commands::Serve { config } => run_serve(config.as_deref()).await,
        Commands::ResetPassword {
            config,
            username,
            password,
        } => {
            let boot = BootstrapConfig::load_or_default(config.as_deref())?;
            let storage = Storage::open(Path::new(&boot.storage.db_path))?;
            storage.reset_admin_password(&username, &password)?;
            println!("已重置管理员 {username} 的密码。");
            Ok(())
        }
        Commands::ExportConfig { config } => {
            let boot = BootstrapConfig::load_or_default(config.as_deref())?;
            let storage = Storage::open(Path::new(&boot.storage.db_path))?;
            let init = storage.bootstrap(&boot.auth)?;
            let out = toml::to_string_pretty(&init.runtime_config)?;
            println!("{out}");
            Ok(())
        }
    }
}

async fn run_serve(config_path: Option<&Path>) -> Result<()> {
    let boot = BootstrapConfig::load_or_default(config_path)?;
    init_tracing(&boot.log.level, &boot.log.format);

    let storage = Arc::new(Storage::open(Path::new(&boot.storage.db_path))?);
    let init = storage.bootstrap(&boot.auth)?;

    if let Some(gen_pw) = init.initial_generated_password {
        warn!(
            username = %boot.auth.initial_username,
            password = %gen_pw,
            "首次启动已自动生成随机管理员密码，请尽快登录 Web 管理台并妥善保存！"
        );
    }

    let state = Arc::new(AppState::new(
        init.runtime_config,
        init.active_revision,
        storage,
        init.jwt_secret,
    ));

    let shutdown = CancellationToken::new();
    let _sbc_engine = match SbcEngine::start(state.clone(), shutdown.clone()).await {
        Ok(engine) => Some(engine),
        Err(e) => {
            warn!(
                error = %e,
                "SIP Realm 启动失败（可能端口被占用或配置待调整），Web 管理台将继续运行以便修正配置"
            );
            None
        }
    };

    let addr: SocketAddr = boot
        .server
        .admin_listen
        .parse()
        .with_context(|| format!("非法的 admin_listen 地址: {}", boot.server.admin_listen))?;

    let app = web::build_router(state.clone());
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .with_context(|| format!("绑定管理台监听地址失败: {addr}"))?;

    info!(
        version = env!("CARGO_PKG_VERSION"),
        admin_url = %format!("http://{addr}"),
        db = %boot.storage.db_path,
        revision = init.active_revision,
        "RustSBC 启动完成"
    );

    let shutdown_for_web = shutdown.clone();
    axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            shutdown_signal().await;
            shutdown_for_web.cancel();
        })
        .await
        .context("Web 管理服务异常退出")?;

    state.traces.flush();
    info!("RustSBC 已优雅退出");
    Ok(())
}

fn init_tracing(level: &str, format: &str) {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| {
        EnvFilter::new(format!("rustsbc={level},rsipstack=warn,tower_http=info"))
    });
    if format.eq_ignore_ascii_case("json") {
        tracing_subscriber::fmt()
            .with_env_filter(filter)
            .json()
            .init();
    } else {
        tracing_subscriber::fmt().with_env_filter(filter).init();
    }
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}
