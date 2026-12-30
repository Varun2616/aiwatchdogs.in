#![forbid(unsafe_code)]
//! Native `aiwatchdogs-hub` server binary (Axum + Tokio + dual PostgreSQL/SQLite WAL).

use aiwatchdogs_hub::{create_hub_for_serving, HubConfig, HUB_VERSION};
use clap::Parser;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::time::Duration;
use tokio::net::TcpListener;
use tracing_subscriber::EnvFilter;

fn parse_flexible_bool(raw: &str) -> Result<bool, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Ok(true),
        "0" | "false" | "no" | "off" => Ok(false),
        other => Err(format!(
            "invalid boolean value '{other}' (expected true/false/1/0/yes/no/on/off)"
        )),
    }
}

#[derive(Debug, Parser)]
#[command(
    name = "aiwatchdogs-hub",
    version = HUB_VERSION,
    about = "AI Watchdogs India Coordinator Hub (native Axum + Tokio server)"
)]
struct Cli {
    /// Host IP address to bind to.
    #[arg(long, env = "AIWATCHDOGS_HOST", default_value = "127.0.0.1")]
    host: IpAddr,

    /// TCP port to listen on (defaults to $PORT, then $AIWATCHDOGS_PORT, then 8000).
    #[arg(long)]
    port: Option<u16>,

    /// Explicit SQLite database file path (ignored when --database-url / DATABASE_URL is set).
    #[arg(long, env = "AIWATCHDOGS_DB_PATH")]
    db_path: Option<PathBuf>,

    /// Explicit PostgreSQL connection URL (Neon / PostgreSQL).
    #[arg(long, env = "DATABASE_URL")]
    database_url: Option<String>,

    /// Path to the projects/ manifest directory.
    #[arg(long, env = "AIWATCHDOGS_PROJECTS_DIR")]
    projects_dir: Option<PathBuf>,

    /// Path to the built frontend web/dist directory.
    #[arg(long, env = "AIWATCHDOGS_WEB_DIST")]
    web_dist: Option<PathBuf>,

    /// Explicit public base URL for links, Atom feeds, /join.sh, and OG tags.
    #[arg(long, env = "AIWATCHDOGS_PUBLIC_URL")]
    public_url: Option<String>,

    /// Start in strict read-only preview mode (blocks writes except read-only POST /mcp).
    #[arg(
        long,
        env = "AIWATCHDOGS_READ_ONLY",
        num_args = 0..=1,
        default_missing_value = "true",
        value_parser = parse_flexible_bool
    )]
    read_only: Option<bool>,

    /// Check or publish the fixed December 2026 review against an existing SQLite ledger.
    #[arg(long = "review-20261226", value_parser = ["preview", "apply"],
          conflicts_with_all = ["init_db_only", "write_catalog_index"])]
    review_20261226: Option<String>,

    /// Skip syncing project manifests on startup.
    #[arg(long, default_value_t = false)]
    no_sync: bool,

    /// Generate `projects/_catalog_index.json` for fast container cold starts and exit.
    #[arg(long, default_value_t = false)]
    write_catalog_index: bool,

    /// Initialize database schema and migrations cleanly, then exit 0 without binding HTTP.
    #[arg(long, default_value_t = false)]
    init_db_only: bool,
}

async fn shutdown_signal() {
    let ctrl_c = async {
        if let Err(e) = tokio::signal::ctrl_c().await {
            tracing::error!(error = %e, "Failed to install Ctrl+C handler");
        }
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sig) => {
                sig.recv().await;
            }
            Err(e) => {
                tracing::error!(error = %e, "Failed to install SIGTERM handler");
                std::future::pending::<()>().await;
            }
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {
            tracing::info!("Received SIGINT, shutting down Hub gracefully...");
        }
        _ = terminate => {
            tracing::info!("Received SIGTERM, shutting down Hub gracefully...");
        }
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("info,aiwatchdogs_hub=info,sqlx=warn"));
    tracing_subscriber::fmt().with_env_filter(filter).init();

    let cli = Cli::parse();
    if cli.write_catalog_index {
        let projects_dir = cli
            .projects_dir
            .unwrap_or_else(aiwatchdogs_projects::default_projects_dir);
        let idx = aiwatchdogs_projects::write_catalog_index(&projects_dir)
            .map_err(|e| anyhow::anyhow!("Failed to write catalog index: {e}"))?;
        tracing::info!(
            projects_dir = %projects_dir.display(),
            headers = idx.headers.len(),
            fingerprint = %idx.fingerprint_hex,
            "Wrote projects/_catalog_index.json"
        );
        return Ok(());
    }
    if cli.init_db_only {
        let db = aiwatchdogs_hub::db::Database::open(
            cli.db_path.as_deref(),
            cli.database_url.as_deref(),
            false,
            aiwatchdogs_hub::db::is_postgres_required(),
        )
        .await
        .map_err(|e| anyhow::anyhow!("Failed to initialize Hub database: {e}"))?;
        let schema_version = db.schema_version().await;
        tracing::info!(
            backend = db.backend_name(),
            schema_version,
            "Initialized AI Watchdogs India Hub database schema (--init-db-only)"
        );
        return Ok(());
    }
    if let Some(mode) = cli.review_20261226 {
        use aiwatchdogs_hub::{db, desk::DeskService, sse::SSEBroker};
        let apply = mode == "apply";
        anyhow::ensure!(
            !apply || !(db::is_read_only_deployment() || cli.read_only == Some(true)),
            "Cannot publish on a read-only deployment."
        );
        anyhow::ensure!(
            cli.db_path.as_ref().is_some_and(|p| p.is_file())
                && !db::is_postgres_required()
                && cli.database_url.as_deref().unwrap_or("").trim().is_empty()
                && std::env::var("POSTGRES_URL")
                    .unwrap_or_default()
                    .trim()
                    .is_empty(),
            "This review requires an existing SQLite ledger."
        );
        let ledger = db::Database::open(cli.db_path.as_deref(), None, !apply, false).await?;
        let desk = DeskService::new(
            ledger.clone(),
            SSEBroker::new(ledger),
            cli.projects_dir
                .unwrap_or_else(|| PathBuf::from("projects")),
        );
        desk.review_20261226(apply).await?;
        return Ok(());
    }
    let cfg = HubConfig {
        db_path: cli.db_path,
        database_url: cli.database_url,
        projects_dir: cli.projects_dir,
        web_dist: cli.web_dist,
        public_url: cli.public_url,
        read_only: cli
            .read_only
            .unwrap_or_else(aiwatchdogs_hub::db::is_read_only_deployment),
        require_postgres: aiwatchdogs_hub::db::is_postgres_required(),
        sync_projects_on_start: !cli.no_sync,
    };

    let (app, state) = create_hub_for_serving(cfg)
        .await
        .map_err(|e| anyhow::anyhow!("Failed to start Hub: {e}"))?;

    // Background expired-lease reaper (runs every 60s on always-on self-hosted deployments).
    // On serverless Vercel containers (`VERCEL=1`), skip the background ticker because
    // `claim_next_task_with_options` already reclaims expired leases atomically on demand, and
    // a 60s background DB loop prevents both container and Neon Postgres scale-to-zero.
    let reaper_handle = if !state.read_only && !aiwatchdogs_hub::is_vercel_runtime() {
        let desk = state.desk.clone();
        Some(tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(60));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                interval.tick().await;
                match desk.reclaim_expired_leases().await {
                    Ok(reclaimed) if reclaimed > 0 => {
                        tracing::info!(reclaimed, "Reclaimed expired task leases");
                    }
                    Ok(_) => {}
                    Err(e) => {
                        tracing::warn!(error = %e, "Background lease reaper error");
                    }
                }
            }
        }))
    } else {
        None
    };

    let port = cli
        .port
        .or_else(|| {
            std::env::var("PORT")
                .ok()
                .and_then(|s| s.trim().parse::<u16>().ok())
        })
        .or_else(|| {
            std::env::var("AIWATCHDOGS_PORT")
                .ok()
                .and_then(|s| s.trim().parse::<u16>().ok())
        })
        .unwrap_or(8000);
    let addr = SocketAddr::new(cli.host, port);
    let listener = TcpListener::bind(addr).await?;
    tracing::info!(
        addr = %addr,
        backend = state.db.backend_name(),
        read_only = state.read_only,
        version = HUB_VERSION,
        "AI Watchdogs India Hub listening"
    );

    // HC-15: Signal SSEBroker to close active SSE streams immediately on SIGINT/SIGTERM so
    // graceful shutdown does not stall waiting up to 300s for open live streams.
    let shutdown_broker = state.broker.clone();
    let shutdown_reaper = reaper_handle;
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async move {
        shutdown_signal().await;
        shutdown_broker.shutdown();
        if let Some(handle) = shutdown_reaper {
            handle.abort();
        }
    })
    .await?;

    tracing::info!("AI Watchdogs India Hub stopped cleanly.");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[test]
    fn f118_cli_read_only_parses_both_flag_and_explicit_values() {
        let cli_default = Cli::try_parse_from(["aiwatchdogs-hub"]).expect("default parse");
        assert_eq!(cli_default.read_only, None);
        assert!(!cli_default.init_db_only);

        let cli_flag = Cli::try_parse_from(["aiwatchdogs-hub", "--read-only"]).expect("flag only");
        assert_eq!(cli_flag.read_only, Some(true));

        let cli_true = Cli::try_parse_from(["aiwatchdogs-hub", "--read-only=true"]).expect("true");
        assert_eq!(cli_true.read_only, Some(true));

        let cli_false =
            Cli::try_parse_from(["aiwatchdogs-hub", "--read-only=false"]).expect("false");
        assert_eq!(cli_false.read_only, Some(false));

        let cli_zero = Cli::try_parse_from(["aiwatchdogs-hub", "--read-only=0"]).expect("0");
        assert_eq!(cli_zero.read_only, Some(false));

        let cli_one = Cli::try_parse_from(["aiwatchdogs-hub", "--read-only=1"]).expect("1");
        assert_eq!(cli_one.read_only, Some(true));

        let cli_init = Cli::try_parse_from(["aiwatchdogs-hub", "--init-db-only"]).expect("init");
        assert!(cli_init.init_db_only);

        assert!(Cli::try_parse_from(["aiwatchdogs-hub", "--read-only=maybe"]).is_err());
    }
}
