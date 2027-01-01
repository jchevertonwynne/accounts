//! One account for the apps on the k3s cluster described in
//! jchevertonwynne/homelab, served at accounts.jchevertonwynne.uk.
//!
//! It answers two questions for them: who is this, and whose data may they
//! use. The data itself stays in each app.

mod api;
mod apps;
mod audit;
mod db;
mod google;
mod notify;
mod passkey;
mod secret;
#[cfg(test)]
mod tests;
mod web;

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context as _, Result, bail, ensure};
use clap::Parser;
use url::Url;

use apps::Registry;
use db::Db;
use google::Google;

/// Accounts for the homelab's apps.
#[derive(Parser)]
struct Args {
    /// Address of the public site.
    #[arg(long, default_value = "0.0.0.0:8098")]
    addr: SocketAddr,
    /// Address of the API for apps and the backup job. Never route the
    /// internet to it.
    #[arg(long, default_value = "0.0.0.0:8099")]
    internal_addr: SocketAddr,
    /// The SQLite database file.
    #[arg(long, default_value = "accounts.db")]
    db: PathBuf,
    /// Where the public site is reached, e.g. https://accounts.example.com.
    #[arg(long)]
    public_url: Url,
    /// Whose Google sign-in claims the owner's account, the first time.
    /// Ignored once someone has.
    #[arg(long, default_value = "")]
    owner_email: String,
    /// JSON file naming the apps that sign people in here; see src/apps.rs.
    #[arg(long)]
    apps_file: Option<PathBuf>,
    #[arg(long, default_value = "")]
    google_client_id: String,
    #[arg(long)]
    google_client_secret_file: Option<PathBuf>,
    /// Sign in as anyone by typing their address, instead of with Google.
    /// Only accepted with a localhost --public-url.
    #[arg(long)]
    dev_login: bool,
    /// File holding the token the backup job presents for /backup.db.
    #[arg(long)]
    backup_token_file: Option<PathBuf>,
    /// host:port of an OTLP/gRPC trace collector; tracing is off when empty.
    #[arg(long, default_value = "")]
    otel_endpoint: String,
    /// Address for the pprof endpoints. Never expose it outside the cluster.
    #[arg(long, default_value = "0.0.0.0:6060")]
    pprof_addr: SocketAddr,
}

pub enum Login {
    Google(Box<Google>),
    Dev,
}

/// What every handler needs.
#[derive(Clone)]
pub struct Server {
    pub db: Db,
    /// Unix seconds; injected so that tests can move it.
    pub now: Arc<dyn Fn() -> i64 + Send + Sync>,
    pub apps: Arc<Registry>,
    pub login: Arc<Login>,
    pub passkeys: Arc<passkey::Passkeys>,
    pub push: notify::Push,
    pub public_url: Arc<Url>,
    pub backup_token: Arc<str>,
}

impl Server {
    /// A link to this site that carries a secret.
    fn link(&self, path: &str, token: &str) -> String {
        let mut url = Url::clone(&self.public_url);
        url.set_path(path);
        url.query_pairs_mut().append_pair("t", token);
        url.into()
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    let tracing = homelab::init(env!("CARGO_PKG_NAME"), &args.otel_endpoint)?;
    homelab::profiling::spawn(args.pprof_addr);
    let served = serve(args).await;
    // Once the servers have drained, so the last batch of spans is delivered.
    tracing.shutdown().await;
    served
}

async fn serve(args: Args) -> Result<()> {
    let login = login(&args).await?;
    let apps = match &args.apps_file {
        Some(path) => {
            let raw = tokio::fs::read_to_string(path)
                .await
                .with_context(|| format!("open {}", path.display()))?;
            Registry::parse(&raw).with_context(|| format!("{}", path.display()))?
        }
        None => Registry::default(),
    };
    let backup_token = match &args.backup_token_file {
        Some(path) => read_secret(path).await?,
        None => {
            // Not fatal: the backup job is refused, and its alerts say so.
            tracing::warn!("no --backup-token-file; /backup.db will refuse everyone");
            String::new()
        }
    };
    let path = args.db.clone();
    let db = tokio::task::spawn_blocking(move || Db::open(path))
        .await?
        .context("open database")?;
    let key = {
        let path = args.db.with_extension("push-key");
        tokio::task::spawn_blocking(move || notify::key(&path)).await??
    };
    let push = notify::Push::new(&key, args.public_url.as_str())?;
    let now = || jiff::Timestamp::now().as_second();
    db.seed_owner(&args.owner_email, now()).await?;

    let server = Server {
        db,
        now: Arc::new(now),
        apps: Arc::new(apps),
        login: Arc::new(login),
        push,
        passkeys: Arc::new(passkey::Passkeys::new(&args.public_url)),
        public_url: Arc::new(args.public_url),
        backup_token: backup_token.into(),
    };
    notify::spawn(server.clone());
    tokio::try_join!(
        homelab::serve::run(args.addr, web::router(&server)),
        homelab::serve::run(args.internal_addr, api::router(&server)),
    )?;
    Ok(())
}

async fn login(args: &Args) -> Result<Login> {
    let url = &args.public_url;
    let loopback = apps::is_loopback(url);
    ensure!(
        url.scheme() == "https" || (url.scheme() == "http" && loopback),
        "--public-url must be https"
    );
    if args.dev_login {
        ensure!(
            loopback && args.google_client_id.is_empty(),
            "--dev-login lets anyone in as anyone: it needs a localhost \
             --public-url and no --google-client-id"
        );
        tracing::warn!("--dev-login is set; anyone can sign in as anyone");
        return Ok(Login::Dev);
    }
    let (false, Some(secret)) = (
        args.google_client_id.is_empty(),
        &args.google_client_secret_file,
    ) else {
        bail!("pass --google-client-id and --google-client-secret-file, or --dev-login locally");
    };
    Ok(Login::Google(Box::new(Google::new(
        args.google_client_id.clone(),
        read_secret(secret).await?,
        url.join("/auth/google/callback")?.into(),
    ))))
}

/// An empty file is an error: the Secret is mounted and wrong, and a pod that
/// will not start says so.
async fn read_secret(path: &Path) -> Result<String> {
    let raw = tokio::fs::read_to_string(path)
        .await
        .with_context(|| format!("open {}", path.display()))?;
    let secret = raw.trim();
    ensure!(!secret.is_empty(), "{} is empty", path.display());
    Ok(secret.to_string())
}
