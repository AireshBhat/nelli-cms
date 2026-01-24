//! Bridge Node - Headless ingress service for Web2 webhooks.
//!
//! The Bridge Node receives webhooks from external sources (e.g., Telegram, WhatsApp),
//! normalizes them into `ContentUpdate` structs, and writes them to the Pending DB
//! via `iroh-docs`. It triggers `iroh-gossip` to notify other nodes of new data.

mod config;
mod gossip;
mod node;
mod pending_db;
mod webhook;

use anyhow::Result;
use clap::Parser;
use config::Config;
use node::BridgeNode;
use tracing::info;

#[derive(Parser, Debug)]
#[command(name = "bridge-node")]
#[command(about = "Nelli Bridge Node - Ingests data from Web2 webhooks into the P2P network")]
struct Args {
    /// Port for the HTTP webhook listener
    #[arg(short, long, default_value = "3000")]
    port: u16,

    /// Path to the data directory for persistent storage
    #[arg(short, long, default_value = "./bridge-data")]
    data_dir: String,

    /// Optional HMAC secret for webhook signature verification
    #[arg(long, env = "WEBHOOK_SECRET")]
    webhook_secret: Option<String>,

    /// Optional hex-encoded secret key (32 bytes). If not provided, a new key is generated.
    #[arg(long, env = "IROH_SECRET")]
    secret_key: Option<String>,
}

#[tokio::main]
async fn main() -> Result<()> {
    // Initialize tracing with env filter support
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::from_default_env()
                .add_directive("bridge_node=debug".parse()?)
                .add_directive("iroh=info".parse()?),
        )
        .init();

    let args = Args::parse();
    info!("Bridge Node starting...");

    // Build configuration
    let config = Config::new(
        args.port,
        args.data_dir.into(),
        args.webhook_secret,
        args.secret_key,
    )?;

    // Initialize the bridge node
    let bridge = BridgeNode::new(config).await?;
    info!(endpoint_id = %bridge.endpoint_id(), "Bridge Node initialized");

    // Start the webhook server
    bridge.run().await?;

    Ok(())
}
