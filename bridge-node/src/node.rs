//! Bridge Node core - Iroh endpoint and protocol initialization.
//!
//! This module sets up the Iroh node with:
//! - Persistent secret key for stable `EndpointId`
//! - Blob storage for media attachments
//! - Connection to the P2P network via MagicSocket

use crate::config::Config;
use crate::webhook;
use anyhow::{Context, Result};
use iroh::protocol::Router as IrohRouter;
use iroh::{Endpoint, EndpointId};
use iroh_blobs::store::mem::MemStore;
use iroh_blobs::BlobsProtocol;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::TcpListener;
use tracing::{debug, info};

/// The Bridge Node orchestrates webhook ingestion and P2P sync.
pub struct BridgeNode {
    /// The Iroh protocol router (manages endpoint lifecycle).
    router: IrohRouter,

    /// The node's public endpoint ID (derived from secret key).
    endpoint_id: EndpointId,

    /// Blob store for media attachments.
    store: MemStore,

    /// Node configuration.
    config: Config,
}

impl BridgeNode {
    /// Create and initialize a new Bridge Node.
    ///
    /// This sets up:
    /// 1. Iroh Endpoint with persistent secret key
    /// 2. Blob storage (in-memory for now, can be upgraded to FsStore)
    /// 3. Protocol router with blob transfer support
    pub async fn new(config: Config) -> Result<Self> {
        info!(data_dir = ?config.data_dir, "Initializing Bridge Node");

        // Create the Iroh endpoint with our persistent secret key
        let endpoint = Endpoint::builder()
            .secret_key(config.secret_key.clone())
            .bind()
            .await
            .context("Failed to bind Iroh endpoint")?;

        let endpoint_id = endpoint.id();
        debug!(%endpoint_id, "Endpoint bound successfully");

        // Wait for endpoint to be online (connected to relay)
        endpoint.online().await;
        info!("Endpoint online and connected to relay network");

        // Initialize blob storage (using MemStore for now)
        // For production, we could switch to FsStore for persistence
        let store = MemStore::new();

        // Build the protocol router with blob transfer support
        let blobs = BlobsProtocol::new(&store, None);
        let router = IrohRouter::builder(endpoint)
            .accept(iroh_blobs::ALPN, blobs)
            .spawn();

        info!("Protocol router started with blob transfer support");

        Ok(Self {
            router,
            endpoint_id,
            store,
            config,
        })
    }

    /// Get the node's public endpoint ID.
    pub fn endpoint_id(&self) -> EndpointId {
        self.endpoint_id
    }

    /// Get the underlying Iroh endpoint.
    #[allow(dead_code)]
    pub fn endpoint(&self) -> &Endpoint {
        self.router.endpoint()
    }

    /// Get a reference to the blob store.
    pub fn store(&self) -> &MemStore {
        &self.store
    }

    /// Run the Bridge Node (starts the HTTP webhook server).
    ///
    /// This blocks until the server is shut down.
    pub async fn run(self) -> Result<()> {
        let addr = SocketAddr::from(([0, 0, 0, 0], self.config.port));
        let listener = TcpListener::bind(addr)
            .await
            .with_context(|| format!("Failed to bind HTTP server to {}", addr))?;

        info!(?addr, "Webhook server listening");

        // Build the Axum app with shared state
        let state = Arc::new(BridgeState {
            store: self.store.clone(),
            webhook_secret: self.config.webhook_secret.clone(),
        });
        let app = webhook::build_router(state);

        // Keep a handle to the router for shutdown
        let router = self.router;

        // Serve requests
        axum::serve(listener, app)
            .await
            .context("HTTP server error")?;

        // Graceful shutdown
        info!("Shutting down Bridge Node...");
        router.shutdown().await?;

        Ok(())
    }

    /// Store raw bytes as a blob and return the hash.
    ///
    /// This is used for storing media attachments from webhooks.
    #[allow(dead_code)]
    pub async fn store_blob(&self, data: Vec<u8>) -> Result<iroh_blobs::Hash> {
        let bytes = bytes::Bytes::from(data);
        let tag = self
            .store
            .add_bytes(bytes)
            .await
            .context("Failed to add blob")?;

        debug!(hash = %tag.hash, "Blob stored");
        Ok(tag.hash)
    }
}

/// Shared state for the Axum webhook handlers.
pub struct BridgeState {
    /// Blob store for storing media.
    pub store: MemStore,

    /// Optional HMAC secret for webhook verification.
    pub webhook_secret: Option<Vec<u8>>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[tokio::test]
    async fn test_bridge_node_initialization() -> Result<()> {
        let dir = tempdir()?;
        let config = Config::new(3000, dir.path().to_path_buf(), None, None)?;

        let bridge = BridgeNode::new(config).await?;

        // Verify endpoint ID is derived from secret key
        assert!(!bridge.endpoint_id().to_string().is_empty());

        // Clean shutdown
        bridge.router.shutdown().await?;

        Ok(())
    }
}
