//! Gossip signaling for real-time update notifications.
//!
//! This module wraps `iroh-gossip` to broadcast "New Data" signals
//! when content is written to the Pending DB.

use anyhow::{Context, Result};
use bytes::Bytes;
use common::frames::{Frame, NewDataSignal};
use iroh::Endpoint;
use iroh_docs::NamespaceId;
use iroh_gossip::api::GossipTopic;
use iroh_gossip::proto::TopicId;
use iroh_gossip::Gossip;
use std::sync::Arc;
use tokio::sync::Mutex;
use tracing::{debug, info};

/// The gossip topic name for content updates.
const UPDATES_TOPIC_NAME: &[u8] = b"nelli/updates/v1";

/// Gossip signaling service for the Bridge Node.
///
/// Broadcasts notifications when new content is available in the Pending DB,
/// triggering sync events on other nodes.
pub struct GossipSignaler {
    /// The gossip protocol instance.
    gossip: Gossip,

    /// Active topic subscription for updates (using Mutex for &mut access to broadcast).
    updates_topic: Arc<Mutex<Option<GossipTopic>>>,

    /// The topic ID for updates.
    topic_id: TopicId,
}

impl GossipSignaler {
    /// Create a new GossipSignaler.
    ///
    /// The gossip protocol must be spawned and registered with the router
    /// before calling this.
    pub fn new(gossip: Gossip) -> Self {
        // Derive topic ID from the topic name (deterministic)
        let topic_id = TopicId::from_bytes(blake3::hash(UPDATES_TOPIC_NAME).into());

        Self {
            gossip,
            updates_topic: Arc::new(Mutex::new(None)),
            topic_id,
        }
    }

    /// Get the gossip protocol instance.
    pub fn gossip(&self) -> &Gossip {
        &self.gossip
    }

    /// Get the topic ID for updates.
    pub fn topic_id(&self) -> TopicId {
        self.topic_id
    }

    /// Subscribe to the updates topic.
    ///
    /// This should be called after the node is connected to the network.
    /// If `bootstrap_peers` is provided, the node will connect to them to join the topic.
    pub async fn subscribe(&self, bootstrap_peers: Vec<iroh::EndpointId>) -> Result<()> {
        info!(?self.topic_id, "Subscribing to updates topic");

        let topic = self
            .gossip
            .subscribe_and_join(self.topic_id, bootstrap_peers)
            .await
            .context("Failed to subscribe to updates topic")?;

        *self.updates_topic.lock().await = Some(topic);

        info!("Subscribed to updates topic");
        Ok(())
    }

    /// Broadcast a "New Data" signal on the updates topic.
    ///
    /// This notifies other nodes that new content is available in the Pending DB.
    pub async fn signal_new_data(&self, namespace: NamespaceId, path: &str) -> Result<()> {
        let mut topic_guard = self.updates_topic.lock().await;
        let topic = topic_guard
            .as_mut()
            .ok_or_else(|| anyhow::anyhow!("Not subscribed to updates topic"))?;

        // Create the signal frame
        let signal = NewDataSignal {
            namespace: *namespace.as_bytes(),
            path: path.to_string(),
        };

        // Serialize the signal using postcard (per framing strategy)
        let mut message = Vec::new();
        NewDataSignal::TAG.write_to(&mut message);
        message.extend(postcard::to_allocvec(&signal)?);

        debug!(
            path = %path,
            topic = ?self.topic_id,
            "Broadcasting new data signal"
        );

        // Broadcast directly on the topic
        topic
            .broadcast(Bytes::from(message))
            .await
            .context("Failed to broadcast new data signal")?;

        info!(path = %path, "New data signal broadcasted");
        Ok(())
    }

    /// Broadcast a raw message on the updates topic.
    ///
    /// This is a lower-level method for custom signaling.
    #[allow(dead_code)]
    pub async fn broadcast_raw(&self, message: Bytes) -> Result<()> {
        let mut topic_guard = self.updates_topic.lock().await;
        let topic = topic_guard
            .as_mut()
            .ok_or_else(|| anyhow::anyhow!("Not subscribed to updates topic"))?;

        topic
            .broadcast(message)
            .await
            .context("Failed to broadcast message")?;

        Ok(())
    }
}

/// Helper to create and register gossip with the router.
#[allow(dead_code)]
pub fn setup_gossip(endpoint: Endpoint) -> Gossip {
    Gossip::builder().spawn(endpoint)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_topic_id_derivation() {
        // Topic ID should be deterministic from the name
        let topic_id1 = TopicId::from_bytes(blake3::hash(UPDATES_TOPIC_NAME).into());
        let topic_id2 = TopicId::from_bytes(blake3::hash(UPDATES_TOPIC_NAME).into());
        assert_eq!(topic_id1, topic_id2);
    }

    #[test]
    fn test_new_data_signal_serialization() {
        let signal = NewDataSignal {
            namespace: [0u8; 32],
            path: "pending/telegram/1704067200".to_string(),
        };

        let serialized = postcard::to_allocvec(&signal).unwrap();
        let deserialized: NewDataSignal = postcard::from_bytes(&serialized).unwrap();

        assert_eq!(signal.path, deserialized.path);
    }
}
