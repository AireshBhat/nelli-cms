//! Web of Trust (WoT) authentication and authorization layer.
//!
//! This module implements the Hub-and-Spoke trust model where the User Node
//! is the sovereign authority managing access control for all other nodes.

use crate::frames::*;
use crate::{SystemRole, TrustIdentity};
use anyhow::{anyhow, Result};
use bytes::Bytes;
use futures::{SinkExt, StreamExt};
use iroh::endpoint::{Connection, RecvStream, SendStream};
use iroh::protocol::{AcceptError, ProtocolHandler};

use std::sync::Arc;
use tokio_util::codec::{FramedRead, FramedWrite, LengthDelimitedCodec};
use tracing::{debug, trace, warn};

/// Maximum frame size for WoT protocol messages (1 KB should be plenty for signatures).
const MAX_WOT_FRAME_SIZE: usize = 1024;

/// Code for connection denial (HTTP-style 403 Forbidden).
pub const CLOSE_CODE_FORBIDDEN: u32 = 403;

/// Code for successful authentication.
pub const CLOSE_CODE_ACCEPTED: u32 = 200;

/// Trust registry interface for authorization lookups.
///
/// This trait abstracts the actual storage mechanism (e.g., iroh-docs)
/// to make testing easier and keep concerns separated.
#[trait_variant::make(TrustRegistry: Send)]
pub trait LocalTrustRegistry {
    /// Check if a node ID is authorized and what role it has.
    async fn get_identity(&self, node_id: &iroh::PublicKey) -> Result<Option<TrustIdentity>>;
}

/// Wraps QUIC bi-directional stream with length-delimited framing.
pub struct FramedBiStream {
    pub send: FramedWrite<SendStream, LengthDelimitedCodec>,
    pub recv: FramedRead<RecvStream, LengthDelimitedCodec>,
}

impl FramedBiStream {
    /// Create a new framed stream from raw QUIC streams.
    pub fn new(send: SendStream, recv: RecvStream) -> Self {
        let codec = LengthDelimitedCodec::builder()
            .max_frame_length(MAX_WOT_FRAME_SIZE)
            .new_codec();

        Self {
            send: FramedWrite::new(send, codec.clone()),
            recv: FramedRead::new(recv, codec),
        }
    }

    /// Send a typed frame on this stream.
    pub async fn write_frame<F: Frame>(&mut self, frame: &F) -> Result<()> {
        let data = serialize_frame(frame)?;
        self.send.send(data).await?;
        Ok(())
    }

    /// Read a frame and validate it's one of the expected types.
    pub async fn read_frame(&mut self, expected_types: &[FrameType]) -> Result<(FrameType, Bytes)> {
        let data = self
            .recv
            .next()
            .await
            .ok_or_else(|| anyhow!("unexpected end of stream"))??;

        let mut bytes = data.freeze();
        let frame_type = parse_frame_header(&mut bytes, expected_types)?;

        Ok((frame_type, bytes))
    }
}

/// Server-side WoT handshake implementation.
pub async fn wot_serverside<R: TrustRegistry + ?Sized>(
    connection: &Connection,
    trust_registry: Arc<R>,
) -> Result<iroh::PublicKey> {
    let remote_id = connection.remote_id();
    debug!(?remote_id, "WoT handshake started (server side)");

    let (send, recv) = connection.accept_bi().await?;
    let mut stream = FramedBiStream::new(send, recv);

    // 1. Generate and send challenge
    let challenge = WotChallenge::new();
    trace!(?challenge, "sending challenge");
    stream.write_frame(&challenge).await?;

    // 2. Wait for authentication response
    let (frame_type, payload) = stream.read_frame(&[FrameType::WotAuth]).await?;
    debug_assert_eq!(frame_type, FrameType::WotAuth);

    let auth: WotAuth = deserialize_frame(&payload)?;

    // Convert bytes to PublicKey
    let pub_key = iroh::PublicKey::from_bytes(&auth.public_key)?;
    trace!(?pub_key, "received auth");

    // 3. Verify the signature
    if !auth.verify(&challenge)? {
        warn!(?pub_key, "signature verification failed");
        let deny = WotDeny {
            reason: "Invalid signature".to_string(),
        };
        stream.write_frame(&deny).await?;
        return Err(anyhow!("signature verification failed"));
    }

    // 4. Check authorization in trust registry
    let identity = trust_registry.get_identity(&pub_key).await?;
    let is_authorized = match identity {
        Some(id) => id.role != SystemRole::Revoked,
        None => false,
    };

    if is_authorized {
        debug!(?pub_key, "authentication successful");
        stream.write_frame(&WotConfirm).await?;
        Ok(pub_key)
    } else {
        warn!(?pub_key, "node not in trust registry");
        let deny = WotDeny {
            reason: "Not in trust registry".to_string(),
        };
        stream.write_frame(&deny).await?;
        Err(anyhow!("node not authorized"))
    }
}

/// Client-side WoT handshake implementation.
///
/// # Protocol Flow
///
/// 1. Client waits for `WotChallenge` from server
/// 2. Client signs the challenge with its private key
/// 3. Client sends `WotAuth` with public key and signature
/// 4. Client waits for `WotConfirm` or `WotDeny`
///
/// # Returns
///
/// Success if server confirms authentication.
pub async fn wot_clientside(connection: &Connection, secret_key: &iroh::SecretKey) -> Result<()> {
    debug!("WoT handshake started (client side)");

    // Open a bi-directional stream for the handshake
    let (send, recv) = connection.open_bi().await?;
    let mut stream = FramedBiStream::new(send, recv);

    // 1. Wait for challenge
    let (frame_type, payload) = stream.read_frame(&[FrameType::WotChallenge]).await?;
    debug_assert_eq!(frame_type, FrameType::WotChallenge);

    let challenge: WotChallenge = deserialize_frame(&payload)?;
    trace!(?challenge, "received challenge");

    // 2. Sign the challenge
    let auth = WotAuth::new(secret_key, &challenge);
    trace!("sending auth");
    stream.write_frame(&auth).await?;

    // 3. Wait for confirmation or denial
    let (frame_type, payload) = stream
        .read_frame(&[FrameType::WotConfirm, FrameType::WotDeny])
        .await?;

    match frame_type {
        FrameType::WotConfirm => {
            debug!("authentication confirmed by server");
            Ok(())
        }
        FrameType::WotDeny => {
            let deny: WotDeny = deserialize_frame(&payload)?;
            warn!(?deny.reason, "authentication denied by server");
            Err(anyhow!("authentication denied: {}", deny.reason))
        }
        _ => unreachable!("read_frame validated expected types"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SystemRole;
    use iroh::EndpointId;
    use std::collections::HashMap;

    #[derive(Debug)]
    struct MockTrustRegistry {
        identities: HashMap<iroh::PublicKey, TrustIdentity>,
    }

    impl MockTrustRegistry {
        fn new() -> Self {
            Self {
                identities: HashMap::new(),
            }
        }

        fn add_identity(&mut self, public_key: iroh::PublicKey, role: SystemRole) {
            self.identities.insert(
                public_key,
                TrustIdentity {
                    role,
                    alias: "test".to_string(),
                    added_by: EndpointId::from_bytes(&[0u8; 32]).unwrap(),
                    created_at: 0,
                },
            );
        }
    }

    impl LocalTrustRegistry for MockTrustRegistry {
        async fn get_identity(&self, node_id: &iroh::PublicKey) -> Result<Option<TrustIdentity>> {
            Ok(self.identities.get(node_id).cloned())
        }
    }

    async fn is_authorized<R: LocalTrustRegistry>(registry: &R, node_id: &iroh::PublicKey) -> bool {
        match registry.get_identity(node_id).await.unwrap() {
            Some(id) => id.role != SystemRole::Revoked,
            None => false,
        }
    }

    #[tokio::test]
    async fn test_trust_registry_authorization() {
        let mut registry = MockTrustRegistry::new();
        let secret_key = iroh::SecretKey::generate(&mut rand::rng());
        let public_key = secret_key.public();

        assert!(!is_authorized(&registry, &public_key).await);

        registry.add_identity(public_key, SystemRole::Ingress);
        assert!(is_authorized(&registry, &public_key).await);

        registry.add_identity(public_key, SystemRole::Revoked);
        assert!(!is_authorized(&registry, &public_key).await);
    }

    #[test]
    fn test_wot_challenge_verification() {
        let challenge = WotChallenge::new();
        let secret_key = iroh::SecretKey::generate(&mut rand::rng());

        let auth = WotAuth::new(&secret_key, &challenge);

        assert!(auth.verify(&challenge).unwrap());

        let different_challenge = WotChallenge::new();
        assert!(!auth.verify(&different_challenge).unwrap());

        let mut bad_auth = auth.clone();
        bad_auth.signature[0] ^= 0xFF;
        assert!(!bad_auth.verify(&challenge).unwrap());
    }
}

/// A protocol handler that enforces Web of Trust authentication.
///
/// This middleware wraps an inner protocol handler (e.g., `iroh-docs`) and ensures
/// that the remote peer is authorized in the local trust registry before delegation.
#[derive(Debug, Clone)]
pub struct WoTAuthHandler<P, R> {
    inner: P,
    trust_registry: Arc<R>,
}

impl<P, R> WoTAuthHandler<P, R> {
    /// Create a new WoT authentication handler.
    pub fn new(inner: P, trust_registry: Arc<R>) -> Self {
        Self {
            inner,
            trust_registry,
        }
    }
}

impl<P, R> ProtocolHandler for WoTAuthHandler<P, R>
where
    P: ProtocolHandler,
    R: LocalTrustRegistry + TrustRegistry + Send + Sync + std::fmt::Debug + 'static,
{
    async fn accept(&self, conn: Connection) -> Result<(), AcceptError> {
        match wot_serverside(&conn, self.trust_registry.clone()).await {
            Ok(peer) => {
                debug!(%peer, "WoT auth successful, delegating to inner handler");
                self.inner.accept(conn).await
            }
            Err(e) => {
                warn!("WoT authentication failed: {:#}", e);
                // Close connection with explicit error code
                conn.close(CLOSE_CODE_FORBIDDEN.into(), b"Unauthorized");
                Err(std::io::Error::new(std::io::ErrorKind::Other, format!("{:#}", e)).into())
            }
        }
    }
}
