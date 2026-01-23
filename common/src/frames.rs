//! Message Framing Infrastructure
//!
//! This module implements the Iroh-style message framing pattern for type-safe
//! inter-node communication in the nelli ecosystem.
//!
//! # Frame Structure
//!
//! ```text
//! ┌─────────────────────────────────────────────────────────┐
//! │                    Transport Layer                       │
//! │  ┌─────────────┬─────────────────────────────────────┐  │
//! │  │ Length (u32)│           Frame Data                │  │
//! │  └─────────────┴─────────────────────────────────────┘  │
//! │                                                          │
//! │                    Frame Data Layout                     │
//! │  ┌─────────────┬─────────────────────────────────────┐  │
//! │  │ FrameType   │       Postcard-Serialized           │  │
//! │  │  (varint)   │            Payload                  │  │
//! │  └─────────────┴─────────────────────────────────────┘  │
//! └─────────────────────────────────────────────────────────┘
//! ```

use bytes::{Buf, BufMut, Bytes, BytesMut};
use num_enum::{IntoPrimitive, TryFromPrimitive};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use thiserror::Error;

/// ALPN identifiers for nelli protocols.
pub mod alpn {
    /// Web of Trust authentication handshake.
    pub const WOT: &[u8] = b"/nelli/wot/1.0";
    /// Content synchronization (wraps iroh-docs).
    pub const CMS: &[u8] = b"/nelli/cms/1.0";
    /// Real-time update notifications (wraps iroh-gossip).
    pub const GOSSIP: &[u8] = b"/nelli/gossip/1.0";
    /// Large binary asset streaming (wraps iroh-blobs).
    pub const BLOBS: &[u8] = b"/nelli/blobs/1.0";
}

/// Frame type identifiers for all nelli protocols.
///
/// Frame types are encoded as QUIC-style varints on the wire.
///
/// # Ranges
/// - 0-9: WoT Handshake
/// - 10-19: CMS Sync
/// - 20-29: Gossip Signaling
/// - 30-39: Blob Transfer
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, IntoPrimitive, TryFromPrimitive)]
#[repr(u32)]
pub enum FrameType {
    // === WoT Handshake (0-9) ===
    /// Server sends a challenge to the client.
    WotChallenge = 0,
    /// Client responds with signed authentication.
    WotAuth = 1,
    /// Server confirms successful authentication.
    WotConfirm = 2,
    /// Server denies authentication with reason.
    WotDeny = 3,

    // === CMS Sync (10-19) ===
    /// Request to sync a namespace.
    SyncRequest = 10,
    /// Acknowledge sync state.
    SyncAck = 11,
    /// Content update notification.
    ContentUpdateFrame = 12,
    /// Deletion marker.
    TombstoneFrame = 13,

    // === Gossip Signaling (20-29) ===
    /// Signal that new data is available.
    NewDataSignal = 20,
    /// Announce peer endpoints.
    PeerAnnounce = 21,

    // === Blob Transfer (30-39) ===
    /// Request a blob by hash.
    BlobRequest = 30,
    /// Chunk of blob data.
    BlobChunk = 31,
    /// Blob transfer complete.
    BlobComplete = 32,
}

impl FrameType {
    /// Writes the frame type as a QUIC-style varint to the buffer.
    ///
    /// QUIC varints use the first 2 bits to indicate length:
    /// - 00: 1 byte (values 0-63)
    /// - 01: 2 bytes (values 64-16383)
    /// - 10: 4 bytes (values 16384-1073741823)
    /// - 11: 8 bytes (larger values)
    ///
    /// Since all frame types are < 64, they fit in a single byte.
    pub fn write_to<B: BufMut>(&self, buf: &mut B) {
        let value: u32 = (*self).into();
        write_varint(value as u64, buf);
    }

    /// Parses a frame type from QUIC-style varint bytes.
    ///
    /// # Errors
    ///
    /// Returns `FrameTypeError::UnexpectedEnd` if not enough bytes.
    /// Returns `FrameTypeError::UnknownFrameType` if the value doesn't map to a known type.
    pub fn from_bytes<B: Buf>(buf: &mut B) -> Result<Self, FrameTypeError> {
        let value = read_varint(buf)?;
        let value_u32 =
            u32::try_from(value).map_err(|_| FrameTypeError::UnknownFrameType(value))?;
        Self::try_from(value_u32).map_err(|_| FrameTypeError::UnknownFrameType(value))
    }

    /// Returns the encoded size in bytes for this frame type.
    pub fn encoded_size(&self) -> usize {
        let value: u32 = (*self).into();
        varint_size(value as u64)
    }
}

/// Errors that can occur when parsing a frame type.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum FrameTypeError {
    /// Not enough bytes to read the varint.
    #[error("unexpected end of input")]
    UnexpectedEnd,
    /// The frame type ID is not recognized.
    #[error("unknown frame type: {0}")]
    UnknownFrameType(u64),
}

/// Writes a QUIC-style varint to the buffer.
fn write_varint<B: BufMut>(value: u64, buf: &mut B) {
    if value < 64 {
        // 1 byte: 00xxxxxx
        buf.put_u8(value as u8);
    } else if value < 16384 {
        // 2 bytes: 01xxxxxx xxxxxxxx
        buf.put_u8(0x40 | ((value >> 8) as u8));
        buf.put_u8(value as u8);
    } else if value < 1_073_741_824 {
        // 4 bytes: 10xxxxxx xxxxxxxx xxxxxxxx xxxxxxxx
        buf.put_u8(0x80 | ((value >> 24) as u8));
        buf.put_u8((value >> 16) as u8);
        buf.put_u8((value >> 8) as u8);
        buf.put_u8(value as u8);
    } else {
        // 8 bytes: 11xxxxxx ...
        buf.put_u8(0xc0 | ((value >> 56) as u8));
        buf.put_u8((value >> 48) as u8);
        buf.put_u8((value >> 40) as u8);
        buf.put_u8((value >> 32) as u8);
        buf.put_u8((value >> 24) as u8);
        buf.put_u8((value >> 16) as u8);
        buf.put_u8((value >> 8) as u8);
        buf.put_u8(value as u8);
    }
}

/// Reads a QUIC-style varint from the buffer.
fn read_varint<B: Buf>(buf: &mut B) -> Result<u64, FrameTypeError> {
    if !buf.has_remaining() {
        return Err(FrameTypeError::UnexpectedEnd);
    }

    let first = buf.get_u8();
    let len_bits = first >> 6;

    match len_bits {
        0 => {
            // 1 byte
            Ok(u64::from(first & 0x3f))
        }
        1 => {
            // 2 bytes
            if !buf.has_remaining() {
                return Err(FrameTypeError::UnexpectedEnd);
            }
            let second = buf.get_u8();
            Ok(u64::from(first & 0x3f) << 8 | u64::from(second))
        }
        2 => {
            // 4 bytes
            if buf.remaining() < 3 {
                return Err(FrameTypeError::UnexpectedEnd);
            }
            let b1 = buf.get_u8();
            let b2 = buf.get_u8();
            let b3 = buf.get_u8();
            Ok(u64::from(first & 0x3f) << 24
                | u64::from(b1) << 16
                | u64::from(b2) << 8
                | u64::from(b3))
        }
        3 => {
            // 8 bytes
            if buf.remaining() < 7 {
                return Err(FrameTypeError::UnexpectedEnd);
            }
            let b1 = buf.get_u8();
            let b2 = buf.get_u8();
            let b3 = buf.get_u8();
            let b4 = buf.get_u8();
            let b5 = buf.get_u8();
            let b6 = buf.get_u8();
            let b7 = buf.get_u8();
            Ok(u64::from(first & 0x3f) << 56
                | u64::from(b1) << 48
                | u64::from(b2) << 40
                | u64::from(b3) << 32
                | u64::from(b4) << 24
                | u64::from(b5) << 16
                | u64::from(b6) << 8
                | u64::from(b7))
        }
        _ => unreachable!(),
    }
}

/// Returns the encoded size of a varint value.
fn varint_size(value: u64) -> usize {
    if value < 64 {
        1
    } else if value < 16384 {
        2
    } else if value < 1_073_741_824 {
        4
    } else {
        8
    }
}

/// Trait for types that can be sent as frames.
///
/// Implementors must specify their frame type tag and be serializable
/// with postcard.
pub trait Frame: Serialize + DeserializeOwned + Send + Sync + 'static {
    /// The frame type tag for this frame.
    const TAG: FrameType;
}

/// Comprehensive error type for frame operations.
#[derive(Debug, Error)]
pub enum FrameError {
    /// Failed to serialize frame payload.
    #[error("serialization error: {0}")]
    Serialization(#[from] postcard::Error),

    /// Frame type parsing error.
    #[error("frame type error: {0}")]
    FrameType(#[from] FrameTypeError),

    /// Not enough bytes in the buffer.
    #[error("unexpected end of frame data")]
    UnexpectedEnd,

    /// Received a frame type that wasn't expected.
    #[error("unexpected frame type: got {got:?}, expected one of {expected:?}")]
    UnexpectedFrameType {
        /// The frame type that was received.
        got: FrameType,
        /// The frame types that were expected.
        expected: Vec<FrameType>,
    },

    /// I/O error from the underlying stream.
    #[error("stream error: {0}")]
    Stream(#[source] std::io::Error),
}

/// Serializes a frame to bytes (tag + postcard payload).
pub fn serialize_frame<F: Frame>(frame: &F) -> Result<Bytes, FrameError> {
    let mut buf = BytesMut::new();

    // Write frame type tag
    F::TAG.write_to(&mut buf);

    // Serialize payload with postcard
    let payload = postcard::to_allocvec(frame)?;
    buf.extend_from_slice(&payload);

    Ok(buf.freeze())
}

/// Deserializes a frame from bytes, validating the expected types.
///
/// # Arguments
///
/// * `data` - The frame data (tag + payload)
/// * `expected_types` - The frame types that are valid at this protocol state
///
/// # Returns
///
/// The frame type and the remaining payload bytes.
pub fn parse_frame_header(
    data: &mut Bytes,
    expected_types: &[FrameType],
) -> Result<FrameType, FrameError> {
    let frame_type = FrameType::from_bytes(data)?;

    if !expected_types.contains(&frame_type) {
        return Err(FrameError::UnexpectedFrameType {
            got: frame_type,
            expected: expected_types.to_vec(),
        });
    }

    Ok(frame_type)
}

/// Deserializes a frame payload into the concrete type.
pub fn deserialize_frame<F: Frame>(payload: &[u8]) -> Result<F, FrameError> {
    postcard::from_bytes(payload).map_err(FrameError::Serialization)
}

// === WoT Handshake Frames ===

/// Server challenge for WoT authentication.
///
/// The server sends a random 16-byte challenge that the client must sign
/// with their private key to prove identity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WotChallenge {
    /// 16-byte random challenge.
    pub challenge: [u8; 16],
}

impl Frame for WotChallenge {
    const TAG: FrameType = FrameType::WotChallenge;
}

impl WotChallenge {
    /// Generates a new random challenge using cryptographically secure randomness.
    pub fn new() -> Self {
        use rand::RngCore;
        let mut rng = rand::rng();
        let mut challenge = [0u8; 16];
        rng.fill_bytes(&mut challenge);
        Self { challenge }
    }

    /// Returns the message that should be signed/verified.
    ///
    /// For security, we don't sign the challenge bytes directly. Instead, we derive a
    /// signing key from the challenge using BLAKE3 with domain separation. This prevents
    /// a malicious server from obtaining arbitrary 16-byte signatures that could be
    /// reused in other contexts.
    ///
    /// Domain separation string: "nelli wot handshake v1 challenge"
    pub fn message_to_sign(&self) -> [u8; 32] {
        blake3::derive_key("nelli wot handshake v1 challenge", &self.challenge)
    }
}

/// Client authentication response.
///
/// The client signs the challenge with their private key and sends back
/// their public key along with the signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WotAuth {
    /// The client's Ed25519 public key (32 bytes).
    pub public_key: [u8; 32],
    /// Ed25519 signature of the challenge (64 bytes).
    /// Note: Using Vec<u8> because serde doesn't support [u8; 64] by default.
    pub signature: Vec<u8>,
}

impl Frame for WotAuth {
    const TAG: FrameType = FrameType::WotAuth;
}

impl WotAuth {
    /// Creates a new authentication response by signing the challenge.
    ///
    /// # Arguments
    ///
    /// * `secret_key` - The client's secret key (Ed25519)
    /// * `challenge` - The challenge received from the server
    pub fn new(secret_key: &iroh::SecretKey, challenge: &WotChallenge) -> Self {
        let message = challenge.message_to_sign();
        let signature = secret_key.sign(&message);

        Self {
            public_key: secret_key.public().as_bytes().to_vec().try_into().unwrap(),
            signature: signature.to_bytes().to_vec(),
        }
    }

    /// Verifies the signature against the challenge.
    ///
    /// # Returns
    ///
    /// `Ok(true)` if signature is valid, `Ok(false)` if invalid,
    /// `Err` if the public key or signature format is invalid.
    pub fn verify(&self, challenge: &WotChallenge) -> anyhow::Result<bool> {
        use iroh::PublicKey;

        // Parse public key
        let public_key = PublicKey::from_bytes(&self.public_key)?;

        // Ensure signature is exactly 64 bytes
        if self.signature.len() != 64 {
            return Ok(false);
        }

        // Parse signature
        let mut sig_bytes = [0u8; 64];
        sig_bytes.copy_from_slice(&self.signature);
        let signature = iroh::Signature::from_bytes(&sig_bytes);

        // Verify signature
        let message = challenge.message_to_sign();
        Ok(public_key.verify(&message, &signature).is_ok())
    }
}

/// Server confirmation of successful authentication.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WotConfirm;

impl Frame for WotConfirm {
    const TAG: FrameType = FrameType::WotConfirm;
}

/// Server denial of authentication.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WotDeny {
    /// Reason for denial (e.g., "not in trust registry", "revoked").
    pub reason: String,
}

impl Frame for WotDeny {
    const TAG: FrameType = FrameType::WotDeny;
}

// === CMS Sync Frames ===

/// Request to synchronize a namespace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncRequest {
    /// The namespace ID (32 bytes) to sync.
    pub namespace: [u8; 32],
}

impl Frame for SyncRequest {
    const TAG: FrameType = FrameType::SyncRequest;
}

/// Acknowledgment of sync state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncAck {
    /// The namespace ID (32 bytes).
    pub namespace: [u8; 32],
    /// The latest timestamp in the local replica.
    pub latest_timestamp: i64,
}

impl Frame for SyncAck {
    const TAG: FrameType = FrameType::SyncAck;
}

/// Content update notification for framed transport.
///
/// This wraps the content data for transmission over the framing layer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContentUpdateFrame {
    /// The namespace ID (32 bytes).
    pub namespace: [u8; 32],
    /// The path within the namespace.
    pub path: String,
    /// The content data (MessagePack-serialized ContentUpdate).
    pub content: Vec<u8>,
}

impl Frame for ContentUpdateFrame {
    const TAG: FrameType = FrameType::ContentUpdateFrame;
}

/// Deletion marker for content.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TombstoneFrame {
    /// The namespace ID (32 bytes).
    pub namespace: [u8; 32],
    /// The path to delete.
    pub path: String,
}

impl Frame for TombstoneFrame {
    const TAG: FrameType = FrameType::TombstoneFrame;
}

// === Gossip Signaling Frames ===

/// Signal that new data is available in a namespace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NewDataSignal {
    /// The namespace ID (32 bytes) containing new data.
    pub namespace: [u8; 32],
    /// The path where new data was written.
    pub path: String,
}

impl Frame for NewDataSignal {
    const TAG: FrameType = FrameType::NewDataSignal;
}

/// Announce peer endpoints for discovery.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerAnnounce {
    /// List of socket addresses (serialized as strings for portability).
    pub endpoints: Vec<String>,
}

impl Frame for PeerAnnounce {
    const TAG: FrameType = FrameType::PeerAnnounce;
}

// === Async Stream I/O ===

use futures::{SinkExt, StreamExt};
use tokio_util::codec::{Framed, LengthDelimitedCodec};

/// A boxed stream that yields frame bytes.
pub type FrameStream<S> = Framed<S, LengthDelimitedCodec>;

/// Creates a framed stream/sink from an async read/write type.
///
/// This wraps the stream with `LengthDelimitedCodec` which handles
/// length-prefixed message framing (4-byte big-endian length prefix).
pub fn framed<S>(stream: S) -> FrameStream<S>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite,
{
    LengthDelimitedCodec::builder()
        .length_field_length(4)
        .new_framed(stream)
}

/// Writes a typed frame to the stream.
///
/// # Arguments
///
/// * `sink` - The framed sink to write to
/// * `frame` - The frame to send
///
/// # Errors
///
/// Returns `FrameError::Serialization` if the frame cannot be serialized.
/// Returns `FrameError::Stream` if writing to the stream fails.
pub async fn write_frame<S, F>(sink: &mut FrameStream<S>, frame: &F) -> Result<(), FrameError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    F: Frame,
{
    let data = serialize_frame(frame)?;
    sink.send(data).await.map_err(FrameError::Stream)?;
    Ok(())
}

/// Reads and validates a frame from the stream.
///
/// # Arguments
///
/// * `stream` - The framed stream to read from
/// * `expected_types` - The frame types that are valid at this protocol state
///
/// # Returns
///
/// The frame type and payload bytes on success.
///
/// # Errors
///
/// Returns `FrameError::UnexpectedEnd` if the stream is closed.
/// Returns `FrameError::UnexpectedFrameType` if the received type is not in `expected_types`.
/// Returns `FrameError::Stream` if reading from the stream fails.
pub async fn read_frame<S>(
    stream: &mut FrameStream<S>,
    expected_types: &[FrameType],
) -> Result<(FrameType, Bytes), FrameError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let data = stream
        .next()
        .await
        .ok_or(FrameError::UnexpectedEnd)?
        .map_err(FrameError::Stream)?;

    let mut bytes = data.freeze();
    let frame_type = parse_frame_header(&mut bytes, expected_types)?;

    Ok((frame_type, bytes))
}

/// Reads a specific frame type from the stream.
///
/// This is a convenience function that reads a frame and deserializes it
/// to the expected type in one step.
///
/// # Type Parameters
///
/// * `F` - The expected frame type (must implement `Frame`)
///
/// # Errors
///
/// Returns an error if the frame type doesn't match `F::TAG` or deserialization fails.
pub async fn read_frame_as<S, F>(stream: &mut FrameStream<S>) -> Result<F, FrameError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    F: Frame,
{
    let (frame_type, payload) = read_frame(stream, &[F::TAG]).await?;
    debug_assert_eq!(frame_type, F::TAG);
    deserialize_frame(&payload)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_frame_type_roundtrip() {
        let types = [
            FrameType::WotChallenge,
            FrameType::WotAuth,
            FrameType::WotConfirm,
            FrameType::WotDeny,
            FrameType::SyncRequest,
            FrameType::NewDataSignal,
            FrameType::BlobRequest,
        ];

        for ft in types {
            let mut buf = BytesMut::new();
            ft.write_to(&mut buf);

            let mut bytes = buf.freeze();
            let parsed = FrameType::from_bytes(&mut bytes).unwrap();

            assert_eq!(ft, parsed);
        }
    }

    #[test]
    fn test_varint_single_byte() {
        // All current frame types (0-39) should encode to single byte
        for i in 0..64u64 {
            let mut buf = BytesMut::new();
            write_varint(i, &mut buf);
            assert_eq!(buf.len(), 1, "value {i} should encode to 1 byte");

            let mut bytes = buf.freeze();
            let parsed = read_varint(&mut bytes).unwrap();
            assert_eq!(i, parsed);
        }
    }

    #[test]
    fn test_varint_multi_byte() {
        // Test 2-byte encoding
        let value = 1000u64;
        let mut buf = BytesMut::new();
        write_varint(value, &mut buf);
        assert_eq!(buf.len(), 2);

        let mut bytes = buf.freeze();
        let parsed = read_varint(&mut bytes).unwrap();
        assert_eq!(value, parsed);
    }

    #[test]
    fn test_unknown_frame_type() {
        let mut buf = BytesMut::new();
        write_varint(255, &mut buf); // Not a valid frame type

        let mut bytes = buf.freeze();
        let result = FrameType::from_bytes(&mut bytes);

        assert!(matches!(result, Err(FrameTypeError::UnknownFrameType(255))));
    }

    #[test]
    fn test_unexpected_end() {
        let bytes = Bytes::new();
        let mut cursor = bytes;
        let result = FrameType::from_bytes(&mut cursor);

        assert!(matches!(result, Err(FrameTypeError::UnexpectedEnd)));
    }

    // === Frame Struct Roundtrip Tests ===

    #[test]
    fn test_wot_challenge_roundtrip() {
        let frame = WotChallenge {
            challenge: [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16],
        };

        let bytes = serialize_frame(&frame).unwrap();
        let mut data = bytes.clone();

        // Verify frame type
        let frame_type = parse_frame_header(&mut data, &[FrameType::WotChallenge]).unwrap();
        assert_eq!(frame_type, FrameType::WotChallenge);

        // Verify payload
        let decoded: WotChallenge = deserialize_frame(&data).unwrap();
        assert_eq!(frame, decoded);
    }

    #[test]
    fn test_wot_auth_roundtrip() {
        let frame = WotAuth {
            public_key: [0xAB; 32],
            signature: vec![0xCD; 64],
        };

        let bytes = serialize_frame(&frame).unwrap();
        let mut data = bytes.clone();

        let frame_type = parse_frame_header(&mut data, &[FrameType::WotAuth]).unwrap();
        assert_eq!(frame_type, FrameType::WotAuth);

        let decoded: WotAuth = deserialize_frame(&data).unwrap();
        assert_eq!(frame, decoded);
    }

    #[test]
    fn test_wot_confirm_roundtrip() {
        let frame = WotConfirm;

        let bytes = serialize_frame(&frame).unwrap();
        let mut data = bytes.clone();

        let frame_type = parse_frame_header(&mut data, &[FrameType::WotConfirm]).unwrap();
        assert_eq!(frame_type, FrameType::WotConfirm);

        let decoded: WotConfirm = deserialize_frame(&data).unwrap();
        assert_eq!(frame, decoded);
    }

    #[test]
    fn test_wot_deny_roundtrip() {
        let frame = WotDeny {
            reason: "not in trust registry".to_string(),
        };

        let bytes = serialize_frame(&frame).unwrap();
        let mut data = bytes.clone();

        let frame_type = parse_frame_header(&mut data, &[FrameType::WotDeny]).unwrap();
        assert_eq!(frame_type, FrameType::WotDeny);

        let decoded: WotDeny = deserialize_frame(&data).unwrap();
        assert_eq!(frame, decoded);
    }

    #[test]
    fn test_sync_request_roundtrip() {
        let frame = SyncRequest {
            namespace: [0x11; 32],
        };

        let bytes = serialize_frame(&frame).unwrap();
        let mut data = bytes.clone();

        let frame_type = parse_frame_header(&mut data, &[FrameType::SyncRequest]).unwrap();
        assert_eq!(frame_type, FrameType::SyncRequest);

        let decoded: SyncRequest = deserialize_frame(&data).unwrap();
        assert_eq!(frame, decoded);
    }

    #[test]
    fn test_new_data_signal_roundtrip() {
        let frame = NewDataSignal {
            namespace: [0x22; 32],
            path: "pending/telegram/1704662400".to_string(),
        };

        let bytes = serialize_frame(&frame).unwrap();
        let mut data = bytes.clone();

        let frame_type = parse_frame_header(&mut data, &[FrameType::NewDataSignal]).unwrap();
        assert_eq!(frame_type, FrameType::NewDataSignal);

        let decoded: NewDataSignal = deserialize_frame(&data).unwrap();
        assert_eq!(frame, decoded);
    }

    // === Protocol Enforcement Tests ===

    #[test]
    fn test_unexpected_frame_type() {
        // Create a WotAuth frame
        let frame = WotAuth {
            public_key: [0xAB; 32],
            signature: vec![0xCD; 64],
        };
        let bytes = serialize_frame(&frame).unwrap();
        let mut data = bytes;

        // Try to parse expecting WotChallenge
        let result = parse_frame_header(&mut data, &[FrameType::WotChallenge]);

        match result {
            Err(FrameError::UnexpectedFrameType { got, expected }) => {
                assert_eq!(got, FrameType::WotAuth);
                assert_eq!(expected, vec![FrameType::WotChallenge]);
            }
            _ => panic!("expected UnexpectedFrameType error"),
        }
    }

    #[test]
    fn test_multiple_expected_types() {
        // Create a WotConfirm frame
        let frame = WotConfirm;
        let bytes = serialize_frame(&frame).unwrap();
        let mut data = bytes;

        // Parse expecting either WotConfirm or WotDeny (both valid for this protocol state)
        let result =
            parse_frame_header(&mut data, &[FrameType::WotConfirm, FrameType::WotDeny]).unwrap();

        assert_eq!(result, FrameType::WotConfirm);
    }

    #[test]
    fn test_peer_announce_roundtrip() {
        let frame = PeerAnnounce {
            endpoints: vec!["192.168.1.1:8080".to_string(), "[::1]:9000".to_string()],
        };

        let bytes = serialize_frame(&frame).unwrap();
        let mut data = bytes.clone();

        let frame_type = parse_frame_header(&mut data, &[FrameType::PeerAnnounce]).unwrap();
        assert_eq!(frame_type, FrameType::PeerAnnounce);

        let decoded: PeerAnnounce = deserialize_frame(&data).unwrap();
        assert_eq!(frame, decoded);
    }

    // === ALPN Tests ===

    #[test]
    fn test_alpn_constants() {
        assert_eq!(alpn::WOT, b"/nelli/wot/1.0");
        assert_eq!(alpn::CMS, b"/nelli/cms/1.0");
        assert_eq!(alpn::GOSSIP, b"/nelli/gossip/1.0");
        assert_eq!(alpn::BLOBS, b"/nelli/blobs/1.0");
    }
}
