//! ALPN (Application-Layer Protocol Negotiation) constants for the nelli ecosystem.
//!
//! All custom protocols use the `/nelli/<service>/<major>.<minor>` naming convention
//! to ensure brand consistency and interoperability.

/// Web of Trust authentication & handshake protocol.
///
/// This ALPN must be negotiated first before accessing other protocols.
/// The server challenges the client to prove their identity via Ed25519 signature.
pub const WOT: &[u8] = b"/nelli/wot/1.0";

/// Content management sync protocol (wraps iroh-docs).
///
/// Used for synchronizing the Pending DB and Approved DB between nodes.
pub const CMS: &[u8] = b"/nelli/cms/1.0";

/// Gossip signaling protocol (wraps iroh-gossip).
///
/// Used for real-time notifications when new content is available.
pub const GOSSIP: &[u8] = b"/nelli/gossip/1.0";

/// Binary blob transfer protocol (wraps iroh-blobs).
///
/// Used for transferring large media files between nodes.
pub const BLOBS: &[u8] = b"/nelli/blobs/1.0";
