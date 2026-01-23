pub mod alpn;
pub mod frames;
pub mod wot;

use iroh::EndpointId;
use iroh_blobs::Hash;
use serde::{Deserialize, Serialize};

/// Represents a reference to a blob in the Iroh system.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BlobReference {
    pub mime_type: String,
    pub hash: Hash,
    pub size: u64,
}

/// Represents a content update (e.g., a post) normalized from various sources.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ContentUpdate {
    /// The source of the content (e.g., "telegram", "nostr").
    pub source: String,
    /// The original ID from the source system.
    pub external_id: String,
    /// The alias of the author.
    pub author_alias: String,
    /// The text content of the update.
    pub text_content: String,
    /// References to any attached media blobs.
    pub attachments: Vec<BlobReference>,
    /// The timestamp of the update (Unix time in seconds).
    pub timestamp: i64,
}

/// Roles within the system's Web of Trust.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum SystemRole {
    /// Full administrative access.
    Admin,
    /// Node permitted to ingest data from external sources.
    Ingress,
    /// Node permitted to serve data to the public.
    Egress,
    /// Node permitted to sync and view data only.
    Observer,
    /// Access revoked.
    Revoked,
}

/// Identity and role information for a node in the system.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TrustIdentity {
    pub role: SystemRole,
    pub alias: String,
    pub added_by: EndpointId,
    pub created_at: i64,
}

#[cfg(test)]
mod tests {
    use super::*;
    use iroh_blobs::Hash;

    #[test]
    fn test_serialization() {
        let update = ContentUpdate {
            source: "test".to_string(),
            external_id: "123".to_string(),
            author_alias: "alice".to_string(),
            text_content: "hello world".to_string(),
            attachments: vec![BlobReference {
                mime_type: "text/plain".to_string(),
                hash: Hash::from([0u8; 32]),
                size: 11,
            }],
            timestamp: 123456789,
        };

        let buf = rmp_serde::to_vec(&update).unwrap();
        let decoded: ContentUpdate = rmp_serde::from_slice(&buf).unwrap();
        assert_eq!(update, decoded);
    }

    #[test]
    fn test_wot_serialization() {
        let identity = TrustIdentity {
            role: SystemRole::Admin,
            alias: "admin".to_string(),
            added_by: EndpointId::from_bytes(&[0u8; 32]).unwrap(),
            created_at: 123456789,
        };

        let buf = rmp_serde::to_vec(&identity).unwrap();
        let decoded: TrustIdentity = rmp_serde::from_slice(&buf).unwrap();
        assert_eq!(identity, decoded);
    }
}
