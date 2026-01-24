//! Pending Database management for content updates.
//!
//! This module handles writing `ContentUpdate` entries to the Pending DB
//! using `iroh-docs` for distributed storage with Willow Protocol semantics.

use anyhow::{Context, Result};
use common::ContentUpdate;
use iroh_docs::api::DocsApi as Docs;
use iroh_docs::{AuthorId, NamespaceId};
use tracing::{debug, info};

/// Manages the Pending DB for ingested content updates.
///
/// The Pending DB is an `iroh-docs` document where Bridge Nodes write
/// normalized `ContentUpdate` entries. The User Node reads from this
/// document to review and approve content.
pub struct PendingDb {
    /// The iroh-docs engine.
    docs: Docs,

    /// The namespace ID of the Pending DB document.
    namespace_id: NamespaceId,

    /// The author ID for this Bridge Node (used for signing entries).
    author_id: AuthorId,
}

impl PendingDb {
    /// Create a new PendingDb instance.
    ///
    /// If `namespace_id` is provided, opens the existing document.
    /// Otherwise, creates a new document.
    pub async fn new(docs: Docs, namespace_id: Option<NamespaceId>) -> Result<Self> {
        // Create or import author for this node
        let author_id = docs
            .author_create()
            .await
            .context("Failed to create author")?;
        info!(?author_id, "Created author for Pending DB");

        // Open or create the document
        let namespace_id = match namespace_id {
            Some(ns) => {
                info!(?ns, "Opening existing Pending DB namespace");
                ns
            }
            None => {
                let doc = docs
                    .create()
                    .await
                    .context("Failed to create Pending DB document")?;
                let ns = doc.id();
                info!(?ns, "Created new Pending DB document");
                ns
            }
        };

        Ok(Self {
            docs,
            namespace_id,
            author_id,
        })
    }

    /// Get the namespace ID of the Pending DB.
    pub fn namespace_id(&self) -> NamespaceId {
        self.namespace_id
    }

    /// Get the author ID for this node.
    pub fn author_id(&self) -> AuthorId {
        self.author_id
    }

    /// Write a content update to the Pending DB.
    ///
    /// The entry is stored at path: `pending/<source>/<timestamp>`
    /// The content is serialized using MessagePack for Willow compatibility.
    ///
    /// Returns the key path where the entry was stored.
    pub async fn write_content_update(&self, update: &ContentUpdate) -> Result<String> {
        let key = format!("pending/{}/{}", update.source, update.timestamp);
        debug!(?key, "Writing content update to Pending DB");

        // Serialize the content update using MessagePack
        let value = rmp_serde::to_vec(update).context("Failed to serialize ContentUpdate")?;

        // Open the document and write the entry
        let doc = self
            .docs
            .open(self.namespace_id)
            .await
            .context("Failed to open Pending DB")?
            .ok_or_else(|| anyhow::anyhow!("Pending DB document not found"))?;

        // Convert to owned Bytes to satisfy 'static lifetime requirement
        let key_bytes = bytes::Bytes::from(key.clone());
        let value_bytes = bytes::Bytes::from(value);

        let _hash = doc
            .set_bytes(self.author_id, key_bytes, value_bytes)
            .await
            .context("Failed to write entry to Pending DB")?;

        info!(
            key = %key,
            source = %update.source,
            external_id = %update.external_id,
            "Content update written to Pending DB"
        );

        Ok(key)
    }

    /// Write a tombstone (deletion marker) for an entry.
    ///
    /// This is used when content is moved from Pending to Approved.
    pub async fn write_tombstone(&self, key: &str) -> Result<()> {
        debug!(?key, "Writing tombstone to Pending DB");

        let doc = self
            .docs
            .open(self.namespace_id)
            .await
            .context("Failed to open Pending DB")?
            .ok_or_else(|| anyhow::anyhow!("Pending DB document not found"))?;

        // Delete the entry using prefix delete (iroh-docs convention)
        // Convert key to owned Bytes to satisfy lifetime requirements
        let key_bytes = bytes::Bytes::from(key.to_owned());
        doc.del(self.author_id, key_bytes)
            .await
            .context("Failed to delete entry from Pending DB")?;

        info!(key = %key, "Tombstone written to Pending DB");
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use common::BlobReference;
    use iroh_blobs::Hash;

    fn create_test_update() -> ContentUpdate {
        ContentUpdate {
            source: "telegram".to_string(),
            external_id: "msg123".to_string(),
            author_alias: "Alice".to_string(),
            text_content: "Hello, world!".to_string(),
            attachments: vec![BlobReference {
                mime_type: "image/jpeg".to_string(),
                hash: Hash::from([0u8; 32]),
                size: 1024,
            }],
            timestamp: 1704067200,
        }
    }

    #[test]
    fn test_key_format() {
        let update = create_test_update();
        let key = format!("pending/{}/{}", update.source, update.timestamp);
        assert_eq!(key, "pending/telegram/1704067200");
    }

    #[test]
    fn test_content_update_serialization() {
        let update = create_test_update();
        let serialized = rmp_serde::to_vec(&update).unwrap();
        let deserialized: ContentUpdate = rmp_serde::from_slice(&serialized).unwrap();
        assert_eq!(update, deserialized);
    }
}
