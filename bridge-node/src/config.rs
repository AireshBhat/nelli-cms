//! Configuration management for the Bridge Node.
//!
//! Handles persistent secret key storage following Iroh conventions.

use anyhow::{Context, Result};
use iroh::SecretKey;
use std::path::PathBuf;

/// Configuration for the Bridge Node.
#[derive(Debug, Clone)]
pub struct Config {
    /// Port for the HTTP webhook listener.
    pub port: u16,

    /// Path to the data directory for persistent storage.
    pub data_dir: PathBuf,

    /// Optional HMAC secret for webhook signature verification (SHA-256).
    pub webhook_secret: Option<Vec<u8>>,

    /// The node's secret key (Ed25519).
    pub secret_key: SecretKey,
}

impl Config {
    /// Create a new configuration.
    ///
    /// If `secret_key_hex` is provided, it's parsed. Otherwise, the key is loaded from
    /// `data_dir/secret.key` or generated if the file doesn't exist.
    pub fn new(
        port: u16,
        data_dir: PathBuf,
        webhook_secret: Option<String>,
        secret_key_hex: Option<String>,
    ) -> Result<Self> {
        // Ensure data directory exists
        std::fs::create_dir_all(&data_dir)
            .with_context(|| format!("Failed to create data directory: {:?}", data_dir))?;

        // Load or generate secret key
        let secret_key = if let Some(hex_key) = secret_key_hex {
            parse_secret_key(&hex_key)?
        } else {
            load_or_generate_secret_key(&data_dir)?
        };

        // Parse webhook secret if provided
        let webhook_secret = webhook_secret.map(|s| s.into_bytes());

        Ok(Self {
            port,
            data_dir,
            webhook_secret,
            secret_key,
        })
    }

    /// Path to the blobs storage directory.
    pub fn blobs_path(&self) -> PathBuf {
        self.data_dir.join("blobs")
    }

    /// Path to the docs storage directory.
    pub fn docs_path(&self) -> PathBuf {
        self.data_dir.join("docs")
    }
}

/// Parse a hex-encoded secret key (64 hex chars = 32 bytes).
fn parse_secret_key(hex_key: &str) -> Result<SecretKey> {
    let bytes = hex::decode(hex_key).context("Invalid hex encoding for secret key")?;

    if bytes.len() != 32 {
        anyhow::bail!(
            "Secret key must be 32 bytes (64 hex chars), got {} bytes",
            bytes.len()
        );
    }

    let mut key_bytes = [0u8; 32];
    key_bytes.copy_from_slice(&bytes);

    SecretKey::try_from(&key_bytes[..]).context("Invalid secret key bytes")
}

/// Load secret key from file or generate a new one.
///
/// The key is stored at `data_dir/secret.key` as raw 32 bytes.
fn load_or_generate_secret_key(data_dir: &PathBuf) -> Result<SecretKey> {
    let key_path = data_dir.join("secret.key");

    if key_path.exists() {
        // Load existing key
        let key_bytes = std::fs::read(&key_path)
            .with_context(|| format!("Failed to read secret key from {:?}", key_path))?;

        if key_bytes.len() != 32 {
            anyhow::bail!(
                "Corrupted secret key file (expected 32 bytes, got {})",
                key_bytes.len()
            );
        }

        let secret_key = SecretKey::try_from(&key_bytes[..])?;
        tracing::info!(?key_path, "Loaded existing secret key");
        Ok(secret_key)
    } else {
        // Generate new key
        let secret_key = SecretKey::generate(&mut rand::rng());
        let key_bytes = secret_key.to_bytes();

        // Write atomically via temp file
        let temp_path = key_path.with_extension("key.tmp");
        std::fs::write(&temp_path, key_bytes)
            .with_context(|| format!("Failed to write temp key file: {:?}", temp_path))?;
        std::fs::rename(&temp_path, &key_path)
            .with_context(|| format!("Failed to rename temp key file to {:?}", key_path))?;

        tracing::info!(
            key_path = ?key_path,
            public_key = %secret_key.public(),
            "Generated and saved new secret key"
        );
        tracing::info!(
            "To reuse this key: export IROH_SECRET={}",
            hex::encode(key_bytes)
        );

        Ok(secret_key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn test_secret_key_persistence() -> Result<()> {
        let dir = tempdir()?;
        let data_dir = dir.path().to_path_buf();

        // First call generates a new key
        let key1 = load_or_generate_secret_key(&data_dir)?;

        // Second call loads the same key
        let key2 = load_or_generate_secret_key(&data_dir)?;

        assert_eq!(key1.public(), key2.public());

        Ok(())
    }

    #[test]
    fn test_parse_secret_key() -> Result<()> {
        let original = SecretKey::generate(&mut rand::rng());
        let hex_key = hex::encode(original.to_bytes());

        let parsed = parse_secret_key(&hex_key)?;
        assert_eq!(original.public(), parsed.public());

        Ok(())
    }

    #[test]
    fn test_parse_invalid_hex() {
        let result = parse_secret_key("not-hex");
        assert!(result.is_err());
    }

    #[test]
    fn test_parse_wrong_length() {
        let result = parse_secret_key("deadbeef"); // Only 4 bytes
        assert!(result.is_err());
    }
}
