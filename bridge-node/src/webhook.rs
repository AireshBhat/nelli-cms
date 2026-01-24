//! Webhook handler for ingesting external content.
//!
//! This module provides:
//! - Generic webhook endpoint for receiving JSON payloads
//! - HMAC signature verification (optional, using SHA-256)
//! - Normalization of payloads into `ContentUpdate` structs

use crate::node::BridgeState;
use axum::{
    body::Bytes,
    extract::State,
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
    routing::{get, post},
    Json, Router,
};
use common::{BlobReference, ContentUpdate};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::sync::Arc;
use tracing::{debug, error, info, warn};

type HmacSha256 = Hmac<Sha256>;

/// Build the Axum router with webhook endpoints.
pub fn build_router(state: Arc<BridgeState>) -> Router {
    Router::new()
        .route("/health", get(health_check))
        .route("/webhook", post(handle_webhook))
        .route("/webhook/{source}", post(handle_webhook_with_source))
        .with_state(state)
}

/// Health check endpoint.
async fn health_check() -> &'static str {
    "OK"
}

/// Generic webhook payload structure.
///
/// This is designed to be flexible enough to accept payloads from
/// various sources (Telegram, Discord, custom integrations, etc.)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebhookPayload {
    /// The source of the content (e.g., "telegram", "discord").
    /// If not provided, defaults to "unknown".
    #[serde(default = "default_source")]
    pub source: String,

    /// The original ID from the source system.
    pub external_id: String,

    /// The alias of the author (display name).
    #[serde(default)]
    pub author_alias: String,

    /// The text content of the message/post.
    #[serde(default)]
    pub text_content: String,

    /// URLs of media attachments to download and store.
    #[serde(default)]
    pub attachment_urls: Vec<AttachmentInfo>,

    /// Unix timestamp in seconds. If not provided, uses current time.
    #[serde(default = "current_timestamp")]
    pub timestamp: i64,

    /// Optional HMAC signature for verification (hex-encoded).
    #[serde(skip)]
    pub signature: Option<String>,
}

fn default_source() -> String {
    "unknown".to_string()
}

fn current_timestamp() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Information about a media attachment.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttachmentInfo {
    /// URL to download the attachment from.
    pub url: String,

    /// MIME type of the attachment (e.g., "image/jpeg").
    #[serde(default = "default_mime_type")]
    pub mime_type: String,
}

fn default_mime_type() -> String {
    "application/octet-stream".to_string()
}

/// Response from the webhook endpoint.
#[derive(Debug, Serialize)]
pub struct WebhookResponse {
    pub success: bool,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub blob_hashes: Option<Vec<String>>,
}

/// Handle webhook with source in URL path.
async fn handle_webhook_with_source(
    State(state): State<Arc<BridgeState>>,
    axum::extract::Path(source): axum::extract::Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> impl IntoResponse {
    // Parse payload first, then override source from URL
    let mut payload: WebhookPayload = match serde_json::from_slice(&body) {
        Ok(p) => p,
        Err(e) => {
            warn!(?e, "Failed to parse webhook payload");
            return (
                StatusCode::BAD_REQUEST,
                Json(WebhookResponse {
                    success: false,
                    message: format!("Invalid JSON: {}", e),
                    content_path: None,
                    blob_hashes: None,
                }),
            );
        }
    };

    // Override source from URL path
    payload.source = source;

    process_webhook(state, headers, body, payload).await
}

/// Handle generic webhook POST request.
async fn handle_webhook(
    State(state): State<Arc<BridgeState>>,
    headers: HeaderMap,
    body: Bytes,
) -> impl IntoResponse {
    // Parse the JSON payload
    let payload: WebhookPayload = match serde_json::from_slice(&body) {
        Ok(p) => p,
        Err(e) => {
            warn!(?e, "Failed to parse webhook payload");
            return (
                StatusCode::BAD_REQUEST,
                Json(WebhookResponse {
                    success: false,
                    message: format!("Invalid JSON: {}", e),
                    content_path: None,
                    blob_hashes: None,
                }),
            );
        }
    };

    process_webhook(state, headers, body, payload).await
}

/// Process the webhook payload after parsing.
async fn process_webhook(
    state: Arc<BridgeState>,
    headers: HeaderMap,
    body: Bytes,
    payload: WebhookPayload,
) -> (StatusCode, Json<WebhookResponse>) {
    debug!(?payload.source, ?payload.external_id, "Processing webhook");

    // Verify HMAC signature if webhook secret is configured
    if let Some(ref secret) = state.webhook_secret {
        match verify_signature(&headers, &body, secret) {
            Ok(true) => debug!("HMAC signature verified"),
            Ok(false) => {
                warn!("HMAC signature verification failed");
                return (
                    StatusCode::UNAUTHORIZED,
                    Json(WebhookResponse {
                        success: false,
                        message: "Invalid signature".to_string(),
                        content_path: None,
                        blob_hashes: None,
                    }),
                );
            }
            Err(e) => {
                warn!(?e, "Error verifying signature");
                return (
                    StatusCode::UNAUTHORIZED,
                    Json(WebhookResponse {
                        success: false,
                        message: format!("Signature verification error: {}", e),
                        content_path: None,
                        blob_hashes: None,
                    }),
                );
            }
        }
    }

    // Download and store attachments as blobs
    let attachments = match download_attachments(&state.store, &payload.attachment_urls).await {
        Ok(refs) => refs,
        Err(e) => {
            error!(?e, "Failed to download attachments");
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(WebhookResponse {
                    success: false,
                    message: format!("Failed to download attachments: {}", e),
                    content_path: None,
                    blob_hashes: None,
                }),
            );
        }
    };

    let blob_hashes: Vec<String> = attachments.iter().map(|b| b.hash.to_string()).collect();

    // Normalize into ContentUpdate
    let content_update = ContentUpdate {
        source: payload.source.clone(),
        external_id: payload.external_id.clone(),
        author_alias: payload.author_alias,
        text_content: payload.text_content,
        attachments,
        timestamp: payload.timestamp,
    };

    // Generate the path for the Pending DB
    let content_path = format!(
        "pending/{}/{}",
        content_update.source, content_update.timestamp
    );

    info!(
        path = %content_path,
        attachments = blob_hashes.len(),
        "Content update ready for Pending DB"
    );

    // TODO: Write to Pending DB via iroh-docs (Task 5)
    // TODO: Trigger gossip notification (Task 6)

    (
        StatusCode::OK,
        Json(WebhookResponse {
            success: true,
            message: "Webhook processed successfully".to_string(),
            content_path: Some(content_path),
            blob_hashes: if blob_hashes.is_empty() {
                None
            } else {
                Some(blob_hashes)
            },
        }),
    )
}

/// Verify HMAC-SHA256 signature from webhook request.
///
/// Looks for signature in these headers (in order):
/// - `X-Hub-Signature-256` (GitHub style)
/// - `X-Signature` (Generic)
///
/// The signature should be hex-encoded, optionally prefixed with `sha256=`.
fn verify_signature(headers: &HeaderMap, body: &[u8], secret: &[u8]) -> anyhow::Result<bool> {
    // Try different header names
    let signature_header = headers
        .get("X-Hub-Signature-256")
        .or_else(|| headers.get("X-Signature"))
        .and_then(|v| v.to_str().ok());

    let signature_hex = match signature_header {
        Some(sig) => sig.strip_prefix("sha256=").unwrap_or(sig),
        None => return Ok(false), // No signature header present
    };

    let expected_signature =
        hex::decode(signature_hex).map_err(|e| anyhow::anyhow!("Invalid hex signature: {}", e))?;

    // Compute HMAC
    let mut mac = HmacSha256::new_from_slice(secret)
        .map_err(|e| anyhow::anyhow!("Invalid HMAC key: {}", e))?;
    mac.update(body);

    // Verify (constant-time comparison)
    match mac.verify_slice(&expected_signature) {
        Ok(()) => Ok(true),
        Err(_) => Ok(false),
    }
}

/// Download attachments from URLs and store them as blobs.
async fn download_attachments(
    store: &iroh_blobs::store::mem::MemStore,
    attachments: &[AttachmentInfo],
) -> anyhow::Result<Vec<BlobReference>> {
    let mut references = Vec::with_capacity(attachments.len());

    for attachment in attachments {
        debug!(url = %attachment.url, "Downloading attachment");

        // Download the file
        let response = reqwest::get(&attachment.url)
            .await
            .map_err(|e| anyhow::anyhow!("Failed to download {}: {}", attachment.url, e))?;

        if !response.status().is_success() {
            return Err(anyhow::anyhow!(
                "Failed to download {}: HTTP {}",
                attachment.url,
                response.status()
            ));
        }

        // Get content length if available
        let size = response.content_length().unwrap_or(0);

        // Read all bytes
        let bytes = response
            .bytes()
            .await
            .map_err(|e| anyhow::anyhow!("Failed to read response body: {}", e))?;

        // Store as blob using the new API
        let tag = store.add_bytes(bytes).await?;

        debug!(
            hash = %tag.hash,
            mime_type = %attachment.mime_type,
            "Attachment stored as blob"
        );

        references.push(BlobReference {
            mime_type: attachment.mime_type.clone(),
            hash: tag.hash,
            size,
        });
    }

    Ok(references)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_webhook_payload_defaults() {
        let json = r#"{"external_id": "123"}"#;
        let payload: WebhookPayload = serde_json::from_str(json).unwrap();

        assert_eq!(payload.source, "unknown");
        assert!(payload.timestamp > 0);
        assert!(payload.attachment_urls.is_empty());
    }

    #[test]
    fn test_hmac_verification() {
        let secret = b"test-secret";
        let body = b"test body content";

        // Compute expected signature
        let mut mac = HmacSha256::new_from_slice(secret).unwrap();
        mac.update(body);
        let signature = hex::encode(mac.finalize().into_bytes());

        // Test with X-Hub-Signature-256 header
        let mut headers = HeaderMap::new();
        headers.insert(
            "X-Hub-Signature-256",
            format!("sha256={}", signature).parse().unwrap(),
        );

        assert!(verify_signature(&headers, body, secret).unwrap());

        // Test with wrong signature
        headers.insert("X-Hub-Signature-256", "sha256=deadbeef".parse().unwrap());
        assert!(!verify_signature(&headers, body, secret).unwrap());
    }

    #[test]
    fn test_content_update_normalization() {
        let payload = WebhookPayload {
            source: "telegram".to_string(),
            external_id: "msg123".to_string(),
            author_alias: "Alice".to_string(),
            text_content: "Hello, world!".to_string(),
            attachment_urls: vec![],
            timestamp: 1704067200,
            signature: None,
        };

        let content_update = ContentUpdate {
            source: payload.source,
            external_id: payload.external_id,
            author_alias: payload.author_alias,
            text_content: payload.text_content,
            attachments: vec![],
            timestamp: payload.timestamp,
        };

        assert_eq!(content_update.source, "telegram");
        assert_eq!(content_update.external_id, "msg123");
    }
}
