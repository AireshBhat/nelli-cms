# technical.md

## 1. System Overview

The **Unified Publishing App** represents a paradigm shift from traditional Client-Server Content Management Systems (CMS) to a **Local-First, Peer-to-Peer (P2P)** architecture.

The system shifts the "center of gravity" from the cloud to the edge. It aggregates content from Web 2.0 sources (via headless Bridge Nodes), consolidates it into a local repository governed by a cryptographic Web of Trust (WoT), and projects the approved state to the public web via a Gateway Node. The core design philosophy prioritizes **connectivity between trusted peers** over the global content namespace approach typical of legacy P2P networks.

## 2. Core Primitives (The Iroh Stack)

The architecture is built strictly upon the Iroh protocol stack, utilizing four specific primitives to handle distinct distributed system requirements:

### 2.1 Connectivity: `iroh-net` & MagicSocket

Legacy P2P struggles with NATs and dynamic IPs. We utilize **MagicSocket** to establish resilient connections. It attempts direct UDP hole-punching (STUN) and seamlessly falls back to DERP relays if direct connections fail.

* **Protocol:** QUIC (Quick UDP Internet Connections).
* **Benefit:** Prevents head-of-line blocking via native multiplexing, allowing heavy media streams and light metadata updates to coexist on one connection.

### 2.2 State Synchronization: `iroh-docs` (Willow Protocol)

We reject SQL in favor of **iroh-docs**, which implements the Willow Protocol for 3-dimensional, conflict-free data storage.

* **Data Model:** entries are defined by `(Path, Author, Timestamp)`.
* **Conflict Resolution:** Deterministic resolution. If two authors write to the same path, the system retains both or resolves via the timestamp, eliminating "merge conflicts".

### 2.3 Large Asset Storage: `iroh-blobs`

While `iroh-docs` handles metadata (kilobytes), **iroh-blobs** handles binary assets (images/video).

* **Addressing:** Content-Addressed via BLAKE3 hashes.
* **Security:** Uses **Verified Streaming**. The receiver calculates the hash incrementally during transfer; if the stream does not match the hash recorded in `iroh-docs`, the connection is terminated immediately.

### 2.4 Signaling: `iroh-gossip`

To ensure real-time responsiveness, **iroh-gossip** creates a broadcast overlay tree. It signals peers when new data is available in `iroh-docs`, triggering sync events in milliseconds.

## 3. Protocol Identification (ALPN Strategy)

The system uses **Application-Layer Protocol Negotiation (ALPN)** to multiplex multiple protocols over a single QUIC connection. All protocols within the nelli ecosystem follow a unified naming convention for brand consistency and interoperability.

### 3.1 ALPN Format

```
/nelli/<service>/<major>.<minor>
```

This format is inspired by iroh's convention (`/iroh-qad/0`) and QUIC working group best practices, providing:

* **Brand Identity:** The `/nelli` prefix establishes a clear namespace for all nellitheertha protocols.
* **Service Multiplexing:** Different protocols (authentication, content sync, gossip) coexist on the same transport.
* **Version Evolution:** Semantic versioning enables graceful protocol upgrades.

### 3.2 Protocol Registry

| ALPN Identifier | Layer | Description |
|-----------------|-------|-------------|
| `/nelli/wot/1.0` | Security | Web of Trust authentication handshake. Must be negotiated first. |
| `/nelli/cms/1.0` | Data | Content synchronization (wraps `iroh-docs` for Pending/Approved DBs). |
| `/nelli/gossip/1.0` | Signaling | Real-time update notifications (wraps `iroh-gossip`). |
| `/nelli/blobs/1.0` | Transfer | Large binary asset streaming (wraps `iroh-blobs`). |

### 3.3 Protocol Negotiation Flow

```
Client                              Server
  |                                    |
  |--- QUIC ClientHello -------------->|  (Advertises: /nelli/wot/1.0)
  |<-- QUIC ServerHello ---------------|  (Selects: /nelli/wot/1.0)
  |                                    |
  |--- WoT Auth Request -------------->|  (Presents PublicKey)
  |<-- WoT Auth Response --------------|  (Grants/Denies)
  |                                    |
  |--- Open Stream (CMS) ------------->|  (ALPN: /nelli/cms/1.0)
  |<-- iroh-docs Sync ---------------->|
```

### 3.4 Versioning Policy

* **Minor Increment (e.g., 1.0 → 1.1):** Backward-compatible additions (new optional fields, new message types that can be ignored).
* **Major Increment (e.g., 1.0 → 2.0):** Breaking changes requiring protocol migration.

Nodes should support multiple ALPN versions during transition periods to enable rolling upgrades.

## 4. Message Framing Strategy

All custom protocols within the nelli ecosystem use the **Iroh message framing pattern** for type-safe, efficient inter-node communication. This strategy is adopted from Iroh's relay protocol implementation and provides a robust foundation for protocol state machines.

### 4.1 Design Rationale

Traditional byte-stream protocols require careful manual parsing and are prone to framing errors. The Iroh pattern solves this by:

1. **Length-Delimited Transport:** Using `LengthDelimitedCodec` to automatically handle message boundaries
2. **Tagged Frame Types:** Each message begins with a varint-encoded type tag
3. **Compact Serialization:** Using `postcard` for efficient binary encoding of Rust types
4. **Protocol State Validation:** The reader specifies which frame types are valid at each protocol state

### 4.2 Frame Structure

```
┌─────────────────────────────────────────────────────────┐
│                    Transport Layer                       │
│  ┌─────────────┬─────────────────────────────────────┐  │
│  │ Length (u32)│           Frame Data                │  │
│  │  (4 bytes)  │                                     │  │
│  └─────────────┴─────────────────────────────────────┘  │
│                                                          │
│                    Frame Data Layout                     │
│  ┌─────────────┬─────────────────────────────────────┐  │
│  │ FrameType   │       Postcard-Serialized           │  │
│  │  (varint)   │            Payload                  │  │
│  │ (1-4 bytes) │                                     │  │
│  └─────────────┴─────────────────────────────────────┘  │
└─────────────────────────────────────────────────────────┘
```

### 4.3 Frame Type Registry

All nelli protocols share a unified `FrameType` enum to prevent ID conflicts:

| Range | Category | Frame Types |
|-------|----------|-------------|
| 0-9 | WoT Handshake | `WotChallenge`, `WotAuth`, `WotConfirm`, `WotDeny` |
| 10-19 | CMS Sync | `SyncRequest`, `SyncAck`, `ContentUpdate`, `Tombstone` |
| 20-29 | Gossip | `NewDataSignal`, `PeerAnnounce` |
| 30-39 | Blob Transfer | `BlobRequest`, `BlobChunk`, `BlobComplete` |

### 4.4 Protocol Flow Example: WoT Handshake

```
Client                                Server
  │                                      │
  │◄──── WotChallenge ──────────────────│  (Server sends 16-byte challenge)
  │                                      │
  │───── WotAuth ───────────────────────►│  (Client signs challenge + PublicKey)
  │                                      │
  │◄──── WotConfirm/WotDeny ────────────│  (Server validates signature + ACL)
  │                                      │
```

The server's `read_frame` call specifies `expected_types: &[FrameType::WotAuth]`, ensuring protocol violations are detected immediately.

### 4.5 Benefits

| Benefit | Description |
|---------|-------------|
| **Type Safety** | Compile-time guarantees via the `Frame` trait |
| **Protocol Enforcement** | `expected_types` validation prevents invalid state transitions |
| **Efficiency** | Postcard + varint achieves near-optimal wire format |
| **Debuggability** | Frame type tags make packet captures readable |
| **Extensibility** | New frame types can be added without breaking existing code |

### 4.6 Comparison with MessagePack

While `iroh-docs` entries use MessagePack (via `rmp-serde`), the framing layer uses `postcard` because:

* **Frame headers are tiny:** Varint tags (1 byte) vs MessagePack type markers
* **No schema ambiguity:** Postcard serializes Rust types directly without intermediate format
* **Smaller payloads:** Postcard typically produces 10-30% smaller output for structured data

**Rule:** Use MessagePack for `iroh-docs` document entries (for Willow compatibility). Use Postcard for frame payloads on custom QUIC streams.

## 5. Network Topology & Node Roles

The system employs a **Hub-and-Spoke Trust Model**, where the User Node is the sovereign authority and other nodes act as delegates.

| Node Type | Role | Capabilities | Implementation Context |
| --- | --- | --- | --- |
| **User Node** | **The Sovereign** | **Full R/W** access to all namespaces. Holds the Master Secret Key. | Admin interface. Manages the Trust Registry and approves content. |
| **Bridge Node** | **Ingress** | **Restricted Write** (Pending DB only). **Read-Only** (Trust Registry). | Headless Rust binary (Axum). Translates Web2 webhooks (Telegram/WhatsApp) to Iroh updates. |
| **Gateway Node** | **Egress** | **Read-Only** (Approved DB & Trust Registry). | Public HTTP Server. Renders static HTML using Askama templates. |
| **Relay** | **Infrastructure** | **Packet-Blind** Forwarding. | Ensures connectivity when direct P2P links are impossible (e.g., symmetric NATs). |

## 6. Data Architecture

The system relies on a **Namespace Separation Strategy** to secure the publishing pipeline. We utilize two distinct `iroh-docs` Documents.

### 5.1 Schema Definitions

**1. The Pending DB (Ingest Buffer)**

* **Access:** Writable by Bridge Nodes.
* **Content:** Raw, unverified updates normalized into the `ContentUpdate` struct.
* **Pathing:** `pending/<source>/<timestamp>` (e.g., `pending/telegram/1704662400`).
* **Consistency:** Eventual (Append-Only).

**2. The Approved DB (Public State)**

* **Access:** Writable *only* by the User Node (Admin). Readable by Gateway.
* **Content:** Sanitized, published posts.
* **Pathing:** `posts/<year>/<slug>` (e.g., `posts/2024/01/update-001`).
* **Consistency:** Strong/Curated.

### 5.2 The Data Lifecycle

1. **Ingest:** A Bridge Node receives a webhook, downloads attachments into `iroh-blobs` (generating a BLAKE3 hash), and writes a `ContentUpdate` struct to the **Pending DB**.
2. **Sync:** `iroh-gossip` triggers the User Node to sync the Pending DB.
3. **Review:** The User edits the content locally.
4. **Atomic Move (Logical):**
* User writes the approved content to the **Approved DB** (signed with Admin key).
* User writes a "tombstone" (deletion marker) to the entry in the **Pending DB**.


5. **Publish:** The Gateway syncs the **Approved DB** and serves the content.

### 5.3 Data Structures

Updates are normalized into the following Rust structure before storage:

```rust
pub struct ContentUpdate {
    pub source: String,       // e.g., "telegram"
    pub external_id: String,  // Origin ID
    pub author_alias: String, 
    pub text_content: String,
    pub attachments: Vec<BlobReference>, // Links to iroh-blobs
    pub timestamp: i64,
}

```

## 7. Security Model: The Web of Trust (WoT)

Identity is anchored in **Ed25519 Public Keys** (Node IDs). Authorization is handled via a distributed Access Control List (ACL) stored in `iroh-docs`, preventing reliance on central auth providers.

### 6.1 The Trust Registry

A specialized document maps Node IDs to `SystemRole` enums (`Admin`, `Ingress`, `Egress`, `Revoked`). Only the User Node has the capability to write to this registry.

### 6.2 Connection Middleware (`WoTAuthHandler`)

Security is enforced at the connection layer using Iroh's `ProtocolHandler` trait.

1. **Intercept:** All incoming QUIC connections on the custom ALPN (`/nelli/wot/1.0`) are intercepted.
2. **Verify:** The middleware extracts the remote `PublicKey`.
3. **Lookup:** It checks the local Trust Registry replica.
4. **Decision:**
* If `Authorized`: Hand off to `iroh-docs` sync protocol.
* If `Revoked/Unknown`: Terminate connection immediately (Error 403).



This effectively mitigates **Sybil Attacks**, as unauthorized nodes cannot reach the application logic to exhaust resources.

### 6.3 Threat Mitigation

* **Rogue Bridge Node:** If a bridge is compromised, it can only spam the **Pending DB**. It cannot deface the public site (Approved DB) because it lacks the write capability for that namespace. The User simply revokes the Bridge ID in the Trust Registry.
* **Confused Deputy:** Namespace separation ensures that write permissions do not bleed between Ingest and Publish layers.

## 8. Key Technical Decisions & Trade-offs

### 7.1 Rust & Axum

The system logic is implemented in Rust using the Tokio runtime and Axum web framework. This ensures memory safety and optimal performance for the asynchronous tasks required by `iroh-net` (handling concurrent QUIC streams) and `iroh-gossip`.

### 7.2 Rendering Strategy

We utilize **On-Demand Rendering with Caching**. The Gateway queries the local `iroh-docs` replica upon HTTP request. If blobs (images) are missing locally, they are fetched lazily via `iroh-bytes` from the User or Bridge nodes. This balances content freshness with storage efficiency.

### 7.3 Local-First Resilience

The architecture prioritizes **Partition Tolerance**. If the User Node goes offline:

* **Ingress:** Bridges continue queuing data locally.
* **Egress:** Gateway continues serving the last known state.
* **Recovery:** Automatic reconciliation occurs via `iroh-docs` set reconciliation when the User returns online, ensuring zero data loss.