# Nelli CMS

A Unified Publishing App built with a Local-First, Peer-to-Peer (P2P) architecture using the Iroh stack.

## Architecture

The system uses a Hub-and-Spoke Trust Model:
- **User Node**: The Sovereign authority.
- **Bridge Node**: Ingress (Web2 webhooks).
- **Gateway Node**: Egress (Public HTTP).

## Tech Stack

- **Language**: Rust
- **Networking**: [Iroh](https://iroh.computer/) (net, blobs, docs, gossip)
- **Web**: Axum
- **Templates**: Askama
