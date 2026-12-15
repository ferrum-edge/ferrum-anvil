//! Deterministic fault fixtures and ephemeral PKI for Anvil tests and the
//! local failure lab.
//!
//! This crate is lab/test-only. Release builds of the desktop app and CLI do
//! not depend on it (verified by the release artifact check).

pub mod dns;
pub mod dtls;
pub mod early_data;
pub mod gate;
pub mod gateway_idp;
pub mod gateway_pki;
pub mod goaway;
pub mod grpc;
pub mod grpc_web;
pub mod h2_refuse;
pub mod h3raw;
pub mod h3server;
pub mod hbone;
pub mod http;
pub mod http1_only;
pub mod idp;
pub mod lab_streams;
pub mod ldap;
pub mod log;
pub mod mcp;
pub mod mesh_pki;
pub mod pki;
pub mod policy;
mod ports;
pub mod proxy_protocol;
pub mod raw;
pub mod replay_guard;
pub mod streams;
pub mod tlsserver;
pub mod workload_api;
pub mod ws_deflate;

pub use log::{GroundTruth, GroundTruthLog};
pub use pki::LabPki;
pub use tlsserver::{ClientAuth, TlsServerOptions};

/// Install the rustls provider for fixture servers (idempotent).
pub fn init() {
    // Deprecated in rustls 0.23.48 (no post-quantum key exchange in *ring*);
    // the fixtures keep *ring*, as Anvil's TLS clients do.
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
}
