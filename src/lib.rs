//! kri — the standalone CRI server.
//!
//! A thin wrapper: the gRPC adapter, the WebSocket streaming endpoints
//! and the `kri` binary. All decisions live in `kri-core`; every OS
//! effect lives in `kri-io`. With the default features off, this crate
//! contributes nothing and an embedding host talks to `kri-core`
//! directly.

pub mod server;

pub use kri_core as core;
#[cfg(feature = "server")]
pub use server::{CriServer, serve};
