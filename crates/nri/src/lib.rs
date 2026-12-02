//! NRI plugin support for kri.
//!
//! Plugins dial the runtime's NRI socket and register themselves
//! (`Runtime/RegisterPlugin`); the runtime then talks the plugin's
//! `Plugin` service over the same connection. This crate carries the
//! wire (ttrpc framing + protobuf), the plugin registry, and the
//! conversions to and from `kri_core`'s spec types. The state machine
//! only ever sees `kri_core::nri::Adjustment`.

pub mod conn;
pub mod convert;
pub mod manager;
pub mod wire;

/// The prost-generated NRI API types.
#[allow(clippy::pedantic, missing_docs)]
pub mod nri {
    include!(concat!(env!("OUT_DIR"), "/nri.pkg.api.v1alpha1.rs"));
}

pub use manager::Manager;
