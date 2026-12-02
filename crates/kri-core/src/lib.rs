//! kri-core — the CRI state machine.
//!
//! Every CRI v1 semantic as a pure decision over an abstract IO layer
//! ([`RuntimeIo`]): which call is legal in which phase, which OCI bundle
//! a request becomes, which address a pod gets, which signal a stop
//! sends. No sockets, no processes, no transport — so the whole contract
//! is testable on any OS with a scripted IO implementation, and an
//! embedding host can run the state machine in-process without gRPC.

#![recursion_limit = "256"]
#![allow(unused_qualifications)]
// Several public methods are async for shape (the gRPC adapter and the
// embedded host call them uniformly) though their bodies are sync. The
// lint only exists on nightly clippy; allow unknown lints for stable.
#![allow(unknown_lints)]
#![allow(clippy::unused_async_trait_impl)]
#![allow(clippy::unused_async)]
#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

pub use k8s_cri as cri;

pub mod convert;
pub mod error;
pub mod identity;
pub mod io;
pub mod ipam;
pub mod logs;
pub mod nri;
pub mod oci;
pub mod runtime;
pub mod spec;
pub mod state;

pub use error::{Code, CriError};
pub use io::RuntimeIo;
pub use ipam::{Ipam, NetworkSettings, Subnet};
pub use oci::{Bundle, BundleFile};
pub use runtime::{Config, CriRuntime, StreamSession, now_nanos};
pub use spec::{
    ApparmorPolicy, Container, IdMapping, LinuxDevice, Mount, Namespace, OciMount, Port,
    Propagation, Rlimit, Sandbox, SeccompPolicy, SelinuxOptions,
};
pub use state::{ContainerPhase, ContainerRecord, SandboxPhase, SandboxRecord};
