//! kri — a CRI runtime in Rust that runs OCI containers with crun.
//!
//! There is no service manager and no systemd unit: the runtime writes an
//! OCI 1.0.2 bundle for each container, forks crun directly, and supervises
//! the child process in memory so ContainerStatus can report a real PID and
//! exit code. Pod networking is applied imperatively with ip/nsenter argv
//! commands; IPAM is deterministic. The CRI RuntimeService and ImageService
//! are served over a unix socket using the generated k8s-cri v1 types.
//!
//! The optional client feature exposes a small Rust CRI client that can
//! talk to any CRI runtime over a unix socket.

#![recursion_limit = "256"]
#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

pub mod engine;
pub mod exec;
pub mod grpc;
pub mod identity;
pub mod interface;
pub mod network;
pub mod oci;
pub mod portforward;
pub mod stats;

#[cfg(feature = "client")]
pub mod client;

pub use engine::{CrunCriEngine, DEFAULT_CRUN_BIN, reap_loop};
pub use grpc::{CriGrpcService, serve, serve_socket};
pub use interface::{
    Container, CriAuth, CriEngine, CriError, IdMapping, Mount, OciMount, Plan, Port, Rlimit,
    SeccompPolicy, SelinuxOptions, Step, Verb, Workload, default_read_only_rootfs,
};
pub use network::{
    CriConfig, DEFAULT_BRIDGE, DEFAULT_CONFIG_PATH, DEFAULT_GATEWAY, DEFAULT_IP_BIN,
    DEFAULT_IP_END, DEFAULT_IP_START, DEFAULT_NSENTER_BIN, DEFAULT_SUBNET, Ipam, NetworkConfig,
    Subnet, bridge_add, bridge_addr_add, bridge_exists, bridge_up, netns_addr_add,
    netns_default_route, netns_link_up, netns_lo_up, nsenter_ip, veth_add, veth_attach_bridge,
    veth_del, veth_move_netns, veth_names, veth_up_host,
};
pub use oci::{BundleFiles, render_config, short_id_name, write_bundle};

/// Lifecycle state of a container as reported by ContainerStatus.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContainerStateSnapshot {
    Created,
    Running,
    Exited,
}
