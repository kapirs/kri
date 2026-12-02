//! The NRI extension seam: everything [`CriRuntime`](crate::CriRuntime)
//! needs from a Node Resource Interface integration, expressed in
//! runtime-native types. The wire protocol and its protobuf live in the
//! `kri-nri` crate; this module keeps protobuf out of the state machine.

use std::collections::BTreeMap;

use async_trait::async_trait;

use crate::spec::Container;
use crate::spec::Sandbox;

/// NRI lifecycle event numbers, matching the upstream `Event` enum. A
/// plugin subscribes with a bitmask over these.
pub mod event {
    pub const RUN_POD_SANDBOX: i32 = 1;
    pub const STOP_POD_SANDBOX: i32 = 2;
    pub const REMOVE_POD_SANDBOX: i32 = 3;
    pub const CREATE_CONTAINER: i32 = 4;
    pub const START_CONTAINER: i32 = 6;
    pub const STOP_CONTAINER: i32 = 10;
    pub const REMOVE_CONTAINER: i32 = 11;
}

/// One OCI hook a plugin asked to attach.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hook {
    pub path: String,
    pub args: Vec<String>,
    pub env: Vec<String>,
    /// Seconds; `None` is the runtime default.
    pub timeout: Option<i64>,
}

/// The hook stages an adjustment may fill.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Hooks {
    pub prestart: Vec<Hook>,
    pub create_runtime: Vec<Hook>,
    pub create_container: Vec<Hook>,
    pub start_container: Vec<Hook>,
    pub poststart: Vec<Hook>,
    pub poststop: Vec<Hook>,
}

/// A bind mount a plugin asked to add.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mount {
    pub source: String,
    pub destination: String,
    /// Raw mount options (`ro`, `rbind`, …) copied into the OCI spec.
    pub options: Vec<String>,
}

/// A device node a plugin asked to add.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Device {
    pub path: String,
    /// `c`, `b`, `u`, or `p`.
    pub kind: String,
    pub major: i64,
    pub minor: i64,
    pub permissions: String,
}

/// The resource limits a plugin asked to set; `None` fields are left
/// as configured by the kubelet.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Resources {
    pub memory_limit_bytes: Option<i64>,
    pub memory_swap_limit_bytes: Option<i64>,
    pub cpu_period: Option<i64>,
    pub cpu_quota: Option<i64>,
    pub cpu_shares: Option<i64>,
    pub cpuset_cpus: Option<String>,
    pub cpuset_mems: Option<String>,
}

/// A POSIX rlimit a plugin asked to add.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rlimit {
    pub kind: String,
    pub hard: u64,
    pub soft: u64,
}

/// Everything a plugin may change about a container being created.
/// Unsupported NRI adjustments (CDI devices, seccomp policy, namespace
/// rewrites, RDT, memory policy, io priority) are rejected at the wire
/// layer, so a present field here is always applicable.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Adjustment {
    pub annotations: BTreeMap<String, String>,
    pub env: Vec<(String, String)>,
    pub mounts: Vec<Mount>,
    pub devices: Vec<Device>,
    pub resources: Option<Resources>,
    pub sysctl: BTreeMap<String, String>,
    pub rlimits: Vec<Rlimit>,
    pub oom_score_adj: Option<i64>,
    pub hooks: Option<Hooks>,
    /// Extra argv appended to the container command.
    pub args: Vec<String>,
}

/// The NRI integration behind a [`CriRuntime`](crate::CriRuntime). All
/// methods are advisory from the state machine's point of view: an
/// absent integration, an unsubscribed event, or a failed plugin call
/// simply means "no adjustment".
#[async_trait]
pub trait Nri: Send + Sync {
    /// Whether any registered plugin subscribes to `event`.
    fn subscribed(&self, event: i32) -> bool;

    /// Collect the adjustments for a container being created. A failed
    /// or timed-out plugin call yields `None` and the container is
    /// created unadjusted (the upstream default failure policy).
    async fn adjust(&self, pod: &Sandbox, container: &Container) -> Option<Adjustment>;

    /// Relay a lifecycle event; best-effort, never blocks pod or
    /// container operations on plugin errors.
    fn notify(&self, event: i32, pod: &Sandbox, container: Option<&Container>);
}

/// Apply an adjustment to a container spec. Plugin values are merged
/// onto the kubelet's configuration: annotations, sysctls and env are
/// additive, resources overwrite per field.
pub fn apply(container: &mut Container, adj: Adjustment) {
    container.annotations.extend(adj.annotations);
    container.sysctls.extend(adj.sysctl);
    for (key, value) in adj.env {
        container.env.insert(key, value);
    }
    for mount in adj.mounts {
        container.mounts.push(crate::spec::Mount {
            host_path: mount.source,
            container_path: mount.destination,
            readonly: mount.options.iter().any(|o| o == "ro"),
            propagation: crate::spec::Propagation::Private,
            recursive_read_only: false,
            image: None,
        });
    }
    for device in adj.devices {
        container.devices.push(crate::spec::LinuxDevice {
            path: device.path,
            kind: device.kind,
            major: device.major,
            minor: device.minor,
        });
    }
    if let Some(resources) = adj.resources {
        let apply = |slot: &mut i64, value: Option<i64>| {
            if let Some(value) = value {
                *slot = value;
            }
        };
        apply(
            &mut container.memory_limit_bytes,
            resources.memory_limit_bytes,
        );
        apply(
            &mut container.memory_swap_limit_bytes,
            resources.memory_swap_limit_bytes,
        );
        apply(&mut container.cpu_period, resources.cpu_period);
        apply(&mut container.cpu_quota, resources.cpu_quota);
        apply(&mut container.cpu_shares, resources.cpu_shares);
        if let Some(value) = resources.cpuset_cpus {
            container.cpuset_cpus = value;
        }
        if let Some(value) = resources.cpuset_mems {
            container.cpuset_mems = value;
        }
    }
    for rlimit in adj.rlimits {
        container.rlimits.push(crate::spec::Rlimit {
            r#type: rlimit.kind,
            hard: rlimit.hard,
            soft: rlimit.soft,
        });
    }
    if let Some(value) = adj.oom_score_adj {
        container.oom_score_adj = value;
    }
    if let Some(hooks) = adj.hooks {
        let to_spec = |hook: Hook| crate::spec::Hook {
            path: hook.path,
            args: hook.args,
            env: hook.env,
            timeout: hook.timeout,
        };
        let mut add = |stage: &str, list: Vec<Hook>| {
            for hook in list {
                container.hooks.push((stage.to_owned(), to_spec(hook)));
            }
        };
        add("preStart", hooks.prestart);
        add("createRuntime", hooks.create_runtime);
        add("createContainer", hooks.create_container);
        add("startContainer", hooks.start_container);
        add("postStart", hooks.poststart);
        add("postStop", hooks.poststop);
    }
    container.argv.extend(adj.args);
}
