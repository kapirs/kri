//! Conversion between the runtime-native spec types and the NRI
//! protobuf types. Unsupported NRI adjustment fields (CDI devices,
//! seccomp policy, namespace rewrites, RDT, memory policy, io
//! priority, net devices, scheduler) are dropped with a warning: a
//! plugin asking for them cannot be honored here.

use std::collections::HashMap;

use crate::nri as pb;
use kri_core::nri as seam;
use kri_core::spec as rs;

/// Runtime name/version reported to plugins in `Configure`.
pub const RUNTIME_NAME: &str = "kri";

/// Convert a resolved sandbox into the NRI `PodSandbox`.
#[must_use]
pub fn pod(pod: &rs::Sandbox) -> pb::PodSandbox {
    pb::PodSandbox {
        id: pod.id.clone(),
        name: pod.name.clone(),
        uid: pod.uid.clone(),
        namespace: pod.namespace.clone(),
        labels: pod.labels.clone().into_iter().collect(),
        annotations: pod.annotations.clone().into_iter().collect(),
        runtime_handler: pod.runtime_handler.clone(),
        linux: Some(pb::LinuxPodSandbox {
            cgroup_parent: pod.cgroup_parent.clone(),
            ..Default::default()
        }),
        // The pause pid is an OCI id, not a host pid; plugins that need
        // a real pid cannot get one through NRI v1 emulation here.
        pid: 0,
        ips: pod.ip.map_or_else(Vec::new, |ip| vec![ip.to_string()]),
    }
}

/// Convert a resolved container into the NRI `Container`.
#[must_use]
pub fn container(container: &rs::Container) -> pb::Container {
    pb::Container {
        id: container.id.clone(),
        pod_sandbox_id: container.sandbox_id.clone(),
        name: container.name.clone(),
        state: pb::ContainerState::ContainerCreated as i32,
        labels: container.labels.clone().into_iter().collect(),
        annotations: container.annotations.clone().into_iter().collect(),
        args: container.argv.clone(),
        env: container
            .env
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect(),
        mounts: container
            .mounts
            .iter()
            .map(|m| pb::Mount {
                destination: m.container_path.clone(),
                r#type: "bind".to_owned(),
                source: m.host_path.clone(),
                options: {
                    let mut opts = vec!["rbind".to_owned()];
                    if m.readonly {
                        opts.push("ro".to_owned());
                    }
                    opts
                },
            })
            .collect(),
        hooks: Some(pb::Hooks::default()),
        linux: Some(pb::LinuxContainer {
            namespaces: Vec::new(),
            devices: container
                .devices
                .iter()
                .map(|d| pb::LinuxDevice {
                    path: d.path.clone(),
                    r#type: d.kind.clone(),
                    major: d.major,
                    minor: d.minor,
                    ..Default::default()
                })
                .collect(),
            resources: Some(linux_resources(container)),
            oom_score_adj: None,
            cgroups_path: container.cgroup_path.clone(),
            io_priority: None,
            seccomp_profile: None,
            seccomp_policy: None,
            sysctl: container.sysctls.clone().into_iter().collect(),
            net_devices: HashMap::new(),
            scheduler: None,
            rdt: None,
        }),
        pid: 0,
        rlimits: container
            .rlimits
            .iter()
            .map(|r| pb::PosixRlimit {
                r#type: r.r#type.clone(),
                hard: r.hard,
                soft: r.soft,
            })
            .collect(),
        created_at: 0,
        started_at: 0,
        finished_at: 0,
        exit_code: 0,
        status_reason: String::new(),
        status_message: String::new(),
        cdi_devices: Vec::new(),
        user: Some(pb::User {
            uid: u32::try_from(container.run_as_user.unwrap_or_default()).unwrap_or(0),
            gid: u32::try_from(container.run_as_group.unwrap_or_default()).unwrap_or(0),
            additional_gids: container
                .supplemental_groups
                .iter()
                .map(|g| u32::try_from(*g).unwrap_or(0))
                .collect(),
        }),
        image: Some(pb::Image {
            name: container.image_ref.clone(),
            digest: container.image_digest_ref.clone(),
            config_digest: String::new(),
        }),
    }
}

fn linux_resources(container: &rs::Container) -> pb::LinuxResources {
    pb::LinuxResources {
        memory: Some(pb::LinuxMemory {
            limit: optional_i64(container.memory_limit_bytes),
            swap: optional_i64(container.memory_swap_limit_bytes),
            ..Default::default()
        }),
        cpu: Some(pb::LinuxCpu {
            shares: optional_u64(u64::try_from(container.cpu_shares).unwrap_or(0)),
            quota: optional_i64(container.cpu_quota),
            period: optional_u64(u64::try_from(container.cpu_period).unwrap_or(0)),
            cpus: container.cpuset_cpus.clone(),
            mems: container.cpuset_mems.clone(),
            ..Default::default()
        }),
        hugepage_limits: container
            .hugepage_limits
            .iter()
            .map(|(size, limit)| pb::HugepageLimit {
                page_size: size.clone(),
                limit: *limit,
            })
            .collect(),
        unified: container.unified.clone().into_iter().collect(),
        pids: Some(pb::LinuxPids {
            limit: container.pids_limit,
        }),
        blockio_class: None,
        rdt_class: None,
        devices: Vec::new(),
    }
}

fn optional_i64(v: i64) -> Option<pb::OptionalInt64> {
    if v == 0 {
        None
    } else {
        Some(pb::OptionalInt64 { value: v })
    }
}

fn optional_u64(v: u64) -> Option<pb::OptionalUInt64> {
    if v == 0 {
        None
    } else {
        Some(pb::OptionalUInt64 { value: v })
    }
}

/// Extract the supported resource fields of a plugin's resource
/// adjustment; `None` when nothing supported was set.
fn seam_resources(resources: &pb::LinuxResources) -> Option<seam::Resources> {
    let mut r = seam::Resources::default();
    if let Some(memory) = &resources.memory {
        if let Some(v) = memory.limit {
            r.memory_limit_bytes = Some(v.value);
        }
        if let Some(v) = memory.swap {
            r.memory_swap_limit_bytes = Some(v.value);
        }
    }
    if let Some(cpu) = &resources.cpu {
        if let Some(v) = cpu.quota {
            r.cpu_quota = Some(v.value);
        }
        if let Some(v) = cpu.period {
            r.cpu_period = Some(i64::try_from(v.value).unwrap_or(0));
        }
        if let Some(v) = cpu.shares {
            r.cpu_shares = Some(i64::try_from(v.value).unwrap_or(0));
        }
        if !cpu.cpus.is_empty() {
            r.cpuset_cpus = Some(cpu.cpus.clone());
        }
        if !cpu.mems.is_empty() {
            r.cpuset_mems = Some(cpu.mems.clone());
        }
    }
    (r != seam::Resources::default()).then_some(r)
}

/// Translate a plugin's `CreateContainer` adjustment into the runtime
/// seam type, dropping unsupported fields with a warning.
#[must_use]
pub fn adjustment(
    // Both ids only for the unsupported-field warnings.
    pod: &rs::Sandbox,
    container: &rs::Container,
    adj: &pb::ContainerAdjustment,
) -> seam::Adjustment {
    let mut out = seam::Adjustment {
        annotations: adj
            .annotations
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect(),
        env: adj
            .env
            .iter()
            .map(|kv| (kv.key.clone(), kv.value.clone()))
            .collect(),
        args: adj.args.clone(),
        ..Default::default()
    };
    for m in &adj.mounts {
        out.mounts.push(seam::Mount {
            source: m.source.clone(),
            destination: m.destination.clone(),
            options: m.options.clone(),
        });
    }
    for r in &adj.rlimits {
        out.rlimits.push(seam::Rlimit {
            kind: r.r#type.clone(),
            hard: r.hard,
            soft: r.soft,
        });
    }
    if let Some(linux) = &adj.linux {
        for d in &linux.devices {
            out.devices.push(seam::Device {
                path: d.path.clone(),
                kind: d.r#type.clone(),
                major: d.major,
                minor: d.minor,
                permissions: String::new(),
            });
        }
        if let Some(value) = linux.oom_score_adj {
            out.oom_score_adj = Some(value.value);
        }
        for (k, v) in &linux.sysctl {
            out.sysctl.insert(k.clone(), v.clone());
        }
        if let Some(resources) = &linux.resources {
            let resources = seam_resources(resources);
            if resources.is_some() {
                out.resources = resources;
            }
        }
        if [
            linux.io_priority.is_some(),
            linux.seccomp_policy.is_some(),
            linux.scheduler.is_some(),
            linux.rdt.is_some(),
            linux.memory_policy.is_some(),
            !linux.namespaces.is_empty(),
            !linux.net_devices.is_empty(),
        ]
        .iter()
        .any(|unsupported| *unsupported)
        {
            tracing::warn!(
                plugin_pod = %pod.id,
                plugin_container = %container.id,
                "nri plugin requested an unsupported adjustment field; it is dropped"
            );
        }
    }
    if !adj.cdi_devices.is_empty() {
        tracing::warn!(
            plugin_pod = %pod.id,
            plugin_container = %container.id,
            "nri plugin requested CDI devices; they are dropped (no CDI support)"
        );
    }
    if let Some(hooks) = &adj.hooks {
        let to_hook = |h: &pb::Hook| seam::Hook {
            path: h.path.clone(),
            args: h.args.clone(),
            env: h.env.clone(),
            timeout: h.timeout.as_ref().map(|t| t.value),
        };
        out.hooks = Some(seam::Hooks {
            prestart: hooks.prestart.iter().map(&to_hook).collect(),
            create_runtime: hooks.create_runtime.iter().map(&to_hook).collect(),
            create_container: hooks.create_container.iter().map(&to_hook).collect(),
            start_container: hooks.start_container.iter().map(&to_hook).collect(),
            poststart: hooks.poststart.iter().map(&to_hook).collect(),
            poststop: hooks.poststop.iter().map(&to_hook).collect(),
        });
    }
    out
}

/// The NRI protobuf type names, for `Any.type_url`.
pub mod type_names {
    pub const CONFIGURE_REQUEST: &str = "nri.pkg.api.v1alpha1.ConfigureRequest";
    pub const SYNCHRONIZE_REQUEST: &str = "nri.pkg.api.v1alpha1.SynchronizeRequest";
    pub const SHUTDOWN_REQUEST: &str = "nri.pkg.api.v1alpha1.Empty";
    pub const CREATE_CONTAINER_REQUEST: &str = "nri.pkg.api.v1alpha1.CreateContainerRequest";
    pub const RUN_POD_SANDBOX_REQUEST: &str = "nri.pkg.api.v1alpha1.RunPodSandboxRequest";
    pub const STOP_POD_SANDBOX_REQUEST: &str = "nri.pkg.api.v1alpha1.StopPodSandboxRequest";
    pub const REMOVE_POD_SANDBOX_REQUEST: &str = "nri.pkg.api.v1alpha1.RemovePodSandboxRequest";
    pub const START_CONTAINER_REQUEST: &str = "nri.pkg.api.v1alpha1.StartContainerRequest";
    pub const STOP_CONTAINER_REQUEST: &str = "nri.pkg.api.v1alpha1.StopContainerRequest";
    pub const REMOVE_CONTAINER_REQUEST: &str = "nri.pkg.api.v1alpha1.RemoveContainerRequest";
    pub const UPDATE_CONTAINER_REQUEST: &str = "nri.pkg.api.v1alpha1.UpdateContainerRequest";
    pub const REGISTER_PLUGIN_REQUEST: &str = "nri.pkg.api.v1alpha1.RegisterPluginRequest";
    pub const UPDATE_CONTAINERS_REQUEST: &str = "nri.pkg.api.v1alpha1.UpdateContainersRequest";
}
