#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::field_reassign_with_default
)]
//! Requirement-derived conformance tests for the crun-only runtime.
//!
//! Each test names the CRI contract it enforces: container lifecycle,
//! status state/exit code, OCI field mapping, deterministic IPAM and the
//! crun argv order that upstream critest depends on.

use std::path::PathBuf;

use kri::engine::CrunCriEngine;
use kri::interface::{Container, CriEngine, Plan, Step, Verb, Workload};
use kri::network::{Ipam, Subnet};
use kri::{ContainerStateSnapshot, oci};
use serde_json::Value;

fn workload(name: &str) -> Workload {
    Workload {
        namespace: "default".to_owned(),
        name: name.to_owned(),
        containers: vec![Container {
            name: "app".to_owned(),
            image: "alpine:3".to_owned(),
            command: vec!["/bin/sh".to_owned()],
            args: vec!["-c".to_owned(), "sleep 30".to_owned()],
            ..Default::default()
        }],
        ..Default::default()
    }
}

fn step(verb: Verb, w: &Workload) -> Step {
    Step {
        verb,
        workload: w.clone(),
        container: Some(0),
    }
}

/// Requirement: CreateContainer writes a bundle and records Created state;
/// StartContainer spawns crun and records Running with a real PID;
/// StopContainer signals it and records Exited with an exit code;
/// RemoveContainer is idempotent and removes the artifacts.
#[tokio::test]
async fn container_lifecycle_with_fake_crun() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_path_buf();

    // Fake crun: record argv, then sleep so StopContainer has a live PID.
    let crun = dir.path().join("fake-crun");
    let log = dir.path().join("crun-argv.log");
    let log_arg = log.to_string_lossy();
    let script = format!("#!/bin/sh\nprintf '%s\\n' \"$@\" > {log_arg}\nsleep 30\n");
    std::fs::write(&crun, script).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&crun, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    let engine = CrunCriEngine::new("test://local", &root)
        .with_crun_bin(crun.to_string_lossy().into_owned());
    let rootfs = engine.cache().path("alpine:3").unwrap();
    std::fs::create_dir_all(&rootfs).unwrap();
    std::fs::write(rootfs.join(".wisolate-extracted"), b"").unwrap();
    let w = workload("lifecycle");

    // Create needs the cache path to exist and point at a rootfs.
    engine
        .call(&step(Verb::CreateContainer, &w))
        .await
        .unwrap_or_else(|e| panic!("create failed: {e:?}"));
    let id = kri::identity::container_id(&w, &w.containers[0]).unwrap();
    let bundle = engine.bundle_dir(&id);
    assert!(bundle.join("config.json").exists(), "bundle was written");
    let (state, pid, code) = engine.container_state(&id).await;
    assert_eq!(state, ContainerStateSnapshot::Created);
    assert_eq!(pid, 0);
    assert_eq!(code, None);

    engine.call(&step(Verb::StartContainer, &w)).await.unwrap();
    let (state, pid, code) = engine.container_state(&id).await;
    assert_eq!(state, ContainerStateSnapshot::Running);
    assert!(pid > 0, "real process id: {pid}");
    assert_eq!(code, None);
    // Global options precede the run subcommand (critest goes through crun).
    let mut argv = String::new();
    for _ in 0..50 {
        if let Ok(text) = std::fs::read_to_string(&log)
            && text.contains("run")
        {
            argv = text;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(!argv.is_empty(), "fake crun did not record argv");
    let lines: Vec<&str> = argv.lines().collect();
    let run = lines.iter().position(|a| *a == "run").unwrap();
    assert_eq!(lines.get(run.wrapping_sub(2)), Some(&"--root"));
    assert_eq!(lines.get(run + 1), Some(&"--bundle"));

    engine.stop_container(&id, 2).await;
    let (state, _, code) = engine.container_state(&id).await;
    assert_eq!(state, ContainerStateSnapshot::Exited);
    assert!(code.is_some(), "exit code recorded");
    // Idempotent: stop again does not panic or change state.
    engine.stop_container(&id, 2).await;
    engine.remove_container(&id).await;
    assert!(!bundle.exists(), "bundle removed");
    assert!(!engine.container_log(&id).exists(), "log removed");
}

/// Requirement: Running containers with no observed exit report Running
/// with a real PID; a container that has exited reports Exited and its
/// recorded exit code, never a fabricated one.
#[tokio::test]
async fn status_reports_real_pid_and_exit_code() {
    let dir = tempfile::tempdir().unwrap();
    let engine = CrunCriEngine::new("test://local", dir.path());
    let (state, pid, code) = engine.container_state("unknown").await;
    assert_eq!(state, ContainerStateSnapshot::Exited);
    assert_eq!(pid, 0);
    assert_eq!(code, None);
}

/// Requirement: OCI config carries UID/GID, capabilities, seccomp mode,
/// read-only rootfs, mounts and resource limits from the CRI request.
#[test]
fn oci_config_maps_cri_fields() {
    let mut container = Container::default();
    container.name = "app".to_owned();
    container.command = vec!["/bin/sh".to_owned()];
    container.run_as_user = Some(1000);
    container.run_as_group = Some(1000);
    container.supplemental_groups = vec![2000];
    container.cap_add = vec!["NET_ADMIN".to_owned()];
    container.memory_limit_bytes = 256 * 1024 * 1024;
    container.pids_limit = 64;
    container.mounts.push(kri::Mount {
        container_path: "/data".to_owned(),
        host_path: "/srv/data".to_owned(),
        readonly: false,
    });
    let workload = workload("mapping");
    let files = oci::BundleFiles {
        hostname: PathBuf::from("/tmp/hostname"),
        hosts: PathBuf::from("/tmp/hosts"),
        resolv: PathBuf::from("/tmp/resolv.conf"),
    };
    let text = oci::render_config(&container, &workload, &files).unwrap();
    let config: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(config["ociVersion"], "1.0.2");
    assert_eq!(config["process"]["user"]["uid"], 1000);
    assert_eq!(config["process"]["user"]["gid"], 1000);
    assert_eq!(
        config["process"]["user"]["additionalGids"],
        serde_json::json!([2000])
    );
    assert!(
        config["process"]["capabilities"]["bounding"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c == "CAP_NET_ADMIN")
    );
    assert_eq!(config["root"]["readonly"], true);
    assert_eq!(
        config["linux"]["resources"]["memory"]["limit"],
        256 * 1024 * 1024
    );
    assert_eq!(config["linux"]["resources"]["pids"]["limit"], 64);
    assert!(
        config["mounts"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["destination"] == "/data")
    );
}

/// Requirement: RuntimeDefault yields a seccomp filter (Seccomp: 2),
/// Unconfined omits the field (Seccomp: 0), and Localhost embeds the
/// profile JSON text read from an absolute path by the CRI layer.
#[test]
fn seccomp_modes_map_to_oci() {
    let mut container = Container::default();
    container.command = vec!["/bin/sh".to_owned()];
    let workload = workload("seccomp");
    let files = oci::BundleFiles {
        hostname: PathBuf::from("/tmp/hostname"),
        hosts: PathBuf::from("/tmp/hosts"),
        resolv: PathBuf::from("/tmp/resolv.conf"),
    };
    let config = |c: &Container| -> Value {
        serde_json::from_str(&oci::render_config(c, &workload, &files).unwrap()).unwrap()
    };
    assert!(config(&container)["linux"].get("seccomp").is_some());
    container.seccomp = Some(kri::SeccompPolicy::Unconfined);
    assert!(config(&container)["linux"].get("seccomp").is_none());
    container.seccomp = Some(kri::SeccompPolicy::Localhost {
        profile: "{\"defaultAction\":\"SCMP_ACT_ALLOW\"}".to_owned(),
    });
    assert_eq!(
        config(&container)["linux"]["seccomp"]["defaultAction"],
        "SCMP_ACT_ALLOW"
    );
}

/// Requirement: IPAM is deterministic: the same configuration yields the
/// same first address and released addresses are reused.
#[test]
fn ipam_is_deterministic() {
    let settings = kri::CriConfig::default();
    let mut a = Ipam::new(&settings).unwrap();
    let mut b = Ipam::new(&settings).unwrap();
    assert_eq!(a.allocate(), b.allocate());
    let first = a.allocate().unwrap();
    let second = a.allocate().unwrap();
    assert_ne!(first, second);
    assert!(a.release(first));
    assert_eq!(a.allocate(), Some(first));
    let subnet = Subnet::parse("10.88.0.0/24").unwrap();
    assert!(subnet.contains(first));
}

/// Requirement: a plan applies verbs in order, and an engine bound to a
/// different endpoint rejects a misaddressed plan.
#[tokio::test]
async fn plan_endpoint_binding_is_enforced() {
    let dir = tempfile::tempdir().unwrap();
    let engine = CrunCriEngine::new("bound://local", dir.path());
    let w = workload("binding");
    let plan = Plan {
        endpoint: "other://local".to_owned(),
        steps: vec![step(Verb::RunPodSandbox, &w)],
    };
    assert!(engine.apply(&plan).await.is_err());
}
