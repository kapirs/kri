//! Pod networking: the bridge, veth, addresses, routes and host-port
//! NAT, applied with `ip` and `iptables` argv vectors. No shell, no CNI
//! plugin binary; every argument is a separate argv element, so an
//! interface name cannot inject a command.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::process::Stdio;
use std::sync::Mutex;

use tokio::process::Command;

use kri_core::io::{IoError, PodNet, PortMap};
use kri_core::ipam::NetworkSettings;

/// Default tool paths, overridable with `KRI_IP_BIN` / `KRI_IPTABLES_BIN`
/// / `KRI_NSENTER_BIN`.
pub const DEFAULT_IP_BIN: &str = "/usr/sbin/ip";
pub const DEFAULT_IPTABLES_BIN: &str = "/usr/sbin/iptables";
pub const DEFAULT_NSENTER_BIN: &str = "/usr/bin/nsenter";

fn context(e: &std::io::Error, what: &str) -> IoError {
    IoError::Failed(format!("{what}: {e}"))
}

/// The host network side of the runtime.
#[derive(Debug)]
pub struct Net {
    ip_bin: String,
    iptables_bin: String,
    nsenter_bin: String,
    settings: NetworkSettings,
    /// Host ports currently published, by pod id, so teardown removes
    /// exactly what was added.
    published: Mutex<BTreeMap<String, Vec<PortMap>>>,
    /// Egress masquerade installed once for the pod subnet.
    masquerade_installed: Mutex<bool>,
}

impl Net {
    #[must_use]
    pub fn new(settings: NetworkSettings) -> Self {
        Self {
            ip_bin: std::env::var("KRI_IP_BIN").unwrap_or_else(|_| DEFAULT_IP_BIN.to_owned()),
            iptables_bin: std::env::var("KRI_IPTABLES_BIN")
                .unwrap_or_else(|_| DEFAULT_IPTABLES_BIN.to_owned()),
            nsenter_bin: std::env::var("KRI_NSENTER_BIN")
                .unwrap_or_else(|_| DEFAULT_NSENTER_BIN.to_owned()),
            settings,
            published: Mutex::new(BTreeMap::new()),
            masquerade_installed: Mutex::new(false),
        }
    }

    #[must_use]
    pub const fn settings(&self) -> &NetworkSettings {
        &self.settings
    }

    async fn run(&self, argv: &[String], critical: bool) -> Result<(), IoError> {
        let Some((program, words)) = argv.split_first() else {
            return Err(IoError::InvalidArgument("empty argv".to_owned()));
        };
        let out = Command::new(program)
            .args(words)
            .stdin(Stdio::null())
            .output()
            .await
            .map_err(|e| context(&e, "network command"))?;
        if out.status.success() {
            return Ok(());
        }
        let detail = String::from_utf8_lossy(&out.stderr).trim().to_owned();
        if critical {
            return Err(IoError::Failed(format!(
                "{} failed: {}",
                argv.join(" "),
                detail
            )));
        }
        // Idempotent steps (addr add on an existing address, lo already
        // up) fail benignly; only their absence matters.
        tracing::debug!(command = %argv.join(" "), %detail, "network command skipped");
        Ok(())
    }

    async fn run_ok(&self, argv: &[String]) -> bool {
        matches!(self.run(argv, false).await, Ok(()))
    }

    fn ip(&self, words: &[&str]) -> Vec<String> {
        let mut argv = vec![self.ip_bin.clone()];
        argv.extend(words.iter().map(|w| (*w).to_owned()));
        argv
    }

    fn iptables(&self, words: &[&str]) -> Vec<String> {
        let mut argv = vec![self.iptables_bin.clone()];
        argv.extend(words.iter().map(|w| (*w).to_owned()));
        argv
    }

    async fn ensure_bridge(&self, prefix: u8) -> Result<(), IoError> {
        let bridge = self.settings.bridge.as_str();
        if !self.run_ok(&self.ip(&["link", "show", bridge])).await {
            self.run(&self.ip(&["link", "add", bridge, "type", "bridge"]), true)
                .await?;
        }
        self.run(
            &self.ip(&[
                "addr",
                "add",
                &format!("{}/{}", self.settings.gateway, prefix),
                "dev",
                bridge,
            ]),
            false,
        )
        .await?;
        self.run(&self.ip(&["link", "set", bridge, "up"]), true)
            .await?;
        let installed = *self
            .masquerade_installed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !installed {
            self.run(
                &self.iptables(&[
                    "-t",
                    "nat",
                    "-A",
                    "POSTROUTING",
                    "-s",
                    &self.settings.subnet,
                    "!",
                    "-d",
                    &self.settings.subnet,
                    "-j",
                    "MASQUERADE",
                ]),
                false,
            )
            .await?;
            *self
                .masquerade_installed
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = true;
        }
        Ok(())
    }

    /// Attach a pod: bridge, veth pair, address inside the pod, default
    /// route, and any host-port NAT.
    pub async fn setup(&self, pod: &PodNet) -> Result<(), IoError> {
        let subnet = kri_core::ipam::Subnet::parse(&self.settings.subnet)
            .map_err(IoError::InvalidArgument)?;
        let prefix = subnet.prefix_len();
        let bridge = self.settings.bridge.as_str();
        self.ensure_bridge(prefix).await?;
        let (host, peer) = veth_names(&pod.sandbox_id);
        self.run(
            &self.ip(&["link", "add", &host, "type", "veth", "peer", "name", &peer]),
            false,
        )
        .await?;
        self.run(&self.ip(&["link", "set", &host, "master", bridge]), false)
            .await?;
        self.run(&self.ip(&["link", "set", &host, "up"]), true)
            .await?;
        self.run(
            &self.ip(&["link", "set", &peer, "netns", &pod.netns_pid.to_string()]),
            true,
        )
        .await?;
        let netns = |words: &[&str]| -> Vec<String> {
            let mut argv = vec![self.nsenter_bin.clone()];
            argv.extend([
                "-t".to_owned(),
                pod.netns_pid.to_string(),
                "-n".to_owned(),
                "--".to_owned(),
                self.ip_bin.clone(),
            ]);
            argv.extend(words.iter().map(|w| (*w).to_owned()));
            argv
        };
        self.run(
            &netns(&[
                "addr",
                "add",
                &format!("{}/{}", pod.ip, prefix),
                "dev",
                &peer,
            ]),
            true,
        )
        .await?;
        self.run(&netns(&["link", "set", &peer, "up"]), true)
            .await?;
        self.run(&netns(&["link", "set", "lo", "up"]), false)
            .await?;
        self.run(
            &netns(&["route", "add", "default", "via", &self.settings.gateway]),
            true,
        )
        .await?;
        let mut bindings = Vec::new();
        for port in &pod.ports {
            if self.publish_port(pod.ip, port).await {
                bindings.push(port.clone());
            }
        }
        self.published
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(pod.sandbox_id.clone(), bindings);
        Ok(())
    }

    /// One DNAT rule per table, marked with a comment so teardown
    /// removes exactly what was added. UDP shares the table; SCTP is
    /// not supported and reported as unpublished.
    async fn publish_port(&self, pod_ip: Ipv4Addr, port: &PortMap) -> bool {
        if port.host_port == 0 || port.container_port == 0 {
            return false;
        }
        let comment = format!("kri-{}", port.container_port);
        let mut ok = true;

        for table in ["PREROUTING", "OUTPUT", "POSTROUTING"] {
            let words = Self::dnat_words(table, pod_ip, port, &comment);
            let refs: Vec<&str> = words.iter().map(String::as_str).collect();
            if !self.run_ok(&self.iptables(&refs)).await {
                ok = false;
            }
        }
        ok
    }

    /// The `iptables -t nat` words for one table of a published host port.
    /// A host port published without a host IP matches every destination —
    /// including loopback, which critest and kubelet probes both use;
    /// an explicit `-d 0.0.0.0` would match no real packet.
    fn dnat_words(table: &str, pod_ip: Ipv4Addr, port: &PortMap, comment: &str) -> Vec<String> {
        let protocol = if port.udp { "udp" } else { "tcp" };
        let mut words: Vec<String> = vec![
            "-t".to_owned(),
            "nat".to_owned(),
            "-A".to_owned(),
            table.to_owned(),
            "-p".to_owned(),
            protocol.to_owned(),
        ];
        if table == "POSTROUTING" {
            words.extend(["-d".to_owned(), pod_ip.to_string()]);
        } else if port.host_ip != Ipv4Addr::UNSPECIFIED {
            words.extend(["-d".to_owned(), port.host_ip.to_string()]);
        }
        words.extend([
            "--dport".to_owned(),
            (if table == "POSTROUTING" {
                port.container_port
            } else {
                port.host_port
            })
            .to_string(),
            "-m".to_owned(),
            "comment".to_owned(),
            "--comment".to_owned(),
            comment.to_owned(),
            "-j".to_owned(),
            (if table == "POSTROUTING" {
                "MASQUERADE"
            } else {
                "DNAT"
            })
            .to_owned(),
        ]);
        if table != "POSTROUTING" {
            words.push("--to-destination".to_owned());
            words.push(format!("{pod_ip}:{}", port.container_port));
        }
        words
    }

    /// Detach a pod: delete its veth host end (the peer and its address
    /// go with it) and its NAT rules.
    pub async fn teardown(&self, sandbox_id: &str) {
        let (host, _) = veth_names(sandbox_id);
        let _ = self.run(&self.ip(&["link", "del", &host]), false).await;
        let bindings = self
            .published
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(sandbox_id);
        if let Some(bindings) = bindings {
            for port in bindings {
                let protocol = if port.udp { "udp" } else { "tcp" };
                let comment = format!("kri-{}", port.container_port);
                for table in ["PREROUTING", "OUTPUT", "POSTROUTING"] {
                    let refs = [
                        "-t",
                        "nat",
                        "-D",
                        table,
                        "-p",
                        protocol,
                        "-m",
                        "comment",
                        "--comment",
                        &comment,
                    ];
                    let _ = self.run(&self.iptables(&refs), false).await;
                }
            }
        }
    }

    /// TCP connection into a pod: the pod IP is routable from the host,
    /// so the direct path is the answer; the namespace path exists for
    /// the pod's own loopback, which nothing publishes.
    pub async fn port_connect(
        &self,
        netns_pid: u32,
        ip: Ipv4Addr,
        port: u16,
    ) -> Result<tokio::net::TcpStream, IoError> {
        let direct = tokio::net::TcpStream::connect((ip, port)).await;
        if let Ok(stream) = direct {
            return Ok(stream);
        }
        // 127.0.0.1-style targets need the pod's namespace; dial from
        // inside it with a short-lived shell relay.
        let probe = format!("exec 3<>/dev/tcp/{ip}/{port} && exec cat <&3 & PID=$!; exec cat >&3");
        let pid_str = netns_pid.to_string();
        let child = Command::new(&self.nsenter_bin)
            .args(["-t", &pid_str, "-n", "--", "sh", "-c", &probe])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| context(&e, "netns dial"))?;
        // The shell relay cannot hand its stdio to the caller without a
        // helper; report the limitation instead of a fake stream.
        drop(child);
        Err(IoError::Failed(format!(
            "connect to {ip}:{port} failed; in-namespace dialing needs a published address"
        )))
    }
}

/// Deterministic veth names for a sandbox: within the 15-byte Linux
/// interface-name limit, with a short hash suffix against collisions.
#[must_use]
pub fn veth_names(sandbox_id: &str) -> (String, String) {
    let clean: String = sandbox_id
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .take(8)
        .collect();
    let mut hash: u32 = 2_166_136_261;
    for b in sandbox_id.bytes() {
        hash ^= u32::from(b);
        hash = hash.wrapping_mul(16_777_619);
    }
    let suffix = format!("{:02x}", hash & 0xff);
    (
        format!("vh{clean}{suffix}").chars().take(15).collect(),
        format!("vp{clean}{suffix}").chars().take(15).collect(),
    )
}

/// RX/TX bytes and errors of one interface in a pod's network namespace,
/// from the namespace's `/proc/net/dev` view.
#[must_use]
pub fn iface_bytes(netns_pid: u32, iface: &str) -> Option<(u64, u64, u64, u64)> {
    let text = std::fs::read_to_string(format!("/proc/{netns_pid}/net/dev")).ok()?;
    for line in text.lines().skip(2) {
        let Some((name, rest)) = line.split_once(':') else {
            continue;
        };
        if name.trim() != iface {
            continue;
        }
        let numbers: Vec<u64> = rest
            .split_whitespace()
            .filter_map(|w| w.parse().ok())
            .collect();
        return Some((
            numbers.first().copied()?,
            numbers.get(2).copied()?,
            numbers.get(8).copied()?,
            numbers.get(10).copied()?,
        ));
    }
    None
}

#[cfg(test)]
mod dnat_tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;

    fn port(host_ip: Ipv4Addr) -> PortMap {
        PortMap {
            host_ip,
            host_port: 12000,
            container_port: 80,
            udp: false,
        }
    }

    /// A host port published without a host IP matches every local
    /// address: the PREROUTING/OUTPUT rules carry no `-d` match, so
    /// loopback probes (127.0.0.1) reach the pod. An explicit host IP
    /// keeps its match.
    #[test]
    fn unspecified_host_ip_omits_the_destination_match() {
        let pod_ip = Ipv4Addr::new(10, 0, 0, 7);
        for table in ["PREROUTING", "OUTPUT"] {
            let words = Net::dnat_words(table, pod_ip, &port(Ipv4Addr::UNSPECIFIED), "c");
            assert!(
                !words
                    .windows(2)
                    .any(|w| w.first() == Some(&"-d".to_owned())),
                "{table} must not constrain the destination: {words:?}"
            );
            assert!(words.contains(&"--to-destination".to_owned()));
            assert!(words.contains(&"10.0.0.7:80".to_owned()));
        }
        let words = Net::dnat_words("PREROUTING", pod_ip, &port(Ipv4Addr::LOCALHOST), "c");
        assert!(
            words.windows(2).any(|w| w.first() == Some(&"-d".to_owned())
                && w.get(1) == Some(&"127.0.0.1".to_owned()))
        );
    }

    /// The POSTROUTING rule masquerades only traffic to this pod's
    /// container port, never the host-side half.
    #[test]
    fn postrouting_masquerades_the_pod_side() {
        let words = Net::dnat_words(
            "POSTROUTING",
            Ipv4Addr::new(10, 0, 0, 7),
            &port(Ipv4Addr::UNSPECIFIED),
            "c",
        );
        assert!(words.windows(2).any(
            |w| w.first() == Some(&"-d".to_owned()) && w.get(1) == Some(&"10.0.0.7".to_owned())
        ));
        assert!(words.contains(&"--dport".to_owned()) && words.contains(&"80".to_owned()));
        assert!(words.contains(&"MASQUERADE".to_owned()));
        assert!(!words.contains(&"--to-destination".to_owned()));
    }
}
