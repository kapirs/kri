//! Pod networking: deterministic IPv4 IPAM and imperative veth/netns setup.
//!
//! No systemd-networkd and no CNI plugin binary are involved: the bridge,
//! veth pair, pod address and default route are applied with explicit
//! ip and nsenter argv vectors (no shell). The builders are pure so
//! tests can assert the exact command path without root.

use std::collections::HashSet;
use std::net::Ipv4Addr;
use std::path::Path;
use std::str::FromStr;

use serde::Deserialize;
use tracing::warn;

/// Default Linux bridge every non-host-network pod attaches to.
pub const DEFAULT_BRIDGE: &str = "kapi0";
/// Default pod subnet (the gateway is .1, pods start at .2).
pub const DEFAULT_SUBNET: &str = "10.88.0.0/24";
/// Default gateway inside the pod network (also the bridge address).
pub const DEFAULT_GATEWAY: &str = "10.88.0.1";
/// Default first/last host octets handed to pods.
pub const DEFAULT_IP_START: u8 = 2;
pub const DEFAULT_IP_END: u8 = 254;
/// Default configuration path (the kapiCri section is consumed).
pub const DEFAULT_CONFIG_PATH: &str = "/etc/kri/config.yaml";
/// Default ip binary.
pub const DEFAULT_IP_BIN: &str = "/usr/sbin/ip";
/// Default nsenter binary for entering a pod network namespace.
pub const DEFAULT_NSENTER_BIN: &str = "/usr/bin/nsenter";

fn default_bridge() -> String {
    DEFAULT_BRIDGE.to_owned()
}
fn default_subnet() -> String {
    DEFAULT_SUBNET.to_owned()
}
fn default_gateway() -> String {
    DEFAULT_GATEWAY.to_owned()
}
fn default_ip_start() -> u8 {
    DEFAULT_IP_START
}
fn default_ip_end() -> u8 {
    DEFAULT_IP_END
}

/// The kapiCri section of a runtime configuration file.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CriConfig {
    #[serde(default = "default_bridge")]
    pub bridge: String,
    #[serde(default = "default_subnet")]
    pub subnet: String,
    #[serde(default = "default_gateway")]
    pub gateway: String,
    #[serde(default = "default_ip_start")]
    pub ip_start: u8,
    #[serde(default = "default_ip_end")]
    pub ip_end: u8,
}

impl Default for CriConfig {
    fn default() -> Self {
        Self {
            bridge: default_bridge(),
            subnet: default_subnet(),
            gateway: default_gateway(),
            ip_start: default_ip_start(),
            ip_end: default_ip_end(),
        }
    }
}

/// A runtime configuration file. Only the kapiCri section is consumed;
/// every other field is ignored so a real kubelet config can be used.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Default)]
pub struct NetworkConfig {
    #[serde(default, rename = "kapiCri")]
    cri: Option<CriConfig>,
}

impl NetworkConfig {
    /// Parse a config from YAML. An invalid document yields defaults: a
    /// broken file must not keep the runtime down.
    #[must_use]
    pub fn parse(text: &str) -> Self {
        if text.trim().is_empty() {
            return Self::default();
        }
        match serde_yaml::from_str::<Self>(text) {
            Ok(cfg) => cfg,
            Err(e) => {
                warn!("runtime config: using network defaults: {e}");
                Self::default()
            }
        }
    }

    /// Load a config from path. Missing or unreadable files yield defaults.
    #[must_use]
    pub fn load(path: &Path) -> Self {
        match std::fs::read_to_string(path) {
            Ok(text) => Self::parse(&text),
            Err(e) => {
                warn!(
                    "runtime config {}: using network defaults: {e}",
                    path.display()
                );
                Self::default()
            }
        }
    }

    /// Apply CLI overrides (only non-empty values replace the file).
    #[must_use]
    pub fn with_overrides(mut self, bridge: Option<&str>, subnet: Option<&str>) -> Self {
        let section = self.cri.get_or_insert_with(CriConfig::default);
        if let Some(b) = bridge.filter(|v| !v.is_empty()) {
            b.clone_into(&mut section.bridge);
        }
        if let Some(s) = subnet.filter(|v| !v.is_empty()) {
            s.clone_into(&mut section.subnet);
        }
        self
    }

    /// The effective kapiCri section (defaults when absent).
    #[must_use]
    pub fn settings(&self) -> CriConfig {
        self.cri.clone().unwrap_or_default()
    }
}

/// A parsed IPv4 subnet: network address + prefix length.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Subnet {
    pub network: Ipv4Addr,
    pub prefix: u8,
}

impl Subnet {
    /// Parse 10.88.0.0/24. Host bits in the address are masked off.
    pub fn parse(text: &str) -> Result<Self, String> {
        let (addr, prefix) = text
            .split_once('/')
            .ok_or_else(|| format!("subnet {text} has no /prefix"))?;
        let network =
            Ipv4Addr::from_str(addr).map_err(|e| format!("bad subnet address {addr}: {e}"))?;
        let prefix = prefix
            .parse::<u8>()
            .map_err(|e| format!("bad prefix {prefix}: {e}"))?;
        if prefix > 32 {
            return Err(format!("prefix {prefix} > 32"));
        }
        Ok(Self::from_parts(network, prefix))
    }

    fn from_parts(network: Ipv4Addr, prefix: u8) -> Self {
        let mask = if prefix == 0 {
            0
        } else {
            u32::MAX << (32 - prefix)
        };
        Self {
            network: Ipv4Addr::from(u32::from(network) & mask),
            prefix,
        }
    }

    fn mask(self) -> u32 {
        if self.prefix == 0 {
            0
        } else {
            u32::MAX << (32 - self.prefix)
        }
    }

    /// Is ip inside this subnet?
    #[must_use]
    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        u32::from(ip) & self.mask() == u32::from(self.network)
    }

    /// Address prefix length for ip addr commands.
    #[must_use]
    pub const fn prefix_len(&self) -> u8 {
        self.prefix
    }

    /// Build an address in this subnet from its host-part offset.
    #[must_use]
    pub fn address(&self, offset: u32) -> Ipv4Addr {
        Ipv4Addr::from(u32::from(self.network) | offset)
    }
}

/// Standalone, deterministic IPv4 allocator. Repeated allocations walk the
/// configured range monotonically; released addresses become free again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ipam {
    subnet: Subnet,
    start: u8,
    end: u8,
    used: HashSet<Ipv4Addr>,
    free: Vec<Ipv4Addr>,
    cursor: u8,
}

impl Default for Ipam {
    fn default() -> Self {
        match Self::new(&CriConfig::default()) {
            Ok(ipam) => ipam,
            Err(e) => {
                warn!(%e, "built-in pod IP range is invalid");
                Self {
                    subnet: Subnet {
                        network: Ipv4Addr::new(10, 88, 0, 0),
                        prefix: 24,
                    },
                    start: DEFAULT_IP_START,
                    end: DEFAULT_IP_END,
                    used: HashSet::new(),
                    free: Vec::new(),
                    cursor: DEFAULT_IP_START,
                }
            }
        }
    }
}

impl Ipam {
    /// Build an allocator from settings. Invalid ranges are rejected.
    pub fn new(settings: &CriConfig) -> Result<Self, String> {
        let subnet = Subnet::parse(&settings.subnet)?;
        if settings.ip_start == 0 || settings.ip_start > settings.ip_end {
            return Err(format!(
                "invalid IP range {}..={} (start must be 1..=end)",
                settings.ip_start, settings.ip_end
            ));
        }
        Ok(Self {
            subnet,
            start: settings.ip_start,
            end: settings.ip_end,
            used: HashSet::new(),
            free: Vec::new(),
            cursor: settings.ip_start,
        })
    }

    /// Allocate the next free address, or None when the range is full.
    pub fn allocate(&mut self) -> Option<Ipv4Addr> {
        if let Some(ip) = self.free.pop() {
            self.used.insert(ip);
            return Some(ip);
        }
        for _ in self.start..=self.end {
            let ip = self.subnet.address(u32::from(self.cursor));
            self.cursor = if self.cursor == self.end {
                self.start
            } else {
                self.cursor + 1
            };
            if !self.used.contains(&ip) && self.subnet.contains(ip) {
                self.used.insert(ip);
                return Some(ip);
            }
        }
        None
    }

    /// Release an address so it can be allocated again.
    pub fn release(&mut self, ip: Ipv4Addr) -> bool {
        if !self.used.remove(&ip) {
            return false;
        }
        if !self.free.contains(&ip) {
            self.free.push(ip);
        }
        true
    }

    /// Is this address currently allocated?
    #[must_use]
    pub fn is_used(&self, ip: Ipv4Addr) -> bool {
        self.used.contains(&ip)
    }

    /// Number of allocated addresses.
    #[must_use]
    pub fn len(&self) -> usize {
        self.used.len()
    }

    /// True when no address is allocated.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.used.is_empty()
    }

    /// The configured subnet.
    #[must_use]
    pub const fn subnet(&self) -> Subnet {
        self.subnet
    }

    /// Reserve a specific address (adoption from a persisted marker).
    pub fn reserve(&mut self, ip: Ipv4Addr) -> bool {
        if !self.subnet.contains(ip) {
            return false;
        }
        self.free.retain(|candidate| *candidate != ip);
        self.used.insert(ip)
    }
}

/// Build an explicit argv for the ip tool. No shell is involved: every
/// argument is a separate element, so an interface name cannot inject a command.
fn ip_argv(ip_bin: &str, words: &[&str]) -> Vec<String> {
    let mut argv = Vec::with_capacity(words.len() + 1);
    argv.push(ip_bin.to_owned());
    argv.extend(words.iter().map(|a| (*a).to_owned()));
    argv
}

/// ip link show NAME: idempotency probe for the bridge.
#[must_use]
pub fn bridge_exists(ip_bin: &str, bridge: &str) -> Vec<String> {
    ip_argv(ip_bin, &["link", "show", bridge])
}

/// ip link add NAME type bridge.
#[must_use]
pub fn bridge_add(ip_bin: &str, bridge: &str) -> Vec<String> {
    ip_argv(ip_bin, &["link", "add", bridge, "type", "bridge"])
}

/// ip addr add GW/PREFIX dev NAME.
#[must_use]
pub fn bridge_addr_add(ip_bin: &str, gateway: &str, prefix: u8, bridge: &str) -> Vec<String> {
    let cidr = format!("{gateway}/{prefix}");
    ip_argv(ip_bin, &["addr", "add", &cidr, "dev", bridge])
}

/// ip link set NAME up.
#[must_use]
pub fn bridge_up(ip_bin: &str, bridge: &str) -> Vec<String> {
    ip_argv(ip_bin, &["link", "set", bridge, "up"])
}

/// ip link add HOST type veth peer name PEER.
#[must_use]
pub fn veth_add(ip_bin: &str, host: &str, peer: &str) -> Vec<String> {
    ip_argv(
        ip_bin,
        &["link", "add", host, "type", "veth", "peer", "name", peer],
    )
}

/// ip link set HOST master BRIDGE.
#[must_use]
pub fn veth_attach_bridge(ip_bin: &str, host: &str, bridge: &str) -> Vec<String> {
    ip_argv(ip_bin, &["link", "set", host, "master", bridge])
}

/// ip link set HOST up.
#[must_use]
pub fn veth_up_host(ip_bin: &str, host: &str) -> Vec<String> {
    ip_argv(ip_bin, &["link", "set", host, "up"])
}

/// ip link set PEER netns PID.
#[must_use]
pub fn veth_move_netns(ip_bin: &str, peer: &str, pid: u32) -> Vec<String> {
    let pid_s = pid.to_string();
    ip_argv(ip_bin, &["link", "set", peer, "netns", &pid_s])
}

/// nsenter -t PID --net -- ip ...: run ip inside a pod netns.
#[must_use]
pub fn nsenter_ip(nsenter_bin: &str, ip_bin: &str, pid: u32, words: &[&str]) -> Vec<String> {
    let mut argv = Vec::with_capacity(words.len() + 1);
    argv.push(nsenter_bin.to_owned());
    argv.extend([
        "-t".to_owned(),
        pid.to_string(),
        "--net".to_owned(),
        "--".to_owned(),
    ]);
    let mut command = ip_argv(ip_bin, words);
    argv.append(&mut command);
    argv
}

/// ip addr add IP/PREFIX dev PEER in the pod netns.
#[must_use]
pub fn netns_addr_add(
    nsenter_bin: &str,
    ip_bin: &str,
    pid: u32,
    peer: &str,
    ip: Ipv4Addr,
    prefix: u8,
) -> Vec<String> {
    let cidr = format!("{ip}/{prefix}");
    nsenter_ip(
        nsenter_bin,
        ip_bin,
        pid,
        &["addr", "add", &cidr, "dev", peer],
    )
}

/// ip link set PEER up in the pod netns.
#[must_use]
pub fn netns_link_up(nsenter_bin: &str, ip_bin: &str, pid: u32, peer: &str) -> Vec<String> {
    nsenter_ip(nsenter_bin, ip_bin, pid, &["link", "set", peer, "up"])
}

/// ip link set lo up in the pod netns.
#[must_use]
pub fn netns_lo_up(nsenter_bin: &str, ip_bin: &str, pid: u32) -> Vec<String> {
    nsenter_ip(nsenter_bin, ip_bin, pid, &["link", "set", "lo", "up"])
}

/// ip route add default via GW in the pod netns.
#[must_use]
pub fn netns_default_route(
    nsenter_bin: &str,
    ip_bin: &str,
    pid: u32,
    gateway: &str,
) -> Vec<String> {
    nsenter_ip(
        nsenter_bin,
        ip_bin,
        pid,
        &["route", "add", "default", "via", gateway],
    )
}

/// ip link del HOST: remove the host end of a veth pair.
#[must_use]
pub fn veth_del(ip_bin: &str, host: &str) -> Vec<String> {
    ip_argv(ip_bin, &["link", "del", host])
}

/// Deterministic veth interface names for a sandbox ID. Linux interface
/// names are capped at 15 bytes; the sanitized ID is truncated (with a
/// short hash to avoid collisions) to stay within the limit.
#[must_use]
pub fn veth_names(id: &str) -> (String, String) {
    let clean: String = id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .take(8)
        .collect();
    let mut hash: u32 = 2_166_136_261;
    for b in id.bytes() {
        hash ^= u32::from(b);
        hash = hash.wrapping_mul(16_777_619);
    }
    let suffix = format!("{:02x}", hash & 0xff);
    let host = format!("cv-{clean}-{suffix}");
    let peer = format!("cp-{clean}-{suffix}");
    (
        host.chars().take(15).collect(),
        peer.chars().take(15).collect(),
    )
}
