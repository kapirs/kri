//! Pod address allocation.
//!
//! Addresses are deterministic and recovered from persisted sandbox
//! records after a restart, so a running pod is never double-allocated.

use std::collections::HashSet;
use std::net::Ipv4Addr;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
/// The pod network a runtime is configured with.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkSettings {
    /// Linux bridge every non-host-network pod attaches to.
    pub bridge: String,
    /// Pod subnet in CIDR form; the gateway must be inside it.
    pub subnet: String,
    /// Gateway inside the pod network (also the bridge address).
    pub gateway: String,
    /// First and last host octets handed to pods.
    pub ip_start: u8,
    pub ip_end: u8,
}

/// Default bridge name.
pub const DEFAULT_BRIDGE: &str = "kapi0";
/// Default pod subnet.
pub const DEFAULT_SUBNET: &str = "10.88.0.0/24";
/// Default gateway.
pub const DEFAULT_GATEWAY: &str = "10.88.0.1";

impl Default for NetworkSettings {
    fn default() -> Self {
        Self {
            bridge: DEFAULT_BRIDGE.to_owned(),
            subnet: DEFAULT_SUBNET.to_owned(),
            gateway: DEFAULT_GATEWAY.to_owned(),
            ip_start: 2,
            ip_end: 254,
        }
    }
}

/// A parsed IPv4 subnet: network address + prefix length.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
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
        match Self::new(&NetworkSettings::default()) {
            Ok(ipam) => ipam,
            Err(_) => Self {
                subnet: Subnet {
                    network: Ipv4Addr::new(10, 88, 0, 0),
                    prefix: 24,
                },
                start: 2,
                end: 254,
                used: HashSet::new(),
                free: Vec::new(),
                cursor: 2,
            },
        }
    }
}

#[must_use]
pub fn default_settings() -> NetworkSettings {
    NetworkSettings::default()
}

impl Ipam {
    /// Build an allocator from settings. Invalid ranges are rejected.
    pub fn new(settings: &NetworkSettings) -> Result<Self, String> {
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
