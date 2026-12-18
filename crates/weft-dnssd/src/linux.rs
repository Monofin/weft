//! Linux network facts: interfaces with their IPv6 addresses and link-layer
//! addresses, read from procfs and sysfs, and a check of the kernel
//! settings that meet the IPv6 node requirements of 4.2.2.

use std::fs;
use std::io;
use std::net::Ipv6Addr;
use std::path::Path;

/// `IFA_F_DADFAILED`.
const IFA_F_DADFAILED: u32 = 0x08;
/// `IFA_F_DEPRECATED`.
const IFA_F_DEPRECATED: u32 = 0x20;
/// `IFA_F_TENTATIVE`.
const IFA_F_TENTATIVE: u32 = 0x40;
const IFF_UP: u32 = 0x1;
const IFF_LOOPBACK: u32 = 0x8;
const IFF_MULTICAST: u32 = 0x1000;

/// An IPv6 address of an interface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InterfaceAddress {
    /// The address.
    pub addr: Ipv6Addr,
    /// The prefix length.
    pub prefix_len: u8,
    /// The kernel's `IFA_F_*` flags.
    pub flags: u32,
}

impl InterfaceAddress {
    /// Whether the address may be published and used: not tentative, not
    /// failed duplicate address detection and not deprecated.
    pub fn usable(&self) -> bool {
        self.flags & (IFA_F_TENTATIVE | IFA_F_DADFAILED | IFA_F_DEPRECATED) == 0
    }

    /// Whether the address is link-local (fe80::/10).
    pub fn is_link_local(&self) -> bool {
        self.addr.segments()[0] & 0xffc0 == 0xfe80
    }
}

/// A network interface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InterfaceInfo {
    /// The interface index.
    pub index: u32,
    /// The name, such as `eth0`.
    pub name: String,
    /// The link-layer address, if it has one.
    pub mac: Option<Vec<u8>>,
    /// Up.
    pub up: bool,
    /// Multicast capable.
    pub multicast: bool,
    /// Loopback.
    pub loopback: bool,
    /// IPv6 addresses.
    pub addresses: Vec<InterfaceAddress>,
}

impl InterfaceInfo {
    /// Whether Multicast DNS can run here: up, multicast, not loopback,
    /// with a usable link-local address.
    pub fn mdns_capable(&self) -> bool {
        self.up
            && self.multicast
            && !self.loopback
            && self
                .addresses
                .iter()
                .any(|a| a.usable() && a.is_link_local())
    }

    /// The usable addresses, to publish.
    pub fn usable_addresses(&self) -> Vec<Ipv6Addr> {
        self.addresses
            .iter()
            .filter(|a| a.usable())
            .map(|a| a.addr)
            .collect()
    }
}

fn read_trim(p: impl AsRef<Path>) -> Option<String> {
    fs::read_to_string(p).ok().map(|s| s.trim().to_owned())
}

/// Parses `/proc/net/if_inet6`.
pub fn parse_if_inet6(text: &str) -> Vec<(String, u32, InterfaceAddress)> {
    let mut out = Vec::new();
    for line in text.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 6 || f[0].len() != 32 {
            continue;
        }
        let Ok(raw) = u128::from_str_radix(f[0], 16) else {
            continue;
        };
        let (Ok(index), Ok(plen), Ok(flags)) = (
            u32::from_str_radix(f[1], 16),
            u8::from_str_radix(f[2], 16),
            u32::from_str_radix(f[4], 16),
        ) else {
            continue;
        };
        out.push((
            f[5].to_owned(),
            index,
            InterfaceAddress {
                addr: Ipv6Addr::from(raw),
                prefix_len: plen,
                flags,
            },
        ));
    }
    out
}

/// The interfaces that have IPv6 addresses.
pub fn interfaces() -> io::Result<Vec<InterfaceInfo>> {
    let text = fs::read_to_string("/proc/net/if_inet6")?;
    let mut out: Vec<InterfaceInfo> = Vec::new();
    for (name, index, addr) in parse_if_inet6(&text) {
        if let Some(i) = out.iter_mut().find(|i| i.index == index) {
            i.addresses.push(addr);
            continue;
        }
        let sys = Path::new("/sys/class/net").join(&name);
        let flags = read_trim(sys.join("flags"))
            .and_then(|s| u32::from_str_radix(s.trim_start_matches("0x"), 16).ok())
            .unwrap_or(0);
        let mac = read_trim(sys.join("address")).and_then(|s| {
            let b: Option<Vec<u8>> = s
                .split(':')
                .map(|h| u8::from_str_radix(h, 16).ok())
                .collect();
            b.filter(|b| (b.len() == 6 || b.len() == 8) && b.iter().any(|&x| x != 0))
        });
        out.push(InterfaceInfo {
            index,
            name,
            mac,
            up: flags & IFF_UP != 0,
            multicast: flags & IFF_MULTICAST != 0,
            loopback: flags & IFF_LOOPBACK != 0,
            addresses: vec![addr],
        });
    }
    out.sort_by_key(|i| i.index);
    Ok(out)
}

/// One IPv6 readiness finding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    /// The requirement checked.
    pub requirement: &'static str,
    /// Whether the system meets it.
    pub ok: bool,
    /// What was found.
    pub detail: String,
}

/// The sysctl values the check reads, so it can be tested without a
/// kernel.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Ipv6Settings {
    /// `conf/<if>/disable_ipv6`.
    pub disable_ipv6: Option<i64>,
    /// `conf/<if>/forwarding`.
    pub forwarding: Option<i64>,
    /// `conf/<if>/accept_ra`.
    pub accept_ra: Option<i64>,
    /// `conf/<if>/autoconf`.
    pub autoconf: Option<i64>,
    /// `conf/<if>/max_addresses`.
    pub max_addresses: Option<i64>,
    /// `conf/<if>/accept_ra_rt_info_min_plen`; absent without kernel
    /// support for Route Information Options.
    pub rio_min_plen: Option<i64>,
    /// `conf/<if>/accept_ra_rt_info_max_plen`.
    pub rio_max_plen: Option<i64>,
    /// `route/max_size`.
    pub route_max_size: Option<i64>,
    /// `neigh/<if>/gc_thresh3` or the default's.
    pub neigh_gc_thresh3: Option<i64>,
    /// Whether the interface has a usable link-local address.
    pub link_local: bool,
}

impl Ipv6Settings {
    /// Reads the settings of interface `name`.
    pub fn read(name: &str) -> Self {
        let num = |p: String| read_trim(p).and_then(|s| s.parse::<i64>().ok());
        let conf = |k: &str| num(format!("/proc/sys/net/ipv6/conf/{name}/{k}"));
        let link_local = interfaces()
            .ok()
            .and_then(|v| v.into_iter().find(|i| i.name == name))
            .is_some_and(|i| i.addresses.iter().any(|a| a.usable() && a.is_link_local()));
        Self {
            disable_ipv6: conf("disable_ipv6"),
            forwarding: conf("forwarding"),
            accept_ra: conf("accept_ra"),
            autoconf: conf("autoconf"),
            max_addresses: conf("max_addresses"),
            rio_min_plen: conf("accept_ra_rt_info_min_plen"),
            rio_max_plen: conf("accept_ra_rt_info_max_plen"),
            route_max_size: num("/proc/sys/net/ipv6/route/max_size".into()),
            neigh_gc_thresh3: num(format!("/proc/sys/net/ipv6/neigh/{name}/gc_thresh3"))
                .or_else(|| num("/proc/sys/net/ipv6/neigh/default/gc_thresh3".into())),
            link_local,
        }
    }

    /// Checks the settings against 4.2.2 for a Node supporting
    /// `case_sessions` CASE sessions and the 16 routes CORE-4.2.2-006
    /// asks for.
    pub fn check(&self, case_sessions: usize) -> Vec<Finding> {
        let mut v = Vec::new();
        let mut f = |requirement, ok, detail: String| {
            v.push(Finding {
                requirement,
                ok,
                detail,
            })
        };
        let show = |x: Option<i64>| x.map_or("unreadable".to_owned(), |x| x.to_string());
        f(
            "CORE-4.2.2-001",
            self.disable_ipv6 == Some(0) && self.link_local,
            format!(
                "disable_ipv6={}, usable link-local address: {}",
                show(self.disable_ipv6),
                self.link_local
            ),
        );
        // Router Advertisements are processed with accept_ra=1 unless the
        // interface forwards, where it takes accept_ra=2.
        let ra = matches!(
            (self.accept_ra, self.forwarding),
            (Some(2), _) | (Some(1), Some(0))
        );
        f(
            "CORE-4.2.2-002",
            matches!(self.max_addresses, Some(0) | Some(4..)),
            format!(
                "max_addresses={} (0 is unlimited; 4 covers link-local and three routable)",
                show(self.max_addresses)
            ),
        );
        f(
            "CORE-4.2.2-003",
            ra && self.autoconf == Some(1),
            format!(
                "accept_ra={}, forwarding={}, autoconf={}",
                show(self.accept_ra),
                show(self.forwarding),
                show(self.autoconf)
            ),
        );
        // Route Information Options for /64 stub network prefixes.
        let rio = ra
            && self.rio_max_plen.is_some_and(|m| m >= 64)
            && self.rio_min_plen.is_none_or(|m| m <= 64);
        f(
            "CORE-4.2.2-005",
            rio,
            format!(
                "accept_ra_rt_info_min_plen={}, accept_ra_rt_info_max_plen={}",
                show(self.rio_min_plen),
                show(self.rio_max_plen)
            ),
        );
        f(
            "CORE-4.2.2-006",
            rio && self.route_max_size.is_none_or(|m| m >= 16),
            format!("route/max_size={}", show(self.route_max_size)),
        );
        let need = i64::try_from(case_sessions + 16).unwrap_or(i64::MAX);
        f(
            "CORE-4.2.2-009",
            self.neigh_gc_thresh3.is_some_and(|t| t >= need),
            format!(
                "neigh gc_thresh3={} (need at least {need})",
                show(self.neigh_gc_thresh3)
            ),
        );
        v
    }
}

/// The interfaces to advertise and discover on: every one able to run
/// Multicast DNS, so a Node on several IP networks is discoverable on all
/// of them (CORE-4.3.1-005, CORE-5.4.2.1-001).
pub fn mdns_interfaces(all: Vec<InterfaceInfo>) -> Vec<InterfaceInfo> {
    all.into_iter()
        .filter(InterfaceInfo::mdns_capable)
        .collect()
}
