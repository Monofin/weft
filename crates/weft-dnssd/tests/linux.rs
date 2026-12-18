//! The Linux interface reader and the IPv6 readiness check (4.2.2).
#![cfg(target_os = "linux")]

use weft_dnssd::linux::*;

#[test]
fn reads_if_inet6() {
    let text = "\
fe80000000000000021122fffe334455 02 40 20 80     eth0
fd000000000000000000000000000001 02 40 00 40     eth0
00000000000000000000000000000001 01 80 10 80       lo
";
    let v = parse_if_inet6(text);
    assert_eq!(v.len(), 3);
    assert_eq!(v[0].0, "eth0");
    assert_eq!(v[0].1, 2);
    assert!(v[0].2.is_link_local() && v[0].2.usable());
    assert_eq!(v[0].2.prefix_len, 64);
    // Tentative: not yet usable.
    assert!(!v[1].2.usable());
    // The live system can be read.
    let all = interfaces().unwrap();
    assert!(all.iter().any(|i| i.loopback));
}

fn good() -> Ipv6Settings {
    Ipv6Settings {
        disable_ipv6: Some(0),
        forwarding: Some(0),
        accept_ra: Some(1),
        autoconf: Some(1),
        max_addresses: Some(16),
        rio_min_plen: Some(0),
        rio_max_plen: Some(64),
        route_max_size: Some(i64::from(i32::MAX)),
        neigh_gc_thresh3: Some(1024),
        link_local: true,
    }
}

fn failing(s: &Ipv6Settings) -> Vec<&'static str> {
    s.check(16)
        .into_iter()
        .filter(|f| !f.ok)
        .map(|f| f.requirement)
        .collect()
}

/// CORE-4.2.2-001, -002, -003, -005, -006, -009.
// req: CORE-4.2.2-001, CORE-4.2.2-002, CORE-4.2.2-003, CORE-4.2.2-005, CORE-4.2.2-006, CORE-4.2.2-009, CORE-4.2.2-004
#[test]
fn readiness_check() {
    assert!(failing(&good()).is_empty());
    // A router (forwarding) needs accept_ra=2 to process RAs.
    let s = Ipv6Settings {
        forwarding: Some(1),
        ..good()
    };
    assert_eq!(
        failing(&s),
        ["CORE-4.2.2-003", "CORE-4.2.2-005", "CORE-4.2.2-006"]
    );
    let s = Ipv6Settings {
        forwarding: Some(1),
        accept_ra: Some(2),
        ..good()
    };
    assert!(failing(&s).is_empty());
    // The default kernel ignores Route Information Options.
    let s = Ipv6Settings {
        rio_max_plen: Some(0),
        ..good()
    };
    assert_eq!(failing(&s), ["CORE-4.2.2-005", "CORE-4.2.2-006"]);
    let s = Ipv6Settings {
        rio_max_plen: None,
        rio_min_plen: None,
        ..good()
    };
    assert_eq!(failing(&s), ["CORE-4.2.2-005", "CORE-4.2.2-006"]);
    let s = Ipv6Settings {
        link_local: false,
        max_addresses: Some(2),
        ..good()
    };
    assert_eq!(failing(&s), ["CORE-4.2.2-001", "CORE-4.2.2-002"]);
    let s = Ipv6Settings {
        neigh_gc_thresh3: Some(20),
        ..good()
    };
    assert_eq!(failing(&s), ["CORE-4.2.2-009"]);
    // The live system can be read.
    let _ = Ipv6Settings::read("lo").check(16);
}

/// CORE-4.3.1-005, CORE-5.4.2.1-001: every interface able to run
/// Multicast DNS is used.
// req: CORE-4.3.1-005, CORE-5.4.2.1-001
#[test]
fn every_capable_interface() {
    let iface = |index, name: &str, up, loopback, ll: bool| InterfaceInfo {
        index,
        name: name.into(),
        mac: None,
        up,
        multicast: true,
        loopback,
        addresses: vec![InterfaceAddress {
            addr: if ll {
                "fe80::1".parse().unwrap()
            } else {
                "fd00::1".parse().unwrap()
            },
            prefix_len: 64,
            flags: 0,
        }],
    };
    let all = vec![
        iface(1, "lo", true, true, true),
        iface(2, "eth0", true, false, true),
        iface(3, "wlan0", true, false, true),
        iface(4, "eth1", false, false, true),
        iface(5, "tun0", true, false, false),
    ];
    let names: Vec<String> = mdns_interfaces(all).into_iter().map(|i| i.name).collect();
    assert_eq!(names, ["eth0", "wlan0"]);
}
