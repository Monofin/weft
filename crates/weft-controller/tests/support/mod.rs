//! A Weft node and a Weft commissioner on an in-memory network: Matter
//! datagrams and mDNS datagrams go between them, and time moves only when
//! a test moves it.

#![allow(dead_code)]

pub mod fake;

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use weft_cert::der::{self, tag};
use weft_controller::attestation::TrustStore;
use weft_controller::commissioner::{Commissioner, Config, Event};
use weft_controller::issuer::{Authority, Validity};
use weft_crypto::spake2p::VerifierValues;
use weft_crypto::{Drbg, KeyPair, PbkdfParams};
use weft_node::factory::FactoryData;
use weft_node::runtime::{Config as NodeConfig, MdnsHost, MemoryStore, Node};
use weft_node::{Attestation, Commissioning, DeviceInfo};
use weft_onboarding::{Capabilities, CommissioningFlow, Discriminator};

/// A time within the validity of the example certificates, epoch-s.
pub const AT: u32 = 662_688_000;
/// The setup passcode.
pub const PASSCODE: u32 = 20202021;
/// The discriminator.
pub const DISCRIMINATOR: u16 = 3840;
/// The commissioner's Vendor ID.
pub const ADMIN_VENDOR: u16 = 0xFFF2;

pub const NODE_ADDR: &str = "[fe80::1%1]:5540";
pub const ADMIN_ADDR: &str = "[fe80::2%1]:5541";
pub const NODE_MDNS: &str = "[fe80::1%1]:5353";
pub const ADMIN_MDNS: &str = "[fe80::2%1]:5353";

pub fn addr(s: &str) -> SocketAddr {
    s.parse().unwrap()
}

pub fn vector(name: &str) -> Vec<u8> {
    std::fs::read(format!(
        "{}/../weft-cert/tests/vectors/{name}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap()
}

/// The private key in an EC PRIVATE KEY (RFC 5915) structure.
pub fn vector_key(name: &str) -> KeyPair {
    let k = vector(&format!("{name}.key.der"));
    let seq = der::single(&k, tag::SEQUENCE).unwrap();
    let mut r = der::Reader::new(seq.contents);
    r.expect(tag::INTEGER).unwrap();
    KeyPair::from_private_bytes(r.expect(tag::OCTET_STRING).unwrap().contents).unwrap()
}

pub fn pbkdf() -> PbkdfParams {
    PbkdfParams {
        iterations: 1000,
        salt: b"SPAKE2P Key Salt".to_vec(),
    }
}

pub fn info() -> DeviceInfo {
    DeviceInfo {
        vendor_name: "Weft".into(),
        vendor_id: 0xFFF1,
        product_name: "Bridge".into(),
        product_id: 0x8000,
        hardware_version: 1,
        hardware_version_string: "1".into(),
        software_version: 7,
        software_version_string: "0.7".into(),
        manufacturing_date: Some("20261218".into()),
        part_number: None,
        product_url: None,
        product_label: None,
        serial_number: Some("SN-0001".into()),
        product_appearance: None,
        local_config: true,
        build_time: 600_000_000,
    }
}

pub fn attestation() -> Attestation {
    Attestation {
        dac: vector("dac.der"),
        pai: vector("pai.der"),
        dac_key: vector_key("dac"),
        certification_declaration: vector("cd1.cms"),
    }
}

pub fn commissioning() -> Commissioning {
    Commissioning {
        flow: CommissioningFlow::Standard,
        capabilities: Capabilities::ON_NETWORK,
        discriminator: Discriminator::new(DISCRIMINATOR).unwrap(),
        verifier: VerifierValues::derive(PASSCODE, &pbkdf()).unwrap(),
        pbkdf: pbkdf(),
        fail_safe_expiry_length: 60,
        max_cumulative_failsafe: 900,
        announcement_duration: 900,
        location_capability: 2,
        basic_commissioning: true,
        supported_fabrics: 5,
    }
}

pub fn factory() -> FactoryData {
    FactoryData {
        info: info(),
        attestation: attestation(),
        commissioning: commissioning(),
    }
}

pub fn host() -> MdnsHost {
    MdnsHost {
        host: weft_dnssd::matter::host_name(&[2, 0, 0, 0, 0, 1]).unwrap(),
        addresses: vec!["fe80::1".parse().unwrap()],
    }
}

/// The trust store with the example PAA and CD signer.
pub fn trust() -> TrustStore {
    let mut t = TrustStore::new();
    t.add_paa(&vector("paa.der")).unwrap();
    t.add_cd_signer_certificate(&vector("cd-signer.der"))
        .unwrap();
    t
}

pub fn validity() -> Validity {
    Validity {
        not_before: AT - 3600,
        not_after: 0,
    }
}

/// A commissioner with a fresh root and intermediate.
pub fn commissioner(now: Instant, seed: &[u8]) -> Commissioner {
    let mut d = Drbg::new(seed);
    let a = Authority::new(0xCACA_0001, Some(0xCACA_0002), validity(), &mut d).unwrap();
    let mut c = Commissioner::new(a, trust(), Config::default(), d, now).unwrap();
    c.set_utc(unix_us(AT), now);
    c
}

/// Matter epoch-s as Unix epoch-us.
pub fn unix_us(at: u32) -> u64 {
    (u64::from(at) + weft_cert::time::MATTER_EPOCH_UNIX) * 1_000_000
}

/// The node and commissioners.
pub struct World {
    pub node: Node<MemoryStore>,
    pub store: MemoryStore,
    pub admins: Vec<Commissioner>,
    pub events: Vec<Vec<Event>>,
    pub now: Instant,
    pub config: NodeConfig,
    /// Drop every datagram to the node while set.
    pub cut_to_node: bool,
    /// Set `cut_to_node` as soon as the node's fail-safe is armed.
    pub cut_when_armed: bool,
}

pub fn admin_addr(i: usize) -> SocketAddr {
    format!("[fe80::{}%1]:{}", i + 2, 5541 + i).parse().unwrap()
}

pub fn admin_mdns(i: usize) -> SocketAddr {
    format!("[fe80::{}%1]:5353", i + 2).parse().unwrap()
}

impl World {
    pub fn new() -> Self {
        Self::configured(NodeConfig::new("eth0"))
    }

    pub fn configured(config: NodeConfig) -> Self {
        let now = Instant::now();
        let store = MemoryStore::default();
        let node = Node::new(factory(), config.clone(), store.clone(), Some(host()), now).unwrap();
        let mut w = Self {
            node,
            store,
            admins: Vec::new(),
            events: Vec::new(),
            now,
            config,
            cut_to_node: false,
            cut_when_armed: false,
        };
        w.add_admin(b"commissioner 1");
        w
    }

    pub fn add_admin(&mut self, seed: &[u8]) -> usize {
        let c = commissioner(self.now, seed);
        self.admins.push(c);
        self.events.push(Vec::new());
        self.admins.len() - 1
    }

    pub fn c(&mut self) -> &mut Commissioner {
        &mut self.admins[0]
    }

    /// Delivers datagrams until none are left.
    pub fn pump(&mut self) {
        let now = self.now;
        loop {
            let mut moved = false;
            while let Some(t) = self.node.poll_transmit() {
                moved = true;
                if let Some(i) = (0..self.admins.len()).find(|i| admin_addr(*i) == t.to) {
                    self.admins[i].receive(&t.data, addr(NODE_ADDR), now);
                }
            }
            while let Some(t) = self.node.poll_mdns_transmit() {
                moved = true;
                for i in 0..self.admins.len() {
                    self.admins[i].receive_mdns(&t.data, addr(NODE_MDNS), now);
                }
            }
            for i in 0..self.admins.len() {
                while let Some(t) = self.admins[i].poll_transmit() {
                    moved = true;
                    if !self.cut_to_node && t.to == addr(NODE_ADDR) {
                        self.node.receive(&t.data, admin_addr(i), now).unwrap();
                        if self.cut_when_armed && self.node.core().fail_safe_armed() {
                            self.cut_to_node = true;
                        }
                    }
                }
                while let Some(t) = self.admins[i].poll_mdns_transmit() {
                    moved = true;
                    self.node.receive_mdns(&t.data, admin_mdns(i), now).unwrap();
                }
                while let Some(e) = self.admins[i].poll_event() {
                    self.events[i].push(e);
                }
            }
            if !moved {
                break;
            }
        }
    }

    /// Moves time on by `d`, running every timer due on the way.
    pub fn advance(&mut self, d: Duration) {
        let end = self.now + d;
        loop {
            self.pump();
            let mut next = self.node.poll_timeout();
            for a in &self.admins {
                if let Some(t) = a.poll_timeout() {
                    next = Some(next.map_or(t, |n| n.min(t)));
                }
            }
            let step = match next {
                Some(t) if t <= end => t.max(self.now),
                _ => end,
            };
            self.now = step;
            self.node.handle_timeout(step).unwrap();
            for a in &mut self.admins {
                a.handle_timeout(step);
            }
            self.pump();
            if step >= end {
                break;
            }
        }
    }

    /// Runs until admin `i` has an event matching `f`, or `limit` passes.
    pub fn until(
        &mut self,
        i: usize,
        limit: Duration,
        f: impl Fn(&Event) -> bool,
    ) -> Option<Event> {
        let end = self.now + limit;
        loop {
            self.pump();
            if let Some(k) = self.events[i].iter().position(&f) {
                return Some(self.events[i].remove(k));
            }
            if self.now >= end {
                return None;
            }
            self.advance(Duration::from_millis(50));
        }
    }

    /// Takes every event admin `i` has had.
    pub fn take(&mut self, i: usize) -> Vec<Event> {
        self.pump();
        std::mem::take(&mut self.events[i])
    }
}

pub fn is_done(e: &Event) -> bool {
    matches!(e, Event::Done(_))
}
