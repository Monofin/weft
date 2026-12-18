//! A node that advertises itself for commissioning and accepts PASE, for
//! interoperability checks with a commissioner such as chip-tool's
//! `pairing code-paseonly`.
//!
//! ```text
//! pase_node <interface> [port]
//! ```
//!
//! Passcode 20202021, discriminator 3840 (manual code 34970112332). Runs
//! until stdin closes, printing session events.

use std::io::Read;
use std::net::{SocketAddr, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use weft_crypto::spake2p::VerifierValues;
use weft_crypto::{Drbg, PbkdfParams};
use weft_dnssd::linux::interfaces;
use weft_dnssd::matter::host_name;
use weft_dnssd::socket::MdnsInterface;
use weft_dnssd::*;
use weft_message::MessageLayer;
use weft_session::params::SessionParameters;
use weft_session::{PaseWindow, SessionManager};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let ifname = args.first().expect("usage: pase_node <interface> [port]");
    let port: u16 = args.get(1).map_or(5540, |p| p.parse().unwrap());
    let iface = interfaces()
        .unwrap()
        .into_iter()
        .find(|i| i.name == *ifname)
        .expect("no such interface");
    let stop = Arc::new(AtomicBool::new(false));
    let s = stop.clone();
    std::thread::spawn(move || {
        let _ = std::io::stdin().read_to_end(&mut Vec::new());
        s.store(true, Ordering::SeqCst);
    });

    // Discovery on its own thread.
    let now = Instant::now();
    let host = host_name(iface.mac.as_deref().unwrap_or(&[2, 0, 0, 0, 0, 1])).unwrap();
    let mut responder = Responder::new(
        host,
        iface.usable_addresses(),
        now,
        Drbg::new(b"pase node mdns"),
    );
    let mut adv = CommissionableAdvertiser::new(
        AnnouncementConfig::default(),
        CommissionableIdentity {
            discriminator: 3840,
            vendor_product: Some(VendorProduct {
                vendor_id: 0xfff1,
                product_id: Some(0x8001),
            }),
            pairing_hint: Some(33),
            common: CommonTxt::from_mrp(&Default::default()),
            ..Default::default()
        },
        0,
        now,
        Drbg::new(b"pase node advertiser"),
    )
    .unwrap();
    adv.enter_commissioning(CommissioningMode::Basic, now);
    let spec = adv.service(port, now).unwrap();
    println!("advertising {} on {}", spec.instance, ifname);
    responder.register(spec, now).unwrap();
    let mut mdns = MdnsInterface::new(
        iface.index,
        Some(responder),
        Querier::new(iface.index, Drbg::new(b"pase node querier")),
    )
    .unwrap();
    let s = stop.clone();
    let mdns_thread = std::thread::spawn(move || {
        while !s.load(Ordering::SeqCst) {
            mdns.poll(Some(Instant::now() + Duration::from_millis(200)))
                .unwrap();
        }
        mdns.responder.as_mut().unwrap().withdraw_all();
        mdns.flush().unwrap();
    });

    // The secure channel.
    let socket =
        UdpSocket::bind(SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, port))).unwrap();
    let layer = MessageLayer::new(Drbg::new(b"pase node"));
    let mut sm = SessionManager::new(layer, SessionParameters::local());
    let pbkdf = PbkdfParams {
        iterations: 1000,
        salt: b"SPAKE2P Key Salt".to_vec(),
    };
    sm.open_pase_window(PaseWindow {
        verifier: VerifierValues::derive(20202021, &pbkdf).unwrap(),
        pbkdf,
    });
    let mut buf = [0u8; 2048];
    while !stop.load(Ordering::SeqCst) {
        let now = Instant::now();
        let wait = sm
            .poll_timeout()
            .map_or(Duration::from_millis(200), |t| {
                t.saturating_duration_since(now)
            })
            .clamp(Duration::from_millis(1), Duration::from_millis(200));
        socket.set_read_timeout(Some(wait)).unwrap();
        match socket.recv_from(&mut buf) {
            Ok((n, from)) => sm.receive(&buf[..n], from, Instant::now()),
            Err(_) => sm.handle_timeout(Instant::now()),
        }
        while let Some(t) = sm.poll_transmit() {
            socket.send_to(&t.data, t.to).unwrap();
        }
        while let Some(e) = sm.poll_event() {
            println!("{e:?}");
        }
    }
    mdns_thread.join().unwrap();
    println!("stopped");
}
