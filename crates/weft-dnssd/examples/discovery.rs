//! Live discovery on one interface, for interoperability checks.
//!
//! ```text
//! discovery advertise <interface> [port]
//!     Publishes a Commissionable Node service (discriminator 3840, VP
//!     65521+32769, CM=1) and an Operational service, until stdin closes.
//! discovery browse <interface> <service> [instance]
//!     Browses a service type, such as _matterc._udp.local, and resolves
//!     every instance found (or only `instance`), printing each result,
//!     until stdin closes.
//! ```

use std::io::Read;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use weft_crypto::Drbg;
use weft_dnssd::linux::interfaces;
use weft_dnssd::matter::{CommissionableTxt, OperationalTxt, host_name};
use weft_dnssd::socket::MdnsInterface;
use weft_dnssd::wire::Name;
use weft_dnssd::*;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (Some(cmd), Some(ifname)) = (args.first(), args.get(1)) else {
        eprintln!("usage: discovery advertise|browse <interface> ...");
        std::process::exit(2);
    };
    let iface = interfaces()
        .expect("read interfaces")
        .into_iter()
        .find(|i| i.name == *ifname)
        .expect("no such interface with IPv6");
    // Stop when stdin closes.
    let stop = Arc::new(AtomicBool::new(false));
    let s = stop.clone();
    std::thread::spawn(move || {
        let mut sink = Vec::new();
        let _ = std::io::stdin().read_to_end(&mut sink);
        s.store(true, Ordering::SeqCst);
    });
    let now = Instant::now();
    let querier = Querier::new(iface.index, Drbg::new(b"discovery querier"));
    match cmd.as_str() {
        "advertise" => {
            let port: u16 = args.get(2).map_or(5540, |p| p.parse().unwrap());
            let host = host_name(iface.mac.as_deref().unwrap_or(&[2, 0, 0, 0, 0, 1])).unwrap();
            let mut r =
                Responder::new(host, iface.usable_addresses(), now, Drbg::new(b"discovery"));
            let mut a = CommissionableAdvertiser::new(
                AnnouncementConfig::default(),
                CommissionableIdentity {
                    discriminator: 3840,
                    vendor_product: Some(VendorProduct {
                        vendor_id: 0xfff1,
                        product_id: Some(0x8001),
                    }),
                    device_type: Some(0x0100),
                    pairing_hint: Some(33),
                    common: CommonTxt::from_mrp(&Default::default()),
                    ..Default::default()
                },
                0,
                now,
                Drbg::new(b"advertiser"),
            )
            .unwrap();
            a.enter_commissioning(CommissioningMode::Basic, now);
            let c = a.service(port, now).unwrap();
            println!("commissionable {} on {}", c.instance, r.host());
            r.register(c, now).unwrap();
            let op = operational_service(
                0x87E1_B004_E235_A130,
                0x8FC7_7724_01CD_0696,
                port,
                &OperationalTxt {
                    common: CommonTxt::from_mrp(&Default::default()),
                    ..Default::default()
                },
            )
            .unwrap();
            println!("operational {}", op.instance);
            r.register(op, now).unwrap();
            let mut m = MdnsInterface::new(iface.index, Some(r), querier).expect("bind");
            while !stop.load(Ordering::SeqCst) {
                m.poll(Some(Instant::now() + Duration::from_millis(200)))
                    .unwrap();
                while let Some(e) = m.responder.as_mut().unwrap().poll_event() {
                    println!("{e:?}");
                }
            }
            m.responder.as_mut().unwrap().withdraw_all();
            m.flush().unwrap();
            println!("withdrawn");
        }
        "browse" => {
            let service = Name::parse(&args[2]).unwrap();
            let only = args.get(3).cloned();
            let mut m = MdnsInterface::new(iface.index, None, querier).expect("bind");
            let browse = m.querier.browse(service, now);
            while !stop.load(Ordering::SeqCst) {
                m.poll(Some(Instant::now() + Duration::from_millis(200)))
                    .unwrap();
                while let Some(e) = m.querier.poll_event() {
                    match e {
                        QuerierEvent::Added { query, instance } if query == browse => {
                            let label =
                                String::from_utf8_lossy(instance.first().unwrap_or_default())
                                    .into_owned();
                            println!("found {instance}");
                            if only.as_ref().is_none_or(|o| *o == label) {
                                m.querier.resolve(instance, Instant::now());
                            }
                        }
                        QuerierEvent::Resolved { service, .. } => {
                            let txt: Vec<String> = service
                                .txt
                                .iter()
                                .map(|t| String::from_utf8_lossy(t).into_owned())
                                .collect();
                            println!(
                                "resolved {} host {} port {} addrs {:?} txt {:?}",
                                service.instance,
                                service.host,
                                service.port,
                                service.addresses,
                                txt
                            );
                            let c = CommissionableTxt::parse(&service.txt);
                            println!(
                                "  as commissionable: D={:?} VP={:?} CM={:?} mrp={:?}",
                                c.discriminator,
                                c.vendor_product,
                                c.mode,
                                c.common.mrp()
                            );
                        }
                        other => println!("{other:?}"),
                    }
                }
            }
        }
        _ => {
            eprintln!("unknown command {cmd}");
            std::process::exit(2);
        }
    }
}
