//! `weft-node`: provision a node's factory data, and run the node.
//!
//! ```text
//! weft-node provision --dir DIR --dac FILE --pai FILE --dac-key FILE
//!     (--cd FILE | --test-cd-key FILE --test-cd-cert FILE)
//!     --vendor-id N --product-id N [--vendor-name S] [--product-name S]
//!     [--serial S] [--flow standard|user-intent|custom]
//!     [--passcode N] [--discriminator N] [--software-version N]
//!     [--software-version-string S] [--hardware-version N]
//!     [--hardware-version-string S] [--device-type N] [--iterations N]
//!     [--supported-fabrics N]
//! weft-node run --dir DIR --interface NAME [--port N] [--utc-offset S] [--terms V:BITS]
//!     [--tcp on|off] [--demo bridge [--app-pipe FIFO]]
//! ```
//!
//! Every option takes a value, and an option not listed for the command is
//! an error. Numbers may be decimal or hexadecimal (`0x`), except in
//! `--terms` and `--utc-offset`. `--device-type` is the device type the
//! test Certification Declaration names.
//!
//! The node takes Matter over TCP on its port as well as UDP unless
//! `--tcp off` is given.
//!
//! Certificates and keys may be DER or PEM. `--test-cd-key` and
//! `--test-cd-cert` sign a test Certification Declaration for the vendor
//! and product; real devices get theirs from the Alliance (6.3.1).
//!
//! `--demo bridge` runs a made-up bridge beside the root node: an
//! Aggregator with an Actions cluster and bridged lamps. SIGUSR2 adds or
//! removes a lamp, a configuration change. `--app-pipe` names a pipe the
//! demo reads commands from, a JSON object a line, as the test harness
//! writes them: `SetOccupancy` (EndpointId, Occupancy), `SetBooleanState`
//! (EndpointId, NewState) and `SimulateConfigurationVersionChange`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use weft_cert::cd::{CertificationDeclaration, CertificationElements};
use weft_cert::der::{self, tag};
use weft_cert::x509::X509;
use weft_crypto::{Drbg, KeyPair};
use weft_dnssd::matter::host_name;
use weft_node::demo::DemoBridge;
use weft_node::factory::{FactoryData, Provision, provision};
use weft_node::io;
use weft_node::runtime::{Config, FileStore, MdnsHost, Node};
use weft_node::{Attestation, DeviceInfo};
use weft_onboarding::{CommissioningFlow, Discriminator, ManualCode, Passcode};

/// Seconds from the Unix epoch to the Matter epoch, 2000-01-01.
const MATTER_EPOCH: u64 = 946_684_800;

type Args = BTreeMap<String, String>;

/// The options of `weft-node provision`.
const PROVISION_OPTIONS: &[&str] = &[
    "dir",
    "dac",
    "pai",
    "dac-key",
    "cd",
    "test-cd-key",
    "test-cd-cert",
    "device-type",
    "vendor-id",
    "product-id",
    "vendor-name",
    "product-name",
    "serial",
    "flow",
    "passcode",
    "discriminator",
    "software-version",
    "software-version-string",
    "hardware-version",
    "hardware-version-string",
    "iterations",
    "supported-fabrics",
];

/// The options of `weft-node run`.
const RUN_OPTIONS: &[&str] = &[
    "dir",
    "interface",
    "port",
    "utc-offset",
    "terms",
    "tcp",
    "demo",
    "app-pipe",
];

/// The options given, each one of `known`: a mistyped option is an error,
/// never ignored.
fn parse_args(a: &[String], known: &[&str]) -> Result<Args, String> {
    let mut m = Args::new();
    let mut it = a.iter();
    while let Some(k) = it.next() {
        let k = k
            .strip_prefix("--")
            .ok_or_else(|| format!("unexpected argument {k}"))?;
        if !known.contains(&k) {
            return Err(format!("unknown option --{k}"));
        }
        let v = it.next().ok_or_else(|| format!("--{k} needs a value"))?;
        m.insert(k.into(), v.clone());
    }
    Ok(m)
}

fn need<'a>(a: &'a Args, k: &str) -> Result<&'a str, String> {
    a.get(k)
        .map(String::as_str)
        .ok_or_else(|| format!("--{k} is required"))
}

fn num<T: TryFrom<u64>>(a: &Args, k: &str) -> Result<Option<T>, String> {
    a.get(k)
        .map(|v| {
            let n = match v.strip_prefix("0x") {
                Some(h) => u64::from_str_radix(h, 16),
                None => v.parse(),
            }
            .map_err(|_| format!("--{k}: not a number"))?;
            T::try_from(n).map_err(|_| format!("--{k}: out of range"))
        })
        .transpose()
}

fn base64(s: &str) -> Result<Vec<u8>, String> {
    let val = |c: u8| -> Option<u32> {
        Some(match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        } as u32)
    };
    let mut out = Vec::new();
    let mut acc = 0u32;
    let mut bits = 0;
    for c in s.bytes().filter(|c| !c.is_ascii_whitespace() && *c != b'=') {
        acc = (acc << 6) | val(c).ok_or("bad base64")?;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    Ok(out)
}

/// A file's DER: as is, or the body of its first PEM block.
fn der_file(p: &str) -> Result<Vec<u8>, String> {
    let b = std::fs::read(p).map_err(|e| format!("{p}: {e}"))?;
    if !b.starts_with(b"-----BEGIN") {
        return Ok(b);
    }
    let s = String::from_utf8(b).map_err(|_| format!("{p}: not PEM"))?;
    let body: String = s
        .lines()
        .skip(1)
        .take_while(|l| !l.starts_with("-----END"))
        .collect();
    base64(&body).map_err(|e| format!("{p}: {e}"))
}

/// An EC private key: SEC1 ECPrivateKey (RFC 5915), or PKCS #8 wrapping
/// one.
fn key_file(p: &str) -> Result<KeyPair, String> {
    let d = der_file(p)?;
    let bad = || format!("{p}: not an EC private key");
    let seq = der::single(&d, tag::SEQUENCE).map_err(|_| bad())?;
    let mut r = der::Reader::new(seq.contents);
    r.expect(tag::INTEGER).map_err(|_| bad())?;
    let next = r.read().map_err(|_| bad())?;
    let sec1 = if next.tag == tag::SEQUENCE {
        // PKCS #8: AlgorithmIdentifier, then the SEC1 key in an OCTET STRING.
        let inner = r.expect(tag::OCTET_STRING).map_err(|_| bad())?.contents;
        let s = der::single(inner, tag::SEQUENCE).map_err(|_| bad())?;
        let mut r = der::Reader::new(s.contents);
        r.expect(tag::INTEGER).map_err(|_| bad())?;
        r.expect(tag::OCTET_STRING)
            .map_err(|_| bad())?
            .contents
            .to_vec()
    } else if next.tag == tag::OCTET_STRING {
        next.contents.to_vec()
    } else {
        return Err(bad());
    };
    KeyPair::from_private_bytes(&sec1).map_err(|_| bad())
}

fn flow(s: Option<&String>) -> Result<CommissioningFlow, String> {
    match s.map(String::as_str) {
        None | Some("standard") => Ok(CommissioningFlow::Standard),
        Some("user-intent") => Ok(CommissioningFlow::UserIntent),
        Some("custom") => Ok(CommissioningFlow::Custom),
        Some(o) => Err(format!("--flow {o}: standard, user-intent or custom")),
    }
}

fn cmd_provision(a: &Args) -> Result<(), String> {
    let dir = PathBuf::from(need(a, "dir")?);
    let vendor_id: u16 = num(a, "vendor-id")?.ok_or("--vendor-id is required")?;
    let product_id: u16 = num(a, "product-id")?.ok_or("--product-id is required")?;
    let mut drbg = Drbg::new(b"weft-node provision");
    let cd = match (a.get("cd"), a.get("test-cd-key"), a.get("test-cd-cert")) {
        (Some(p), None, None) => der_file(p)?,
        (None, Some(k), Some(c)) => {
            let key = key_file(k)?;
            let cert = der_file(c)?;
            let x = X509::parse(&cert).map_err(|_| format!("{c}: not a certificate"))?;
            let skid = x
                .subject_key_id()
                .ok()
                .flatten()
                .ok_or(format!("{c}: no subject key identifier"))?
                .to_vec();
            let e = CertificationElements {
                format_version: 1,
                vendor_id,
                product_ids: vec![product_id],
                device_type_id: num(a, "device-type")?.unwrap_or(0x0016),
                certificate_id: "ZIG20142ZB330003-24".into(),
                security_level: 0,
                security_information: 0,
                version_number: 1,
                certification_type: 0,
                dac_origin: None,
                authorized_paa_list: None,
            };
            CertificationDeclaration::sign(&e, &skid, &key, &mut drbg)
        }
        _ => return Err("give --cd, or --test-cd-key with --test-cd-cert".into()),
    };
    let attestation = Attestation {
        dac: der_file(need(a, "dac")?)?,
        pai: der_file(need(a, "pai")?)?,
        dac_key: key_file(need(a, "dac-key")?)?,
        certification_declaration: cd,
    };
    let unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| "the clock is before 1970")?
        .as_secs();
    let info = DeviceInfo {
        vendor_name: a
            .get("vendor-name")
            .cloned()
            .unwrap_or_else(|| "Weft".into()),
        vendor_id,
        product_name: a
            .get("product-name")
            .cloned()
            .unwrap_or_else(|| "Weft node".into()),
        product_id,
        hardware_version: num(a, "hardware-version")?.unwrap_or(1),
        hardware_version_string: a
            .get("hardware-version-string")
            .cloned()
            .unwrap_or_else(|| "1".into()),
        software_version: num(a, "software-version")?.unwrap_or(1),
        software_version_string: a
            .get("software-version-string")
            .cloned()
            .unwrap_or_else(|| env!("CARGO_PKG_VERSION").into()),
        manufacturing_date: None,
        part_number: None,
        product_url: None,
        product_label: None,
        serial_number: a.get("serial").cloned(),
        product_appearance: None,
        local_config: false,
        // Last Known Good UTC Time starts here (3.5.6.1): no later than
        // any time the node will run at.
        build_time: u32::try_from(unix.saturating_sub(MATTER_EPOCH)).unwrap_or(u32::MAX),
    };
    let passcode = num::<u32>(a, "passcode")?
        .map(|p| Passcode::new(p).map_err(|_| "--passcode: not a valid passcode".to_string()))
        .transpose()?;
    let discriminator = num::<u16>(a, "discriminator")?
        .map(|d| Discriminator::new(d).map_err(|_| "--discriminator: 0 to 4095".to_string()))
        .transpose()?;
    let (data, payload) = provision(
        Provision {
            info,
            attestation,
            flow: flow(a.get("flow"))?,
            passcode,
            discriminator,
            iterations: num(a, "iterations")?.unwrap_or(1000),
            supported_fabrics: num(a, "supported-fabrics")?.unwrap_or(5),
        },
        &mut drbg,
    )
    .map_err(|e| format!("factory data: {}", e.0))?;
    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    write_private(&dir.join("factory.tlv"), &data.encode())?;
    let qr = payload
        .to_qr_string()
        .map_err(|e| format!("payload: {e:?}"))?;
    let manual = ManualCode::from_payload(&payload).encode();
    let label = format!("QR code: {qr}\nManual pairing code: {manual}\n");
    write_private(&dir.join("onboarding.txt"), label.as_bytes())?;
    print!("{label}");
    Ok(())
}

fn write_private(p: &Path, b: &[u8]) -> Result<(), String> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(p)
        .and_then(|mut f| {
            // A file there already keeps its mode: set it again.
            f.set_permissions(std::os::unix::fs::PermissionsExt::from_mode(0o600))?;
            f.write_all(b)
        })
        .map_err(|e| format!("{}: {e}", p.display()))
}

fn cmd_run(a: &Args) -> Result<(), String> {
    let dir = PathBuf::from(need(a, "dir")?);
    let ifname = need(a, "interface")?;
    let factory_path = dir.join("factory.tlv");
    let raw =
        std::fs::read(&factory_path).map_err(|e| format!("{}: {e}", factory_path.display()))?;
    let factory = FactoryData::decode(&raw).map_err(|e| format!("factory data: {}", e.0))?;
    let iface = weft_dnssd::linux::interfaces()
        .map_err(|e| format!("interfaces: {e}"))?
        .into_iter()
        .find(|i| i.name == ifname)
        .ok_or(format!("no interface {ifname}"))?;
    let mac = iface
        .mac
        .clone()
        .ok_or(format!("{ifname} has no MAC address"))?;
    let host = MdnsHost {
        host: host_name(&mac).map_err(|e| format!("host name: {e:?}"))?,
        addresses: iface.usable_addresses(),
    };
    let mut cfg = Config::new(ifname);
    if let Some(p) = num(a, "port")? {
        cfg.port = p;
    }
    if let Some(t) = a.get("terms") {
        // --terms VERSION:BITS, TCMinRequiredVersion and the required
        // acknowledgements.
        let (v, b) = t.split_once(':').ok_or("--terms VERSION:BITS")?;
        let n = |x: &str| {
            x.parse::<u16>()
                .map_err(|_| format!("--terms {t}: numbers"))
        };
        cfg.terms = Some((n(v)?, n(b)?));
    }
    let tcp = match a.get("tcp").map(String::as_str) {
        None | Some("on") => true,
        Some("off") => false,
        Some(o) => return Err(format!("--tcp {o}: on or off")),
    };
    if tcp {
        cfg.tcp = Some(weft_message::layer::DEFAULT_MAX_TCP_MESSAGE_SIZE);
    }
    let matter = io::bind_matter(cfg.port).map_err(|e| format!("UDP port {}: {e}", cfg.port))?;
    let tcp = tcp
        .then(|| io::bind_tcp(cfg.port))
        .transpose()
        .map_err(|e| format!("TCP port {}: {e}", cfg.port))?
        .map(|l| io::TcpServer::new(l, io::TcpSettings::default()));
    let mdns = io::bind_mdns(iface.index).map_err(|e| format!("mDNS on {ifname}: {e}"))?;
    let mut node = Node::new(
        factory,
        cfg,
        FileStore::new(dir.join("state.tlv")),
        Some(host),
        Instant::now(),
    )
    .map_err(|e| e.to_string())?;
    node.set_platform(Box::new(io::LinuxPlatform::new(ifname)), Instant::now())
        .map_err(|e| e.to_string())?;
    // The host's clock, taken as synchronized; local time is UTC plus
    // --utc-offset seconds (0 if not given).
    let offset = match a.get("utc-offset") {
        Some(v) => v
            .parse::<i32>()
            .map_err(|_| format!("--utc-offset {v}: seconds"))?,
        None => 0,
    };
    node.set_wall_clock(Some((std::time::SystemTime::now(), offset)), Instant::now())
        .map_err(|e| e.to_string())?;
    let (fabrics, open) = {
        let c = node.core();
        (c.fabrics.len(), c.window().is_some())
    };
    eprintln!(
        "weft-node: running on {ifname}, {fabrics} fabric(s), commissioning window {}",
        if open { "open" } else { "closed" }
    );
    let mdns = Some((&mdns, iface.index));
    match a.get("demo").map(String::as_str) {
        None => io::run_with(
            &mut node,
            &matter,
            mdns,
            &mut io::NoApplication,
            io::Inputs {
                tcp,
                ..Default::default()
            },
        ),
        Some("bridge") => {
            let mut app =
                DemoBridge::start(&mut node, Instant::now()).map_err(|e| e.to_string())?;
            let control = a
                .get("app-pipe")
                .map(|p| io::ControlPipe::open(Path::new(p)))
                .transpose()
                .map_err(|e| format!("--app-pipe: {e}"))?;
            io::run_with(
                &mut node,
                &matter,
                mdns,
                &mut app,
                io::Inputs {
                    control,
                    wake: None,
                    tcp,
                },
            )
        }
        Some(o) => return Err(format!("--demo {o}: only bridge")),
    }
    .map_err(|e| e.to_string())?;
    eprintln!("weft-node: shut down");
    Ok(())
}

fn main() -> ExitCode {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let r = match argv.split_first() {
        Some((c, rest)) if c == "provision" => {
            parse_args(rest, PROVISION_OPTIONS).and_then(|a| cmd_provision(&a))
        }
        Some((c, rest)) if c == "run" => parse_args(rest, RUN_OPTIONS).and_then(|a| cmd_run(&a)),
        _ => {
            Err("usage: weft-node provision ... | weft-node run --dir DIR --interface NAME".into())
        }
    };
    match r {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("weft-node: {e}");
            ExitCode::FAILURE
        }
    }
}
