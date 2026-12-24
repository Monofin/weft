//! A small bridge, as `docs/integrating.md` describes it: a lamp and a
//! temperature sensor that live outside Matter, here in a thread.
//!
//! ```text
//! weft-node provision --dir DIR ...
//! cargo run -p weft-node --example bridge -- DIR INTERFACE
//! ```

use std::error::Error;
use std::io;
use std::path::PathBuf;
use std::sync::mpsc::{Receiver, Sender, channel};
use std::time::Instant;

use weft_im::Status;
use weft_im::engine::model::Endpoint;
use weft_node::app::identify::{self, IdentifyType};
use weft_node::app::measurement::{self, Measure};
use weft_node::app::{Device, Effect, on_off, scenes};
use weft_node::clusters::bridged_device::{self, AGGREGATOR, BRIDGED_NODE, BridgedInfo};
use weft_node::factory::FactoryData;
use weft_node::io::{Application, Inputs, LinuxPlatform, Waker};
use weft_node::runtime::{Config, FileStore, MdnsHost, Node, Store};
use weft_tlv::Value;

/// Keys name the things for good: an endpoint number belongs to its key.
const BRIDGE: &[u8] = b"bridge";
const LAMP: &[u8] = b"lamp/1";
const SENSOR: &[u8] = b"sensor/1";

/// The Temperature Measurement cluster (App 2.3).
const TEMPERATURE_MEASUREMENT: u32 = 0x0402;

/// What the bridge asks of the lamp.
struct Switch {
    ticket: u32,
    on: bool,
}

/// What the other network tells the bridge.
enum News {
    /// The lamp did as asked: its state, then the ticket it answers.
    Switched { ticket: u32, on: bool },
    /// A reading, in hundredths of a degree Celsius.
    Temperature(i16),
}

/// The other network: it reads the sensor once, then answers the lamp's
/// commands. A real one talks to a radio, a bus or a cloud.
fn other_network(asked: Receiver<Switch>, news: Sender<News>, wake: Waker) {
    let tell = |n| {
        let sent = news.send(n).is_ok();
        wake.wake();
        sent
    };
    tell(News::Temperature(2150));
    for Switch { ticket, on } in asked {
        if !tell(News::Switched { ticket, on }) {
            return;
        }
    }
}

struct Bridge {
    ask: Sender<Switch>,
    news: Receiver<News>,
}

fn failed(what: &str, e: impl std::fmt::Debug) -> io::Error {
    io::Error::other(format!("{what}: {e:?}"))
}

impl<St: Store> Application<St> for Bridge {
    /// Controllers asked something of a device.
    fn poll(&mut self, node: &mut Node<St>, now: Instant) -> io::Result<()> {
        for (_, c) in node.take_commands() {
            let on = c.effects.iter().find_map(|e| match e {
                Effect::OnOff { on, .. } => Some(*on),
                _ => None,
            });
            match on {
                // The client waits until the lamp has answered.
                Some(on) => {
                    let ticket = c.ticket;
                    if self.ask.send(Switch { ticket, on }).is_err() {
                        node.complete_command(ticket, Err(Status::FAILURE), now)?;
                    }
                }
                // Nothing for this lamp to do.
                None => {
                    node.complete_command(c.ticket, Ok(()), now)?;
                }
            }
        }
        // Identify and its effects: a real bridge would blink the lamp.
        node.take_effects();
        Ok(())
    }

    /// The other network has news.
    fn woken(&mut self, node: &mut Node<St>, now: Instant) -> io::Result<()> {
        for n in self.news.try_iter() {
            match n {
                News::Switched { ticket, on } => {
                    // First what the lamp now is, then that it is done.
                    node.report_attribute(
                        LAMP,
                        on_off::ID,
                        on_off::attr::ON_OFF,
                        Value::Bool(on),
                        now,
                    )
                    .map_err(|e| failed("lamp", e))?;
                    // Ticket 0 is a group command's, which nobody awaits.
                    if ticket != 0 {
                        node.complete_command(ticket, Ok(()), now)?;
                    }
                }
                News::Temperature(t) => node
                    .report_attribute(
                        SENSOR,
                        TEMPERATURE_MEASUREMENT,
                        measurement::attr::MEASURED_VALUE,
                        Value::Signed(t.into()),
                        now,
                    )
                    .map_err(|e| failed("sensor", e))?,
            }
        }
        Ok(())
    }
}

/// An endpoint for a bridged device of `device_type`.
fn bridged<St: Store>(
    node: &Node<St>,
    parent: u16,
    label: &str,
    device_type: (u32, u16),
    device: Device,
) -> io::Result<Endpoint> {
    let (_, clusters) = node.device(device).map_err(|e| failed(label, e))?;
    let mut e = Endpoint {
        device_types: vec![device_type, (BRIDGED_NODE, 3)],
        parent,
        ..Default::default()
    };
    e.clusters.extend(clusters);
    let info = BridgedInfo {
        node_label: Some(label.into()),
        reachable: true,
        ..Default::default()
    };
    e.clusters.insert(
        bridged_device::ID,
        bridged_device::cluster(info).map_err(|e| failed(label, e))?,
    );
    Ok(e)
}

fn expose<St: Store>(node: &mut Node<St>, now: Instant) -> io::Result<()> {
    let aggregator = Endpoint {
        device_types: vec![(AGGREGATOR, 2)],
        full_family: true,
        ..Default::default()
    };
    let parent = node
        .expose(BRIDGE, aggregator, now)
        .map_err(|e| failed("bridge", e))?;

    let lamp = Device::new()
        .with_identify(identify::Config {
            identify_type: IdentifyType::LightOutput,
            trigger_effect: true,
        })
        .with_groups(true)
        .with_scenes(scenes::Config::default())
        .with_on_off(on_off::Config {
            features: on_off::feature::LT,
            on: false,
        })
        // Show what the lamp reports, never what was asked of it.
        .following_reports()
        .powered_by_application();
    let sensor = Device::new()
        .with_identify(identify::Config {
            identify_type: IdentifyType::None,
            trigger_effect: false,
        })
        .with_measurement(measurement::Config::new(
            Measure::Temperature,
            Some(-4000),
            Some(8500),
        ));
    for (key, label, device_type, device) in [
        (LAMP, "Lamp", (0x0100, 4), lamp),
        (SENSOR, "Temperature", (0x0302, 3), sensor),
    ] {
        let e = bridged(node, parent, label, device_type, device)?;
        let n = node.expose(key, e, now).map_err(|e| failed(label, e))?;
        eprintln!("{label} on endpoint {n}");
    }
    // Everything is back: what a restart did not bring back is gone.
    node.exposure_restored(now)
}

fn main() -> Result<(), Box<dyn Error>> {
    let mut args = std::env::args().skip(1);
    let (Some(dir), Some(interface)) = (args.next().map(PathBuf::from), args.next()) else {
        return Err("usage: bridge DIR INTERFACE".into());
    };
    let factory = FactoryData::decode(&std::fs::read(dir.join("factory.tlv"))?)
        .map_err(|e| failed("factory data", e))?;
    let i = weft_dnssd::linux::interfaces()?
        .into_iter()
        .find(|i| i.name == interface)
        .ok_or("no such interface")?;
    let mac = i.mac.clone().ok_or("the interface has no MAC address")?;
    let host = MdnsHost {
        host: weft_dnssd::matter::host_name(&mac).map_err(|e| failed("host name", e))?,
        addresses: i.usable_addresses(),
    };

    let cfg = Config::new(&interface);
    let matter = weft_node::io::bind_matter(cfg.port)?;
    let mdns = weft_node::io::bind_mdns(i.index)?;
    let store = FileStore::new(dir.join("state.tlv"));
    let mut node =
        Node::new(factory, cfg, store, Some(host), Instant::now()).map_err(|e| e.to_string())?;
    node.set_platform(Box::new(LinuxPlatform::new(&interface)), Instant::now())?;
    expose(&mut node, Instant::now())?;

    let (waker, wake) = weft_node::io::wake_pair()?;
    let (ask, asked) = channel();
    let (tell, news) = channel();
    std::thread::spawn(move || other_network(asked, tell, waker));
    let mut app = Bridge { ask, news };
    let inputs = Inputs {
        wake: Some(wake),
        ..Default::default()
    };
    // Until SIGTERM or SIGINT. SIGUSR1 opens the commissioning window.
    weft_node::io::run_with(&mut node, &matter, Some((&mdns, i.index)), &mut app, inputs)?;
    Ok(())
}
