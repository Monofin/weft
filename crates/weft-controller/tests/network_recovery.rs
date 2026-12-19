//! Network Recovery (Core 5.9), the Administrator's side, against a Weft
//! node: the RecoveryIdentifier kept beforehand, the node found by its
//! advertisement, consent, the recovery session, the new credentials and
//! the end over the operational network. Provisional.
#![cfg(feature = "provisional")]

mod support;

use std::time::{Duration, Instant};

use support::*;
use weft_controller::commissioner::{Event, Target};
use weft_controller::commissioning::{NetworkCredentials, Reply, Request};
use weft_controller::discovery::{Discriminator, Filter};
use weft_controller::recovery::{
    self, Failure, Input, Output, Params, Question, RecoveryDirectory, RecoveryFlow, Session,
};
use weft_controller::setup::{NetworkNotice, network_change_notices};
use weft_im::engine::model::Endpoint;
use weft_message::{ConnectionHandle, SessionHandle, StreamOutput};
use weft_node::app::Device;
use weft_node::app::network_commissioning::{Config as NcConfig, Network};
use weft_node::clusters::general_commissioning::NetworkRecoveryReason;
use weft_node::recovery::{Phase, RECONNECT_GRACE, RecoveryAction, RecoveryConfig};
use weft_node::runtime::Config as NodeConfig;
use weft_tlv::{Element, Tag, Value};

struct R {
    w: World,
    node_id: u64,
    /// The Wi-Fi interface's endpoint.
    ep: u16,
    /// Recovery channels: the commissioner's end, the node's end.
    channels: Vec<(ConnectionHandle, ConnectionHandle)>,
}

impl R {
    fn new() -> Self {
        let mut config = NodeConfig::new("eth0");
        config.network_recovery = Some(RecoveryConfig {
            ble: true,
            wifi_paf: false,
            reconnect_interval: Duration::from_secs(600),
        });
        let mut w = World::configured(config);
        let p = w.c().params(ADMIN_VENDOR);
        let filter = Filter {
            discriminator: Discriminator::Long(DISCRIMINATOR),
            vendor_product: Some((0xFFF1, 0x8000)),
        };
        let now = w.now;
        assert!(w.c().commission(Target::Discover(filter), PASSCODE, p, now));
        let Some(Event::Done(d)) = w.until(0, Duration::from_secs(120), is_done) else {
            panic!("not commissioned")
        };
        let node_id = d.as_ref().as_ref().expect("commissioned").node_id;
        let dev = Device::new().with_network_commissioning(NcConfig {
            networks: vec![Network::wifi(b"home", b"old-passphrase")],
            ..NcConfig::wifi(&[0], 2)
        });
        let (_, clusters) = w.node.device(dev).unwrap();
        let mut e = Endpoint {
            device_types: vec![(0x0019, 1)],
            ..Default::default()
        };
        e.clusters.extend(clusters);
        let now = w.now;
        let ep = w.node.expose(b"wifi", e, now).unwrap();
        Self {
            w,
            node_id,
            ep,
            channels: Vec::new(),
        }
    }

    /// Carries recovery channel messages both ways, then everything else.
    fn pump(&mut self) {
        loop {
            self.w.pump();
            let now = self.w.now;
            let mut moved = false;
            while let Some(o) = self.w.node.poll_recovery_channel() {
                moved = true;
                match o {
                    StreamOutput::Send { connection, data } => {
                        if let Some(&(mine, _)) = self.channels.iter().find(|c| c.1 == connection) {
                            self.w.admins[0].receive_recovery_channel(mine, &data, now);
                        }
                    }
                    StreamOutput::Close { connection } => {
                        if let Some(i) = self.channels.iter().position(|c| c.1 == connection) {
                            let (mine, _) = self.channels.remove(i);
                            self.w.admins[0].recovery_channel_closed(mine, now);
                        }
                    }
                }
            }
            while let Some(o) = self.w.admins[0].poll_recovery_channel() {
                moved = true;
                match o {
                    StreamOutput::Send { connection, data } => {
                        if let Some(&(_, theirs)) = self.channels.iter().find(|c| c.0 == connection)
                        {
                            self.w
                                .node
                                .receive_recovery_channel(theirs, &data, now)
                                .unwrap();
                        }
                    }
                    StreamOutput::Close { connection } => {
                        if let Some(i) = self.channels.iter().position(|c| c.0 == connection) {
                            let (_, theirs) = self.channels.remove(i);
                            self.w.node.recovery_channel_closed(theirs, now).unwrap();
                        }
                    }
                }
            }
            while let Some(e) = self.w.admins[0].poll_event() {
                self.w.events[0].push(e);
            }
            if !moved {
                break;
            }
        }
    }

    fn wait_for(&mut self, f: impl Fn(&Event) -> bool) -> Event {
        for _ in 0..2000 {
            self.pump();
            if let Some(k) = self.w.events[0].iter().position(&f) {
                return self.w.events[0].remove(k);
            }
            self.w.advance(Duration::from_millis(50));
        }
        panic!("no such event: {:?}", self.w.events[0]);
    }

    fn connected(&mut self, node: u64) -> Option<SessionHandle> {
        match self.wait_for(|e| {
            matches!(e, Event::Connected { node_id, .. } | Event::ConnectFailed { node_id }
                if *node_id == node)
        }) {
            Event::Connected { session, .. } => Some(session),
            _ => None,
        }
    }

    fn request(&mut self, s: SessionHandle, r: Request) -> Reply {
        let now = self.w.now;
        let i = self.w.admins[0].request(s, r, now).expect("sent");
        match self.wait_for(|e| matches!(e, Event::Reply(x, _) if *x == i)) {
            Event::Reply(_, r) => r,
            _ => unreachable!(),
        }
    }

    /// The node loses its network and announces: the advertisement.
    fn announce(&mut self) -> Vec<u8> {
        let now = self.w.now;
        assert!(
            self.w
                .node
                .network_lost(NetworkRecoveryReason::Auth, now)
                .unwrap()
        );
        self.w.advance(RECONNECT_GRACE);
        self.w
            .node
            .take_recovery_actions()
            .into_iter()
            .find_map(|a| match a {
                RecoveryAction::Announce(x) => Some(x.ble.unwrap().advertising_data),
                _ => None,
            })
            .expect("announcing")
    }

    /// Runs `flow` to its end, answering questions with `answers` in
    /// order, the radio completing ConnectNetwork and the node coming back
    /// on its network. Every output, and the result.
    fn run(&mut self, flow: &mut RecoveryFlow, answers: &[bool]) -> Vec<Output> {
        let mut answers = answers.iter();
        let mut seen = Vec::new();
        let mut recovery = None;
        let mut operational = None;
        let mut input = Input::Start;
        loop {
            let now = self.w.now;
            let out = flow.step(input, now);
            seen.push(out.clone());
            input = match out {
                Output::Ask(_) => Input::Answer(*answers.next().expect("an answer")),
                Output::ConnectChannel { node_id } => {
                    let Some(theirs) = self.w.node.recovery_channel_opened(now) else {
                        input = Input::Reply(Reply::Failed(None));
                        continue;
                    };
                    let mine = self.w.admins[0].recovery_channel_opened(now);
                    self.channels.push((mine, theirs));
                    self.w.admins[0].connect_over_channel(mine, node_id, now);
                    recovery = self.connected(node_id);
                    match recovery {
                        Some(_) => Input::Reply(Reply::CaseOpen),
                        None => Input::Reply(Reply::Failed(None)),
                    }
                }
                Output::Send(s, r) => {
                    let connect = matches!(
                        r,
                        Request::Invoke {
                            command: 0x06,
                            cluster: 0x0031,
                            ..
                        }
                    );
                    let session = match s {
                        Session::Recovery => recovery.expect("recovery session"),
                        Session::Operational => operational.expect("operational session"),
                    };
                    if connect {
                        let now = self.w.now;
                        let i = self.w.admins[0].request(session, r, now).expect("sent");
                        self.pump();
                        let (_, c) = self.w.node.take_commands().remove(0);
                        let now = self.w.now;
                        self.w.node.complete_command(c.ticket, Ok(()), now).unwrap();
                        let r = match self.wait_for(|e| matches!(e, Event::Reply(x, _) if *x == i))
                        {
                            Event::Reply(_, r) => r,
                            _ => unreachable!(),
                        };
                        let now = self.w.now;
                        self.w.node.network_restored(now).unwrap();
                        Input::Reply(r)
                    } else {
                        Input::Reply(self.request(session, r))
                    }
                }
                Output::CloseRecoverySession => {
                    let now = self.w.now;
                    if let Some(s) = recovery.take() {
                        self.w.admins[0].close(s, now);
                    }
                    for (mine, _) in self.channels.clone() {
                        self.w.admins[0].recovery_channel_closed(mine, now);
                    }
                    self.pump();
                    Input::Closed
                }
                Output::OpenCase { node_id, .. } => {
                    let now = self.w.now;
                    self.w.admins[0].connect(node_id, now);
                    operational = self.connected(node_id);
                    match operational {
                        Some(_) => Input::Reply(Reply::CaseOpen),
                        None => Input::Reply(Reply::Failed(None)),
                    }
                }
                Output::Done(_) => return seen,
            };
        }
    }
}

fn params(node_id: u64, ep: u16, ssid: &[u8]) -> Params {
    Params {
        node_id,
        endpoint: ep,
        network: Some(NetworkCredentials::WiFi {
            ssid: ssid.to_vec(),
            credentials: b"new-passphrase".to_vec(),
        }),
        remove: None,
        fail_safe_seconds: 60,
        consent: false,
    }
}

// The Administrator reads and keeps the RecoveryIdentifier while the node
// is reachable; when the node announces, the advertisement names it. With
// the user's consent the flow opens CASE over a recovery channel, arms the
// fail-safe at once (well within the node's 60 s), gives the new
// credentials with AddOrUpdateWiFiNetwork, has the node connect, leaves
// the recovery session, finds the node with operational discovery and
// ends with CommissioningComplete over the operational network.
// req: CORE-5.9.3-001, CORE-5.9.3-002, CORE-5.9.3-011, CORE-5.9.2-001, CORE-5.9.3-019, CORE-5.9.3-021, CORE-5.9.3-022, CORE-5.9.3-024, CORE-5.9.3-026, CORE-5.9.3-027, CORE-5.9.3-028, CORE-5.9.1-004
#[test]
fn recovery_end_to_end() {
    let mut r = R::new();
    let node = r.node_id;
    // Beforehand: the identifier.
    let now = r.w.now;
    r.w.admins[0].connect(node, now);
    let s = r.connected(node).expect("CASE");
    let Reply::Read(reports) =
        r.request(s, Request::Read(vec![recovery::recovery_identifier_path()]))
    else {
        panic!("read")
    };
    let mut dir = RecoveryDirectory::default();
    let v = reports
        .iter()
        .find_map(|x| match x {
            weft_im::AttributeReport::Data(d) => Some(d.data.clone()),
            _ => None,
        })
        .expect("RecoveryIdentifier");
    assert!(dir.remember(node, &v));
    let now = r.w.now;
    r.w.admins[0].close(s, now);
    // The node announces; the advertisement is one of ours.
    let adv = r.announce();
    let found = recovery::parse_ble_advertising_data(&adv).expect("a recovery advertisement");
    assert_eq!(dir.node_of(found.recovery_id), Some(node));
    assert!(!found.additional_data);
    // The flow.
    let mut flow = RecoveryFlow::new(params(node, r.ep, b"home"));
    let out = r.run(&mut flow, &[true]);
    assert_eq!(
        out[0],
        Output::Ask(Question::Consent { node_id: node }),
        "consent first"
    );
    assert_eq!(out[1], Output::ConnectChannel { node_id: node });
    let Output::Send(
        Session::Recovery,
        Request::Invoke {
            command, cluster, ..
        },
    ) = &out[2]
    else {
        panic!("{:?}", out[2])
    };
    assert_eq!((*cluster, *command), (0x0030, 0x00), "ArmFailSafe first");
    assert!(flow.arm_deadline().is_some());
    assert!(out.iter().any(|o| matches!(
        o,
        Output::Send(Session::Recovery, Request::Invoke { command: 0x02, .. })
    )));
    assert!(out.iter().any(|o| matches!(o, Output::OpenCase { .. })));
    assert!(out.iter().any(|o| matches!(
        o,
        Output::Send(
            Session::Operational,
            Request::Invoke {
                command: 0x04,
                cluster: 0x0030,
                ..
            }
        )
    )));
    let Some(Output::Done(Ok(rec))) = out.last() else {
        panic!("{:?}", out.last())
    };
    assert_eq!(rec.network_id, b"home");
    assert_eq!(r.w.node.recovery_phase(), Some(Phase::Online));
}

// Without new credentials the flow does not start; without the user's
// consent it ends there: no channel, nothing sent.
// req: CORE-5.9.3-002, CORE-5.9.3-011, CORE-5.9.3-012, CORE-5.9.2-001
#[test]
fn no_consent_no_recovery() {
    let now = Instant::now();
    let mut p = params(7, 1, b"home");
    p.network = None;
    let mut f = RecoveryFlow::new(p);
    assert_eq!(
        f.step(Input::Start, now),
        Output::Done(Err(Failure::NoCredentials))
    );
    let mut f = RecoveryFlow::new(params(7, 1, b"home"));
    assert_eq!(
        f.step(Input::Start, now),
        Output::Ask(Question::Consent { node_id: 7 })
    );
    assert_eq!(
        f.step(Input::Answer(false), now),
        Output::Done(Err(Failure::Declined))
    );
    // Consent given beforehand: straight to the channel.
    let mut p = params(7, 1, b"home");
    p.consent = true;
    let mut f = RecoveryFlow::new(p);
    assert_eq!(
        f.step(Input::Start, now),
        Output::ConnectChannel { node_id: 7 }
    );
}

// A fail-safe that cannot be armed, or armed later than the node's own 60
// s, ends the flow with the recovery session closed.
// req: CORE-5.9.3-019, CORE-5.9.3-020
#[test]
fn fail_safe_not_armed_ends_the_session() {
    let now = Instant::now();
    let mut p = params(7, 1, b"home");
    p.consent = true;
    for (reply, late) in [
        (Reply::Failed(None), false),
        (
            Reply::Invoke(Some(weft_im::InvokeResponse::Command(
                weft_im::CommandData {
                    path: weft_im::CommandPath::new(0, 0x0030, 0x01),
                    fields: Some(Value::Structure(vec![Element::new(
                        Tag::Context(0),
                        Value::Unsigned(4),
                    )])),
                    command_ref: None,
                },
            ))),
            false,
        ),
        (
            Reply::Invoke(Some(weft_im::InvokeResponse::Command(
                weft_im::CommandData {
                    path: weft_im::CommandPath::new(0, 0x0030, 0x01),
                    fields: Some(Value::Structure(vec![Element::new(
                        Tag::Context(0),
                        Value::Unsigned(0),
                    )])),
                    command_ref: None,
                },
            ))),
            true,
        ),
    ] {
        let mut f = RecoveryFlow::new(p.clone());
        f.step(Input::Start, now);
        let o = f.step(Input::Reply(Reply::CaseOpen), now);
        assert!(matches!(o, Output::Send(Session::Recovery, _)));
        assert_eq!(f.arm_deadline(), Some(now + recovery::ARM_WITHIN));
        let at = if late {
            now + Duration::from_secs(61)
        } else {
            now
        };
        assert_eq!(
            f.step(Input::Reply(reply), at),
            Output::CloseRecoverySession
        );
        assert!(matches!(
            f.step(Input::Closed, at),
            Output::Done(Err(Failure::FailSafe(_)))
        ));
    }
}

// Before changing the networks the user is told what may follow: a second
// configuration on the interface, other fabrics' administrators losing
// the node. Declining leaves the node as it was (the fail-safe is ended).
// req: CORE-11.9.8.3-007, CORE-11.9.8.3-010
#[test]
fn network_change_is_announced_to_the_user() {
    let one = |id: &[u8]| {
        Value::Array(vec![Element::anonymous(Value::Structure(vec![
            Element::new(Tag::Context(0), Value::Bytes(id.to_vec())),
            Element::new(Tag::Context(1), Value::Bool(false)),
        ]))])
    };
    let fabrics = |n: usize| {
        Value::Array(
            (0..n)
                .map(|i| {
                    Element::anonymous(Value::Structure(vec![Element::new(
                        Tag::Context(0xFE),
                        Value::Unsigned(i as u64 + 1),
                    )]))
                })
                .collect(),
        )
    };
    assert!(network_change_notices(&one(b"a"), &fabrics(1), false, false).is_empty());
    assert_eq!(
        network_change_notices(&one(b"a"), &fabrics(1), true, false),
        [NetworkNotice::SeveralConfigurations]
    );
    assert_eq!(
        network_change_notices(&Value::Array(vec![]), &fabrics(3), true, false),
        [NetworkNotice::OtherFabrics(2)]
    );
    // New credentials for the network already there leave the set as it
    // is: nothing for the other fabrics. Taking one away changes it.
    assert!(network_change_notices(&one(b"a"), &fabrics(3), false, false).is_empty());
    assert_eq!(
        network_change_notices(&one(b"a"), &fabrics(3), false, true),
        [NetworkNotice::OtherFabrics(2)]
    );
    // In the flow: a new network beside the old one.
    let mut r = R::new();
    let node = r.node_id;
    r.announce();
    let mut flow = RecoveryFlow::new(params(node, r.ep, b"other"));
    let out = r.run(&mut flow, &[true, false]);
    assert!(out.contains(&Output::Ask(Question::Notices(vec![
        NetworkNotice::SeveralConfigurations
    ]))));
    assert_eq!(out.last(), Some(&Output::Done(Err(Failure::Declined))));
    assert!(!r.w.node.core().fail_safe_armed(), "fail-safe ended");
    assert!(!out.iter().any(|o| matches!(
        o,
        Output::Send(
            _,
            Request::Invoke {
                command: 0x02,
                cluster: 0x0031,
                ..
            }
        )
    )));
}
