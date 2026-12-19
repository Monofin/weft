//! The commissioning flow against a scripted commissionee: network
//! interfaces, Terms and Conditions, time setup, and failures.

mod support;

use support::fake::{Fake, Side};
use support::*;
use weft_controller::commissioning::{
    Answer, AttestationPolicy, Channel, Commissioning, DstOffset, Input, NetworkCredentials,
    Output, Question, Reason, Restart, Step, Terms, TimeSetup, TimeZone,
};
use weft_controller::fields;
use weft_controller::ids::{
    general_commissioning as gc, network_commissioning as nc, operational_credentials as oc,
    time_synchronization as ts,
};
use weft_im::Status;
use weft_tlv::Value;

fn wifi() -> NetworkCredentials {
    NetworkCredentials::WiFi {
        ssid: b"home".to_vec(),
        credentials: b"secret".to_vec(),
    }
}

fn thread() -> NetworkCredentials {
    // Extended PAN ID (type 2), then Network Key (type 5).
    let mut d = vec![2, 8, 1, 2, 3, 4, 5, 6, 7, 8, 5, 16];
    d.extend([0xAA; 16]);
    NetworkCredentials::Thread { dataset: d }
}

fn done(
    o: Output,
) -> Result<weft_controller::commissioning::Commissioned, weft_controller::commissioning::Failed> {
    match o {
        Output::Done(r) => *r,
        o => panic!("not done: {o:?}"),
    }
}

fn index(cmds: &[(u16, u32, u32)], c: (u16, u32, u32)) -> usize {
    cmds.iter()
        .position(|x| *x == c)
        .unwrap_or_else(|| panic!("{c:?} not sent: {cmds:?}"))
}

// req: CORE-5.5-017, CORE-5.5-018, CORE-6.2.3-004, CORE-6.4.6.1-001, CORE-6.2.3.1-002
#[test]
fn ethernet_flow_order() {
    let mut s = Side::new();
    let mut dev = Fake::new();
    let mut f = Commissioning::new(s.params());
    let c = done(s.run(&mut f, &mut dev, Input::Start)).unwrap();
    assert_eq!(c.fabric_id, 0xFAB);
    let cmds = dev.commands();
    // No regulatory configuration without a Wi-Fi or Thread interface.
    assert!(
        !cmds
            .iter()
            .any(|c| c.2 == gc::SET_REGULATORY_CONFIG && c.1 == gc::ID)
    );
    let order = [
        (0, gc::ID, gc::ARM_FAIL_SAFE),
        (0, oc::ID, oc::CERTIFICATE_CHAIN_REQUEST),
        (0, oc::ID, oc::ATTESTATION_REQUEST),
        (0, oc::ID, oc::CSR_REQUEST),
        (0, oc::ID, oc::ADD_TRUSTED_ROOT_CERTIFICATE),
        (0, oc::ID, oc::ADD_NOC),
        (0, oc::ID, oc::UPDATE_FABRIC_LABEL),
        (0, gc::ID, gc::COMMISSIONING_COMPLETE),
    ];
    let pos: Vec<usize> = order.iter().map(|c| index(&cmds, *c)).collect();
    assert!(pos.windows(2).all(|w| w[0] < w[1]), "{cmds:?}");
    // The DAC is fetched before the PAI, the PAI before attestation.
    let chain: Vec<u64> = dev
        .sent
        .iter()
        .filter(|s| s.command == oc::CERTIFICATE_CHAIN_REQUEST && s.cluster == oc::ID)
        .map(|s| fields::uint(&s.fields, 0).unwrap())
        .collect();
    assert_eq!(chain, vec![1, 2]);
    // Each nonce is 32 random bytes and they differ.
    let nonce = |cmd| {
        dev.sent
            .iter()
            .find(|s| s.cluster == oc::ID && s.command == cmd)
            .map(|s| fields::bytes(&s.fields, 0).unwrap().to_vec())
            .unwrap()
    };
    let (a, b) = (nonce(oc::ATTESTATION_REQUEST), nonce(oc::CSR_REQUEST));
    assert_eq!((a.len(), b.len()), (32, 32));
    assert_ne!(a, b);
    // CommissioningComplete goes over CASE; everything before it over PASE.
    let k = index(&cmds, (0, gc::ID, gc::COMMISSIONING_COMPLETE));
    assert_eq!(dev.sent[k].channel, Channel::Case);
    assert!(dev.sent[..k].iter().all(|s| s.channel == Channel::Pase));
}

// req: CORE-5.5-018
#[test]
fn regulatory_config_with_a_radio_follows_location_capability() {
    let mut s = Side::new();
    let mut dev = Fake::new().with_interfaces(&[(0, nc::FEATURE_WIFI)]);
    dev.set(0, gc::ID, gc::LOCATION_CAPABILITY, Value::Unsigned(1));
    let mut p = s.params();
    p.network = Some(wifi());
    p.regulatory.country_code = "GB".into();
    let mut f = Commissioning::new(p);
    done(s.run(&mut f, &mut dev, Input::Start)).unwrap();
    let r = dev
        .sent
        .iter()
        .find(|x| x.cluster == gc::ID && x.command == gc::SET_REGULATORY_CONFIG)
        .unwrap();
    // Indoor asked for, but the device only does Outdoor.
    assert_eq!(fields::uint(&r.fields, 0), Some(1));
    assert_eq!(fields::field(&r.fields, 1), Some(&Value::Utf8("GB".into())));
}

// req: CORE-5.5.1-001
#[test]
fn wifi_on_the_root_endpoint_first() {
    let mut s = Side::new();
    let mut dev = Fake::new().with_interfaces(&[(2, nc::FEATURE_WIFI), (0, nc::FEATURE_WIFI)]);
    let mut p = s.params();
    p.network = Some(wifi());
    let mut f = Commissioning::new(p);
    let c = done(s.run(&mut f, &mut dev, Input::Start)).unwrap();
    assert_eq!(c.network, Some((0, b"home".to_vec())));
    let cmds = dev.commands();
    assert!(cmds.contains(&(0, nc::ID, nc::ADD_OR_UPDATE_WIFI_NETWORK)));
    assert!(cmds.contains(&(0, nc::ID, nc::CONNECT_NETWORK)));
    assert!(!cmds.iter().any(|c| c.0 == 2));
}

// req: CORE-5.5.1-002, CORE-5.5.1-003
#[test]
fn a_failed_interface_is_undone_before_the_next() {
    let mut s = Side::new();
    let mut dev = Fake::new().with_interfaces(&[(0, nc::FEATURE_THREAD), (3, nc::FEATURE_THREAD)]);
    dev.connect_status.insert(0, 5); // NetworkNotFound
    let mut p = s.params();
    p.network = Some(thread());
    let mut f = Commissioning::new(p);
    let c = done(s.run(&mut f, &mut dev, Input::Start)).unwrap();
    assert_eq!(c.network, Some((3, vec![1, 2, 3, 4, 5, 6, 7, 8])));
    let cmds = dev.commands();
    let seq = [
        (0, nc::ID, nc::ADD_OR_UPDATE_THREAD_NETWORK),
        (0, nc::ID, nc::CONNECT_NETWORK),
        (0, nc::ID, nc::REMOVE_NETWORK),
        (3, nc::ID, nc::ADD_OR_UPDATE_THREAD_NETWORK),
        (3, nc::ID, nc::CONNECT_NETWORK),
    ];
    let pos: Vec<usize> = seq.iter().map(|c| index(&cmds, *c)).collect();
    assert!(pos.windows(2).all(|w| w[0] < w[1]), "{cmds:?}");
    let rm = &dev.sent[pos[2]];
    assert_eq!(
        fields::bytes(&rm.fields, 0),
        Some(&[1, 2, 3, 4, 5, 6, 7, 8][..])
    );
}

// req: CORE-5.5.1-002
#[test]
fn every_interface_failing_names_the_networking_status() {
    let mut s = Side::new();
    let mut dev = Fake::new().with_interfaces(&[(0, nc::FEATURE_WIFI), (1, nc::FEATURE_WIFI)]);
    dev.connect_status.insert(0, 7);
    dev.add_status.insert(1, 2);
    let mut p = s.params();
    p.network = Some(wifi());
    let mut f = Commissioning::new(p);
    let Output::Ask(Question::Retry(e)) = s.run(&mut f, &mut dev, Input::Start) else {
        panic!("no retry offered");
    };
    assert_eq!(e.step, Step::Network);
    assert_eq!(e.reason, Reason::Networking(2));
    assert_eq!(e.restart, Restart::Network);
    // Declining ends the flow with that failure.
    let d = done(s.run(&mut f, &mut dev, Input::Answer(Answer::Decline))).unwrap_err();
    assert_eq!(d, *e);
}

// req: CORE-5.5.1-008, CORE-5.5.1-009, CORE-5.5.1-003
#[test]
fn a_network_failure_goes_back_to_the_network_step_over_the_same_pase() {
    let mut s = Side::new();
    let mut dev = Fake::new().with_interfaces(&[(0, nc::FEATURE_WIFI)]);
    dev.connect_status.insert(0, 5); // NetworkNotFound
    let mut p = s.params();
    p.network = Some(wifi());
    let mut f = Commissioning::new(p);
    let Output::Ask(Question::Retry(e)) = s.run(&mut f, &mut dev, Input::Start) else {
        panic!("no retry offered");
    };
    assert_eq!(e.restart, Restart::Network);
    let csr_before = dev
        .commands()
        .iter()
        .filter(|c| **c == (0, oc::ID, oc::CSR_REQUEST))
        .count();
    // The user fixes the network name and goes again.
    dev.connect_status.clear();
    f.set_network(Some(NetworkCredentials::WiFi {
        ssid: b"home-5g".to_vec(),
        credentials: b"secret".to_vec(),
    }));
    let c = done(s.run(&mut f, &mut dev, Input::Answer(Answer::Proceed))).unwrap();
    assert_eq!(c.network, Some((0, b"home-5g".to_vec())));
    // Nothing before the network step was repeated, and nothing went
    // anywhere but the PASE session until CASE.
    let cmds = dev.commands();
    assert_eq!(
        cmds.iter()
            .filter(|c| **c == (0, oc::ID, oc::CSR_REQUEST))
            .count(),
        csr_before
    );
    assert_eq!(
        cmds.iter()
            .filter(|c| **c == (0, nc::ID, nc::ADD_OR_UPDATE_WIFI_NETWORK))
            .count(),
        2
    );
    assert!(
        !dev.outputs.contains(&Output::ClosePase)
            || {
                let close = dev
                    .outputs
                    .iter()
                    .position(|o| *o == Output::ClosePase)
                    .unwrap();
                let complete = dev
            .outputs
            .iter()
            .position(|o| matches!(o, Output::Send(Channel::Case, weft_controller::commissioning::Request::Invoke { command, .. }) if *command == gc::COMMISSIONING_COMPLETE))
            .unwrap();
                complete < close
            }
    );
}

/// Runs the flow, answering the first OpenCase with a failure.
fn run_failing_case_once(
    s: &mut Side,
    f: &mut Commissioning,
    dev: &mut Fake,
    first: Input,
) -> Output {
    let mut input = first;
    let mut failed = false;
    loop {
        let o = s.step(f, input);
        if !failed && matches!(o, Output::OpenCase { .. }) {
            failed = true;
            dev.outputs.push(o);
            input = Input::Reply(weft_controller::commissioning::Reply::Failed(None));
            continue;
        }
        match dev.answer(&o) {
            Some(i) => input = i,
            None => return o,
        }
    }
}

// req: CORE-5.5.1-008, CORE-5.5.1-009, CORE-5.5.1-003
#[test]
fn a_case_failure_undoes_the_joined_network_before_configuring_it_again() {
    let mut s = Side::new();
    let mut dev = Fake::new().with_interfaces(&[(0, nc::FEATURE_WIFI)]);
    let mut p = s.params();
    p.network = Some(wifi());
    let mut f = Commissioning::new(p);
    let Output::Ask(Question::Retry(e)) =
        run_failing_case_once(&mut s, &mut f, &mut dev, Input::Start)
    else {
        panic!("no retry offered");
    };
    assert_eq!((e.step, e.restart), (Step::Case, Restart::Network));
    let n = dev.sent.len();
    let c = done(s.run(&mut f, &mut dev, Input::Answer(Answer::Proceed))).unwrap();
    assert_eq!(c.network, Some((0, b"home".to_vec())));
    let after: Vec<_> = dev.sent[n..]
        .iter()
        .map(|x| (x.channel, x.endpoint, x.cluster, x.command))
        .collect();
    assert_eq!(
        after[..4],
        [
            (Channel::Pase, 0, nc::ID, nc::REMOVE_NETWORK),
            (Channel::Pase, 0, nc::ID, nc::ADD_OR_UPDATE_WIFI_NETWORK),
            // The fail-safe is re-armed before each ConnectNetwork.
            (Channel::Pase, 0, gc::ID, gc::ARM_FAIL_SAFE),
            (Channel::Pase, 0, nc::ID, nc::CONNECT_NETWORK),
        ]
    );
}

// req: CORE-5.5.1-012
#[test]
fn without_power_and_without_concurrency_a_case_failure_returns_to_the_setup_phase() {
    let mut s = Side::new();
    let mut dev = Fake::new().with_interfaces(&[(0, nc::FEATURE_THREAD)]);
    dev.set(
        0,
        gc::ID,
        gc::SUPPORTS_CONCURRENT_CONNECTION,
        Value::Bool(false),
    );
    dev.set(
        0,
        gc::ID,
        gc::IS_COMMISSIONING_WITHOUT_POWER,
        Value::Bool(true),
    );
    let mut p = s.params();
    p.network = Some(thread());
    let mut f = Commissioning::new(p);
    assert_eq!(
        run_failing_case_once(&mut s, &mut f, &mut dev, Input::Start),
        Output::Ask(Question::Power)
    );
    let Output::Ask(Question::Retry(e)) =
        run_failing_case_once(&mut s, &mut f, &mut dev, Input::Answer(Answer::Proceed))
    else {
        panic!("no retry offered");
    };
    assert_eq!((e.step, e.restart), (Step::Case, Restart::Setup));
    let n = dev.sent.len();
    done(s.run(&mut f, &mut dev, Input::Answer(Answer::Proceed))).unwrap();
    // Straight back to operational discovery and CASE: nothing more on
    // the closed commissioning channel.
    assert!(dev.sent[n..].iter().all(|x| x.channel == Channel::Case));
}

// req: CORE-5.5-017
#[test]
fn non_concurrent_devices_join_after_pase_closes() {
    let mut s = Side::new();
    let mut dev = Fake::new().with_interfaces(&[(0, nc::FEATURE_WIFI)]);
    dev.set(
        0,
        gc::ID,
        gc::SUPPORTS_CONCURRENT_CONNECTION,
        Value::Bool(false),
    );
    let mut p = s.params();
    p.network = Some(wifi());
    let mut f = Commissioning::new(p);
    done(s.run(&mut f, &mut dev, Input::Start)).unwrap();
    let connect = dev
        .sent
        .iter()
        .find(|x| x.cluster == nc::ID && x.command == nc::CONNECT_NETWORK)
        .unwrap();
    assert!(!connect.wait);
    // ConnectNetwork, then the PASE channel closes, then CASE.
    let k = dev
        .outputs
        .iter()
        .position(|o| matches!(o, Output::Send(_, weft_controller::commissioning::Request::Invoke { command, cluster, .. }) if *cluster == nc::ID && *command == nc::CONNECT_NETWORK))
        .unwrap();
    assert_eq!(dev.outputs[k + 1], Output::ClosePase);
    assert!(matches!(dev.outputs[k + 2], Output::OpenCase { .. }));
}

// req: CORE-5.5-027, CORE-5.5-021, CORE-5.5-022, CORE-5.7.4.1-005
#[test]
fn terms_and_conditions_are_asked_and_sent() {
    let mut s = Side::new();
    let mut dev = Fake::new();
    dev.set(
        0,
        gc::ID,
        0xFFFC,
        Value::Unsigned(u64::from(gc::FEATURE_TC)),
    );
    dev.set(
        0,
        gc::ID,
        gc::TC_ACKNOWLEDGEMENTS_REQUIRED,
        Value::Bool(true),
    );
    dev.set(0, gc::ID, gc::TC_MIN_REQUIRED_VERSION, Value::Unsigned(3));
    let mut p = s.params();
    p.terms = Terms {
        supported: true,
        responses: None,
    };
    let mut f = Commissioning::new(p);
    let o = s.run(&mut f, &mut dev, Input::Start);
    assert_eq!(o, Output::Ask(Question::Terms { min_version: 3 }));
    let c = done(s.run(&mut f, &mut dev, Input::Answer(Answer::Terms(3, 0b11)))).unwrap();
    assert_eq!(c.terms, Some((3, 0b11)));
    let t = dev
        .sent
        .iter()
        .position(|x| x.cluster == gc::ID && x.command == gc::SET_TC_ACKNOWLEDGEMENTS)
        .unwrap();
    assert_eq!(fields::uint(&dev.sent[t].fields, 0), Some(3));
    assert_eq!(fields::uint(&dev.sent[t].fields, 1), Some(3));
    // Before attestation, after arming.
    let cmds = dev.commands();
    assert!(index(&cmds, (0, gc::ID, gc::ARM_FAIL_SAFE)) < t);
    assert!(t < index(&cmds, (0, oc::ID, oc::CERTIFICATE_CHAIN_REQUEST)));
    // Responses the user already gave are sent without asking again.
    let mut dev2 = Fake::new();
    dev2.attrs = dev.attrs.clone();
    let mut p = s.params();
    p.terms = Terms {
        supported: true,
        responses: Some((4, 1)),
    };
    let mut f = Commissioning::new(p);
    let c = done(s.run(&mut f, &mut dev2, Input::Start)).unwrap();
    assert_eq!(c.terms, Some((4, 1)));
    assert!(!dev2.outputs.iter().any(|o| matches!(o, Output::Ask(_))));
}

// req: CORE-5.7.4.1-006
#[test]
fn declining_required_terms_ends_commissioning() {
    let mut s = Side::new();
    let mut dev = Fake::new();
    dev.set(
        0,
        gc::ID,
        0xFFFC,
        Value::Unsigned(u64::from(gc::FEATURE_TC)),
    );
    dev.set(
        0,
        gc::ID,
        gc::TC_ACKNOWLEDGEMENTS_REQUIRED,
        Value::Bool(true),
    );
    let mut p = s.params();
    p.terms.supported = true;
    let mut f = Commissioning::new(p);
    s.run(&mut f, &mut dev, Input::Start);
    let e = done(s.run(&mut f, &mut dev, Input::Answer(Answer::Decline))).unwrap_err();
    assert_eq!(
        (e.step, e.reason, e.restart),
        (Step::Terms, Reason::Declined, Restart::None)
    );
}

// req: CORE-5.5-030, CORE-5.5-033
#[test]
fn failed_attestation_asks_or_denies() {
    let mut dev = Fake::new();
    dev.set(0, 0x0028, 4, Value::Unsigned(0x8999));
    // Ask: the question carries the report.
    let mut s = Side::new();
    let mut p = s.params();
    p.attestation_policy = AttestationPolicy::Ask;
    let mut f = Commissioning::new(p);
    let Output::Ask(Question::Attestation(r)) = s.run(&mut f, &mut dev, Input::Start) else {
        panic!()
    };
    assert!(!r.attested());
    assert!(done(s.run(&mut f, &mut dev, Input::Answer(Answer::Proceed))).is_ok());
    // Deny: the failure carries the report, and the fail-safe is ended.
    let mut dev = Fake::new();
    dev.set(0, 0x0028, 4, Value::Unsigned(0x8999));
    let mut s = Side::new();
    let mut f = Commissioning::new(s.params());
    let e = done(s.run(&mut f, &mut dev, Input::Start)).unwrap_err();
    assert_eq!(e.step, Step::Attestation);
    assert!(matches!(e.reason, Reason::Attestation(_)));
    assert_eq!(e.restart, Restart::Discovery);
    let last = dev.sent.last().unwrap();
    assert_eq!((last.cluster, last.command), (gc::ID, gc::ARM_FAIL_SAFE));
    assert_eq!(fields::uint(&last.fields, 0), Some(0));
}

// req: CORE-5.5-050, CORE-5.5-051, CORE-5.5-052, CORE-5.5-053, CORE-5.5-054
#[test]
fn time_is_set_after_completion() {
    let mut s = Side::new();
    let mut dev = Fake::new();
    let all = ts::FEATURE_TZ | ts::FEATURE_NTPC | ts::FEATURE_TSC;
    dev.set(0, ts::ID, 0xFFFC, Value::Unsigned(u64::from(all)));
    dev.set(0, ts::ID, ts::DEFAULT_NTP, Value::Null);
    dev.set(0, ts::ID, ts::TRUSTED_TIME_SOURCE, Value::Null);
    let mut p = s.params();
    p.time = Some(TimeSetup {
        time_zones: vec![TimeZone {
            offset: 3600,
            valid_at: 0,
            name: Some("Europe/London".into()),
        }],
        dst_offsets: vec![DstOffset {
            offset: 3600,
            valid_starting: 0,
            valid_until: None,
        }],
        default_ntp: Some("pool.ntp.org".into()),
        trusted_time_source: Some((0x77, 0)),
    });
    let mut f = Commissioning::new(p);
    let c = done(s.run(&mut f, &mut dev, Input::Start)).unwrap();
    assert_eq!(c.time_source_access, Some((0x77, 0)));
    let cmds = dev.commands();
    let k = index(&cmds, (0, gc::ID, gc::COMMISSIONING_COMPLETE));
    let seq = [
        ts::SET_UTC_TIME,
        ts::SET_TIME_ZONE,
        ts::SET_DST_OFFSET,
        ts::SET_DEFAULT_NTP,
        ts::SET_TRUSTED_TIME_SOURCE,
    ];
    let pos: Vec<usize> = seq.iter().map(|c| index(&cmds, (0, ts::ID, *c))).collect();
    assert!(
        k < pos[0] && pos.windows(2).all(|w| w[0] < w[1]),
        "{cmds:?}"
    );
    let utc = &dev.sent[pos[0]];
    assert_eq!(
        fields::uint(&utc.fields, 0),
        Some(unix_us(AT) - 946_684_800 * 1_000_000)
    );
}

// req: CORE-5.5-051, CORE-5.5-053, CORE-5.5-054
#[test]
fn time_commands_follow_the_features() {
    let mut s = Side::new();
    let mut dev = Fake::new();
    dev.set(0, ts::ID, 0xFFFC, Value::Unsigned(0));
    dev.set(0, ts::ID, ts::DEFAULT_NTP, Value::Utf8("set".into()));
    let mut p = s.params();
    p.time = Some(TimeSetup {
        time_zones: vec![TimeZone {
            offset: 0,
            valid_at: 0,
            name: None,
        }],
        dst_offsets: vec![],
        default_ntp: Some("pool.ntp.org".into()),
        trusted_time_source: Some((0x77, 0)),
    });
    let mut f = Commissioning::new(p);
    done(s.run(&mut f, &mut dev, Input::Start)).unwrap();
    let ts_cmds: Vec<u32> = dev
        .sent
        .iter()
        .filter(|x| x.cluster == ts::ID)
        .map(|x| x.command)
        .collect();
    assert_eq!(ts_cmds, vec![ts::SET_UTC_TIME]);
}

// req: CORE-5.5-038, DEV-15.3-001
#[test]
fn restrictions_are_reviewed_only_after_completion() {
    use weft_controller::ids::access_control as ac;
    let mut s = Side::new();
    let mut dev = Fake::new();
    dev.set(
        0,
        ac::ID,
        0xFFFC,
        Value::Unsigned(u64::from(ac::feature::MANAGED_DEVICE)),
    );
    dev.set(
        0,
        ac::ID,
        ac::attr::COMMISSIONING_ARL,
        Value::Array(vec![weft_tlv::Element::anonymous(
            weft_controller::fields::structure(vec![(0, Value::Unsigned(1))]),
        )]),
    );
    let mut p = s.params();
    p.review_restrictions = true;
    let mut f = Commissioning::new(p);
    let c = done(s.run(&mut f, &mut dev, Input::Start)).unwrap();
    assert_eq!(c.restrictions.len(), 1);
    assert_eq!(c.review_token, Some(77));
    let cmds = dev.commands();
    assert!(
        index(&cmds, (0, gc::ID, gc::COMMISSIONING_COMPLETE))
            < index(&cmds, (0, ac::ID, ac::cmd::REVIEW_FABRIC_RESTRICTIONS))
    );
}

// req: CORE-5.5-017
#[test]
fn a_refused_command_fails_its_step() {
    let mut s = Side::new();
    let mut dev = Fake::new();
    dev.fail.insert(
        (oc::ID, oc::ADD_TRUSTED_ROOT_CERTIFICATE),
        Status::INVALID_COMMAND,
    );
    let mut f = Commissioning::new(s.params());
    let e = done(s.run(&mut f, &mut dev, Input::Start)).unwrap_err();
    assert_eq!(e.step, Step::AddRoot);
    assert_eq!(e.reason, Reason::Status(Some(Status::INVALID_COMMAND)));
    assert!(!dev.commands().contains(&(0, oc::ID, oc::ADD_NOC)));
}

// req: CORE-5.5-017
#[test]
fn commissioning_without_power_waits_for_the_user() {
    let mut s = Side::new();
    let mut dev = Fake::new();
    dev.set(
        0,
        gc::ID,
        gc::IS_COMMISSIONING_WITHOUT_POWER,
        Value::Bool(true),
    );
    let mut f = Commissioning::new(s.params());
    assert_eq!(
        s.run(&mut f, &mut dev, Input::Start),
        Output::Ask(Question::Power)
    );
    assert!(
        !dev.outputs
            .iter()
            .any(|o| matches!(o, Output::OpenCase { .. }))
    );
    assert!(done(s.run(&mut f, &mut dev, Input::Answer(Answer::Proceed))).is_ok());
}
