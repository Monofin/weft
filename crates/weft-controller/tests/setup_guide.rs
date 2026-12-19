//! Guiding the user through setup (Core 5.1.4, 5.1.6, 5.7): pasted codes,
//! concatenated codes, flows from the ledger, Terms and Conditions shown
//! one text at a time, the fallback after a systematic failure, and a
//! User-Intent Commissioning Flow device commissioned end to end.

mod support;

#[path = "dcl_support/mod.rs"]
mod dcl;

use std::time::Duration;

use dcl::{MemLedger, model};
use support::*;
use weft_controller::commissioner::{Event, Target};
use weft_controller::commissioning::{Failed, Reason, Restart, Step as FlowStep};
use weft_controller::dcl::hints::{CustomFlow, Step, discovery, pairing_hint};
use weft_controller::dcl::{
    Compliance, DaCertRecord, DeviceModel, Ledger, ModelVersion, NocCertRecord, RevocationPoint,
    VendorInfo,
};
use weft_controller::discovery::Filter;
use weft_controller::flows::{Guidance, RequiredDeclined, TcText, esf};
use weft_controller::guide::{
    AssumedReason, Batch, CodeFlow, Fallback, LedgerFailure, Pasted, Situation, TermsReview,
    assistance, assumed_reason, batch, bring_back, code_flow, fallback, from_ledger,
    missing_transports, paste,
};
use weft_node::runtime::{MemoryStore, Node};
use weft_onboarding::{
    Capabilities, CommissioningFlow, Discriminator, Extensions, ManualCode, Passcode, Payload,
    concat_qr,
};

/// A ledger that cannot be reached.
struct Down;

impl Ledger for Down {
    type Error = ();
    fn vendor(&mut self, _: u16) -> Result<Option<VendorInfo>, ()> {
        Err(())
    }
    fn model(&mut self, _: u16, _: u16) -> Result<Option<DeviceModel>, ()> {
        Err(())
    }
    fn model_versions(&mut self, _: u16, _: u16) -> Result<Vec<u32>, ()> {
        Err(())
    }
    fn model_version(&mut self, _: u16, _: u16, _: u32) -> Result<Option<ModelVersion>, ()> {
        Err(())
    }
    fn compliance(&mut self, _: u16, _: u16, _: u32, _: &str) -> Result<Option<Compliance>, ()> {
        Err(())
    }
    fn da_certificates(&mut self) -> Result<Vec<DaCertRecord>, ()> {
        Err(())
    }
    fn noc_certificates(&mut self, _: u16) -> Result<Vec<NocCertRecord>, ()> {
        Err(())
    }
    fn revocation_points(&mut self) -> Result<Vec<RevocationPoint>, ()> {
        Err(())
    }
}

fn payload(discriminator: u16, passcode: u32, flow: CommissioningFlow) -> Payload {
    Payload {
        vendor_id: 0xFFF1,
        product_id: 0x8000,
        flow,
        capabilities: Capabilities::ON_NETWORK,
        discriminator: Discriminator::new(discriminator).unwrap(),
        passcode: Passcode::new(passcode).unwrap(),
        extensions: Extensions::default(),
    }
}

fn user_intent_model() -> DeviceModel {
    let mut m = model();
    m.commissioning_custom_flow = 1;
    m.commissioning_mode_initial_steps_hint =
        pairing_hint::RESET_BUTTON | pairing_hint::DEVICE_MANUAL;
    m.user_manual_url = Some("https://acme.example.com/manual".into());
    m.support_url = Some("https://acme.example.com/support".into());
    m.product_url = Some("https://acme.example.com/lamp".into());
    m
}

// Text pasted from another application is taken whether it is a QR code
// string or a Manual Pairing Code, with the separators copying brings.
// req: CORE-5.1.4.2-002
#[test]
fn pasted_codes() {
    let p = payload(DISCRIMINATOR, PASSCODE, CommissioningFlow::Standard);
    let qr = concat_qr(std::slice::from_ref(&p)).unwrap();
    assert_eq!(paste(&format!("  {qr}\n")), Ok(Pasted::Qr(vec![p.clone()])));
    let code = ManualCode::from_payload(&p);
    let typed = code.encode();
    let spaced = format!(" {} {} {}\n", &typed[..4], &typed[4..7], &typed[7..]);
    assert_eq!(paste(&spaced), Ok(Pasted::Manual(code)));
    assert!(paste("hello").is_err());
}

// A commissioner that takes devices one at a time says so for a code
// that holds several; one that takes them all gets them in order.
// req: CORE-5.1.6-002
#[test]
fn several_devices_in_one_code() {
    let qr = concat_qr(&[
        payload(100, 20202021, CommissioningFlow::Standard),
        payload(200, 20202022, CommissioningFlow::Standard),
        payload(300, 20202023, CommissioningFlow::Standard),
    ])
    .unwrap();
    assert_eq!(batch(&qr, false), Ok(Batch::OneByOne { devices: 3 }));
    let Ok(Batch::Each(all)) = batch(&qr, true) else {
        panic!()
    };
    assert_eq!(all.len(), 3);
    let one = concat_qr(&[payload(100, 20202021, CommissioningFlow::Standard)]).unwrap();
    assert!(matches!(batch(&one, false), Ok(Batch::Each(v)) if v.len() == 1));
}

// The short code is a standard flow device; the long one is looked up in
// the ledger by its Vendor ID and Product ID.
// req: CORE-5.1.4.1-006
#[test]
fn manual_code_flow_from_the_ledger() {
    let mut ledger = MemLedger::default();
    ledger.models.push(user_intent_model());
    let short = ManualCode::from_payload(&payload(1, PASSCODE, CommissioningFlow::Standard));
    assert_eq!(code_flow(&short, &mut ledger), CodeFlow::Standard);
    let long = ManualCode::from_payload(&payload(1, PASSCODE, CommissioningFlow::UserIntent));
    assert_eq!(long.vendor_product, Some((0xFFF1, 0x8000)));
    assert_eq!(
        code_flow(&long, &mut ledger),
        CodeFlow::Ledger(CustomFlow::UserIntent)
    );
    assert_eq!(code_flow(&long, &mut Down), CodeFlow::UserIntentOrCustom);
    assert_eq!(
        code_flow(&long, &mut MemLedger::default()),
        CodeFlow::UserIntentOrCustom
    );
    // A record that breaks the ledger's rules is not used.
    let mut bad = MemLedger::default();
    let mut m = user_intent_model();
    m.product_name.clear();
    bad.models.push(m);
    assert_eq!(code_flow(&long, &mut bad), CodeFlow::UserIntentOrCustom);
}

// What the ledger offers the user: how to bring a device that stopped
// announcing back into commissioning mode (a power cycle for a standard
// flow device), and for a user-intent device the steps, manual and support
// pages.
// req: CORE-5.7.1-006, CORE-5.7.2-008
#[test]
fn help_from_the_ledger() {
    let standard = model();
    let steps = bring_back(&standard);
    assert_eq!(
        steps,
        vec![Step {
            bit: 0,
            instruction: None
        }]
    );
    let m = user_intent_model();
    let a = assistance(&m, false);
    assert_eq!(a.flow, Some(CustomFlow::UserIntent));
    assert_eq!(
        a.steps.iter().map(|s| s.bit).collect::<Vec<_>>(),
        vec![5, 6]
    );
    assert_eq!(
        a.user_manual_url.as_deref(),
        Some("https://acme.example.com/manual")
    );
    assert_eq!(
        a.support_url.as_deref(),
        Some("https://acme.example.com/support")
    );
    // A device already on a fabric gets the secondary steps.
    assert_eq!(
        assistance(&m, true)
            .steps
            .iter()
            .map(|s| s.bit)
            .collect::<Vec<_>>(),
        vec![2]
    );
}

// The custom flow URL comes from the ledger and is expanded before use;
// without the ledger nothing is made up.
// req: CORE-5.7.3.1.1-019
#[test]
fn custom_flow_from_the_ledger() {
    let mut m = model();
    m.commissioning_custom_flow = 2;
    m.commissioning_custom_flow_url = Some("https://acme.example.com/setup?MTop=_".into());
    m.commissioning_mode_initial_steps_hint = pairing_hint::MANUFACTURER_URL;
    let mut ledger = MemLedger::default();
    ledger.models.push(m);
    assert_eq!(
        from_ledger(&mut ledger, 0xFFF1, 0x8000, 0, None, Some("MT:1")),
        Ok(Guidance::CustomUrl(
            "https://acme.example.com/setup?MTop=MT%3A1".into()
        ))
    );
    assert_eq!(
        from_ledger(&mut ledger, 0xFFF1, 0x8001, 0, None, None),
        Err(LedgerFailure::NoRecord)
    );
    assert_eq!(
        from_ledger(&mut Down, 0xFFF1, 0x8000, 0, None, None),
        Err(LedgerFailure::Unreachable)
    );
    // With Enhanced Setup Flow options this commissioner supports, the
    // ESF steps replace the URL.
    let mut esf_ledger = MemLedger::default();
    let mut m = dcl::model_with_tc();
    m.commissioning_custom_flow = 2;
    m.commissioning_custom_flow_url = Some("https://acme.example.com/setup".into());
    m.commissioning_mode_initial_steps_hint = pairing_hint::MANUFACTURER_URL;
    esf_ledger.models.push(m);
    assert_eq!(
        from_ledger(
            &mut esf_ledger,
            0xFFF1,
            0x8000,
            esf::TC_ON_INITIAL,
            None,
            None
        ),
        Ok(Guidance::EnhancedSetup)
    );
}

fn text(ordinal: u8, required: bool, body: &str) -> TcText {
    TcText {
        ordinal,
        required,
        title: format!("Title {ordinal}"),
        text: body.into(),
    }
}

// Each text is put to the user by itself, whole and in ordinal order, and
// must be accepted or declined; nothing comes out until every text has an
// answer.
// req: CORE-5.7.4.1-004
#[test]
fn terms_one_text_at_a_time() {
    let long = "<p>".to_string() + &"x".repeat(5000) + "</p>";
    let texts = vec![
        text(2, false, "<p>Optional</p>"),
        text(0, true, &long),
        text(1, true, "<p>Privacy</p>"),
    ];
    let mut r = TermsReview::new(&texts);
    assert_eq!(r.pages().len(), 3, "none left out");
    let cur = r.current().unwrap();
    assert_eq!(cur.text.ordinal, 0);
    assert_eq!(cur.text.text, long, "the whole text");
    assert!(r.outcome().is_none());
    r.answer(true);
    assert_eq!(r.current().unwrap().text.ordinal, 1);
    r.answer(true);
    assert!(r.outcome().is_none(), "one still unanswered");
    r.answer(false);
    assert_eq!(r.outcome(), Some(Ok(0b011)));

    let mut r = TermsReview::new(&texts);
    r.answer(true);
    r.answer(false);
    r.answer(true);
    assert_eq!(r.outcome(), Some(Err(RequiredDeclined { ordinal: 1 })));
}

// Declining a required text ends the review there: no further text is
// put to the user and the refusal is the outcome at once.
// req: CORE-5.7.4.1-006
#[test]
fn terms_end_at_a_required_refusal() {
    let texts = vec![
        text(0, true, "<p>Terms</p>"),
        text(1, false, "<p>Optional</p>"),
        text(2, true, "<p>Privacy</p>"),
    ];
    let mut r = TermsReview::new(&texts);
    r.answer(false);
    assert_eq!(r.current(), None, "nothing more is shown");
    assert_eq!(r.outcome(), Some(Err(RequiredDeclined { ordinal: 0 })));
    r.answer(true);
    assert_eq!(r.pages()[1].answer, None, "later answers are not taken");
    assert_eq!(r.outcome(), Some(Err(RequiredDeclined { ordinal: 0 })));
    // An optional text declined does not end it.
    let mut r = TermsReview::new(&texts);
    r.answer(true);
    r.answer(false);
    assert_eq!(r.current().unwrap().text.ordinal, 2);
    assert!(r.outcome().is_none());
}

// The reason told to the user names what actually went wrong: a
// commissionee without concurrent connection when only that flow would
// do is a capability mismatch, and the user's own refusal is not the
// device's.
// req: CORE-5.7.5.2-002
#[test]
fn assumed_reasons_of_flow_failures() {
    let failed = Failed {
        step: FlowStep::ReadInfo,
        reason: Reason::NotConcurrent,
        restart: Restart::None,
    };
    assert_eq!(assumed_reason(&failed), AssumedReason::NotConcurrent);
    let failed = Failed {
        step: FlowStep::Terms,
        reason: Reason::Declined,
        restart: Restart::None,
    };
    assert_eq!(assumed_reason(&failed), AssumedReason::Declined);
    let failed = Failed {
        step: FlowStep::AddNoc,
        reason: Reason::NocStatus(1),
        restart: Restart::Discovery,
    };
    assert_eq!(assumed_reason(&failed), AssumedReason::Refused);
}

// After a systematic failure the fallback URL is used when it can be;
// headless, without internet or offline, the user is told the reason
// assumed instead.
// req: CORE-5.7.5.2-002
#[test]
fn fallback_or_the_reason() {
    let mut m = model();
    m.commissioning_fallback_url = Some("https://acme.example.com/help?MTop=_".into());
    let reason = missing_transports(discovery::BLE | discovery::WIFI_PAF, discovery::ON_NETWORK)
        .expect("nothing in common");
    assert_eq!(
        reason,
        AssumedReason::NoCommonTransport(discovery::BLE | discovery::WIFI_PAF)
    );
    assert_eq!(
        missing_transports(
            discovery::BLE | discovery::ON_NETWORK,
            discovery::ON_NETWORK
        ),
        None
    );
    assert_eq!(
        fallback(Some(&m), Situation::default(), reason, Some("34970112332")),
        Fallback::Url("https://acme.example.com/help?MTop=34970112332".into())
    );
    for s in [
        Situation {
            headless: true,
            ..Default::default()
        },
        Situation {
            no_internet: true,
            ..Default::default()
        },
        Situation {
            offline: true,
            ..Default::default()
        },
    ] {
        assert_eq!(
            fallback(Some(&m), s, reason, None),
            Fallback::Inform(reason)
        );
    }
    assert_eq!(
        fallback(Some(&model()), Situation::default(), reason, None),
        Fallback::Inform(reason),
        "no URL in the record"
    );
    let failed = Failed {
        step: FlowStep::Network,
        reason: Reason::Networking(1),
        restart: Restart::Network,
    };
    assert_eq!(assumed_reason(&failed), AssumedReason::Network);
    let failed = Failed {
        step: FlowStep::Case,
        reason: Reason::Status(None),
        restart: Restart::Network,
    };
    assert_eq!(assumed_reason(&failed), AssumedReason::Operational);
}

// A User-Intent Commissioning Flow device, put into commissioning mode by
// its user, is commissioned by a commissioner with no ties to its maker,
// from its long Manual Pairing Code.
// req: CORE-5.7.2-001
#[test]
fn a_user_intent_device_is_commissioned() {
    let mut w = World::new();
    let mut f = factory();
    f.commissioning.flow = CommissioningFlow::UserIntent;
    w.node = Node::new(
        f,
        w.config.clone(),
        MemoryStore::default(),
        Some(host()),
        w.now,
    )
    .unwrap();
    let mut ledger = MemLedger::default();
    ledger.models.push(user_intent_model());
    let code = ManualCode::from_payload(&payload(
        DISCRIMINATOR,
        PASSCODE,
        CommissioningFlow::UserIntent,
    ));
    assert_eq!(
        code_flow(&code, &mut ledger),
        CodeFlow::Ledger(CustomFlow::UserIntent)
    );
    let now = w.now;
    assert!(
        w.node.open_window_by_user(now).unwrap(),
        "the user's action"
    );
    let p = w.c().params(ADMIN_VENDOR);
    assert!(w.c().commission(
        Target::Discover(Filter::from_manual(&code)),
        PASSCODE,
        p,
        now
    ));
    let Some(Event::Done(r)) = w.until(0, Duration::from_secs(120), is_done) else {
        panic!("no outcome")
    };
    assert!(r.is_ok(), "{r:?}");
}
