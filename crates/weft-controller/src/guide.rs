//! Guiding the user through device setup (Core 5.1.4, 5.1.6, 5.7): what
//! a pasted onboarding code is, which flow a Manual Pairing Code means,
//! what the ledger says to tell the user before and during commissioning,
//! Terms and Conditions shown one text at a time, and what to say when
//! commissioning fails for good.
//!
//! Like the rest of the crate this decides and describes; the application
//! draws the screens.

use weft_onboarding::{Error, ManualCode, Payload, QR_PREFIX, parse_qr};

use crate::commissioning::{Failed, Reason, Step as FlowStep};
use crate::dcl::DeviceModel;
use crate::dcl::Ledger;
use crate::dcl::hints::{CustomFlow, Step, discovery};
use crate::dcl::model::{custom_flow_url, fallback_url};
use crate::flows::{
    Guidance, Onboarding, RequiredDeclined, TcText, acknowledgements, expand_fallback_url,
    guidance, onboarding_order,
};

// ----- pasted codes -------------------------------------------------------------

/// What the user pasted from another application.
#[derive(Clone, Debug, PartialEq)]
pub enum Pasted {
    /// A QR code string: one or more payloads.
    Qr(Vec<Payload>),
    /// A Manual Pairing Code.
    Manual(ManualCode),
}

/// Reads text pasted from the clipboard: a QR code string (`MT:` and
/// base-38) or a Manual Pairing Code, with the spaces, dashes and line
/// breaks that copying tends to bring along.
pub fn paste(text: &str) -> Result<Pasted, Error> {
    let t = text.trim();
    if t.starts_with(QR_PREFIX) {
        let compact: String = t.chars().filter(|c| !c.is_whitespace()).collect();
        return parse_qr(&compact).map(Pasted::Qr);
    }
    ManualCode::parse(t).map(Pasted::Manual)
}

// ----- concatenated codes -----------------------------------------------------------

/// How to go on with a scanned QR code.
#[derive(Clone, Debug, PartialEq)]
pub enum Batch {
    /// Commission these, in this order.
    Each(Vec<Onboarding>),
    /// The code holds several devices and this commissioner takes them
    /// one at a time: tell the user to scan each device's own QR code or
    /// enter its own Manual Pairing Code.
    OneByOne {
        /// How many devices the code holds.
        devices: usize,
    },
}

/// Reads a QR code for a commissioner that does (`concatenation` true) or
/// does not take several devices from one code. The separator is always
/// recognised; a commissioner that cannot go on with all the devices
/// says so rather than taking the first.
pub fn batch(qr: &str, concatenation: bool) -> Result<Batch, Error> {
    let all = onboarding_order(qr)?;
    if all.len() > 1 && !concatenation {
        return Ok(Batch::OneByOne { devices: all.len() });
    }
    Ok(Batch::Each(all))
}

// ----- Manual Pairing Code flows ---------------------------------------------------

/// The commissioning flow a Manual Pairing Code stands for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CodeFlow {
    /// The short code: a standard flow device.
    Standard,
    /// The long code, and the ledger's CommissioningCustomFlow for its
    /// Vendor ID and Product ID.
    Ledger(CustomFlow),
    /// The long code, with nothing usable in the ledger (no record, an
    /// invalid one, or the ledger out of reach): user intent or custom,
    /// not known which.
    UserIntentOrCustom,
}

/// Which flow a Manual Pairing Code means. The short form is the standard
/// flow; the long form is looked up in the ledger by its Vendor ID and
/// Product ID.
pub fn code_flow<L: Ledger>(code: &ManualCode, ledger: &mut L) -> CodeFlow {
    let Some((vid, pid)) = code.vendor_product else {
        return CodeFlow::Standard;
    };
    match ledger.model(vid, pid) {
        Ok(Some(m)) if m.validate(vid, pid).is_ok() => m
            .custom_flow()
            .map_or(CodeFlow::UserIntentOrCustom, CodeFlow::Ledger),
        _ => CodeFlow::UserIntentOrCustom,
    }
}

// ----- what the ledger tells the user -------------------------------------------------

/// What a commissioner shows the user about a product, from its
/// DeviceModel record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Assistance {
    /// The product's flow.
    pub flow: Option<CustomFlow>,
    /// How to put the device into commissioning mode.
    pub steps: Vec<Step>,
    /// UserManualUrl.
    pub user_manual_url: Option<String>,
    /// SupportUrl.
    pub support_url: Option<String>,
    /// ProductUrl.
    pub product_url: Option<String>,
}

/// The help the ledger offers for a device being commissioned for the
/// first time (`commissioned` false) or joining another fabric: the steps
/// that put it into commissioning mode, and the manual and support pages.
pub fn assistance(m: &DeviceModel, commissioned: bool) -> Assistance {
    Assistance {
        flow: m.custom_flow(),
        steps: m.commissioning_steps(commissioned),
        user_manual_url: m.user_manual_url.clone(),
        support_url: m.support_url.clone(),
        product_url: m.product_url.clone(),
    }
}

/// A device that is not found (it may have stopped announcing, its
/// announcement period over): the steps that bring a factory-new device
/// back into commissioning mode. For a standard flow device these start
/// with a power cycle.
pub fn bring_back(m: &DeviceModel) -> Vec<Step> {
    m.commissioning_steps(false)
}

/// Why the ledger could not be used.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LedgerFailure {
    /// The ledger, or the copy of it this commissioner reads, did not
    /// answer.
    Unreachable,
    /// It has no valid DeviceModel record for the product.
    NoRecord,
}

/// How to go on with a device, from the ledger's record for it: the
/// Enhanced Setup Flow, the expanded CommissioningCustomFlowUrl, or plain
/// commissioning. `esf_supported` holds the Enhanced Setup Flow options
/// this commissioner carries out; `callback` and `payload` fill the URL's
/// placeholders.
pub fn from_ledger<L: Ledger>(
    ledger: &mut L,
    vendor_id: u16,
    product_id: u16,
    esf_supported: u8,
    callback: Option<&str>,
    payload: Option<&str>,
) -> Result<Guidance, LedgerFailure> {
    let m = ledger
        .model(vendor_id, product_id)
        .map_err(|_| LedgerFailure::Unreachable)?
        .filter(|m| m.validate(vendor_id, product_id).is_ok())
        .ok_or(LedgerFailure::NoRecord)?;
    let flow = match m.custom_flow() {
        Some(CustomFlow::Custom) => weft_onboarding::CommissioningFlow::Custom,
        Some(CustomFlow::UserIntent) => weft_onboarding::CommissioningFlow::UserIntent,
        _ => weft_onboarding::CommissioningFlow::Standard,
    };
    let esf = m
        .enhanced_setup_flow_options
        .map(|o| u8::try_from(o & 0xFF).unwrap_or(0));
    Ok(guidance(
        flow,
        esf,
        esf_supported,
        custom_flow_url(&m),
        callback,
        payload,
    ))
}

// ----- Terms and Conditions -------------------------------------------------------------

/// One text of the Terms and Conditions as shown: the whole title and
/// text, nothing cut, and the user's answer once given.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TermsPage {
    /// The text as in the file.
    pub text: TcText,
    /// Accepted (`true`) or declined, once answered.
    pub answer: Option<bool>,
}

/// The Terms and Conditions put to the user one text at a time, in
/// ordinal order: each page holds one text whole, and the only ways on
/// are to accept or decline it. Acknowledgements come out only when every
/// text has been answered.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TermsReview {
    pages: Vec<TermsPage>,
}

impl TermsReview {
    /// The review of these texts.
    pub fn new(texts: &[TcText]) -> Self {
        let mut t = texts.to_vec();
        t.sort_by_key(|t| t.ordinal);
        Self {
            pages: t
                .into_iter()
                .map(|text| TermsPage { text, answer: None })
                .collect(),
        }
    }

    /// Every page, in the order shown.
    pub fn pages(&self) -> &[TermsPage] {
        &self.pages
    }

    /// The page to show now: the first one not yet answered. Once a
    /// required text is declined there is none: commissioning ends there.
    pub fn current(&self) -> Option<&TermsPage> {
        if self.declined().is_some() {
            return None;
        }
        self.pages.iter().find(|p| p.answer.is_none())
    }

    /// The user's answer to the current page.
    pub fn answer(&mut self, accepted: bool) {
        if self.declined().is_some() {
            return;
        }
        if let Some(p) = self.pages.iter_mut().find(|p| p.answer.is_none()) {
            p.answer = Some(accepted);
        }
    }

    /// The first required text the user declined.
    fn declined(&self) -> Option<RequiredDeclined> {
        self.pages
            .iter()
            .find(|p| p.text.required && p.answer == Some(false))
            .map(|p| RequiredDeclined {
                ordinal: p.text.ordinal,
            })
    }

    /// The outcome: as soon as a required text is declined, that text
    /// (commissioning ends and the user is told why, with no further
    /// texts put to them); otherwise, once every text is answered, the
    /// TCAcknowledgements bits. `None` while texts remain.
    pub fn outcome(&self) -> Option<Result<u16, RequiredDeclined>> {
        if let Some(d) = self.declined() {
            return Some(Err(d));
        }
        if self.pages.iter().any(|p| p.answer.is_none()) {
            return None;
        }
        let texts: Vec<TcText> = self.pages.iter().map(|p| p.text.clone()).collect();
        let answers: Vec<(u8, bool)> = self
            .pages
            .iter()
            .map(|p| (p.text.ordinal, p.answer == Some(true)))
            .collect();
        Some(acknowledgements(&texts, &answers))
    }
}

// ----- when commissioning fails for good --------------------------------------------

/// What the commissioner can do with a URL here.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct Situation {
    /// No screen to show a page on.
    pub headless: bool,
    /// No internet access.
    pub no_internet: bool,
    /// Commissioning offline, without the ledger.
    pub offline: bool,
}

impl Situation {
    fn url_usable(&self) -> bool {
        !(self.headless || self.no_internet || self.offline)
    }
}

/// The likely reason for a failure, to tell the user when no page of the
/// manufacturer can be shown.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AssumedReason {
    /// The device was not found: not in commissioning mode, or its
    /// announcement period over.
    NotFound,
    /// The device announces only over transports this commissioner lacks
    /// (Discovery Capabilities bits it has and this commissioner does not).
    NoCommonTransport(u8),
    /// The onboarding code did not open a session: wrong code.
    WrongCode,
    /// The device's attestation was not accepted.
    Attestation,
    /// The device could not join the operational network.
    Network,
    /// The device could not be reached over the operational network after
    /// joining it.
    Operational,
    /// The device refused a commissioning step.
    Refused,
    /// The device cannot keep its commissioning channel while it joins
    /// the operational network, and only the concurrent connection flow
    /// would do: a mismatch of capabilities.
    NotConcurrent,
    /// The user declined what commissioning needed (a required Terms and
    /// Conditions text, or going on after a warning).
    Declined,
}

/// The reason to assume for a failed flow.
pub fn assumed_reason(f: &Failed) -> AssumedReason {
    match (&f.reason, f.step) {
        (Reason::NotConcurrent, _) => AssumedReason::NotConcurrent,
        (Reason::Declined, _) => AssumedReason::Declined,
        (Reason::Attestation(_), _) | (_, FlowStep::Attestation) => AssumedReason::Attestation,
        (Reason::Networking(_) | Reason::NoInterface, _) | (_, FlowStep::Network) => {
            AssumedReason::Network
        }
        (_, FlowStep::Case | FlowStep::Power) => AssumedReason::Operational,
        _ => AssumedReason::Refused,
    }
}

/// The transports a device announces on (its DiscoveryCapabilitiesBitmask)
/// that this commissioner does not have, when it has none of them: the
/// reason for not finding it.
pub fn missing_transports(device: u8, own: u8) -> Option<AssumedReason> {
    let device = device & !discovery::RESERVED;
    (device != 0 && device & own == 0).then_some(AssumedReason::NoCommonTransport(device & !own))
}

/// What to do after a failure that will not go away by trying again.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Fallback {
    /// Send the user to the manufacturer's page: the expanded
    /// CommissioningFallbackUrl.
    Url(String),
    /// Tell the user the reason assumed: no page can be shown here, or
    /// the product has none.
    Inform(AssumedReason),
}

/// The fallback for a systematic failure: the product's
/// CommissioningFallbackUrl when there is one and it can be used here,
/// otherwise the reason assumed. `payload` fills the URL's onboarding
/// payload placeholder.
pub fn fallback(
    m: Option<&DeviceModel>,
    situation: Situation,
    reason: AssumedReason,
    payload: Option<&str>,
) -> Fallback {
    match m.and_then(fallback_url) {
        Some(u) if situation.url_usable() => Fallback::Url(expand_fallback_url(u, None, payload)),
        _ => Fallback::Inform(reason),
    }
}
