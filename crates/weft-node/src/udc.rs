//! User Directed Commissioning (Core 5.3): the two messages, their
//! unsecured framing, the rate limit both sides apply, and the
//! Commissionee's side of the protocol.
//!
//! A Commissionee rings the Commissioner's door bell with an
//! IdentificationDeclaration; the Commissioner may answer with a
//! CommissionerDeclaration. Neither message is acknowledged, and nothing
//! sensitive goes in either: the Commissionee's passcode never does.

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use weft_message::{
    Destination, MessageHeader, PayloadHeader, ProtocolId, SessionType, security::encode_unsecured,
};
use weft_tlv::{Element, Tag, Value};

/// IdentificationDeclaration opcode (Table 67).
pub const IDENTIFICATION_DECLARATION: u8 = 0x00;
/// CommissionerDeclaration opcode (Table 67).
pub const COMMISSIONER_DECLARATION: u8 = 0x01;
/// The length of the instance name field: 16 characters and a NUL.
pub const INSTANCE_NAME_LEN: usize = 17;
/// The most retries an Initiator sends (5.3.4).
pub const MAX_RETRIES: u8 = 4;
/// The least time between two transmissions of a message (5.3.4).
pub const RETRY_GAP: Duration = Duration::from_millis(100);

/// A content application that can authenticate the Commissionee.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TargetApp {
    /// AppVendorId.
    pub vendor_id: Option<u16>,
    /// AppProductId.
    pub product_id: Option<u16>,
}

/// The IdentificationDeclaration message (5.3.5).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IdentificationDeclaration {
    /// The DNS-SD instance name of the Commissionable Node service: 16
    /// characters.
    pub instance_name: String,
    /// VendorId.
    pub vendor_id: Option<u16>,
    /// ProductId.
    pub product_id: Option<u16>,
    /// DeviceName, at most 32 bytes.
    pub device_name: Option<String>,
    /// DeviceType.
    pub device_type: Option<u32>,
    /// PairingInstruction, at most 32 bytes.
    pub pairing_instruction: Option<String>,
    /// PairingHint.
    pub pairing_hint: Option<u32>,
    /// RotatingDeviceId, as hex text of at most 100 bytes.
    pub rotating_device_id: Option<String>,
    /// Port: the PASE service port.
    pub port: Option<u16>,
    /// TargetAppList.
    pub target_apps: Vec<TargetApp>,
    /// NoPasscode.
    pub no_passcode: bool,
    /// CdUponPasscodeDialog.
    pub cd_upon_passcode_dialog: bool,
    /// CommissionerPasscode.
    pub commissioner_passcode: bool,
    /// CommissionerPasscodeReady.
    pub commissioner_passcode_ready: bool,
    /// CancelPasscode.
    pub cancel_passcode: bool,
    /// PasscodeLength.
    pub passcode_length: Option<u8>,
}

/// Why a UDC message could not be made or read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UdcError {
    /// The instance name is not 16 characters of ASCII.
    InstanceName,
    /// A string field is too long.
    TooLong,
    /// CdUponPasscodeDialog and CommissionerPasscode together, or
    /// PasscodeDialogDisplayed and CommissionerPasscode together
    /// (CORE-5.3.5.1.4-007, CORE-5.3.6.1-003).
    Exclusive,
    /// The payload does not parse.
    Malformed,
    /// Over the rate limit (CORE-5.3.1-002).
    RateLimited,
    /// The user turned UDC handling off (CORE-5.3.1-002).
    Disabled,
    /// No commissionable service to identify.
    NotCommissionable,
    /// No Commissioner asked for a passcode.
    NoCommissioner,
    /// The passcode is not a valid setup passcode.
    Passcode,
}

fn ctx(t: u8, v: Value) -> Element {
    Element::new(Tag::Context(t), v)
}

fn get(m: &[Element], t: u8) -> Option<&Value> {
    m.iter()
        .find(|e| e.tag == Tag::Context(t))
        .map(|e| &e.value)
}

fn uint(m: &[Element], t: u8, max: u64) -> Result<Option<u64>, UdcError> {
    match get(m, t) {
        None => Ok(None),
        Some(Value::Unsigned(n)) if *n <= max => Ok(Some(*n)),
        _ => Err(UdcError::Malformed),
    }
}

fn flag(m: &[Element], t: u8) -> Result<bool, UdcError> {
    match get(m, t) {
        None => Ok(false),
        Some(Value::Bool(b)) => Ok(*b),
        _ => Err(UdcError::Malformed),
    }
}

fn text(m: &[Element], t: u8, max: usize) -> Result<Option<String>, UdcError> {
    match get(m, t) {
        None => Ok(None),
        Some(Value::Utf8(s)) if s.len() <= max => Ok(Some(s.clone())),
        _ => Err(UdcError::Malformed),
    }
}

impl IdentificationDeclaration {
    /// Checks the field rules.
    pub fn check(&self) -> Result<(), UdcError> {
        if self.instance_name.len() != INSTANCE_NAME_LEN - 1 || !self.instance_name.is_ascii() {
            return Err(UdcError::InstanceName);
        }
        let long = |s: &Option<String>, n: usize| s.as_ref().is_some_and(|s| s.len() > n);
        if long(&self.device_name, 32)
            || long(&self.pairing_instruction, 32)
            || long(&self.rotating_device_id, 100)
        {
            return Err(UdcError::TooLong);
        }
        if self.cd_upon_passcode_dialog && self.commissioner_passcode {
            return Err(UdcError::Exclusive);
        }
        Ok(())
    }

    /// The application payload: the instance name with its NUL, then the
    /// TLV structure with only the fields that are set.
    pub fn encode(&self) -> Result<Vec<u8>, UdcError> {
        self.check()?;
        let mut m = Vec::new();
        let u = |v: u64| Value::Unsigned(v);
        if let Some(v) = self.vendor_id {
            m.push(ctx(1, u(v.into())));
        }
        if let Some(v) = self.product_id {
            m.push(ctx(2, u(v.into())));
        }
        if let Some(v) = &self.device_name {
            m.push(ctx(3, Value::Utf8(v.clone())));
        }
        if let Some(v) = self.device_type {
            m.push(ctx(4, u(v.into())));
        }
        if let Some(v) = &self.pairing_instruction {
            m.push(ctx(5, Value::Utf8(v.clone())));
        }
        if let Some(v) = self.pairing_hint {
            m.push(ctx(6, u(v.into())));
        }
        if let Some(v) = &self.rotating_device_id {
            m.push(ctx(7, Value::Utf8(v.clone())));
        }
        if let Some(v) = self.port {
            m.push(ctx(8, u(v.into())));
        }
        if !self.target_apps.is_empty() {
            let apps = self
                .target_apps
                .iter()
                .map(|a| {
                    let mut f = Vec::new();
                    if let Some(v) = a.vendor_id {
                        f.push(ctx(11, u(v.into())));
                    }
                    if let Some(v) = a.product_id {
                        f.push(ctx(12, u(v.into())));
                    }
                    Element::new(Tag::Anonymous, Value::Structure(f))
                })
                .collect();
            m.push(ctx(9, Value::Array(apps)));
        }
        for (t, b) in [
            (13, self.no_passcode),
            (14, self.cd_upon_passcode_dialog),
            (15, self.commissioner_passcode),
            (16, self.commissioner_passcode_ready),
            (17, self.cancel_passcode),
        ] {
            if b {
                m.push(ctx(t, Value::Bool(true)));
            }
        }
        if let Some(v) = self.passcode_length {
            m.push(ctx(18, u(v.into())));
        }
        let mut out = self.instance_name.as_bytes().to_vec();
        out.push(0);
        out.extend(
            Element::new(Tag::Anonymous, Value::Structure(m))
                .encode()
                .map_err(|_| UdcError::Malformed)?,
        );
        Ok(out)
    }

    /// Reads a payload.
    pub fn decode(payload: &[u8]) -> Result<Self, UdcError> {
        if payload.len() < INSTANCE_NAME_LEN || payload[INSTANCE_NAME_LEN - 1] != 0 {
            return Err(UdcError::InstanceName);
        }
        let name = std::str::from_utf8(&payload[..INSTANCE_NAME_LEN - 1])
            .map_err(|_| UdcError::InstanceName)?
            .to_owned();
        let rest = &payload[INSTANCE_NAME_LEN..];
        let m = if rest.is_empty() {
            Vec::new()
        } else {
            match Element::decode(rest)
                .map_err(|_| UdcError::Malformed)?
                .value
            {
                Value::Structure(m) => m,
                _ => return Err(UdcError::Malformed),
            }
        };
        let target_apps = match get(&m, 9) {
            None => Vec::new(),
            Some(Value::Array(l) | Value::List(l)) => l
                .iter()
                .map(|e| match &e.value {
                    Value::Structure(f) => Ok(TargetApp {
                        vendor_id: uint(f, 11, 0xFFFF)?.map(|v| v as u16),
                        product_id: uint(f, 12, 0xFFFF)?.map(|v| v as u16),
                    }),
                    _ => Err(UdcError::Malformed),
                })
                .collect::<Result<_, _>>()?,
            Some(_) => return Err(UdcError::Malformed),
        };
        let d = Self {
            instance_name: name,
            vendor_id: uint(&m, 1, 0xFFFF)?.map(|v| v as u16),
            product_id: uint(&m, 2, 0xFFFF)?.map(|v| v as u16),
            device_name: text(&m, 3, 32)?,
            device_type: uint(&m, 4, u32::MAX.into())?.map(|v| v as u32),
            pairing_instruction: text(&m, 5, 32)?,
            pairing_hint: uint(&m, 6, u32::MAX.into())?.map(|v| v as u32),
            rotating_device_id: text(&m, 7, 100)?,
            port: uint(&m, 8, 0xFFFF)?.map(|v| v as u16),
            target_apps,
            no_passcode: flag(&m, 13)?,
            cd_upon_passcode_dialog: flag(&m, 14)?,
            commissioner_passcode: flag(&m, 15)?,
            commissioner_passcode_ready: flag(&m, 16)?,
            cancel_passcode: flag(&m, 17)?,
            passcode_length: uint(&m, 18, 0xFF)?.map(|v| v as u8),
        };
        d.check()?;
        Ok(d)
    }
}

/// ErrorCode values of the CommissionerDeclaration (5.3.6.1).
pub mod error_code {
    #![allow(missing_docs)]
    pub const NO_ERROR: u16 = 0;
    pub const COMMISSIONABLE_DISCOVERY_FAILED: u16 = 1;
    pub const PASE_CONNECTION_FAILED: u16 = 2;
    pub const PASE_AUTHENTICATION_FAILED: u16 = 3;
    pub const DAC_VALIDATION_FAILED: u16 = 4;
    pub const ALREADY_ON_FABRIC: u16 = 5;
    pub const OPERATIONAL_DISCOVERY_FAILED: u16 = 6;
    pub const CASE_CONNECTION_FAILED: u16 = 7;
    pub const CASE_AUTHENTICATION_FAILED: u16 = 8;
    pub const CONFIGURATION_FAILED: u16 = 9;
    pub const BINDING_CONFIGURATION_FAILED: u16 = 10;
    pub const COMMISSIONER_PASSCODE_NOT_SUPPORTED: u16 = 11;
    pub const INVALID_UDC_PARAMETERS: u16 = 12;
    pub const APP_INSTALL_CONSENT_PENDING: u16 = 13;
    pub const APP_INSTALLING: u16 = 14;
    pub const APP_INSTALL_FAILED: u16 = 15;
    pub const APP_INSTALLED_RETRY_NEEDED: u16 = 16;
    /// The highest defined code.
    pub const MAX: u16 = APP_INSTALLED_RETRY_NEEDED;
}

/// The CommissionerDeclaration message (5.3.6).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CommissionerDeclaration {
    /// ErrorCode.
    pub error_code: Option<u16>,
    /// NeedsPasscode.
    pub needs_passcode: bool,
    /// NoAppsFound.
    pub no_apps_found: bool,
    /// PasscodeDialogDisplayed.
    pub passcode_dialog_displayed: bool,
    /// CommissionerPasscode.
    pub commissioner_passcode: bool,
    /// QRCodeDisplayed.
    pub qr_code_displayed: bool,
    /// CancelPasscode.
    pub cancel_passcode: bool,
    /// PasscodeLength.
    pub passcode_length: Option<u8>,
}

impl CommissionerDeclaration {
    /// Checks the field rules: a defined ErrorCode, and no
    /// PasscodeDialogDisplayed with CommissionerPasscode
    /// (CORE-5.3.6.1-001, -003).
    pub fn check(&self) -> Result<(), UdcError> {
        if self.error_code.is_some_and(|c| c > error_code::MAX) {
            return Err(UdcError::Malformed);
        }
        if self.passcode_dialog_displayed && self.commissioner_passcode {
            return Err(UdcError::Exclusive);
        }
        Ok(())
    }

    /// The application payload.
    pub fn encode(&self) -> Result<Vec<u8>, UdcError> {
        self.check()?;
        let mut m = Vec::new();
        if let Some(c) = self.error_code {
            m.push(ctx(1, Value::Unsigned(c.into())));
        }
        for (t, b) in [
            (2, self.needs_passcode),
            (3, self.no_apps_found),
            (4, self.passcode_dialog_displayed),
            (5, self.commissioner_passcode),
            (6, self.qr_code_displayed),
            (7, self.cancel_passcode),
        ] {
            if b {
                m.push(ctx(t, Value::Bool(true)));
            }
        }
        if let Some(l) = self.passcode_length {
            m.push(ctx(8, Value::Unsigned(l.into())));
        }
        Element::new(Tag::Anonymous, Value::Structure(m))
            .encode()
            .map_err(|_| UdcError::Malformed)
    }

    /// Reads a payload.
    pub fn decode(payload: &[u8]) -> Result<Self, UdcError> {
        let m = match Element::decode(payload)
            .map_err(|_| UdcError::Malformed)?
            .value
        {
            Value::Structure(m) => m,
            _ => return Err(UdcError::Malformed),
        };
        let d = Self {
            error_code: uint(&m, 1, 0xFFFF)?.map(|v| v as u16),
            needs_passcode: flag(&m, 2)?,
            no_apps_found: flag(&m, 3)?,
            passcode_dialog_displayed: flag(&m, 4)?,
            commissioner_passcode: flag(&m, 5)?,
            qr_code_displayed: flag(&m, 6)?,
            cancel_passcode: flag(&m, 7)?,
            passcode_length: uint(&m, 8, 0xFF)?.map(|v| v as u8),
        };
        d.check()?;
        Ok(d)
    }
}

/// A whole UDC message for the wire: unsecured, Session ID 0, Session Type
/// 0, no Source or Destination Node ID, the I flag set and the R flag
/// clear (5.3.3, 5.3.4). `counter` is the sender's Global Unencrypted
/// Message Counter.
pub fn frame(counter: u32, exchange_id: u16, opcode: u8, payload: &[u8]) -> Vec<u8> {
    let h = MessageHeader {
        session_id: 0,
        session_type: SessionType::Unicast,
        privacy: false,
        control: false,
        counter,
        source: None,
        destination: Destination::None,
    };
    let ph = PayloadHeader {
        initiator: true,
        reliable: false,
        ack: None,
        opcode,
        exchange_id,
        protocol: ProtocolId::USER_DIRECTED_COMMISSIONING,
    };
    let mut plain = Vec::new();
    ph.encode(&mut plain);
    plain.extend_from_slice(payload);
    encode_unsecured(&h, &plain)
}

/// The opcode and payload of a UDC message, if `datagram` is one: an
/// unsecured message of the UDC protocol, framed as 5.3.3 says.
pub fn parse(datagram: &[u8]) -> Option<(u8, &[u8])> {
    let (h, n) = MessageHeader::decode(datagram).ok()?;
    if h.session_id != 0
        || h.session_type != SessionType::Unicast
        || h.source.is_some()
        || h.destination != Destination::None
    {
        return None;
    }
    let (ph, m) = PayloadHeader::decode(&datagram[n..]).ok()?;
    (ph.protocol == ProtocolId::USER_DIRECTED_COMMISSIONING && !ph.reliable)
        .then(|| (ph.opcode, &datagram[n + m..]))
}

/// Whether UDC messages are handled.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Handling {
    /// Handled, within the rate limit.
    Enabled,
    /// Ignored until this time.
    DisabledUntil(Instant),
    /// Ignored until the user turns handling on again.
    Disabled,
}

/// The rate limit and the user's switch for UDC messages
/// (CORE-5.3.1-002), by default at most 20 messages, retries not
/// counted, in 10 minutes (CORE-5.3.1-003).
#[derive(Clone, Debug)]
pub struct RateLimit {
    /// The most messages in a window.
    pub max: usize,
    /// The window.
    pub window: Duration,
    times: VecDeque<Instant>,
    handling: Handling,
}

impl Default for RateLimit {
    fn default() -> Self {
        Self::new(20, Duration::from_secs(600))
    }
}

impl RateLimit {
    /// `max` messages per `window`.
    pub fn new(max: usize, window: Duration) -> Self {
        Self {
            max,
            window,
            times: VecDeque::new(),
            handling: Handling::Enabled,
        }
    }

    /// Turns handling on or off.
    pub fn set_handling(&mut self, h: Handling) {
        self.handling = h;
    }

    /// The current handling, a lapsed temporary switch-off taken as on.
    pub fn handling(&self, now: Instant) -> Handling {
        match self.handling {
            Handling::DisabledUntil(t) if t <= now => Handling::Enabled,
            h => h,
        }
    }

    /// Counts one new message (not a retry): whether it may go or be
    /// handled.
    pub fn admit(&mut self, now: Instant) -> Result<(), UdcError> {
        if self.handling(now) != Handling::Enabled {
            return Err(UdcError::Disabled);
        }
        while self
            .times
            .front()
            .is_some_and(|t| now.duration_since(*t) >= self.window)
        {
            self.times.pop_front();
        }
        if self.times.len() >= self.max {
            return Err(UdcError::RateLimited);
        }
        self.times.push_back(now);
        Ok(())
    }
}

/// A message to send again.
#[derive(Clone, Debug)]
struct Retry {
    to: SocketAddr,
    opcode: u8,
    payload: Vec<u8>,
    at: Instant,
    left: u8,
}

/// The retransmission schedule an Initiator keeps for its unacknowledged
/// UDC messages: up to [`MAX_RETRIES`], each at least [`RETRY_GAP`] after
/// the last (CORE-5.3.4-003).
#[derive(Clone, Debug)]
pub struct Retries {
    /// Retries per message, at most 4.
    pub count: u8,
    /// The time between transmissions, at least 100 ms.
    pub gap: Duration,
    queue: Vec<Retry>,
}

impl Retries {
    /// `count` retries every `gap`, held to the protocol's bounds.
    pub fn new(count: u8, gap: Duration) -> Self {
        Self {
            count: count.min(MAX_RETRIES),
            gap: gap.max(RETRY_GAP),
            queue: Vec::new(),
        }
    }

    /// Schedules the retries of a message just sent.
    pub fn sent(&mut self, to: SocketAddr, opcode: u8, payload: Vec<u8>, now: Instant) {
        // A newer message to the same peer supersedes the older one.
        self.queue.retain(|r| !(r.to == to && r.opcode == opcode));
        if self.count > 0 {
            self.queue.push(Retry {
                to,
                opcode,
                payload,
                at: now + self.gap,
                left: self.count,
            });
        }
    }

    /// When the next retry is due.
    pub fn poll_timeout(&self) -> Option<Instant> {
        self.queue.iter().map(|r| r.at).min()
    }

    /// The retries due by `now`: destination, opcode, payload.
    pub fn due(&mut self, now: Instant) -> Vec<(SocketAddr, u8, Vec<u8>)> {
        let mut out = Vec::new();
        for r in &mut self.queue {
            if r.at <= now {
                out.push((r.to, r.opcode, r.payload.clone()));
                r.left -= 1;
                r.at = now + self.gap;
            }
        }
        self.queue.retain(|r| r.left > 0);
        out
    }

    /// Stops retrying messages to `to`.
    pub fn stop(&mut self, to: SocketAddr) {
        self.queue.retain(|r| r.to != to);
    }
}

/// What a Commissionee learns from a Commissioner.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CommissioneeEvent {
    /// The Commissioner shows a passcode input dialog: show the device's
    /// passcode to the user now (CORE-5.3.6.1-002).
    ShowPasscode {
        /// The Commissioner.
        from: SocketAddr,
    },
    /// The Commissioner shows a passcode of its own: ask the user to
    /// enter it here, then pass it to the node, which takes it for PASE
    /// and tells the Commissioner it is ready (CORE-5.3.6.1-004).
    EnterCommissionerPasscode {
        /// The Commissioner.
        from: SocketAddr,
        /// The number of digits to ask for.
        length: Option<u8>,
        /// Whether the Commissioner also shows a QR code.
        qr_code: bool,
    },
    /// The Commissioner needs a passcode it could not obtain: the
    /// Commissionee may send the declaration again without NoPasscode,
    /// or give up.
    PasscodeNeeded {
        /// The Commissioner.
        from: SocketAddr,
        /// No content app was found for the Commissionee.
        no_apps_found: bool,
    },
    /// The Commissioner's user left the flow.
    Cancelled {
        /// The Commissioner.
        from: SocketAddr,
    },
    /// The Commissioner reports an error.
    Error {
        /// The Commissioner.
        from: SocketAddr,
        /// ErrorCode.
        code: u16,
    },
}

/// The Commissionee's side of UDC: what it sent, and what it heard back.
#[derive(Clone, Debug)]
pub struct Commissionee {
    /// The rate limit and switch for both directions.
    pub limit: RateLimit,
    /// The retransmission schedule.
    pub retries: Retries,
    last: Option<(SocketAddr, IdentificationDeclaration)>,
    awaiting_passcode: Option<SocketAddr>,
    events: Vec<CommissioneeEvent>,
}

impl Default for Commissionee {
    fn default() -> Self {
        Self {
            limit: RateLimit::default(),
            retries: Retries::new(MAX_RETRIES, RETRY_GAP),
            last: None,
            awaiting_passcode: None,
            events: Vec::new(),
        }
    }
}

impl Commissionee {
    /// The payload of an IdentificationDeclaration to `to`, within the
    /// rate limit; its retries are scheduled. The caller sends it.
    pub fn identify(
        &mut self,
        to: SocketAddr,
        d: IdentificationDeclaration,
        now: Instant,
    ) -> Result<Vec<u8>, UdcError> {
        let p = d.encode()?;
        self.limit.admit(now)?;
        if d.commissioner_passcode && !d.commissioner_passcode_ready {
            self.awaiting_passcode = None;
        }
        self.retries
            .sent(to, IDENTIFICATION_DECLARATION, p.clone(), now);
        self.last = Some((to, d));
        Ok(p)
    }

    /// The declaration last sent, and where.
    pub fn last(&self) -> Option<&(SocketAddr, IdentificationDeclaration)> {
        self.last.as_ref()
    }

    /// The Commissioner that asked the user to enter its passcode here.
    pub fn awaiting_passcode(&self) -> Option<SocketAddr> {
        self.awaiting_passcode
    }

    /// Takes a CommissionerDeclaration payload from `from`.
    pub fn receive(
        &mut self,
        payload: &[u8],
        from: SocketAddr,
        now: Instant,
    ) -> Result<(), UdcError> {
        self.limit.admit(now)?;
        let d = CommissionerDeclaration::decode(payload)?;
        // Answered: no more retries of the declaration.
        self.retries.stop(from);
        if let Some(code) = d.error_code.filter(|c| *c != error_code::NO_ERROR) {
            self.events.push(CommissioneeEvent::Error { from, code });
        }
        if d.cancel_passcode {
            self.awaiting_passcode = None;
            self.events.push(CommissioneeEvent::Cancelled { from });
            return Ok(());
        }
        if d.passcode_dialog_displayed {
            self.events.push(CommissioneeEvent::ShowPasscode { from });
        }
        if d.commissioner_passcode {
            self.awaiting_passcode = Some(from);
            self.events
                .push(CommissioneeEvent::EnterCommissionerPasscode {
                    from,
                    length: d.passcode_length,
                    qr_code: d.qr_code_displayed,
                });
        }
        if d.needs_passcode {
            self.events.push(CommissioneeEvent::PasscodeNeeded {
                from,
                no_apps_found: d.no_apps_found,
            });
        }
        Ok(())
    }

    /// The declaration that tells the Commissioner the user entered its
    /// passcode and the Commissionee is ready (CORE-5.3.6.1-004).
    pub fn ready(&mut self, now: Instant) -> Result<(SocketAddr, Vec<u8>), UdcError> {
        let to = self.awaiting_passcode.ok_or(UdcError::NoCommissioner)?;
        let mut d = match &self.last {
            Some((t, d)) if *t == to => d.clone(),
            _ => return Err(UdcError::NoCommissioner),
        };
        d.commissioner_passcode = true;
        d.commissioner_passcode_ready = true;
        d.cancel_passcode = false;
        let p = self.identify(to, d, now)?;
        self.awaiting_passcode = None;
        Ok((to, p))
    }

    /// The declaration that tells the Commissioner this user left the
    /// flow.
    pub fn cancel(&mut self, now: Instant) -> Result<(SocketAddr, Vec<u8>), UdcError> {
        let (to, mut d) = self.last.clone().ok_or(UdcError::NoCommissioner)?;
        d.cancel_passcode = true;
        d.commissioner_passcode_ready = false;
        self.awaiting_passcode = None;
        let p = self.identify(to, d, now)?;
        Ok((to, p))
    }

    /// What was heard since the last call.
    pub fn take_events(&mut self) -> Vec<CommissioneeEvent> {
        std::mem::take(&mut self.events)
    }
}
