//! Administrator Assisted Commissioning (Core 5.6) by the current
//! Administrator: opening a node's window with the Basic or the Enhanced
//! method, and presenting the onboarding payload of an ECM window to the
//! new Administrator.

use std::time::Duration;

use weft_crypto::spake2p::VerifierValues;
use weft_crypto::{Drbg, PbkdfParams};
use weft_im::engine::client::Command;
use weft_onboarding::{
    Capabilities, CommissioningFlow, Discriminator, Extensions, ManualCode, Passcode, Payload,
};
use weft_tlv::Value;

use crate::im::{command, fields};

/// Administrator Commissioning cluster (11.19).
pub mod admin_commissioning {
    /// Cluster ID.
    pub const ID: u32 = 0x003C;
    /// OpenCommissioningWindow.
    pub const OPEN_COMMISSIONING_WINDOW: u32 = 0x00;
    /// OpenBasicCommissioningWindow.
    pub const OPEN_BASIC_COMMISSIONING_WINDOW: u32 = 0x01;
    /// RevokeCommissioning.
    pub const REVOKE_COMMISSIONING: u32 = 0x02;
}

/// The longest window, in seconds: 15 minutes.
pub const MAX_WINDOW_SECONDS: u16 = 900;
/// The shortest window, in seconds: 3 minutes, the least a node may
/// announce for (5.4.2.3), which bounds CommissioningTimeout (11.19.8).
pub const MIN_WINDOW_SECONDS: u16 = 180;

fn window_ok(timeout: u16) -> bool {
    (MIN_WINDOW_SECONDS..=MAX_WINDOW_SECONDS).contains(&timeout)
}

/// The timeout a timed Invoke of these commands carries, in milliseconds.
pub const TIMED_INVOKE_MS: u16 = 10_000;

/// OpenBasicCommissioningWindow for `timeout` seconds, sent over the
/// current Administrator's CASE session as a timed invoke
/// (CORE-5.6.2-001); `None` when the timeout is outside 3 to 15 minutes.
pub fn basic_window(endpoint: u16, timeout: u16) -> Option<Command> {
    window_ok(timeout).then(|| basic_window_unchecked(endpoint, timeout))
}

fn basic_window_unchecked(endpoint: u16, timeout: u16) -> Command {
    command(
        endpoint,
        admin_commissioning::ID,
        admin_commissioning::OPEN_BASIC_COMMISSIONING_WINDOW,
        fields(vec![(0, Value::Unsigned(timeout.into()))]),
        None,
    )
}

/// RevokeCommissioning.
pub fn revoke(endpoint: u16) -> Command {
    command(
        endpoint,
        admin_commissioning::ID,
        admin_commissioning::REVOKE_COMMISSIONING,
        fields(vec![]),
        None,
    )
}

/// The nodes an ECM operation opens windows on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EcmNodes {
    /// A single node, with its Vendor and Product IDs.
    Single {
        /// VendorID.
        vendor_id: u16,
        /// ProductID.
        product_id: u16,
    },
    /// Several nodes sharing one onboarding payload.
    Several(u8),
}

/// How the current Administrator can present an onboarding payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Presentation {
    /// It has a display (local or remote).
    pub display: bool,
    /// It has audio output (local or remote).
    pub audio: bool,
}

/// One way of presenting an ECM onboarding payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Presented {
    /// The 11-digit Manual Pairing Code as text.
    ManualCode(String),
    /// The QR code text.
    QrCode(String),
    /// The Manual Pairing Code to be spoken, digit by digit; the user can
    /// ask for it again by presenting it again.
    Voice(Vec<String>),
}

/// One Enhanced Commissioning Method operation (5.6.3).
pub struct Ecm {
    passcode: Passcode,
    pbkdf: PbkdfParams,
    verifier: VerifierValues,
    discriminator: Discriminator,
    timeout: u16,
}

impl Ecm {
    /// A new operation: a new random passcode, whose PAKE verifier (with
    /// a random salt) is what the nodes receive (CORE-5.6.3-002), a
    /// discriminator, and a window of `timeout` seconds; `None` when the
    /// timeout is outside 3 to 15 minutes or the iterations out of range.
    pub fn new(
        drbg: &mut Drbg,
        discriminator: Discriminator,
        timeout: u16,
        iterations: u32,
    ) -> Option<Self> {
        if !window_ok(timeout) {
            return None;
        }
        let passcode = Passcode::generate(drbg);
        let mut salt = vec![0u8; 32];
        drbg.generate(&mut salt, &[]);
        let pbkdf = PbkdfParams { iterations, salt };
        pbkdf.validate().ok()?;
        let verifier = VerifierValues::derive(passcode.value(), &pbkdf).ok()?;
        Some(Self {
            passcode,
            pbkdf,
            verifier,
            discriminator,
            timeout,
        })
    }

    /// The passcode chosen.
    pub fn passcode(&self) -> &Passcode {
        &self.passcode
    }

    /// The window's length.
    pub fn timeout(&self) -> Duration {
        Duration::from_secs(self.timeout.into())
    }

    /// OpenCommissioningWindow fields: the verifier, never the passcode
    /// itself (CORE-5.6.3-003).
    pub fn window_fields(&self) -> Value {
        fields(vec![
            (0, Value::Unsigned(self.timeout.into())),
            (1, Value::Bytes(self.verifier.to_bytes().to_vec())),
            (2, Value::Unsigned(self.discriminator.value().into())),
            (3, Value::Unsigned(self.pbkdf.iterations.into())),
            (4, Value::Bytes(self.pbkdf.salt.clone())),
        ])
    }

    /// OpenCommissioningWindow, sent over the current Administrator's
    /// CASE session as a timed invoke.
    pub fn open_window(&self, endpoint: u16) -> Command {
        command(
            endpoint,
            admin_commissioning::ID,
            admin_commissioning::OPEN_COMMISSIONING_WINDOW,
            self.window_fields(),
            None,
        )
    }

    /// The Manual Pairing Code: the 11-digit form, without Vendor or
    /// Product ID, as an ECM window is never subject to the User-Intent or
    /// Custom flows (CORE-5.6.3.1-002).
    pub fn manual_code(&self) -> String {
        ManualCode {
            short_discriminator: self.discriminator.short(),
            passcode: self.passcode.clone(),
            vendor_product: None,
        }
        .encode()
    }

    /// The QR code payload (CORE-5.6.3.1-003 to -011): the node's Vendor and
    /// Product IDs for a single node, zeros for several, the standard
    /// flow, on-network discovery only, the chosen passcode and the
    /// discriminator; the number of devices for several, and the window's
    /// timeout when shorter than the longest.
    pub fn qr_payload(&self, nodes: EcmNodes) -> Payload {
        let (vendor_id, product_id, number) = match nodes {
            EcmNodes::Single {
                vendor_id,
                product_id,
            } => (vendor_id, product_id, None),
            EcmNodes::Several(n) => (0, 0, Some(n)),
        };
        Payload {
            vendor_id,
            product_id,
            flow: CommissioningFlow::Standard,
            capabilities: Capabilities::ON_NETWORK,
            discriminator: self.discriminator,
            passcode: self.passcode.clone(),
            extensions: Extensions {
                number_of_devices: number,
                commissioning_timeout: (self.timeout < MAX_WINDOW_SECONDS)
                    .then_some(self.timeout.into()),
                ..Default::default()
            },
        }
    }

    /// Presents the payload in the ways the Administrator can: the manual
    /// code as text and the QR code on a display, the manual code spoken
    /// where there is only audio (CORE-5.6.3.1-001, -012, -013).
    pub fn present(&self, how: Presentation, nodes: EcmNodes) -> Vec<Presented> {
        let mut out = Vec::new();
        if how.display {
            out.push(Presented::ManualCode(self.manual_code()));
            if let Ok(qr) = self.qr_payload(nodes).to_qr_string() {
                out.push(Presented::QrCode(qr));
            }
        } else if how.audio {
            out.push(Presented::Voice(
                self.manual_code()
                    .chars()
                    .filter(char::is_ascii_digit)
                    .map(|c| c.to_string())
                    .collect(),
            ));
        }
        out
    }
}
