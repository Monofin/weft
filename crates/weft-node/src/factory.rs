//! Factory data: what the manufacturer puts on a device before it ships,
//! as one TLV record, and the provisioning step that makes it.
//!
//! The record carries the passcode verifier, never the passcode
//! (CORE-5.1.7-009, -010): the passcode exists only in the onboarding
//! payload that provisioning prints.

use weft_crypto::spake2p::VerifierValues;
use weft_crypto::{Drbg, KeyPair, PbkdfParams};
use weft_onboarding::{
    Capabilities, CommissioningFlow, Discriminator, Extensions, Passcode, Payload,
};
use weft_tlv::{Element, Value};
use zeroize::Zeroizing;

use crate::device::{Attestation, Commissioning, ConfigError, DeviceInfo, ProductAppearance};
use crate::persist::{Corrupt, Fields, c};

/// The record format.
const VERSION: u64 = 1;

/// Everything a device is shipped with.
#[derive(Clone)]
pub struct FactoryData {
    /// Basic Information.
    pub info: DeviceInfo,
    /// Attestation credentials.
    pub attestation: Attestation,
    /// Commissioning setup, with the passcode verifier.
    pub commissioning: Commissioning,
}

fn flow_code(f: CommissioningFlow) -> u64 {
    match f {
        CommissioningFlow::Standard => 0,
        CommissioningFlow::UserIntent => 1,
        CommissioningFlow::Custom => 2,
    }
}

fn opt_string(m: &mut Vec<Element>, n: u8, v: &Option<String>) {
    if let Some(s) = v {
        m.push(c(n, Value::Utf8(s.clone())));
    }
}

impl FactoryData {
    /// The TLV record. It holds the DAC private key, so it is returned in
    /// memory that is wiped when dropped.
    pub fn encode(&self) -> Zeroizing<Vec<u8>> {
        let i = &self.info;
        let a = &self.attestation;
        let k = &self.commissioning;
        let u = |v: u64| Value::Unsigned(v);
        let mut m = vec![
            c(0, u(VERSION)),
            c(1, Value::Utf8(i.vendor_name.clone())),
            c(2, u(i.vendor_id.into())),
            c(3, Value::Utf8(i.product_name.clone())),
            c(4, u(i.product_id.into())),
            c(5, u(i.hardware_version.into())),
            c(6, Value::Utf8(i.hardware_version_string.clone())),
            c(7, u(i.software_version.into())),
            c(8, Value::Utf8(i.software_version_string.clone())),
            c(15, Value::Bool(i.local_config)),
            c(16, u(i.build_time.into())),
            c(20, Value::Bytes(a.dac.clone())),
            c(21, Value::Bytes(a.pai.clone())),
            c(22, Value::Bytes(a.dac_key.private_bytes().to_vec())),
            c(23, Value::Bytes(a.certification_declaration.clone())),
            c(30, u(flow_code(k.flow))),
            c(31, u(k.capabilities.bits().into())),
            c(32, u(k.discriminator.value().into())),
            c(33, Value::Bytes(k.verifier.to_bytes().to_vec())),
            c(34, u(k.pbkdf.iterations.into())),
            c(35, Value::Bytes(k.pbkdf.salt.clone())),
            c(36, u(k.fail_safe_expiry_length.into())),
            c(37, u(k.max_cumulative_failsafe.into())),
            c(38, u(k.announcement_duration.into())),
            c(39, u(k.location_capability.into())),
            c(40, Value::Bool(k.basic_commissioning)),
            c(41, u(k.supported_fabrics.into())),
        ];
        opt_string(&mut m, 9, &i.manufacturing_date);
        opt_string(&mut m, 10, &i.part_number);
        opt_string(&mut m, 11, &i.product_url);
        opt_string(&mut m, 12, &i.product_label);
        opt_string(&mut m, 13, &i.serial_number);
        if let Some(p) = i.product_appearance {
            let mut s = vec![c(0, u(p.finish.into()))];
            if let Some(col) = p.primary_color {
                s.push(c(1, u(col.into())));
            }
            m.push(c(14, Value::Structure(s)));
        }
        Zeroizing::new(
            Element::anonymous(Value::Structure(m))
                .encode()
                .expect("the record encodes"),
        )
    }

    /// Reads a record and checks it as [`crate::NodeCore::new`] would.
    pub fn decode(data: &[u8]) -> Result<Self, Corrupt> {
        let e = Element::decode(data).map_err(|_| Corrupt("not TLV"))?;
        let m = Fields::of(&e.value)?;
        if m.uint(0)? != VERSION {
            return Err(Corrupt("unknown factory record version"));
        }
        let opt = |n| match m.get(n) {
            Some(Value::Utf8(s)) => Ok(Some(s.clone())),
            None => Ok(None),
            _ => Err(Corrupt("not a string")),
        };
        let product_appearance = match m.get(14) {
            None => None,
            Some(v) => {
                let s = Fields::of(v)?;
                Some(ProductAppearance {
                    finish: s.small(0)?,
                    primary_color: s.get(1).map(|_| s.small(1)).transpose()?,
                })
            }
        };
        let info = DeviceInfo {
            vendor_name: m.string(1)?,
            vendor_id: m.small(2)?,
            product_name: m.string(3)?,
            product_id: m.small(4)?,
            hardware_version: m.small(5)?,
            hardware_version_string: m.string(6)?,
            software_version: m.small(7)?,
            software_version_string: m.string(8)?,
            manufacturing_date: opt(9)?,
            part_number: opt(10)?,
            product_url: opt(11)?,
            product_label: opt(12)?,
            serial_number: opt(13)?,
            product_appearance,
            local_config: m.boolean(15)?,
            build_time: m.small(16)?,
        };
        let attestation = Attestation {
            dac: m.bytes(20)?.to_vec(),
            pai: m.bytes(21)?.to_vec(),
            dac_key: KeyPair::from_private_bytes(m.bytes(22)?)
                .map_err(|_| Corrupt("DAC private key"))?,
            certification_declaration: m.bytes(23)?.to_vec(),
        };
        let flow = match m.uint(30)? {
            0 => CommissioningFlow::Standard,
            1 => CommissioningFlow::UserIntent,
            2 => CommissioningFlow::Custom,
            _ => return Err(Corrupt("commissioning flow")),
        };
        let commissioning = Commissioning {
            flow,
            capabilities: Capabilities::from_bits(m.small(31)?),
            discriminator: Discriminator::new(m.small(32)?)
                .map_err(|_| Corrupt("discriminator"))?,
            verifier: VerifierValues::from_bytes(m.bytes(33)?)
                .map_err(|_| Corrupt("passcode verifier"))?,
            pbkdf: PbkdfParams {
                iterations: m.small(34)?,
                salt: m.bytes(35)?.to_vec(),
            },
            fail_safe_expiry_length: m.small(36)?,
            max_cumulative_failsafe: m.small(37)?,
            announcement_duration: m.small(38)?,
            location_capability: m.small(39)?,
            basic_commissioning: m.boolean(40)?,
            supported_fabrics: m.small(41)?,
        };
        let d = Self {
            info,
            attestation,
            commissioning,
        };
        d.validate().map_err(|e| Corrupt(e.0))?;
        Ok(d)
    }

    /// Checks the record as the node would at start.
    pub fn validate(&self) -> Result<(), ConfigError> {
        self.info.validate()?;
        self.commissioning.validate()?;
        if self.commissioning.pbkdf.validate().is_err() {
            return Err(ConfigError("PBKDF parameters out of range"));
        }
        Ok(())
    }
}

/// What provisioning is told.
#[derive(Clone)]
pub struct Provision {
    /// Basic Information.
    pub info: DeviceInfo,
    /// Attestation credentials.
    pub attestation: Attestation,
    /// The Device Commissioning Flow.
    pub flow: CommissioningFlow,
    /// A passcode to use, or `None` to draw one.
    pub passcode: Option<Passcode>,
    /// A discriminator to use, or `None` to draw one.
    pub discriminator: Option<Discriminator>,
    /// PBKDF iterations, 1000 to 100000.
    pub iterations: u32,
    /// SupportedFabrics, 5 to 254.
    pub supported_fabrics: u8,
}

/// Makes the factory record and the onboarding payload to print on the
/// device. The payload's Custom Flow is the device's flow
/// (CORE-5.7.1-003, CORE-5.7.2-007, CORE-5.7.3-006) and its Discovery
/// Capabilities say "on IP network" only: Weft commissions over IP.
pub fn provision(p: Provision, drbg: &mut Drbg) -> Result<(FactoryData, Payload), ConfigError> {
    let passcode = p.passcode.unwrap_or_else(|| Passcode::generate(drbg));
    let discriminator = p
        .discriminator
        .unwrap_or_else(|| Discriminator::random(drbg));
    let mut salt = vec![0u8; 32];
    drbg.generate(&mut salt, &[]);
    let pbkdf = PbkdfParams {
        iterations: p.iterations,
        salt,
    };
    if pbkdf.validate().is_err() {
        return Err(ConfigError("PBKDF iterations out of range"));
    }
    let verifier = VerifierValues::derive(passcode.value(), &pbkdf)
        .map_err(|_| ConfigError("invalid passcode"))?;
    let capabilities = Capabilities::ON_NETWORK;
    let commissioning = Commissioning {
        flow: p.flow,
        capabilities,
        discriminator,
        verifier,
        pbkdf,
        fail_safe_expiry_length: 60,
        max_cumulative_failsafe: 900,
        announcement_duration: 900,
        location_capability: 2,
        basic_commissioning: true,
        supported_fabrics: p.supported_fabrics,
    };
    let data = FactoryData {
        info: p.info,
        attestation: p.attestation,
        commissioning,
    };
    data.validate()?;
    let payload = Payload {
        vendor_id: data.info.vendor_id,
        product_id: data.info.product_id,
        flow: p.flow,
        capabilities,
        discriminator,
        passcode,
        extensions: Extensions::default(),
    };
    Ok((data, payload))
}
