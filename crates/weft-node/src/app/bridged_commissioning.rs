//! The Administrator Commissioning cluster (Core 11.19) on a Bridged Node
//! endpoint: the commissioning window of the node the Bridged Node stands
//! for, as Fabric Synchronization shares a device between fabrics (Core
//! 12.6.3.2).
//!
//! The window is the represented node's, not this node's (11.19): every
//! command goes to the application as a [`DeviceCommand`](super::DeviceCommand),
//! for it to carry out on that node and complete with
//! [`crate::runtime::Node::complete_command`], or with
//! [`crate::runtime::Node::complete_command_status`] for a status of the
//! cluster's own (Busy, PAKEParameterError, WindowNotOpen) the node
//! answered. The three attributes show what the application reports of
//! the represented node with [`crate::runtime::Node::report_attribute`];
//! a command changes none of them by itself. The node checks the
//! command's own parameters first, as any node would, and answers those
//! errors itself.

use weft_crypto::PbkdfParams;
use weft_crypto::spake2p::VerifierValues;
use weft_im::engine::model::Invoked;
use weft_im::model::cluster::{ClusterDef, InstanceConfig};
use weft_im::{Status, StatusIB};
use weft_tlv::Value;

use super::{Call, Out, Part, status};
use crate::clusters::administrator_commissioning::{DEF, attr, cmd, feature};
use crate::core::{WINDOW_SECONDS, admin_status};

/// The cluster, as on the Root Node: same ID, revision and elements.
pub use crate::clusters::administrator_commissioning::ID;

/// The CommissioningWindowStatusEnum values (11.19.5.1).
pub mod window {
    /// WindowNotOpen.
    pub const NOT_OPEN: u8 = 0;
    /// EnhancedWindowOpen.
    pub const ENHANCED: u8 = 1;
    /// BasicWindowOpen (BC only).
    pub const BASIC: u8 = 2;
}

/// What the represented node supports.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Config {
    /// The Basic Commissioning Method (the BC feature): the represented
    /// node accepts OpenBasicCommissioningWindow.
    pub basic: bool,
}

#[derive(Clone)]
pub(crate) struct BridgedCommissioning {
    config: Config,
    window_status: u8,
    admin_fabric: Option<u8>,
    admin_vendor: Option<u16>,
}

fn cluster_status(code: u8) -> Invoked {
    Invoked::Status(StatusIB::cluster(code))
}

impl BridgedCommissioning {
    fn open(&self, fields: &Value) -> Invoked {
        let u = |n| crate::fields::uint(fields, n);
        let iterations = u(3).and_then(|v| u32::try_from(v).ok());
        let salt = crate::fields::bytes(fields, 4).unwrap_or(&[]);
        let verifier = crate::fields::bytes(fields, 1).unwrap_or(&[]);
        // 11.19.8.1: malformed PAKE parameters first.
        let pake_ok = iterations.is_some_and(|iterations| {
            let pbkdf = PbkdfParams {
                iterations,
                salt: salt.to_vec(),
            };
            pbkdf.validate().is_ok() && VerifierValues::from_bytes(verifier).is_ok()
        });
        if !pake_ok {
            return cluster_status(admin_status::PAKE_PARAMETER_ERROR);
        }
        let timeout_ok = u(0)
            .and_then(|t| u16::try_from(t).ok())
            .is_some_and(|t| WINDOW_SECONDS.contains(&t));
        let discriminator_ok = u(2).is_some_and(|d| d <= 0x0FFF);
        if !timeout_ok || !discriminator_ok {
            return status(Status::INVALID_COMMAND);
        }
        status(Status::SUCCESS)
    }

    fn open_basic(&self, fields: &Value) -> Invoked {
        if !self.config.basic {
            return status(Status::UNSUPPORTED_COMMAND);
        }
        let timeout_ok = crate::fields::uint(fields, 0)
            .and_then(|t| u16::try_from(t).ok())
            .is_some_and(|t| WINDOW_SECONDS.contains(&t));
        if !timeout_ok {
            return status(Status::INVALID_COMMAND);
        }
        status(Status::SUCCESS)
    }

    /// Whether a window is open, by the last report.
    fn is_open(&self) -> bool {
        self.window_status != window::NOT_OPEN
    }
}

impl Part for BridgedCommissioning {
    fn def(&self) -> &'static ClusterDef {
        &DEF
    }

    fn instance_config(&self) -> InstanceConfig {
        InstanceConfig {
            feature_map: if self.config.basic { feature::BASIC } else { 0 },
            ..Default::default()
        }
    }

    /// The window is the represented node's to open or close.
    fn defers(&self) -> bool {
        true
    }

    fn invoke(&mut self, command: u32, fields: &Value, _call: &Call, _out: &mut Out) -> Invoked {
        match command {
            cmd::OPEN_COMMISSIONING_WINDOW => self.open(fields),
            cmd::OPEN_BASIC_COMMISSIONING_WINDOW => self.open_basic(fields),
            // Whether a window was open is the represented node's to say.
            cmd::REVOKE_COMMISSIONING => status(Status::SUCCESS),
            _ => status(Status::UNSUPPORTED_COMMAND),
        }
    }

    fn read(&self, attribute: u32, _now: u64) -> Result<Value, Status> {
        // 11.19.7.2, 11.19.7.3: both null while no window is open.
        let open = self.is_open();
        let n = |v: Option<u64>| v.filter(|_| open).map_or(Value::Null, Value::Unsigned);
        Ok(match attribute {
            attr::WINDOW_STATUS => Value::Unsigned(self.window_status.into()),
            attr::ADMIN_FABRIC_INDEX => n(self.admin_fabric.map(u64::from)),
            attr::ADMIN_VENDOR_ID => n(self.admin_vendor.map(u64::from)),
            _ => return Err(Status::UNSUPPORTED_ATTRIBUTE),
        })
    }

    fn report(
        &mut self,
        attribute: u32,
        value: &Value,
        _now: u64,
        out: &mut Out,
    ) -> Result<(), Status> {
        let before = (
            self.read(attr::WINDOW_STATUS, 0)?,
            self.read(attr::ADMIN_FABRIC_INDEX, 0)?,
            self.read(attr::ADMIN_VENDOR_ID, 0)?,
        );
        match (attribute, value) {
            (attr::WINDOW_STATUS, Value::Unsigned(v)) => {
                let v = match u8::try_from(*v) {
                    Ok(v @ (window::NOT_OPEN | window::ENHANCED)) => v,
                    Ok(window::BASIC) if self.config.basic => window::BASIC,
                    _ => return Err(Status::CONSTRAINT_ERROR),
                };
                self.window_status = v;
                // A closed window has no administrator; the next one
                // brings its own.
                if v == window::NOT_OPEN {
                    self.admin_fabric = None;
                    self.admin_vendor = None;
                }
            }
            (attr::ADMIN_FABRIC_INDEX, Value::Null) => self.admin_fabric = None,
            (attr::ADMIN_FABRIC_INDEX, Value::Unsigned(v)) => {
                self.admin_fabric = Some(
                    u8::try_from(*v)
                        .ok()
                        .filter(|f| (1..=254).contains(f))
                        .ok_or(Status::CONSTRAINT_ERROR)?,
                );
            }
            (attr::ADMIN_VENDOR_ID, Value::Null) => self.admin_vendor = None,
            (attr::ADMIN_VENDOR_ID, Value::Unsigned(v)) => {
                self.admin_vendor = Some(u16::try_from(*v).map_err(|_| Status::CONSTRAINT_ERROR)?);
            }
            (attr::WINDOW_STATUS | attr::ADMIN_FABRIC_INDEX | attr::ADMIN_VENDOR_ID, _) => {
                return Err(Status::INVALID_DATA_TYPE);
            }
            _ => return Err(Status::UNSUPPORTED_ATTRIBUTE),
        }
        let after = (
            self.read(attr::WINDOW_STATUS, 0)?,
            self.read(attr::ADMIN_FABRIC_INDEX, 0)?,
            self.read(attr::ADMIN_VENDOR_ID, 0)?,
        );
        for (a, (b, c)) in [
            (attr::WINDOW_STATUS, (&before.0, &after.0)),
            (attr::ADMIN_FABRIC_INDEX, (&before.1, &after.1)),
            (attr::ADMIN_VENDOR_ID, (&before.2, &after.2)),
        ] {
            if b != c {
                out.changed.push((ID, a));
            }
        }
        Ok(())
    }
}

impl super::Device {
    /// With an Administrator Commissioning cluster (Core 11.19) for the
    /// Bridged Node endpoint of a Synchronized Device, a Matter node the
    /// user agreed to share with the node's fabrics (Core 12.6.3.2): the
    /// FabricSynchronizedNode condition of the Bridged Node (DEV 2.5.3.1).
    /// The window starts closed until the application reports otherwise.
    pub fn with_bridged_commissioning(self, config: Config) -> Self {
        self.with_part(BridgedCommissioning {
            config,
            window_status: window::NOT_OPEN,
            admin_fabric: None,
            admin_vendor: None,
        })
    }
}
