//! Matter discovery (Matter 1.6.1 Core Specification, 4.2 and 4.3):
//! DNS-SD over Multicast DNS on Ethernet and Wi-Fi (CORE-5.4.2.3.3-040),
//! the Commissionable Node, Operational and Commissioner services, and a
//! check of the IPv6 node requirements.
//!
//! [`Responder`] and [`Querier`] do no I/O and read no clock; [`socket`]
//! drives them on a standard socket.

#![forbid(unsafe_code)]

pub mod advertise;
#[cfg(target_os = "linux")]
pub mod linux;
pub mod matter;
pub mod querier;
pub mod responder;
pub mod socket;
pub mod wire;

pub use advertise::{
    AnnouncementConfig, CommissionableAdvertiser, CommissionableIdentity, CommissioningFlow,
    ExtendedDiscovery, announces_at_power_on, commissioner_service, operational_service,
};
pub use matter::{
    CommissionableTxt, CommissionerTxt, CommissioningMode, CommonTxt, OperationalTxt, VendorProduct,
};
pub use querier::{Querier, QuerierEvent, QueryId, ResolvedService};
pub use responder::{Destination, Responder, ResponderEvent, ServiceSpec, Transmit};
pub use wire::{Message, Name, Record};
