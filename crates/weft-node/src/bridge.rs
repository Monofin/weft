//! The composition rules of a bridge (Core 9.12, 9.13; DEV 2.5, 11.2),
//! checked as each endpoint is exposed.

use weft_im::engine::model::{DataModel, Endpoint};

use crate::clusters::bridged_device::{self, AGGREGATOR, BRIDGED_NODE};

/// The utility device types (DEV chapter 2); any other is an application
/// device type.
pub const UTILITY_DEVICE_TYPES: [u32; 9] = [
    0x0016, 0x0011, 0x0012, 0x0014, 0x0013, 0x0510, 0x050D, 0x0019, 0x0130,
];

/// Why an endpoint does not fit the bridge's composition.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BridgeError {
    /// An Aggregator endpoint lists all endpoints it aggregates: it uses
    /// the full-family pattern (DEV 11.2.5).
    AggregatorNotFullFamily,
    /// A Bridged Node endpoint has the Bridged Device Basic Information
    /// cluster (DEV 2.5.5).
    BridgedNodeWithoutInformation,
    /// The endpoint with the Bridged Device Basic Information cluster
    /// lists the Bridged Node device type (Core 9.12.2.3).
    InformationWithoutBridgedNode,
    /// A Bridged Node endpoint, and the Bridged Device Basic Information
    /// cluster, sit in the PartsList of an Aggregator (DEV 2.5.4, Core
    /// 9.13).
    NotAggregated,
    /// The cluster sits only at the top of a bridged device's endpoints
    /// (Core 9.13).
    BelowBridgedDevice,
    /// A Bridged Node endpoint with endpoints below it holds no
    /// application device type and lists all of them (DEV 2.5.6).
    BridgedNodeHostsChildren,
}

fn has_type(e: &Endpoint, t: u32) -> bool {
    e.device_types.iter().any(|&(id, _)| id == t)
}

fn has_information(e: &Endpoint) -> bool {
    e.clusters.contains_key(&bridged_device::ID)
}

/// Checks endpoint `e`, about to be added under `e.parent`, against the
/// endpoints already in `model`.
pub fn check(model: &DataModel, e: &Endpoint) -> Result<(), BridgeError> {
    // DEV 11.2.5.
    if has_type(e, AGGREGATOR) && !e.full_family {
        return Err(BridgeError::AggregatorNotFullFamily);
    }
    // DEV 2.5.5.
    if has_type(e, BRIDGED_NODE) && !has_information(e) {
        return Err(BridgeError::BridgedNodeWithoutInformation);
    }
    // Core 9.12.2.3.
    if has_information(e) && !has_type(e, BRIDGED_NODE) {
        return Err(BridgeError::InformationWithoutBridgedNode);
    }
    // The candidate's ancestors, nearest first.
    let mut chain = Vec::new();
    if e.parent != 0 {
        chain.push(e.parent);
        chain.extend(model.ancestors(e.parent).into_iter().filter(|&a| a != 0));
    }
    let ancestor = |n: &u16| model.endpoints.get(n);
    // DEV 2.5.6: below a Bridged Node, the separate-endpoints pattern.
    if let Some(p) = model.endpoints.get(&e.parent)
        && e.parent != 0
        && has_type(p, BRIDGED_NODE)
        && (!p.full_family
            || p.device_types
                .iter()
                .any(|(id, _)| !UTILITY_DEVICE_TYPES.contains(id)))
    {
        return Err(BridgeError::BridgedNodeHostsChildren);
    }
    if has_type(e, BRIDGED_NODE) || has_information(e) {
        // Core 9.13, DEV 2.5.4: an Aggregator above, whose full-family
        // PartsList holds this endpoint; no bridged device's top endpoint
        // between the two.
        let mut aggregated = false;
        for a in chain.iter().filter_map(ancestor) {
            if has_type(a, AGGREGATOR) {
                aggregated = true;
                break;
            }
            if has_information(a) {
                return Err(BridgeError::BelowBridgedDevice);
            }
        }
        if !aggregated {
            return Err(BridgeError::NotAggregated);
        }
    }
    Ok(())
}
