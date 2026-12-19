//! A Casting Video Player as a commissioner (Device Library 10.1.4): which
//! Content App endpoints a Client it commissioned may use, decided by the
//! Client's attested Vendor ID against each app's Allowed Controller
//! Vendor ID list, and the steps that grant and remove that access.
//!
//! The planner keeps no I/O of its own. Each [`Step`] is either a request
//! for the player's own Content App endpoint, a request for the Client, or
//! a change to a Binding table the player owns; the caller carries them
//! out.

use std::collections::BTreeMap;

use weft_im::ib::EventData;
use weft_im::{AttributeData, AttributePath, EventPath};
use weft_tlv::{Element, Value};

use crate::admin::{AclEntry, AuthMode, Privilege, Target};
use crate::attestation::Report;
use crate::commissioning::Request;
use crate::fields::{structure, uint};
use crate::ids::{account_login as al, binding, content_app_observer as cao};

/// A Content App as the player knows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContentApp {
    /// Its endpoint on the player.
    pub endpoint: u16,
    /// Its Allowed Controller Vendor ID list (the AllowedVendorList of its
    /// Application Basic cluster).
    pub allowed_vendors: Vec<u16>,
    /// Whether it implements Account Login.
    pub account_login: bool,
    /// Whether its endpoint has both a Binding server and a Content App
    /// Observer client.
    pub observer_client: bool,
}

/// A Client the player commissioned.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Client {
    /// Its Node ID on the player's fabric.
    pub node_id: u64,
    /// Its Vendor ID as its DAC attests it.
    pub vendor_id: u16,
    /// The Rotating ID it gave in its advertisement or its User Directed
    /// Commissioning message, used as the Login TempAccountIdentifier.
    pub rotating_id: Option<String>,
    /// The endpoint of its Content App Observer server, when it is a
    /// Casting Video Client with one.
    pub observer_endpoint: Option<u16>,
    /// The endpoint of its Binding server, where the player lists the
    /// Content Apps it may use.
    pub binding_endpoint: Option<u16>,
}

impl Client {
    /// A Client from its commissioning outcome. The Vendor ID is the one
    /// attestation established, never one the Client merely claims, so a
    /// Client that was not attested gets `None`.
    pub fn attested(node_id: u64, report: &Report) -> Option<Self> {
        if !report.attested() {
            return None;
        }
        Some(Self {
            node_id,
            vendor_id: report.device.as_ref()?.vendor_id,
            rotating_id: None,
            observer_endpoint: None,
            binding_endpoint: None,
        })
    }

    /// The TempAccountIdentifier for Login: the Rotating ID when the
    /// Client gave one, otherwise a stand-in built from its Node ID that
    /// still meets the 16 character minimum.
    pub fn temp_account(&self) -> String {
        self.rotating_id
            .clone()
            .unwrap_or_else(|| format!("node-{:016X}", self.node_id))
    }
}

/// One thing the player does to grant or remove access.
#[derive(Clone, Debug, PartialEq)]
pub enum Step {
    /// A request for the player's own Content App endpoint.
    Local(Request),
    /// A request for the Client with this Node ID.
    ToClient(u64, Request),
    /// Add this TargetStruct to the Binding table of the player's Content
    /// App endpoint.
    AddLocalBinding {
        /// The Content App endpoint.
        endpoint: u16,
        /// The TargetStruct.
        target: Value,
    },
    /// Remove a TargetStruct the player added earlier.
    RemoveLocalBinding {
        /// The Content App endpoint.
        endpoint: u16,
        /// The TargetStruct.
        target: Value,
    },
}

/// The Content App access the player has granted, per Client.
#[derive(Clone, Debug, Default)]
pub struct CastingAccess {
    player_node: u64,
    apps: Vec<ContentApp>,
    granted: BTreeMap<u64, Vec<u16>>,
    observers: BTreeMap<(u64, u16), Value>,
}

/// A TargetStruct naming a node's endpoint, and a cluster when given.
fn node_target(node: u64, endpoint: u16, cluster: Option<u32>) -> Value {
    let mut f = vec![
        (1, Value::Unsigned(node)),
        (3, Value::Unsigned(u64::from(endpoint))),
    ];
    if let Some(c) = cluster {
        f.push((4, Value::Unsigned(u64::from(c))));
    }
    structure(f)
}

impl CastingAccess {
    /// Access over these Content Apps of the player whose Node ID, on the
    /// fabric it commissions Clients into, is `player_node`.
    pub fn new(player_node: u64, apps: Vec<ContentApp>) -> Self {
        Self {
            player_node,
            apps,
            ..Default::default()
        }
    }

    /// The Content Apps known.
    pub fn apps(&self) -> &[ContentApp] {
        &self.apps
    }

    /// The Content App endpoints a Client of `vendor_id` may use: those
    /// whose Allowed Controller Vendor ID list holds it, and no others.
    pub fn allowed(&self, vendor_id: u16) -> Vec<u16> {
        self.apps
            .iter()
            .filter(|a| a.allowed_vendors.contains(&vendor_id))
            .map(|a| a.endpoint)
            .collect()
    }

    /// The Content App endpoints granted to a Client now.
    pub fn granted(&self, node_id: u64) -> &[u16] {
        self.granted.get(&node_id).map_or(&[], Vec::as_slice)
    }

    fn app(&self, endpoint: u16) -> Option<&ContentApp> {
        self.apps.iter().find(|a| a.endpoint == endpoint)
    }

    /// Grants a newly commissioned Client the Content Apps its Vendor ID
    /// allows. For each: Login where the app has Account Login (with the
    /// passcode the Client was commissioned with), and a binding to the
    /// Client's Content App Observer when both sides have one. Then the
    /// Client's Binding table is written with an entry for each app. The
    /// player's own ACL follows from [`CastingAccess::acl`].
    pub fn grant(&mut self, c: &Client, setup_pin: u32) -> Vec<Step> {
        let eps = self.allowed(c.vendor_id);
        let mut steps = Vec::new();
        for &ep in &eps {
            let Some(app) = self.app(ep).cloned() else {
                continue;
            };
            if app.account_login {
                steps.push(Step::Local(Request::Invoke {
                    endpoint: ep,
                    cluster: al::ID,
                    command: al::LOGIN,
                    fields: structure(vec![
                        (0, Value::Utf8(c.temp_account())),
                        (1, Value::Utf8(format!("{setup_pin:08}"))),
                        (2, Value::Unsigned(c.node_id)),
                    ]),
                    response: None,
                    timed: true,
                    wait: true,
                }));
            }
            if let Some(oe) = c.observer_endpoint.filter(|_| app.observer_client) {
                let t = node_target(c.node_id, oe, Some(cao::ID));
                self.observers.insert((c.node_id, ep), t.clone());
                steps.push(Step::AddLocalBinding {
                    endpoint: ep,
                    target: t,
                });
            }
        }
        self.granted.insert(c.node_id, eps);
        if let Some(be) = c.binding_endpoint {
            steps.push(Step::ToClient(
                c.node_id,
                self.client_bindings(c.node_id, be),
            ));
        }
        steps
    }

    /// The whole Binding list for a Client: one entry per Content App it
    /// was granted, naming the player's node and the app's endpoint.
    pub fn client_bindings(&self, node_id: u64, binding_endpoint: u16) -> Request {
        Request::Write(vec![AttributeData {
            data_version: None,
            path: AttributePath::new(binding_endpoint, binding::ID, binding::BINDING),
            data: Value::Array(
                self.granted(node_id)
                    .iter()
                    .map(|e| Element::anonymous(node_target(self.player_node, *e, None)))
                    .collect(),
            ),
        }])
    }

    /// Removes a Client's access to one Content App: Logout where the app
    /// has Account Login, and the observer binding when the player made
    /// one.
    pub fn revoke(&mut self, node_id: u64, endpoint: u16) -> Vec<Step> {
        self.remove(node_id, endpoint, true)
    }

    fn remove(&mut self, node_id: u64, endpoint: u16, logout: bool) -> Vec<Step> {
        let Some(list) = self.granted.get_mut(&node_id) else {
            return Vec::new();
        };
        if !list.contains(&endpoint) {
            return Vec::new();
        }
        list.retain(|e| *e != endpoint);
        let mut steps = Vec::new();
        if logout && self.app(endpoint).is_some_and(|a| a.account_login) {
            steps.push(Step::Local(Request::Invoke {
                endpoint,
                cluster: al::ID,
                command: al::LOGOUT,
                fields: structure(vec![(0, Value::Unsigned(node_id))]),
                response: None,
                timed: true,
                wait: true,
            }));
        }
        if let Some(t) = self.observers.remove(&(node_id, endpoint)) {
            steps.push(Step::RemoveLocalBinding {
                endpoint,
                target: t,
            });
        }
        steps
    }

    /// Removes a Client entirely, from every Content App it had.
    pub fn revoke_all(&mut self, node_id: u64) -> Vec<Step> {
        let eps = self.granted(node_id).to_vec();
        let steps = eps
            .into_iter()
            .flat_map(|e| self.remove(node_id, e, true))
            .collect();
        self.granted.remove(&node_id);
        steps
    }

    /// The event paths for the LoggedOut events of the Content Apps with
    /// Account Login, to subscribe to.
    pub fn logged_out_paths(&self) -> Vec<EventPath> {
        self.apps
            .iter()
            .filter(|a| a.account_login)
            .map(|a| EventPath {
                node: None,
                endpoint: Some(a.endpoint),
                cluster: Some(al::ID),
                event: Some(al::LOGGED_OUT),
                is_urgent: Some(true),
            })
            .collect()
    }

    /// An event from a Content App endpoint. A LoggedOut naming a node
    /// takes that node's access to the app away; one naming no node takes
    /// it from every Client (the non-administrator nodes this planner
    /// grants to). The app already logged them out, so no Logout is sent
    /// back. Any other event changes nothing.
    pub fn event(&mut self, e: &EventData) -> Vec<Step> {
        let (Some(endpoint), Some(al::ID), Some(al::LOGGED_OUT)) =
            (e.path.endpoint, e.path.cluster, e.path.event)
        else {
            return Vec::new();
        };
        match uint(&e.data, 0) {
            Some(node) => self.remove(node, endpoint, false),
            None => {
                let nodes: Vec<u64> = self
                    .granted
                    .iter()
                    .filter(|(_, eps)| eps.contains(&endpoint))
                    .map(|(n, _)| *n)
                    .collect();
                nodes
                    .into_iter()
                    .flat_map(|n| self.remove(n, endpoint, false))
                    .collect()
            }
        }
    }

    /// The ACL entries for the Clients: Operate over CASE on exactly the
    /// Content App endpoints each holds.
    pub fn acl(&self) -> Vec<AclEntry> {
        self.granted
            .iter()
            .filter(|(_, eps)| !eps.is_empty())
            .map(|(node, eps)| AclEntry {
                privilege: Privilege::Operate,
                auth_mode: AuthMode::Case,
                subjects: vec![*node],
                targets: eps
                    .iter()
                    .map(|e| Target {
                        cluster: None,
                        endpoint: Some(*e),
                        device_type: None,
                    })
                    .collect(),
            })
            .collect()
    }

    /// Every (Client, Content App endpoint) with access, so the user can
    /// see who may control the screen and revoke any of them.
    pub fn clients(&self) -> Vec<(u64, u16)> {
        self.granted
            .iter()
            .flat_map(|(n, eps)| eps.iter().map(move |e| (*n, *e)))
            .collect()
    }

    /// A ContentAppMessage from a Content App to a Client's Content App
    /// Observer, answered by a ContentAppMessageResponse.
    pub fn content_app_message(
        &self,
        c: &Client,
        data: &str,
        encoding_hint: Option<&str>,
    ) -> Option<Step> {
        let ep = c.observer_endpoint?;
        let mut f = vec![(0, Value::Utf8(data.into()))];
        if let Some(h) = encoding_hint {
            f.push((1, Value::Utf8(h.into())));
        }
        Some(Step::ToClient(
            c.node_id,
            Request::Invoke {
                endpoint: ep,
                cluster: cao::ID,
                command: cao::CONTENT_APP_MESSAGE,
                fields: structure(f),
                response: Some(cao::CONTENT_APP_MESSAGE_RESPONSE),
                timed: false,
                wait: true,
            },
        ))
    }
}
