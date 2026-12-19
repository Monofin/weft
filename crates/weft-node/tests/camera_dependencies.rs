//! What the camera transports need beside them: the WebRTC Transport
//! Provider a Camera AV Stream Management cluster on its endpoint (App
//! 11.5), Push AV Stream Transport the node's TLS Client Management
//! cluster (App 11.7).

mod support;

use std::sync::Arc;
use std::time::Instant;

use support::wire::*;
use weft_node::app::camera_av_stream as avsm;
use weft_node::app::push_av::{self as pav, TlsEndpoint};
use weft_node::app::webrtc::{self, ProviderConfig};
use weft_node::app::{Device, DeviceError};
use weft_node::clusters::tls;
use weft_node::runtime::{Config as NodeConfig, MemoryStore};
use weft_onboarding::CommissioningFlow;

fn world(tls: Option<tls::Config>) -> World {
    let mut cfg = NodeConfig::new("eth0");
    cfg.root.tls = tls;
    cfg.root.time_sync = Some(weft_node::clusters::time_synchronization::Config {
        time_sync_client: true,
        ..Default::default()
    });
    World::configured(
        CommissioningFlow::Standard,
        cfg,
        MemoryStore::default(),
        Instant::now(),
    )
}

// A Provider alone is refused; beside a Camera AV Stream Management
// cluster it builds.
// req: APP-11.5-001
#[test]
fn the_provider_needs_the_stream_management_cluster() {
    let w = world(None);
    let alone = Device::new().with_webrtc_provider(ProviderConfig::new(2));
    assert_eq!(
        w.node.device(alone).err(),
        Some(DeviceError::Setting(webrtc::PROVIDER_ID))
    );
    let beside = Device::new()
        .with_camera_av_stream_management(avsm::Config::full())
        .with_webrtc_provider(ProviderConfig::new(2));
    assert!(w.node.device(beside).is_ok());
}

// Push AV Stream Transport builds only on a node with TLS Client
// Management: not without TLS, nor with TLS Certificate Management alone.
// req: APP-11.7-004
#[test]
fn push_transport_needs_tls_client_management() {
    let push = || {
        Device::new()
            .with_push_av_stream_transport(pav::Config::new(Arc::new(|_, _| TlsEndpoint::Valid)))
    };
    let certificates_only = tls::Config {
        max_endpoints: None,
        ..Default::default()
    };
    for w in [world(None), world(Some(certificates_only))] {
        assert_eq!(
            w.node.device(push()).err(),
            Some(DeviceError::Setting(pav::ID))
        );
    }
    assert!(
        world(Some(tls::Config::default()))
            .node
            .device(push())
            .is_ok()
    );
}
