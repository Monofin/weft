//! Zone Management (App 2.14) beside Camera AV Stream Management: the
//! zones' plane is the camera sensor's.

mod support;

use support::wire::*;
use weft_node::app::Device;
use weft_node::app::camera_av_stream as avsm;
use weft_node::app::zone_management::{self as zm, Vertex, attr};
use weft_onboarding::CommissioningFlow;
use weft_tlv::Value;

fn camera(max: Vertex) -> Device {
    Device::new()
        .with_camera_av_stream_management(avsm::Config::full())
        .with_zone_management(zm::Config::all(max, Vec::new(), 5))
}

// With a 1920 by 1080 sensor beside it, TwoDCartesianMax is (1919, 1079)
// and nothing else; alone, the cluster takes any maximum.
// req: APP-2.14.6.7-002
#[test]
fn the_plane_is_the_sensor_less_one() {
    let w = World::new(CommissioningFlow::Standard);
    for bad in [
        Vertex { x: 1920, y: 1080 },
        Vertex { x: 1919, y: 1080 },
        Vertex { x: 999, y: 1079 },
    ] {
        assert!(w.node.device(camera(bad)).is_err(), "{bad:?}");
        assert!(
            w.node
                .device(Device::new().with_zone_management(zm::Config::all(bad, Vec::new(), 5)))
                .is_ok()
        );
    }
    let mut w = World::new(CommissioningFlow::Standard);
    let a = w.admin();
    let (_, c) = w.commission(a, support::NODE);
    let (_, clusters) = w.node.device(camera(Vertex { x: 1919, y: 1079 })).unwrap();
    let mut e = weft_im::engine::model::Endpoint {
        device_types: vec![(0xFFF1_0001, 1)],
        ..Default::default()
    };
    e.clusters.extend(clusters);
    let now = w.now;
    let n = w.node.expose(b"cam", e, now).unwrap();
    let max = w
        .read_at(a, c, n, zm::ID, attr::TWO_D_CARTESIAN_MAX)
        .unwrap();
    assert_eq!(support::field(&max, 0), Some(&Value::Unsigned(1919)));
    assert_eq!(support::field(&max, 1), Some(&Value::Unsigned(1079)));
}
