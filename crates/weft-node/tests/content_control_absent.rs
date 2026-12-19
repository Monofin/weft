//! Without the `provisional` feature, the provisional Content Control
//! cluster (App 6.13) is not in the media device types' tables.
#![cfg(not(feature = "provisional"))]

use weft_node::device_types::{
    BASIC_VIDEO_PLAYER, CASTING_VIDEO_CLIENT, CASTING_VIDEO_PLAYER, VIDEO_REMOTE_CONTROL,
};

// A default build serves the non-provisional surface only: no device type
// lists Content Control.
// req: DEV-10.2.4-T011, DEV-10.3.4-T014, DEV-10.6.4-T016, DEV-10.7.4-T014
#[test]
fn content_control_is_left_out() {
    for d in [
        &BASIC_VIDEO_PLAYER,
        &CASTING_VIDEO_PLAYER,
        &CASTING_VIDEO_CLIENT,
        &VIDEO_REMOTE_CONTROL,
    ] {
        assert!(d.clusters.iter().all(|c| c.id != 0x050F), "{}", d.name);
    }
}
