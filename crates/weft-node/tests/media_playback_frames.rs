//! Media Playback (App 6.10) on a player that does not follow its thing:
//! a Seek or Skip lands at the start of the frame it falls in.

mod media_common;
mod support;

use std::time::{Duration, UNIX_EPOCH};

use media_common::*;
use weft_node::app::Device;
use weft_node::app::media_playback::{self as mp, PlaybackState, attr, cmd, feature, state};
use weft_tlv::Value;

/// The Matter epoch in Unix seconds.
const EPOCH: u64 = 946_684_800;
const UNIX_NOW: u64 = 1_800_000_000;
const NOW_US: u64 = (UNIX_NOW - EPOCH) * 1_000_000;

fn player_at(frame_rate: (u32, u32)) -> T {
    let mut c = mp::Config::new(feature::AS);
    c.state = PlaybackState {
        current: state::PAUSED,
        duration: Some(100_000),
        sampled: Some(mp::Position {
            updated_at: NOW_US,
            position: Some(20_000),
        }),
        seek_start: Some(0),
        seek_end: Some(100_000),
        ..Default::default()
    };
    c.frame_rate = Some(frame_rate);
    let d = Device::new()
        .with_on_off(on_off())
        .with_media_playback(c)
        .with_keypad_input(Default::default());
    let mut t = setup(d);
    let now = t.w.now;
    let utc = UNIX_EPOCH + Duration::from_secs(UNIX_NOW);
    t.w.node.set_wall_clock(Some((utc, 0)), now).unwrap();
    t
}

fn at(t: &mut T) -> Value {
    match get(&t.rd(mp::ID, attr::SAMPLED_POSITION), 1) {
        Some(v) => v.clone(),
        None => panic!(),
    }
}

fn run(t: &mut T, command: u32, ms: u64) {
    let (_, f) = t
        .response(
            mp::ID,
            command,
            fields(vec![(0, u(ms))]),
            cmd::PLAYBACK_RESPONSE,
        )
        .unwrap();
    assert_eq!(get(&f, 0), Some(&u(0)));
}

// At 25 frames a second (40 ms frames), a skip forward to 50 010 ms lands
// at 50 000, a skip back to 49 999 at 49 960, and a seek to 1 234 at
// 1 200; a position on a frame's start stays. At 29.97 frames a second
// a frame starts between two milliseconds: the position is the first
// millisecond of the frame.
// req: APP-6.10.7.7.1-010, APP-6.10.7.7.1-015, APP-6.10.7.7.1-020
#[test]
fn a_seek_or_skip_lands_on_a_frame() {
    let mut t = player_at((25, 1));
    run(&mut t, cmd::SKIP_FORWARD, 30_010);
    assert_eq!(at(&mut t), u(50_000));
    run(&mut t, cmd::SKIP_BACKWARD, 1);
    assert_eq!(at(&mut t), u(49_960));
    run(&mut t, cmd::SEEK, 1_234);
    assert_eq!(at(&mut t), u(1_200));
    run(&mut t, cmd::SEEK, 4_000);
    assert_eq!(at(&mut t), u(4_000));

    let mut t = player_at((30_000, 1_001));
    // Frame 29 starts at 967.63 ms.
    run(&mut t, cmd::SEEK, 1_000);
    assert_eq!(at(&mut t), u(968));
    // 967 is in frame 28, which starts at 934.27 ms.
    run(&mut t, cmd::SKIP_BACKWARD, 1);
    assert_eq!(at(&mut t), u(935));
}
