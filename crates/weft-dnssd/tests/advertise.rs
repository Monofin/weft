//! When the Commissionable Node service is advertised and with what.

use std::time::{Duration, Instant};

use weft_crypto::Drbg;
use weft_dnssd::advertise::*;
use weft_dnssd::matter::*;

const MIN: Duration = Duration::from_secs(60);

fn identity() -> CommissionableIdentity {
    CommissionableIdentity {
        discriminator: 3840,
        vendor_product: Some(VendorProduct {
            vendor_id: 0xfff1,
            product_id: Some(0x8001),
        }),
        pairing_hint: Some(33),
        rotating_unique_id: Some(vec![0x42; 16]),
        ..Default::default()
    }
}

fn make(
    config: AnnouncementConfig,
    id: CommissionableIdentity,
    now: Instant,
) -> CommissionableAdvertiser {
    CommissionableAdvertiser::new(config, id, 7, now, Drbg::new(b"advertise")).unwrap()
}

/// CORE-4.3.1-002, CORE-4.3.1-003: a new instance name at boot and on
/// each entry into Commissioning Mode; CORE-4.3.1.2-002: nothing is
/// advertised outside Commissioning Mode by default.
// req: CORE-4.3.1-002, CORE-4.3.1-003, CORE-4.3.1.2-002, CORE-5.4.2.2-003
#[test]
fn instance_names_and_default() {
    let now = Instant::now();
    let mut a = make(AnnouncementConfig::default(), identity(), now);
    let boot = a.instance().to_owned();
    assert_eq!(boot.len(), 16);
    assert_eq!(a.current(now), None);
    a.enter_commissioning(CommissioningMode::Basic, now);
    let first = a.instance().to_owned();
    assert_ne!(first, boot);
    a.leave_commissioning(now + MIN);
    a.enter_commissioning(CommissioningMode::Enhanced, now + 2 * MIN);
    assert_ne!(a.instance(), first);
    let spec = a.service(5540, now + 2 * MIN).unwrap();
    assert_eq!(spec.instance, a.instance());
    assert_eq!(spec.service, COMMISSIONABLE_SERVICE);
    assert!(spec.subtypes.contains(&"_CM".to_string()));
    assert!(spec.txt.contains(&b"CM=2".to_vec()));
}

/// CORE-5.4.2.3.1-001, -003: announcement lasts 3 to 15 minutes; a failed
/// commissioning attempt does not restart it.
// req: CORE-5.4.2.3.1-001, CORE-5.4.2.3.1-003, CORE-5.4.2.3.1-002, CORE-5.4.2.3.1-004
#[test]
fn announcement_duration() {
    let now = Instant::now();
    for bad in [2 * MIN, 16 * MIN] {
        let c = AnnouncementConfig {
            duration: bad,
            ..Default::default()
        };
        assert!(matches!(
            CommissionableAdvertiser::new(c, identity(), 0, now, Drbg::new(b"x")),
            Err(AdvertiseError::Duration)
        ));
    }
    let mut a = make(AnnouncementConfig::default(), identity(), now);
    a.enter_commissioning(CommissioningMode::Basic, now);
    assert_eq!(a.next_change_after(now), Some(now + 15 * MIN));
    assert!(
        a.current(now + 15 * MIN - Duration::from_millis(1))
            .is_some()
    );
    assert_eq!(a.current(now + 15 * MIN), None);
    assert_eq!(a.next_change_after(now + 15 * MIN), None);

    let c = AnnouncementConfig {
        duration: 3 * MIN,
        ..Default::default()
    };
    let mut a = make(c, identity(), now);
    a.enter_commissioning(CommissioningMode::Basic, now);
    assert!(
        a.current(now + 3 * MIN - Duration::from_millis(1))
            .is_some()
    );
    assert_eq!(a.current(now + 3 * MIN), None);
}

/// CORE-5.4.2.3.3-002: Extended Announcement goes on past the duration
/// without Vendor ID, Product ID or Extended Data, for at most 48 hours.
// req: CORE-5.4.2.3.3-002
#[test]
fn extended_announcement() {
    let now = Instant::now();
    let too_long = AnnouncementConfig {
        extended_announcement: Some(Duration::from_secs(48 * 3600 + 1)),
        ..Default::default()
    };
    assert!(CommissionableAdvertiser::new(too_long, identity(), 0, now, Drbg::new(b"x")).is_err());
    let c = AnnouncementConfig {
        extended_announcement: Some(Duration::from_secs(48 * 3600)),
        ..Default::default()
    };
    let mut a = make(c, identity(), now);
    a.enter_commissioning(CommissioningMode::Basic, now);
    let early = a.current(now).unwrap();
    assert!(early.vendor_product.is_some() && early.rotating_id.is_some());
    assert_eq!(a.next_change_after(now), Some(now + 15 * MIN));
    let late = a.current(now + 15 * MIN).unwrap();
    assert_eq!(late.vendor_product, None);
    assert_eq!(late.rotating_id, None);
    assert_eq!(late.mode, CommissioningMode::Basic);
    let spec = a.service(5540, now + 15 * MIN).unwrap();
    assert!(!spec.subtypes.iter().any(|s| s.starts_with("_V")));
    assert!(
        !spec
            .txt
            .iter()
            .any(|s| s.starts_with(b"VP=") || s.starts_with(b"RI="))
    );
    let end = now + Duration::from_secs(48 * 3600);
    assert_eq!(a.next_change_after(now + 15 * MIN), Some(end));
    assert_eq!(a.current(end), None);
}

/// CORE-4.3.1.2-001, CORE-4.3.1.11-002: Extended Discovery can be
/// disabled or given a timeout, and needs PH; outside Commissioning Mode
/// it advertises CM=0 without `_CM` (CORE-4.3.1.3-002).
// req: CORE-4.3.1.2-001, CORE-4.3.1.11-002, CORE-4.3.1.3-002
#[test]
fn extended_discovery() {
    let now = Instant::now();
    let c = AnnouncementConfig {
        extended_discovery: ExtendedDiscovery::Enabled {
            timeout: Some(60 * MIN),
        },
        ..Default::default()
    };
    assert!(matches!(
        CommissionableAdvertiser::new(c, identity(), 0, now, Drbg::new(b"x")),
        Err(AdvertiseError::PairingHint)
    ));
    let id = CommissionableIdentity {
        pairing_hint_extended: Some(4),
        ..identity()
    };
    let mut a = make(c, id, now);
    let t = a.current(now).unwrap();
    assert_eq!(t.mode, CommissioningMode::Off);
    assert_eq!(t.pairing_hint, Some(4));
    assert!(!t.subtypes().contains(&"_CM".to_string()));
    assert_eq!(a.next_change_after(now), Some(now + 60 * MIN));
    assert_eq!(a.current(now + 60 * MIN), None);

    // Commissioning Mode, then back to Extended Discovery under the same
    // instance name, with its timeout counted afresh.
    a.enter_commissioning(CommissioningMode::Basic, now + 61 * MIN);
    let name = a.instance().to_owned();
    assert_eq!(a.current(now + 62 * MIN).unwrap().pairing_hint, Some(33));
    a.leave_commissioning(now + 63 * MIN);
    assert_eq!(a.instance(), name);
    assert_eq!(
        a.current(now + 64 * MIN).unwrap().mode,
        CommissioningMode::Off
    );
    // The customer turns it off.
    a.set_extended_discovery(ExtendedDiscovery::Disabled, now + 65 * MIN);
    assert_eq!(a.current(now + 65 * MIN), None);
}

/// CORE-5.4.2.3.3-010, -017: the identifier rotates on each commencement
/// of advertising, and the counter wraps.
// req: CORE-5.4.2.3.3-010, CORE-5.4.2.3.3-014, CORE-5.4.2.3.3-017
#[test]
fn rotating_identifier_rotates() {
    let now = Instant::now();
    let mut a = CommissionableAdvertiser::new(
        AnnouncementConfig::default(),
        identity(),
        0xfffe,
        now,
        Drbg::new(b"x"),
    )
    .unwrap();
    a.enter_commissioning(CommissioningMode::Basic, now);
    assert_eq!(a.rotation_counter(), 0xffff);
    let first = a.current(now).unwrap().rotating_id.unwrap();
    assert_eq!(first, rotating_device_id(&[0x42; 16], 0xffff).unwrap());
    a.leave_commissioning(now);
    a.enter_commissioning(CommissioningMode::Basic, now);
    assert_eq!(a.rotation_counter(), 0);
    assert_ne!(a.current(now).unwrap().rotating_id.unwrap(), first);
    // A unique ID under 128 bits is refused (CORE-5.4.2.3.3-014).
    let short = CommissionableIdentity {
        rotating_unique_id: Some(vec![1; 15]),
        ..identity()
    };
    assert!(matches!(
        CommissionableAdvertiser::new(
            AnnouncementConfig::default(),
            short,
            0,
            now,
            Drbg::new(b"x")
        ),
        Err(AdvertiseError::RotatingUniqueId)
    ));
}

/// CORE-4.3.1.9-002, -003, -004: DN is absent unless set, and the
/// customer can change or remove it.
// req: CORE-4.3.1.9-002, CORE-4.3.1.9-003, CORE-4.3.1.9-004
#[test]
fn device_name_is_the_customers() {
    let now = Instant::now();
    let mut a = make(AnnouncementConfig::default(), identity(), now);
    a.enter_commissioning(CommissioningMode::Basic, now);
    assert_eq!(a.current(now).unwrap().device_name, None);
    a.set_device_name(Some("Kitchen".into())).unwrap();
    assert!(
        a.service(5540, now)
            .unwrap()
            .txt
            .contains(&b"DN=Kitchen".to_vec())
    );
    assert!(a.set_device_name(Some("x".repeat(33))).is_err());
    a.set_device_name(None).unwrap();
    assert!(
        !a.service(5540, now)
            .unwrap()
            .txt
            .iter()
            .any(|t| t.starts_with(b"DN="))
    );
}

/// 5.4.2.2: only an uncommissioned device with the Standard Commissioning
/// Flow, other than a lock or barrier, announces at power-on; the
/// announcement then keeps the duration limits.
// req: CORE-5.4.2.2-001, CORE-5.4.2.2-005, CORE-5.4.2.2-006, CORE-5.4.2.2-007, CORE-5.4.2.2-008, CORE-5.4.2.2-009
#[test]
fn power_on_announcement() {
    use CommissioningFlow::*;
    assert!(announces_at_power_on(Standard, false, false));
    assert!(!announces_at_power_on(Standard, true, false));
    assert!(!announces_at_power_on(UserIntent, false, false));
    assert!(!announces_at_power_on(Custom, false, false));
    assert!(!announces_at_power_on(Standard, false, true));
    let now = Instant::now();
    let mut a = make(AnnouncementConfig::default(), identity(), now);
    a.enter_commissioning(CommissioningMode::Basic, now);
    assert_eq!(a.current(now + 15 * MIN), None);
}
