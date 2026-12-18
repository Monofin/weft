//! Matter's DNS-SD names and TXT keys (4.3) and the Rotating Device
//! Identifier (5.4.2.4.4).

use std::time::Duration;

use weft_dnssd::matter::*;
use weft_message::MrpParameters;

fn strings(v: &[&str]) -> Vec<Vec<u8>> {
    v.iter().map(|s| s.as_bytes().to_vec()).collect()
}

fn text(txt: &[Vec<u8>]) -> Vec<String> {
    txt.iter()
        .map(|s| String::from_utf8(s.clone()).unwrap())
        .collect()
}

/// CORE-4.3.1.1-001, CORE-4.3.2.4-003: the host name is the MAC address
/// in upper-case hexadecimal; CORE-4.3.1-008: in `local`.
// req: CORE-4.3.1.1-001, CORE-4.3.2.4-003, CORE-4.3.1-008, CORE-4.3.2.4-001
#[test]
fn host_names() {
    let h = host_name(&[0xb7, 0x5a, 0xfb, 0x45, 0x8e, 0xcd]).unwrap();
    assert_eq!(h.to_string(), "B75AFB458ECD.local");
    let t = host_name(&[0, 1, 2, 3, 4, 5, 6, 0xab]).unwrap();
    assert_eq!(t.to_string(), "00010203040506AB.local");
    assert_eq!(host_name(&[1, 2, 3]), Err(MatterTxtError::LinkAddress));
}

/// CORE-4.3.1-001: sixteen upper-case hexadecimal characters, fresh each
/// time.
// req: CORE-4.3.1-001
#[test]
fn commissionable_instance_names() {
    let mut d = weft_crypto::Drbg::new(b"test");
    let a = random_instance_name(&mut d);
    let b = random_instance_name(&mut d);
    assert_eq!(a.len(), 16);
    assert!(
        a.bytes()
            .all(|c| c.is_ascii_digit() || (b'A'..=b'F').contains(&c))
    );
    assert_ne!(a, b);
}

/// 4.3.2.1 and 4.3.2.3 examples; CORE-4.3.2.2-002 is checked against the
/// spec's example in weft-session.
#[test]
fn operational_names() {
    let n = operational_instance_name(0x2906_C908_D115_D362, 0x8FC7_7724_01CD_0696);
    assert_eq!(n, "2906C908D115D362-8FC7772401CD0696");
    assert_eq!(
        parse_operational_instance_name(&n),
        Some((0x2906_C908_D115_D362, 0x8FC7_7724_01CD_0696))
    );
    assert_eq!(parse_operational_instance_name("2906C908D115D362"), None);
    assert_eq!(fabric_subtype(0x87E1_B004_E235_A130), "_I87E1B004E235A130");
    assert_eq!(
        subtype_name("_I87E1B004E235A130", &service_name(OPERATIONAL_SERVICE))
            .unwrap()
            .to_string(),
        "_I87E1B004E235A130._sub._matter._tcp.local"
    );
}

/// The 4.3.1.14 style record: D, VP, CM, DT, DN, PH and the subtypes of
/// 4.3.1.3 (CORE-4.3.1.5-001/002, CORE-4.3.1.6-001/002/003,
/// CORE-4.3.1.7-004/005, CORE-4.3.1.8-001, CORE-4.3.1.3-002).
// req: CORE-4.3.1.5-001, CORE-4.3.1.5-002, CORE-4.3.1.6-001, CORE-4.3.1.6-002, CORE-4.3.1.6-003, CORE-4.3.1.7-001, CORE-4.3.1.7-003, CORE-4.3.1.7-004, CORE-4.3.1.7-005, CORE-4.3.1.8-001, CORE-4.3.1.3-002, CORE-4.3.1.3-001
#[test]
fn commissionable_record() {
    let mut t = CommissionableTxt {
        discriminator: Some(840),
        vendor_product: Some(VendorProduct {
            vendor_id: 123,
            product_id: Some(456),
        }),
        mode: CommissioningMode::Basic,
        device_type: Some(10),
        device_name: Some("Living Room".into()),
        pairing_hint: Some(33),
        ..Default::default()
    };
    assert_eq!(
        text(&t.to_txt().unwrap()),
        [
            "D=840",
            "VP=123+456",
            "CM=1",
            "DT=10",
            "DN=Living Room",
            "PH=33"
        ]
    );
    assert_eq!(t.subtypes(), ["_L840", "_S3", "_V123", "_T10", "_CM"]);
    assert_eq!(CommissionableTxt::parse(&t.to_txt().unwrap()), t);

    // Without a Product ID there is no '+'; CM=2 still gives _CM; CM=0
    // gives no _CM.
    t.vendor_product = Some(VendorProduct {
        vendor_id: 65521,
        product_id: None,
    });
    t.mode = CommissioningMode::Enhanced;
    assert!(text(&t.to_txt().unwrap()).contains(&"VP=65521".to_string()));
    assert!(t.subtypes().contains(&"_CM".to_string()));
    t.mode = CommissioningMode::Off;
    assert!(!t.subtypes().contains(&"_CM".to_string()));
    assert!(text(&t.to_txt().unwrap()).contains(&"CM=0".to_string()));
    // Short discriminator: the upper four bits.
    t.discriminator = Some(0xfff);
    assert_eq!(&t.subtypes()[..2], ["_L4095", "_S15"]);
}

/// CORE-4.3.1.5-003, CORE-4.3.1.6-004/005, CORE-4.3.1.7-002,
/// CORE-4.3.1.4-002: invalid values are dropped, unknown keys ignored.
// req: CORE-4.3.1.5-003, CORE-4.3.1.6-004, CORE-4.3.1.6-005, CORE-4.3.1.7-002, CORE-4.3.1.7-006, CORE-4.3.1.4-002
#[test]
fn commissionable_parsing_is_strict() {
    let t = CommissionableTxt::parse(&strings(&[
        "D=0840", "VP=", "CM=7", "XX=1", "DT=010", "PH=0",
    ]));
    assert_eq!(t.discriminator, None);
    assert_eq!(t.vendor_product, None);
    assert_eq!(t.mode, CommissioningMode::Off);
    assert_eq!(t.device_type, None);
    assert_eq!(t.pairing_hint, None);
    for bad in ["D=4096", "D=12345", "D=", "D", "D=-1", "D=84a"] {
        assert_eq!(
            CommissionableTxt::parse(&strings(&[bad])).discriminator,
            None,
            "{bad}"
        );
    }
    for bad in ["VP=+456", "VP=123+", "VP=65536", "VP=123+456+7", "VP=0123"] {
        assert_eq!(
            CommissionableTxt::parse(&strings(&[bad])).vendor_product,
            None,
            "{bad}"
        );
    }
    // Keys compare without case and the first instance wins (RFC 6763,
    // 6.4); CM absent means 0.
    let t = CommissionableTxt::parse(&strings(&["d=12", "D=13", "cm=3"]));
    assert_eq!(t.discriminator, Some(12));
    assert_eq!(t.mode, CommissioningMode::JointFabric);
    assert_eq!(
        CommissionableTxt::parse(&strings(&["D=1"])).mode,
        CommissioningMode::Off
    );
}

/// CORE-4.3.1.9-001, CORE-4.3.1.10-001/002, CORE-4.3.1.12-001/004/005,
/// CORE-4.3.1.11-017, CORE-4.3.1.13-001/010: lengths and dependencies.
// req: CORE-4.3.1.9-001, CORE-4.3.1.10-001, CORE-4.3.1.10-002, CORE-4.3.1.11-001, CORE-4.3.1.11-017, CORE-4.3.1.12-001, CORE-4.3.1.12-004, CORE-4.3.1.12-005, CORE-4.3.1.13-001, CORE-4.3.1.13-002, CORE-4.3.1.13-010, CORE-4.3.1.13-003, CORE-4.3.1.13-005, CORE-4.3.1.13-006, CORE-4.3.1.13-008, CORE-4.3.1.13-009
#[test]
fn commissionable_limits() {
    let base = CommissionableTxt {
        discriminator: Some(1),
        ..Default::default()
    };
    let check = |f: &dyn Fn(&mut CommissionableTxt)| {
        let mut t = base.clone();
        f(&mut t);
        t.to_txt()
    };
    assert_eq!(
        check(&|t| t.discriminator = Some(4096)),
        Err(MatterTxtError::Discriminator)
    );
    assert_eq!(
        check(&|t| t.discriminator = None),
        Err(MatterTxtError::Discriminator)
    );
    assert_eq!(
        check(&|t| t.device_name = Some("x".repeat(33))),
        Err(MatterTxtError::DeviceName)
    );
    assert!(check(&|t| t.device_name = Some("x".repeat(32))).is_ok());
    assert_eq!(
        check(&|t| t.rotating_id = Some(vec![0; 51])),
        Err(MatterTxtError::RotatingId)
    );
    // RI: upper-case hexadecimal octets.
    let ok = check(&|t| t.rotating_id = Some(vec![0x0a, 0xbc])).unwrap();
    assert!(text(&ok).contains(&"RI=0ABC".to_string()));
    // PH=0 is illegal.
    assert_eq!(
        check(&|t| t.pairing_hint = Some(0)),
        Err(MatterTxtError::PairingInstruction)
    );
    // PI only with a PH bit that uses it; a mandatory bit needs it; two
    // mandatory bits are ambiguous.
    assert_eq!(
        check(&|t| t.pairing_instruction = Some("10".into())),
        Err(MatterTxtError::PairingInstruction)
    );
    assert_eq!(
        check(&|t| t.pairing_hint = Some(256)),
        Err(MatterTxtError::PairingInstruction)
    );
    assert!(
        check(&|t| {
            t.pairing_hint = Some(256);
            t.pairing_instruction = Some("10".into());
        })
        .is_ok()
    );
    assert!(
        check(&|t| {
            t.pairing_hint = Some(1 << 9);
            t.pairing_instruction = Some("red".into());
        })
        .is_ok()
    );
    assert!(check(&|t| t.pairing_hint = Some(1 << 9)).is_ok());
    assert_eq!(
        check(&|t| {
            t.pairing_hint = Some(256 | 16);
            t.pairing_instruction = Some("10".into());
        }),
        Err(MatterTxtError::PairingInstruction)
    );
    assert_eq!(
        check(&|t| t.pairing_instruction = Some("x".repeat(129))),
        Err(MatterTxtError::PairingInstruction)
    );
    // JF needs VP and a Table 6 combination.
    assert_eq!(
        check(&|t| t.joint_fabric = Some(1)),
        Err(MatterTxtError::JointFabric)
    );
    let vp = Some(VendorProduct {
        vendor_id: 123,
        product_id: None,
    });
    for (jf, ok) in [
        (1, true),
        (2, true),
        (6, true),
        (14, true),
        (3, false),
        (4, false),
        (10, false),
        (0, false),
    ] {
        let r = check(&|t| {
            t.vendor_product = vp;
            t.joint_fabric = Some(jf);
        });
        assert_eq!(r.is_ok(), ok, "JF={jf}");
    }
}

/// CORE-4.3.4-001 to -011, -013, -014, -017, -018, -019: the common keys.
// req: CORE-4.3.4-001, CORE-4.3.4-002, CORE-4.3.4-003, CORE-4.3.4-004, CORE-4.3.4-005, CORE-4.3.4-006, CORE-4.3.4-007, CORE-4.3.4-008, CORE-4.3.4-009, CORE-4.3.4-010, CORE-4.3.4-011, CORE-4.3.4-013, CORE-4.3.4-014, CORE-4.3.4-015, CORE-4.3.4-017, CORE-4.3.4-018, CORE-4.3.4-019, CORE-4.3.4-012, CORE-4.3.4-016, CORE-4.3.4-020, CORE-4.3.4-021
#[test]
fn common_keys() {
    let mrp = MrpParameters {
        idle_interval: Duration::from_millis(5300),
        active_interval: Duration::from_millis(1250),
        active_threshold: Duration::from_millis(1250),
    };
    let op = OperationalTxt {
        common: CommonTxt {
            long_idle_time: Some(true),
            ..CommonTxt::from_mrp(&mrp)
        },
        transports: transport::RESERVED | transport::TCP_CLIENT | transport::TCP_SERVER,
        incomplete_commissioning: None,
    };
    let txt = op.to_txt().unwrap();
    assert_eq!(
        text(&txt),
        ["SII=5300", "SAI=1250", "SAT=1250", "ICD=1", "T=6"]
    );
    let back = OperationalTxt::parse(&txt);
    assert_eq!(back.common.mrp(), mrp);
    assert_eq!(back.transports, 6);

    // Absent or invalid values give the defaults; bit 0 of T is ignored.
    let r = OperationalTxt::parse(&strings(&[
        "SII=3600001",
        "SAI=0300",
        "SAT=65536",
        "T=1",
        "ICD=2",
    ]));
    assert_eq!(r.common.mrp(), MrpParameters::default());
    assert_eq!(r.transports, 0);
    assert_eq!(r.common.long_idle_time, None);
    let r = OperationalTxt::parse(&strings(&["SII=3600000", "SAT=65535"]));
    assert_eq!(r.common.idle_interval_ms, Some(3_600_000));
    assert_eq!(r.common.active_threshold_ms, Some(65_535));

    // Out-of-range values are refused when publishing.
    let c = CommonTxt {
        active_threshold_ms: Some(65_536),
        ..Default::default()
    };
    assert_eq!(
        OperationalTxt {
            common: c,
            ..Default::default()
        }
        .to_txt(),
        Err(MatterTxtError::Mrp)
    );
    // T belongs to Operational Discovery only: the commissionable and
    // commissioner records neither send nor read it. TXT values are data
    // the caller treats as hints; nothing here acts on them.
    let c = CommissionableTxt::parse(&strings(&["D=1", "T=6"]));
    assert!(
        !text(
            &CommissionableTxt {
                discriminator: Some(1),
                ..c
            }
            .to_txt()
            .unwrap()
        )
        .iter()
        .any(|k| k.starts_with("T="))
    );
    assert!(
        !text(&CommissionerTxt::parse(&strings(&["T=6"])).to_txt().unwrap())
            .iter()
            .any(|k| k.starts_with("T="))
    );
    // T is omitted when only MRP is supported, and the record may be
    // empty (4.3.2.6).
    assert!(OperationalTxt::default().to_txt().unwrap().is_empty());
}

/// CORE-4.3.2.7-001: IC=1 with the `_IC` subtype; IC=0 without it
/// (CORE-4.3.2.7-002).
// req: CORE-4.3.2.7-001, CORE-4.3.2.7-002, CORE-4.3.2.6-002
#[test]
fn incomplete_commissioning() {
    let mut t = OperationalTxt {
        incomplete_commissioning: Some(true),
        ..Default::default()
    };
    assert_eq!(t.subtypes(0x1234), ["_I0000000000001234", "_IC"]);
    assert_eq!(text(&t.to_txt().unwrap()), ["IC=1"]);
    t.incomplete_commissioning = Some(false);
    assert_eq!(t.subtypes(0x1234), ["_I0000000000001234"]);
    assert_eq!(text(&t.to_txt().unwrap()), ["IC=0"]);
    assert_eq!(
        OperationalTxt::parse(&strings(&["IC=5"])).incomplete_commissioning,
        None
    );
}

/// 4.3.3: the Commissioner record, after the example of 4.3.3.1, and
/// CORE-4.3.3-008/009 for CP.
// req: CORE-4.3.3-008, CORE-4.3.3-009, CORE-4.3.3-010, CORE-4.3.3-001, CORE-4.3.3-004
#[test]
fn commissioner_record() {
    let t = CommissionerTxt {
        vendor_product: Some(VendorProduct {
            vendor_id: 123,
            product_id: Some(456),
        }),
        device_type: Some(35),
        device_name: Some("Living Room TV".into()),
        commissioner_passcode: false,
        common: CommonTxt::default(),
    };
    assert_eq!(
        text(&t.to_txt().unwrap()),
        ["VP=123+456", "DT=35", "DN=Living Room TV"]
    );
    assert_eq!(t.subtypes(), ["_T35"]);
    assert_eq!(CommissionerTxt::parse(&t.to_txt().unwrap()), t);
    assert!(CommissionerTxt::parse(&strings(&["CP=1"])).commissioner_passcode);
    assert_eq!(
        service_name(COMMISSIONER_SERVICE).to_string(),
        "_matterd._udp.local"
    );
    assert!(!CommissionerTxt::parse(&strings(&["CP=2"])).commissioner_passcode);
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// CORE-5.4.2.3.3-013, -014, -017: the Rotating Device Identifier
/// Algorithm as 5.4.2.4.4.1 defines it, with Crypto_KDF (HKDF-SHA256).
/// The expected values come from an independent HKDF computation.
/// connectedhomeip v1.6.1.0 computes a different value
/// (`counter ‖ last 16 octets of SHA-256(uniqueId ‖ counter)`): see
/// the development notes.
// req: CORE-5.4.2.3.3-007, CORE-5.4.2.3.3-008, CORE-5.4.2.3.3-009, CORE-5.4.2.3.3-011, CORE-5.4.2.3.3-012, CORE-5.4.2.3.3-013, CORE-5.4.2.3.3-014
#[test]
fn rotating_device_id_vectors() {
    let uid = hex("00112233445566778899aabbccddeeff");
    assert_eq!(
        rotating_device_id(&uid, 10).unwrap().to_vec(),
        hex("0A00C350BE89881C0D7561932DA306A0B2C8")
    );
    assert_eq!(
        rotating_device_id(&uid, 0xffff).unwrap().to_vec(),
        hex("FFFF01A1AF52D7464FEB08052A6FCF56DFE2")
    );
    // A unique ID shorter than 128 bits is refused.
    assert_eq!(rotating_device_id(&uid[..15], 1), None);
    // Different counters, unrelated identifiers (CORE-5.4.2.3.3-010).
    assert_ne!(
        rotating_device_id(&uid, 1).unwrap()[2..],
        rotating_device_id(&uid, 2).unwrap()[2..]
    );
}

/// CORE-5.4.2.3.3-003, -004, -005 and the example of 5.4.2.4.4.2, with
/// the encoding connectedhomeip v1.6.1.0 tests for the same identifier
/// octets.
// req: CORE-5.4.2.3.3-003, CORE-5.4.2.3.3-004, CORE-5.4.2.3.3-005
#[test]
fn extended_data_tlv() {
    let rid = hex("0A00D00561E77A68A9FD975057375B9283A8");
    let e = extended_data(Some(&rid));
    assert_eq!(e, hex("153000120A00D00561E77A68A9FD975057375B9283A818"));
    assert_eq!(parse_extended_data(&e), Some(rid));
    assert_eq!(extended_data(None), hex("1518"));
    assert_eq!(parse_extended_data(&hex("1518")), None);
    // A list rather than a structure is not Extended Data.
    assert_eq!(parse_extended_data(&hex("1718")), None);
}

/// Table 5: the PI value a PH bit needs, in the form the bit sets, with
/// the spec's own examples.
// req: CORE-4.3.1.11-003, CORE-4.3.1.11-006, CORE-4.3.1.11-007, CORE-4.3.1.11-008, CORE-4.3.1.11-009, CORE-4.3.1.11-010, CORE-4.3.1.11-011, CORE-4.3.1.11-012, CORE-4.3.1.11-013, CORE-4.3.1.11-014, CORE-4.3.1.11-015, CORE-4.3.1.12-003
#[test]
fn pairing_instruction_forms() {
    let check = |ph: u32, pi: &str| {
        CommissionableTxt {
            discriminator: Some(1),
            pairing_hint: Some(ph),
            pairing_instruction: Some(pi.into()),
            ..Default::default()
        }
        .to_txt()
        .is_ok()
    };
    // Bit 4: a custom instruction, any text.
    assert!(check(1 << 4, "Hold the knob for ten seconds"));
    // Bits needing N.
    for bit in [8, 10, 12, 15, 17, 19] {
        assert!(check(1 << bit, "10"), "bit {bit}");
        assert!(!check(1 << bit, "ten"), "bit {bit}");
        assert!(!check(1 << bit, "010"), "bit {bit}");
    }
    // Bit 20: N,X,Y,Z.
    assert!(check(1 << 20, "5,1,10,3"));
    assert!(check(1 << 20, "8,0,20,0"));
    assert!(!check(1 << 20, "5,1,10"));
    assert!(!check(1 << 20, "5, 1,10,3"));
    // Bit 21: N,Z or N,Z,A.
    for ok in ["10,3", "5,,0x46", "5,,0x01&0x02", "5,,0x01|0x02", "5,3,"] {
        assert!(check(1 << 21, ok), "{ok}");
    }
    for bad in ["10", ",3", "5,,46", "5,,0x146", "5,1,0x01+0x02"] {
        assert!(!check(1 << 21, bad), "{bad}");
    }
    // Bit 22: X,Y,Z,M[,N].
    for ok in [
        "1,2,3,yellow,ON",
        "0,0,0,sequence",
        "1,2,3,cool white,OFF",
        ",,,red",
    ] {
        assert!(check(1 << 22, ok), "{ok}");
    }
    for bad in ["1,2,3", "1,2,3,red,DIM", "1,2,3,red!"] {
        assert!(!check(1 << 22, bad), "{bad}");
    }
    // An optional bit's PI (a light colour) is free text, and alongside a
    // mandatory bit the PI follows the mandatory bit's form.
    assert!(check(1 << 9, "blue"));
    assert!(check(1 << 9 | 1 << 8, "10"));
    assert!(!check(1 << 9 | 1 << 8, "blue"));
}
