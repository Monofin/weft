//! The Onboarding Payload (5.1).

use rqrr::PreparedImage;
use weft_crypto::spake2p::{ProverValues, VerifierValues};
use weft_crypto::{Drbg, PbkdfParams};
use weft_onboarding::{
    Capabilities, CommissioningFlow, Discriminator, Error, Extensions, ManualCode, ManualFlow,
    Passcode, Payload, SerialNumber, base38, check_digit, concat_qr, nfc, parse_qr, qr,
    verhoeff_valid,
};
use weft_tlv::{Element, Tag, Value};

fn payload(flow: CommissioningFlow) -> Payload {
    Payload {
        vendor_id: 0xFFF1,
        product_id: 0x8000,
        flow,
        capabilities: Capabilities::BLE,
        discriminator: Discriminator::new(3840).unwrap(),
        passcode: Passcode::new(20202021).unwrap(),
        extensions: Extensions::default(),
    }
}

fn drbg() -> Drbg {
    Drbg::instantiate(&[7; 32], &[9; 16], b"onboarding")
}

/// Reads `width` bits starting at bit `pos`, least significant first.
fn bits(data: &[u8], pos: usize, width: usize) -> u64 {
    (0..width).fold(0, |v, i| {
        let p = pos + i;
        v | (u64::from(data[p / 8] >> (p % 8) & 1) << i)
    })
}

// req: CORE-5.1.3.1-001, CORE-5.1.3.1-002, CORE-5.1.3.1-003, CORE-5.1.3.1-004, CORE-5.1.1.1-001, CORE-5.1.1.2-001, CORE-5.1.1.3-001, CORE-5.1.1.4-001, CORE-5.1.1.5-001, CORE-5.1.1.6-001
#[test]
fn the_packed_structure_follows_table_59() {
    let mut p = payload(CommissioningFlow::Custom);
    p.capabilities = Capabilities::ON_NETWORK | Capabilities::NFC;
    p.discriminator = Discriminator::new(0xABC).unwrap();
    p.passcode = Passcode::new(0x5F5_E0FE).unwrap();
    let b = p.pack().unwrap();
    assert_eq!(b.len(), 11, "84 bits padded to 88");
    assert_eq!(bits(&b, 0, 3), 0, "version 000");
    assert_eq!(bits(&b, 3, 16), 0xFFF1);
    assert_eq!(bits(&b, 19, 16), 0x8000);
    assert_eq!(bits(&b, 35, 2), 2, "custom flow");
    assert_eq!(bits(&b, 37, 8), 0b0001_0100);
    assert_eq!(bits(&b, 45, 12), 0xABC);
    assert_eq!(bits(&b, 57, 27), 0x5F5_E0FE);
    assert_eq!(bits(&b, 84, 4), 0, "zero padding");
    // Table 58: version in bits 0..2 of byte 0, the Vendor ID from bit 3.
    assert_eq!(b[0] & 0x7, 0);
    assert_eq!(b[0] >> 3, (0xFFF1u16 & 0x1F) as u8);
    assert_eq!(Payload::unpack(&b).unwrap(), p);
}

// req: CORE-5.1.1.1-001
#[test]
fn only_version_zero_is_read() {
    let mut b = payload(CommissioningFlow::Standard).pack().unwrap();
    b[0] |= 1;
    assert_eq!(Payload::unpack(&b), Err(Error::Version));
    assert_eq!(ManualCode::parse("84970112332"), Err(Error::Version));
}

// req: CORE-5.1.1.3-001
#[test]
fn the_reserved_flow_value_is_rejected() {
    let mut b = payload(CommissioningFlow::Standard).pack().unwrap();
    b[4] |= 0b0001_1000;
    assert_eq!(Payload::unpack(&b), Err(Error::Flow));
}

// req: CORE-5.1.3.1-005, CORE-5.1.3.1-006, CORE-5.1.3.1-007
#[test]
fn reserved_and_provisional_capability_bits_stay_clear() {
    let c = Capabilities::from_bits(0xFF);
    assert_eq!(c.bits(), 0b0001_1110, "bits 0, 5, 6 and 7 are dropped");
    let mut p = payload(CommissioningFlow::Standard);
    p.capabilities = c;
    let b = p.pack().unwrap();
    assert_eq!(bits(&b, 37, 8), 0b0001_1110);
    let mut raw = b.clone();
    for bit in [37, 42, 43, 44] {
        raw[bit / 8] |= 1 << (bit % 8);
    }
    assert_eq!(
        Payload::unpack(&raw).unwrap().capabilities.bits(),
        0b0001_1110
    );
    assert!(c.contains(Capabilities::BLE | Capabilities::WIFI_PAF));
}

// req: CORE-5.1.3.1-008, CORE-5.1.3.1-009
#[test]
fn base38_chunks_and_remainders() {
    // 3 bytes make 5 characters, least significant first.
    assert_eq!(base38::encode(&[0, 0, 0]), "00000");
    assert_eq!(base38::encode(&[1, 0, 0]), "10000");
    assert_eq!(base38::encode(&[38, 0, 0]), "01000");
    assert_eq!(base38::encode(&[0xFF, 0xFF, 0xFF]), "PLS18");
    // 2 remaining bytes make 4 characters, 1 remaining byte makes 2.
    assert_eq!(base38::encode(&[0xFF, 0xFF]), "NE71");
    assert_eq!(base38::encode(&[0xFF]), "R6");
    assert_eq!(base38::encode(&[1, 2, 3, 4]).len(), 7);
    for len in 0..12 {
        let data: Vec<u8> = (0..len).map(|i| (i * 37 + 11) as u8).collect();
        assert_eq!(base38::decode(&base38::encode(&data)).unwrap(), data);
    }
    // Lengths 1 and 3 modulo 5, characters outside the alphabet and
    // chunks too large for their bytes are rejected.
    assert_eq!(base38::decode("0"), Err(Error::Base38));
    assert_eq!(base38::decode("000"), Err(Error::Base38));
    assert_eq!(base38::decode("00:"), Err(Error::Base38));
    assert_eq!(base38::decode("a0"), Err(Error::Base38));
    assert_eq!(base38::decode("..."), Err(Error::Base38));
    assert_eq!(
        base38::decode("S6"),
        Err(Error::Base38),
        "256 in a 1-byte chunk"
    );
    assert_eq!(base38::decode("....."), Err(Error::Base38));
}

// req: CORE-5.1.3.1-001, CORE-5.1.3.1-008, CORE-5.1.3.1-009
#[test]
fn qr_strings_match_known_payloads() {
    let p = payload(CommissioningFlow::Standard);
    let s = p.to_qr_string().unwrap();
    assert_eq!(s, "MT:Y.K9042C00KA0648G00");
    assert_eq!(s.len(), 22, "3 prefix + 19 Base-38 characters");
    assert_eq!(parse_qr(&s).unwrap(), vec![p.clone()]);
    // The same payload with the TLV of 5.1.5.3's first example; the string
    // chip-tool v1.6.1.0 generates for it agrees.
    let tlv = [
        0x15, 0x2C, 0x81, 0x06, 0x56, 0x65, 0x6E, 0x64, 0x6F, 0x72, 0x2C, 0x00, 0x0A, 0x31, 0x32,
        0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x30, 0x18,
    ];
    let mut packed = p.pack().unwrap();
    packed.extend_from_slice(&tlv);
    let with_tlv = format!("MT:{}", base38::encode(&packed));
    assert_eq!(
        with_tlv,
        "MT:Y.K9042C00KA064IJ3P008T706CWH3GOPM3IXZB0DK5N1K8SQ1RYCU1-A40"
    );
    let back = &parse_qr(&with_tlv).unwrap()[0];
    assert_eq!(
        back.extensions.serial_number,
        Some(SerialNumber::Text("1234567890".into()))
    );
    assert_eq!(
        back.extensions.vendor,
        vec![Element::new(
            Tag::Context(0x81),
            Value::Utf8("Vendor".into())
        )]
    );
    assert_eq!(parse_qr("XT:Y.K9042C00KA0648G00"), Err(Error::Prefix));
}

// req: CORE-5.1.1.6-002, CORE-5.1.7.1-001, CORE-5.1.1.6-001
#[test]
fn passcodes_are_range_checked_and_trivial_ones_refused() {
    assert!(Passcode::new(1).is_ok());
    assert!(Passcode::new(99_999_998).is_ok());
    for bad in [
        0,
        99_999_999,
        0x5F5_E0FF,
        0x07FF_FFFF,
        11_111_111,
        22_222_222,
        33_333_333,
        44_444_444,
        55_555_555,
        66_666_666,
        77_777_777,
        88_888_888,
        12_345_678,
        87_654_321,
    ] {
        assert_eq!(Passcode::new(bad), Err(Error::Passcode), "{bad}");
    }
    // PASE refuses them on both sides.
    let params = PbkdfParams {
        iterations: 1000,
        salt: vec![0x53; 16],
    };
    for bad in [0, 12_345_678, 87_654_321, 99_999_999, 100_000_000] {
        assert!(ProverValues::derive(bad, &params).is_err());
        assert!(VerifierValues::derive(bad, &params).is_err());
    }
    assert!(VerifierValues::derive(20202021, &params).is_ok());
    // A packed payload carrying an invalid passcode does not parse.
    let mut b = payload(CommissioningFlow::Standard).pack().unwrap();
    for bit in 57..84 {
        b[bit / 8] &= !(1 << (bit % 8));
    }
    assert_eq!(Payload::unpack(&b), Err(Error::Passcode));
    assert_eq!(
        format!("{:?}", Passcode::new(20202021).unwrap()),
        "Passcode(..)"
    );
}

// req: CORE-5.1.7-001, CORE-5.1.7-002, CORE-5.1.7-003, CORE-5.1.7-007, CORE-5.1.7-008
#[test]
fn generated_passcodes_come_from_27_random_bits() {
    // Generation takes nothing but the DRBG, so no device information can
    // go into it; equal DRBG states give equal passcodes and the values
    // spread over the 27-bit range.
    let (mut a, mut b) = (drbg(), drbg());
    let xs: Vec<u32> = (0..2000)
        .map(|_| Passcode::generate(&mut a).value())
        .collect();
    let ys: Vec<u32> = (0..2000)
        .map(|_| Passcode::generate(&mut b).value())
        .collect();
    assert_eq!(xs, ys);
    assert!(xs.iter().all(|&x| Passcode::new(x).is_ok()));
    let mut sorted = xs.clone();
    sorted.sort();
    sorted.dedup();
    assert!(sorted.len() > 1990, "values repeat");
    assert!(xs.iter().any(|&x| x >= 1 << 26), "the top bit is used");
    assert!(xs.iter().all(|&x| x < 1 << 27));
    let mut os = Drbg::new(b"passcode");
    assert_ne!(Passcode::generate(&mut os), Passcode::generate(&mut os));
}

// req: CORE-5.1.1.5-001, CORE-5.1.1.5-002, CORE-5.1.1.5-003
#[test]
fn discriminators_are_12_bits_random_or_sequential() {
    assert!(Discriminator::new(0xFFF).is_ok());
    assert_eq!(Discriminator::new(0x1000), Err(Error::Discriminator));
    let mut d = drbg();
    let xs: Vec<u16> = (0..64)
        .map(|_| Discriminator::random(&mut d).value())
        .collect();
    assert!(xs.iter().all(|&x| x <= 0xFFF));
    let mut u = xs.clone();
    u.sort();
    u.dedup();
    assert!(u.len() > 50, "random discriminators differ");
    let seq: Vec<u16> = Discriminator::sequence(Discriminator::new(0xFFE).unwrap(), 4)
        .map(Discriminator::value)
        .collect();
    assert_eq!(seq, [0xFFE, 0xFFF, 0x000, 0x001]);
    assert_eq!(Discriminator::new(0xF00).unwrap().short(), 0xF);
}

// req: CORE-5.1.3.2-002
#[test]
fn one_products_qr_string_stays_within_255_characters() {
    let mut p = payload(CommissioningFlow::Standard);
    // 22 + 5 * TLV chunks: a 3 byte header plus the vendor string.
    let fit = |n: usize| {
        let mut p = p.clone();
        p.extensions.vendor = vec![Element::new(Tag::Context(0x80), Value::Bytes(vec![0; n]))];
        p.to_qr_string().map(|s| s.len())
    };
    let longest = (0..200).filter_map(|n| fit(n).ok()).max().unwrap();
    assert!(longest <= 255 && longest > 245, "{longest}");
    assert_eq!(fit(200), Err(Error::TooLong));
    // Concatenation may exceed it in total, but not per product.
    p.extensions.vendor = vec![Element::new(Tag::Context(0x80), Value::Bytes(vec![0; 100]))];
    let all = concat_qr(&[p.clone(), p.clone()]).unwrap();
    assert!(all.len() > 255);
    p.extensions.vendor = vec![Element::new(Tag::Context(0x80), Value::Bytes(vec![0; 200]))];
    assert_eq!(concat_qr(&[p]), Err(Error::TooLong));
}

// req: CORE-5.1.6-001
#[test]
fn concatenated_payloads_parse_in_order() {
    let ps: Vec<Payload> = (0..4)
        .map(|i| {
            let mut p = payload(CommissioningFlow::Standard);
            p.discriminator = Discriminator::new(100 + i).unwrap();
            p
        })
        .collect();
    let s = concat_qr(&ps).unwrap();
    assert_eq!(s.matches('*').count(), 3);
    assert!(s.starts_with("MT:") && s.matches("MT:").count() == 1);
    assert_eq!(parse_qr(&s).unwrap(), ps);
    assert!(parse_qr("MT:Y.K9042C00KA0648G00*").is_err());
}

// req: CORE-5.1.3.2-001, CORE-5.1.3.2-003
#[test]
fn the_qr_symbol_is_alphanumeric_at_level_m() {
    let p = payload(CommissioningFlow::Standard);
    let s = p.to_qr_string().unwrap();
    let sym = qr::render(&s).unwrap();
    // 22 characters need version 2 at level M (5.1.3.2).
    assert_eq!(sym.version, 2);
    assert_eq!(sym.width, 25);
    let read = |sym: &qr::Symbol| {
        // Draw with a 4-module quiet zone and 4 pixels a module.
        let side = (sym.width + 8) * 4;
        let mut img = PreparedImage::prepare_from_bitmap(side, side, |x, y| {
            let (mx, my) = (x / 4, y / 4);
            (4..sym.width + 4).contains(&mx)
                && (4..sym.width + 4).contains(&my)
                && sym.dark(mx - 4, my - 4)
        });
        let grids = img.detect_grids();
        assert_eq!(grids.len(), 1);
        grids[0].decode().unwrap()
    };
    let (meta, text) = read(&sym);
    assert_eq!(text, s);
    assert_eq!(meta.version.0, 2);
    assert_eq!(meta.ecc_level, 0, "ECC level M");
    // 50 characters fit version 3 at M only in alphanumeric mode: byte
    // mode holds 42 there.
    let mut q = p.clone();
    q.extensions.serial_number = Some(SerialNumber::Text("ABCDEFGHIJKLMNO".into()));
    let s = q.to_qr_string().unwrap();
    assert!((43..=61).contains(&s.len()), "{}", s.len());
    let sym = qr::render(&s).unwrap();
    assert_eq!(sym.version, 3);
    assert_eq!(read(&sym).1, s);
}

// req: CORE-5.1.4.1-003, CORE-5.1.4.1-007, CORE-5.1.4.1-008, CORE-5.1.4.1-009, CORE-5.1.1.2-001
#[test]
fn the_short_manual_code_follows_table_63() {
    let m = ManualCode::from_payload(&payload(CommissioningFlow::Standard));
    assert_eq!(m.vendor_product, None);
    let s = m.encode();
    // DIGIT[1] = 0 << 2 | 0xF00 >> 10 = 3; DIGIT[2..6] = (0x300 << 6) |
    // (20202021 & 0x3FFF) = 49701; DIGIT[7..10] = 20202021 >> 14 = 1233;
    // then the Verhoeff digit. chip-tool v1.6.1.0 prints the same code.
    assert_eq!(s, "34970112332");
    assert_eq!(&s[..1], "3");
    assert_eq!(&s[1..6], "49701");
    assert_eq!(&s[6..10], "1233");
    assert_eq!(check_digit(&s[..10]), Some('2'));
    let back = ManualCode::parse(&s).unwrap();
    assert_eq!(back, m);
    assert_eq!(back.short_discriminator, 0xF);
}

// req: CORE-5.1.4.1-001, CORE-5.1.4.1-002, CORE-5.1.4.1-005, CORE-5.1.4.1-007
#[test]
fn the_long_manual_code_carries_vendor_and_product() {
    for flow in [CommissioningFlow::UserIntent, CommissioningFlow::Custom] {
        let m = ManualCode::from_payload(&payload(flow));
        assert_eq!(m.vendor_product, Some((0xFFF1, 0x8000)));
        let s = m.encode();
        assert_eq!(s.len(), 21);
        assert_eq!(
            &s[..1],
            "7",
            "VID_PID_PRESENT sets bit 2 of the first digit"
        );
        assert_eq!(&s[10..15], "65521");
        assert_eq!(&s[15..20], "32768");
        assert_eq!(s, "749701123365521327687");
        let back = ManualCode::parse(&s).unwrap();
        assert_eq!(back.flow(), ManualFlow::UserIntentOrCustom);
        assert_eq!(back, m);
    }
    // Vendor ID present without Product ID, or the wrong length for the
    // first digit, is refused.
    assert_eq!(ManualCode::parse("7497011233655213"), Err(Error::Digits));
    assert_eq!(
        ManualCode::parse("349701123326552132768"),
        Err(Error::Digits)
    );
}

// req: CORE-5.1.4.1-004
#[test]
fn an_11_digit_code_means_the_standard_flow() {
    let m = ManualCode::parse("34970112332").unwrap();
    assert_eq!(m.flow(), ManualFlow::Standard);
    assert_eq!(m.passcode, Passcode::new(20202021).unwrap());
}

// req: CORE-5.1.4.1-007
#[test]
fn the_check_digit_is_verhoeff() {
    // The classic Verhoeff example: 236 has check digit 3.
    assert_eq!(check_digit("236"), Some('3'));
    assert!(verhoeff_valid("2363"));
    assert!(!verhoeff_valid("2364"));
    assert_eq!(ManualCode::parse("34970112333"), Err(Error::CheckDigit));
    // Every single-digit error and adjacent transposition is caught.
    let s = "34970112332";
    for i in 0..s.len() {
        for d in b'0'..=b'9' {
            let mut b = s.as_bytes().to_vec();
            if b[i] == d {
                continue;
            }
            b[i] = d;
            assert!(!verhoeff_valid(core::str::from_utf8(&b).unwrap()));
        }
        if i + 1 < s.len() && s.as_bytes()[i] != s.as_bytes()[i + 1] {
            let mut b = s.as_bytes().to_vec();
            b.swap(i, i + 1);
            assert!(!verhoeff_valid(core::str::from_utf8(&b).unwrap()));
        }
    }
}

// req: CORE-5.1.4.2-003
#[test]
fn dashes_and_spaces_in_a_pasted_code_are_ignored() {
    let want = ManualCode::parse("34970112332").unwrap();
    for s in [
        "3497-011-2332",
        " 3497 011 2332 ",
        "34-97-01-12-33-2",
        "3497\t0112332",
    ] {
        assert_eq!(ManualCode::parse(s).unwrap(), want, "{s}");
    }
    assert_eq!(ManualCode::parse("3497x0112332"), Err(Error::Digits));
    assert_eq!(ManualCode::parse(""), Err(Error::Digits));
}

// req: CORE-5.1.5-001, CORE-5.1.5.1-001, CORE-5.1.5.1-002, CORE-5.1.5.2-001
#[test]
fn the_tlv_section_matches_5_1_5_3() {
    // Matter-common elements only: the exact bytes of the example.
    let x = Extensions {
        serial_number: Some(SerialNumber::Text("1234567890".into())),
        ..Extensions::default()
    };
    assert_eq!(
        x.encode().unwrap(),
        [
            0x15, 0x2C, 0x00, 0x0A, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x30,
            0x18
        ]
    );
    // The first example, manufacturer element first, decodes.
    let both = [
        0x15, 0x2C, 0x81, 0x06, 0x56, 0x65, 0x6E, 0x64, 0x6F, 0x72, 0x2C, 0x00, 0x0A, 0x31, 0x32,
        0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x30, 0x18,
    ];
    let d = Extensions::decode(&both).unwrap();
    assert_eq!(d.serial_number, x.serial_number);
    assert_eq!(d.vendor.len(), 1);
    assert_eq!(Extensions::decode(&d.encode().unwrap()).unwrap(), d);
    // Manufacturer elements must use context tags 0x80 to 0xFF.
    for tag in [Tag::Context(0x7F), Tag::CommonProfile(0x81), Tag::Anonymous] {
        let bad = Extensions {
            vendor: vec![Element::new(tag, Value::Bool(true))],
            ..Extensions::default()
        };
        assert!(matches!(bad.encode(), Err(Error::Tlv(_))));
    }
    // Not a structure, a tagged top level, a non-context member, and
    // malformed TLV are all refused.
    assert!(Extensions::decode(&[0x16, 0x18]).is_err());
    assert!(Extensions::decode(&[0x35, 0x01, 0x18]).is_err());
    assert!(Extensions::decode(&[0x15, 0x48, 0x01, 0x00, 0x18]).is_err());
    assert!(Extensions::decode(&[0x15, 0x2C, 0x00, 0x0A, 0x31]).is_err());
    // A Matter-common tag this version does not define is skipped.
    let skipped = Extensions::decode(&[0x15, 0x29, 0x05, 0x18]).unwrap();
    assert!(skipped.is_empty());
}

// req: CORE-5.1.5.2-002, CORE-5.1.5.2-001
#[test]
fn matter_common_elements_keep_their_types_and_ranges() {
    let full = Extensions {
        serial_number: Some(SerialNumber::Number(1_234_567_890_123_456_789)),
        pbkdf: Some(PbkdfParams {
            iterations: 1000,
            salt: vec![1; 32],
        }),
        number_of_devices: Some(4),
        commissioning_timeout: Some(900),
        vendor: vec![],
    };
    let b = full.encode().unwrap();
    assert_eq!(Extensions::decode(&b).unwrap(), full);
    let encode = |f: &dyn Fn(&mut Extensions)| {
        let mut x = full.clone();
        f(&mut x);
        x.encode()
    };
    assert!(encode(&|x| x.number_of_devices = Some(0)).is_err());
    assert!(encode(&|x| x.serial_number = Some(SerialNumber::Text(String::new()))).is_err());
    assert!(encode(&|x| x.serial_number = Some(SerialNumber::Text("x".repeat(33)))).is_err());
    assert!(encode(&|x| x.pbkdf.as_mut().unwrap().iterations = 999).is_err());
    assert!(encode(&|x| x.pbkdf.as_mut().unwrap().salt = vec![0; 15]).is_err());
    // Iterations and salt appear together or not at all.
    let alone = [0x15, 0x25, 0x01, 0xE8, 0x03, 0x18];
    assert!(Extensions::decode(&alone).is_err());
    // Wrong types and out-of-range counts are refused on reading.
    assert!(Extensions::decode(&[0x15, 0x24, 0x03, 0x00, 0x18]).is_err());
    assert!(Extensions::decode(&[0x15, 0x2C, 0x03, 0x01, 0x41, 0x18]).is_err());
    assert!(Extensions::decode(&[0x15, 0x2C, 0x00, 0x00, 0x18]).is_err());
}

// req: CORE-5.1.8-001, CORE-5.1.8-003, CORE-5.1.8-004, CORE-5.1.8-005
#[test]
fn the_nfc_record_follows_table_66() {
    let s = payload(CommissioningFlow::Standard).to_qr_string().unwrap();
    let m = nfc::ndef_message(&s).unwrap();
    assert_eq!(&m[..5], &[0xD1, 0x01, s.len() as u8 + 1, 0x55, 0x00]);
    assert_eq!(&m[5..], s.as_bytes());
    assert_eq!(nfc::parse_ndef_message(&m).unwrap(), s);
    assert_eq!(
        parse_qr(nfc::parse_ndef_message(&m).unwrap())
            .unwrap()
            .len(),
        1
    );
    assert_eq!(nfc::ndef_message(&"M".repeat(255)), Err(Error::TooLong));
    let mut bad = m.clone();
    bad[2] += 1;
    assert!(nfc::parse_ndef_message(&bad).is_err());
}
