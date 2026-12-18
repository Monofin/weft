//! Known-answer tests for the chapter 3 primitives, against NIST CAVP
//! vector files (trimmed copies in `tests/vectors`) and RFC test cases.

use weft_crypto::{
    Drbg, Error, KeyPair, PbkdfParams, PublicKey, Signature, SymmetricKey, aead_decrypt,
    aead_encrypt, hash, hmac, kdf, pbkdf, privacy_decrypt, privacy_encrypt,
};

fn hex(s: &str) -> Vec<u8> {
    let s = s.trim();
    assert!(s.len().is_multiple_of(2), "odd hex length: {s}");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// One record of a CAVP response file: the `[...]` header fields in force
/// and the `name = value` lines, in order (names can repeat).
struct Record {
    header: Vec<(String, String)>,
    fields: Vec<(String, String)>,
}

impl Record {
    fn get<'a>(&'a self, name: &'a str) -> &'a str {
        self.all(name)
            .next()
            .unwrap_or_else(|| panic!("no field {name}"))
    }
    fn all<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> + 'a {
        self.fields
            .iter()
            .filter(move |(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }
    fn header(&self, name: &str) -> &str {
        self.header
            .iter()
            .rev()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
            .unwrap()
    }
}

fn records(text: &str) -> Vec<Record> {
    let mut out = Vec::new();
    let mut header: Vec<(String, String)> = Vec::new();
    let mut fields = Vec::new();
    let mut flush = |fields: &mut Vec<(String, String)>, header: &Vec<(String, String)>| {
        if !fields.is_empty() {
            out.push(Record {
                header: header.clone(),
                fields: std::mem::take(fields),
            });
        }
    };
    for line in text.lines().map(str::trim) {
        if line.starts_with('#') {
            continue;
        }
        if line.is_empty() {
            flush(&mut fields, &header);
        } else if let Some(h) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            flush(&mut fields, &header);
            for part in h.split(',') {
                let (k, v) = part.split_once('=').unwrap_or((part, ""));
                header.push((k.trim().to_string(), v.trim().to_string()));
            }
        } else if let Some((k, v)) = line.split_once('=') {
            fields.push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    flush(&mut fields, &header);
    out
}

fn vectors(name: &str) -> Vec<Record> {
    let path = format!("{}/tests/vectors/{name}", env!("CARGO_MANIFEST_DIR"));
    records(&std::fs::read_to_string(path).unwrap())
}

// req: CORE-3.1-002
#[test]
fn hmac_drbg_cavp_no_reseed() {
    let mut n = 0;
    for r in vectors("hmac_drbg_sha256_nr.rsp") {
        let mut d = Drbg::instantiate(
            &hex(r.get("EntropyInput")),
            &hex(r.get("Nonce")),
            &hex(r.get("PersonalizationString")),
        );
        let want = hex(r.get("ReturnedBits"));
        let mut out = vec![0u8; want.len()];
        for add in r.all("AdditionalInput") {
            d.generate(&mut out, &hex(add));
        }
        assert_eq!(out, want, "count {}", r.get("COUNT"));
        n += 1;
    }
    assert_eq!(n, 240);
}

// req: CORE-3.1-002, CORE-3.1-003
#[test]
fn hmac_drbg_cavp_with_reseed() {
    let mut n = 0;
    for r in vectors("hmac_drbg_sha256_prf.rsp") {
        let mut d = Drbg::instantiate(
            &hex(r.get("EntropyInput")),
            &hex(r.get("Nonce")),
            &hex(r.get("PersonalizationString")),
        );
        d.reseed_with(
            &hex(r.get("EntropyInputReseed")),
            &hex(r.get("AdditionalInputReseed")),
        );
        let want = hex(r.get("ReturnedBits"));
        let mut out = vec![0u8; want.len()];
        for add in r.all("AdditionalInput") {
            d.generate(&mut out, &hex(add));
        }
        assert_eq!(out, want, "count {}", r.get("COUNT"));
        n += 1;
    }
    assert_eq!(n, 240);
}

// req: CORE-3.3-001
#[test]
fn sha256_fips180_abc() {
    assert_eq!(
        hash(b"abc").to_vec(),
        hex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
    );
}

// req: CORE-3.4-001
#[test]
fn hmac_rfc4231_case2() {
    assert_eq!(
        hmac(b"Jefe", b"what do ya want for nothing?").to_vec(),
        hex("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843")
    );
}

// req: CORE-3.8-001, CORE-3.8-002, CORE-3.8-003
#[test]
fn hkdf_rfc5869_case1() {
    let mut okm = [0u8; 42];
    kdf(
        &[0x0b; 22],
        &hex("000102030405060708090a0b0c"),
        &hex("f0f1f2f3f4f5f6f7f8f9"),
        &mut okm,
    )
    .unwrap();
    assert_eq!(
        okm.to_vec(),
        hex("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865")
    );
}

// req: CORE-3.9-001, CORE-13.3-003, CORE-13.3-004
#[test]
fn pbkdf2_sha256_known_answer_and_ranges() {
    let mut dk = [0u8; 32];
    pbkdf(b"password", b"salt", 1, &mut dk);
    assert_eq!(
        dk.to_vec(),
        hex("120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b")
    );

    let ok = |iterations, salt_len| {
        PbkdfParams {
            iterations,
            salt: vec![0; salt_len],
        }
        .validate()
    };
    assert_eq!(ok(1000, 16), Ok(()));
    assert_eq!(ok(100_000, 32), Ok(()));
    assert_eq!(ok(999, 16), Err(Error::InvalidPbkdfParams));
    assert_eq!(ok(100_001, 16), Err(Error::InvalidPbkdfParams));
    assert_eq!(ok(1000, 15), Err(Error::InvalidPbkdfParams));
    assert_eq!(ok(1000, 33), Err(Error::InvalidPbkdfParams));
}

// req: CORE-3.5.1-001
#[test]
fn ecc_public_key_validation_cavp() {
    let mut n = 0;
    for r in vectors("pkv_p256.rsp") {
        let mut sec1 = vec![0x04];
        let (x, y) = (r.get("Qx"), r.get("Qy"));
        // Out-of-range coordinates appear with an extra digit; an odd-length
        // field cannot be a valid 32-byte coordinate.
        let valid = if x.len() % 2 == 0 && y.len() % 2 == 0 {
            sec1.extend(hex(x));
            sec1.extend(hex(y));
            PublicKey::from_sec1(&sec1).is_ok()
        } else {
            false
        };
        assert_eq!(valid, r.get("Result").starts_with('P'), "Qx {x}");
        n += 1;
    }
    assert_eq!(n, 12);
}

// req: CORE-3.5.3.2-001
#[test]
fn ecdsa_sigver_cavp() {
    let mut n = 0;
    for r in vectors("sigver_p256_sha256.rsp") {
        let mut sec1 = vec![0x04];
        sec1.extend(hex(r.get("Qx")));
        sec1.extend(hex(r.get("Qy")));
        let mut sig = [0u8; 64];
        sig[..32].copy_from_slice(&hex(r.get("R")));
        sig[32..].copy_from_slice(&hex(r.get("S")));
        let ok = PublicKey::from_sec1(&sec1)
            .and_then(|k| k.verify(&hex(r.get("Msg")), &Signature(sig)))
            .is_ok();
        assert_eq!(ok, r.get("Result").starts_with('P'), "Qx {}", r.get("Qx"));
        n += 1;
    }
    assert_eq!(n, 15);
}

// Keys and signature randomness come from the DRBG.
// req: CORE-3.1-001, CORE-3.5.2-001, CORE-3.5.3.1-001, CORE-3.5.3.2-001, CORE-13.6.1-005
#[test]
fn ecdsa_sign_verify_round_trip() {
    let mut drbg = Drbg::new(b"weft-crypto test");
    let kp = KeyPair::generate(&mut drbg);
    let sig = kp.sign(&mut drbg, b"message");
    assert_eq!(kp.public_key().verify(b"message", &sig), Ok(()));
    assert_eq!(
        kp.public_key().verify(b"messagf", &sig),
        Err(Error::BadSignature)
    );
    let again = KeyPair::from_private_bytes(&kp.private_bytes()[..]).unwrap();
    assert_eq!(again.public_key(), kp.public_key());
    assert_eq!(kp.public_key().to_uncompressed()[0], 0x04);
}

// req: CORE-3.5.4-001
#[test]
fn ecdh_cavp() {
    let mut n = 0;
    for r in vectors("ecccdh_p256.txt") {
        let kp = KeyPair::from_private_bytes(&hex(r.get("dIUT"))).unwrap();
        let mut mine = vec![0x04];
        mine.extend(hex(r.get("QIUTx")));
        mine.extend(hex(r.get("QIUTy")));
        assert_eq!(kp.public_key().to_uncompressed().to_vec(), mine);
        let mut theirs = vec![0x04];
        theirs.extend(hex(r.get("QCAVSx")));
        theirs.extend(hex(r.get("QCAVSy")));
        let z = kp.ecdh(&PublicKey::from_sec1(&theirs).unwrap());
        assert_eq!(z.to_vec(), hex(r.get("ZIUT")), "count {}", r.get("COUNT"));
        n += 1;
    }
    assert_eq!(n, 25);
}

// req: CORE-3.6-002, CORE-3.6-003, CORE-3.6-004, CORE-3.6-005, CORE-3.6-006, CORE-3.6.1-001, CORE-3.6.2-001
#[test]
fn aes_ccm_cavp_dvpt() {
    let recs = vectors("ccm_dvpt128_n13_t16.rsp");
    let mut key = None;
    let mut n = 0;
    for r in &recs {
        if r.fields.len() == 1 && r.fields[0].0 == "Key" {
            key = Some(SymmetricKey(hex(r.get("Key")).try_into().unwrap()));
            continue;
        }
        let key = key.as_ref().unwrap();
        let alen: usize = r.header("Alen").parse().unwrap();
        let plen: usize = r.header("Plen").parse().unwrap();
        let aad = if alen == 0 {
            vec![]
        } else {
            hex(r.get("Adata"))
        };
        let nonce: [u8; 13] = hex(r.get("Nonce")).try_into().unwrap();
        let ct = hex(r.get("CT"));
        let got = aead_decrypt(key, &ct, &aad, &nonce);
        if r.get("Result").starts_with("Pass") {
            let pt = if plen == 0 {
                vec![]
            } else {
                hex(r.get("Payload"))
            };
            assert_eq!(got.as_deref(), Ok(&pt[..]), "count {}", r.get("Count"));
            assert_eq!(aead_encrypt(key, &pt, &aad, &nonce), ct);
        } else {
            assert_eq!(
                got,
                Err(Error::AuthenticationFailed),
                "count {}",
                r.get("Count")
            );
        }
        n += 1;
    }
    assert_eq!(n, 60);
}

// The privacy keystream is the CCM payload keystream for the same key and
// nonce: Ctr_1, Ctr_2, ... with q = 2 (see the development notes).
// req: CORE-3.7-001, CORE-3.7-002, CORE-3.7.1-001, CORE-3.7.2-001
#[test]
fn privacy_matches_ccm_payload_keystream() {
    let key = SymmetricKey(hex("19ebfde2d5468ba0a3031bde629b11fd").try_into().unwrap());
    let nonce: [u8; 13] = hex("5a8aa485c316e9403aff859fbb").try_into().unwrap();
    let msg: Vec<u8> = (0..100u8).collect();
    let ccm = aead_encrypt(&key, &msg, b"", &nonce);
    let priv_ct = privacy_encrypt(&key, &msg, &nonce);
    assert_eq!(priv_ct, ccm[..msg.len()]);
    assert_eq!(privacy_decrypt(&key, &priv_ct, &nonce), msg);
}

// Crypto_TRNG (the OS entropy source) is reached only from the DRBG.
// req: CORE-3-001, CORE-3.2-001
#[test]
fn trng_only_inside_drbg() {
    let src = format!("{}/src", env!("CARGO_MANIFEST_DIR"));
    for entry in std::fs::read_dir(src).unwrap() {
        let path = entry.unwrap().path();
        let text = std::fs::read_to_string(&path).unwrap();
        if path.file_name().unwrap() != "drbg.rs" {
            assert!(
                !text.contains("getrandom"),
                "{} uses the TRNG directly",
                path.display()
            );
        }
    }
}
