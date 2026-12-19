//! Custom Commissioning Flow URLs, the Terms and Conditions file and its
//! cache, the fallback URL, and concatenated payloads.

use weft_controller::flows::{
    CachedTerms, Guidance, Returned, TcExpected, TcFileError, TcText, TermsCache, acknowledgements,
    callback_url, esf, expand_custom_flow_url, expand_fallback_url, guidance, onboarding_order,
    parse_tc_file, percent_decode, returned_payload,
};
use weft_onboarding::{
    Capabilities, CommissioningFlow, Discriminator, Extensions, Passcode, Payload, concat_qr,
};

const BASE: &str = "https://company.example/matter/custom/flows";

// req: CORE-5.7.3.1.1-001, CORE-5.7.3.1.1-004, CORE-5.7.3-009
#[test]
fn placeholders_are_substituted() {
    let url = format!("{BASE}?MTop=_&MTcu=_");
    let cb = "https://commissioner.example/cb?MTrop=_";
    let e = expand_custom_flow_url(&url, Some(cb), Some("MT:Y.K90AFN00KA064IJ3P0"));
    assert_eq!(
        e,
        format!(
            "{BASE}?MTop=MT%3AY.K90AFN00KA064IJ3P0&MTcu=https%3A%2F%2Fcommissioner.example%2Fcb%3FMTrop%3D_"
        )
    );
    assert_eq!(
        percent_decode("https%3A%2F%2Fa%3Fb%3D_"),
        Some("https://a?b=_".into())
    );
}

// req: CORE-5.7.3.1.1-003
#[test]
fn mtop_is_never_appended() {
    let url = format!("{BASE}?vid=FFF1");
    assert_eq!(expand_custom_flow_url(&url, Some("x"), Some("MT:1")), url);
    assert_eq!(expand_custom_flow_url(BASE, None, Some("MT:1")), BASE);
}

// req: CORE-5.7.3.1.1-010, CORE-5.7.3.1.1-016
#[test]
fn other_pairs_and_the_fragment_stay_in_order() {
    let url = format!("{BASE}?z=1&MTcu=_&a=2&MTop=_&m=3#frag");
    assert_eq!(
        expand_custom_flow_url(&url, Some("cb"), Some("34970112332")),
        format!("{BASE}?z=1&MTcu=cb&a=2&MTop=34970112332&m=3#frag")
    );
    // Without a way to resume from a callback, MTcu stays a placeholder.
    assert_eq!(expand_custom_flow_url(&url, None, None), url,);
    assert_eq!(
        callback_url("https://c.example/r?x=1#f", true),
        "https://c.example/r?x=1&MTrop=_#f"
    );
    assert_eq!(
        callback_url("https://c.example/r", false),
        "https://c.example/r"
    );
}

// req: CORE-5.7.3.1.1-016
#[test]
fn an_unexpanded_mtrop_means_not_ready() {
    assert_eq!(
        returned_payload("https://c.example/r?MTrop=_"),
        Returned::NotReady
    );
    assert_eq!(
        returned_payload("https://c.example/r?x=1"),
        Returned::Absent
    );
    assert_eq!(
        returned_payload("https://c.example/r?MTrop=MT%3AY.K9042C00KA0648G00"),
        Returned::Payload("MT:Y.K9042C00KA0648G00".into())
    );
}

// req: CORE-5.7.5.2-001, CORE-5.7.5.3-001
#[test]
fn fallback_url_uses_the_same_expansion() {
    let url = format!("{BASE}/fallback?MTop=_");
    assert_eq!(
        expand_fallback_url(&url, None, Some("34970112332")),
        format!("{BASE}/fallback?MTop=34970112332")
    );
}

const FILE: &str = r#"{
  "schemaVersion": 1,
  "esfRevision": 2,
  "defaultCountry": "US",
  "countryEntries": {
    "US": {
      "defaultLanguage": "en",
      "languageEntries": {
        "en": [
          {"ordinal": 0, "required": true, "title": "Terms", "text": "<p><b>Accept</b><br>these.</p>"},
          {"ordinal": 1, "required": false, "title": "<i>Privacy</i>", "text": "<p>Optional é</p>"}
        ],
        "es": [
          {"ordinal": 0, "required": true, "title": "Términos", "text": "<p>Acepte</p>"}
        ]
      }
    },
    "MX": {
      "defaultLanguage": "es",
      "languageEntries": {
        "es": [{"ordinal": 0, "required": true, "title": "T", "text": "x"}]
      }
    }
  }
}"#;

fn b64(d: &[u8]) -> String {
    const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::new();
    for ch in d.chunks(3) {
        let n = ch
            .iter()
            .enumerate()
            .fold(0u32, |a, (i, b)| a | (u32::from(*b) << (16 - 8 * i)));
        for i in 0..4 {
            if i <= ch.len() {
                s.push(A[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                s.push('=');
            }
        }
    }
    s
}

fn expected(f: &str) -> TcExpected {
    TcExpected {
        digest: b64(&weft_crypto::hash(f.as_bytes())),
        size: f.len() as u32,
        revision: 2,
    }
}

// req: CORE-5.7.4.1-001, CORE-5.7.4.1-002, CORE-5.5-020
#[test]
fn the_file_is_validated_before_use() {
    let f = parse_tc_file(FILE.as_bytes(), &expected(FILE)).unwrap();
    assert_eq!(f.esf_revision, 2);
    assert_eq!(f.texts("US", "en").len(), 2);
    assert_eq!(f.texts("US", "es")[0].title, "T\u{e9}rminos");
    // Unknown language: the country's default; unknown country: the default country.
    assert_eq!(f.texts("MX", "fr")[0].title, "T");
    assert_eq!(f.texts("FR", "de").len(), 2);
    let mut e = expected(FILE);
    e.size -= 1;
    assert_eq!(parse_tc_file(FILE.as_bytes(), &e), Err(TcFileError::Size));
    let mut e = expected(FILE);
    e.digest = b64(&[0; 32]);
    assert_eq!(parse_tc_file(FILE.as_bytes(), &e), Err(TcFileError::Digest));
    let mut e = expected(FILE);
    e.revision = 3;
    assert_eq!(
        parse_tc_file(FILE.as_bytes(), &e),
        Err(TcFileError::Revision)
    );
}

// req: CORE-5.7.4.1-002, CORE-5.7.4.1-003
#[test]
fn malformed_files_are_refused() {
    let bad_tag = FILE.replace("<br>", "<script>");
    assert_eq!(
        parse_tc_file(bad_tag.as_bytes(), &expected(&bad_tag)),
        Err(TcFileError::Markup)
    );
    let no_country = FILE.replace("\"defaultCountry\": \"US\",", "");
    assert_eq!(
        parse_tc_file(no_country.as_bytes(), &expected(&no_country)),
        Err(TcFileError::Field("defaultCountry"))
    );
    let not_json = "{\"schemaVersion\": 1,";
    assert_eq!(
        parse_tc_file(not_json.as_bytes(), &expected(not_json)),
        Err(TcFileError::Json)
    );
}

fn texts() -> Vec<TcText> {
    parse_tc_file(FILE.as_bytes(), &expected(FILE))
        .unwrap()
        .texts("US", "en")
        .to_vec()
}

// req: CORE-5.7.4.1-005, CORE-5.7.4.1-006
#[test]
fn answers_to_each_text() {
    let t = texts();
    assert_eq!(acknowledgements(&t, &[(0, true), (1, true)]), Ok(0b11));
    assert_eq!(acknowledgements(&t, &[(0, true), (1, false)]), Ok(0b01));
    assert!(acknowledgements(&t, &[(0, false), (1, true)]).is_err());
}

fn cached() -> CachedTerms {
    CachedTerms {
        vendor_id: 0xFFF1,
        product_id: 0x8000,
        revision: 2,
        digest: "d".into(),
        acknowledgements: 0b11,
        required: 0b01,
    }
}

// req: CORE-5.7.4-001, CORE-5.7.4.2-001, CORE-5.7.4.2-002
#[test]
fn reuse_follows_table_84() {
    let c = cached();
    let r = |o, pid| {
        let x = c.reuse(o, 0xFFF1, pid, 2, "d");
        (x.required, x.optional)
    };
    let same = 0x8000;
    let other = 0x8001;
    assert_eq!((r(0, same), r(0, other)), ((true, true), (true, true)));
    let b2 = esf::NO_REUSE_OPTIONAL;
    assert_eq!((r(b2, same), r(b2, other)), ((true, false), (true, false)));
    let b3 = esf::NO_REUSE_BETWEEN_PIDS;
    assert_eq!((r(b3, same), r(b3, other)), ((true, true), (false, false)));
    assert_eq!(
        (r(b2 | b3, same), r(b2 | b3, other)),
        ((true, false), (false, false))
    );
    let b1 = esf::NO_REUSE_REQUIRED;
    assert_eq!(
        (r(b1, same), r(b1 | b3, other)),
        ((false, false), (false, false))
    );
    // Never across vendors.
    let x = c.reuse(0, 0xFFF2, same, 2, "d");
    assert!(!x.required && !x.optional);
}

// req: CORE-5.7.4.2.1-001
#[test]
fn a_changed_file_is_not_the_same_terms() {
    let c = cached();
    assert!(!c.reuse(0, 0xFFF1, 0x8000, 3, "d").required);
    assert!(!c.reuse(0, 0xFFF1, 0x8000, 2, "e").required);
}

// req: CORE-5.7.4.2-003, CORE-5.7.4.2-001
#[test]
fn the_cache_answers_or_asks_and_can_be_cleared() {
    let t = texts();
    let mut cache = TermsCache::default();
    cache.store(cached());
    assert_eq!(cache.answers_for(0, 0xFFF1, 0x8001, 2, "d", &t), Some(0b11));
    // Optional answers may not be reused: the user is asked.
    assert_eq!(
        cache.answers_for(esf::NO_REUSE_OPTIONAL, 0xFFF1, 0x8000, 2, "d", &t),
        None
    );
    assert_eq!(
        cache.answers_for(esf::NO_REUSE_OPTIONAL, 0xFFF1, 0x8000, 2, "d", &t[..1]),
        Some(0b01)
    );
    cache.remove(0xFFF1, 0x8000);
    assert!(cache.entries().is_empty());
    cache.store(cached());
    cache.clear();
    assert_eq!(cache.answers_for(0, 0xFFF1, 0x8000, 2, "d", &t), None);
}

fn payload(d: u16, passcode: u32) -> Payload {
    Payload {
        vendor_id: 0xFFF1,
        product_id: 0x8000,
        flow: CommissioningFlow::Standard,
        capabilities: Capabilities::ON_NETWORK,
        discriminator: Discriminator::new(d).unwrap(),
        passcode: Passcode::new(passcode).unwrap(),
        extensions: Extensions::default(),
    }
}

// req: CORE-5.1.6-003
#[test]
fn concatenated_payloads_keep_their_order() {
    let qr = concat_qr(&[
        payload(100, 20202021),
        payload(7, 20202022),
        payload(2000, 20202023),
    ])
    .unwrap();
    let list = onboarding_order(&qr).unwrap();
    let ds: Vec<u32> = list.iter().map(|o| o.passcode).collect();
    assert_eq!(ds, vec![20202021, 20202022, 20202023]);
    assert_eq!(
        list[1].filter.discriminator,
        weft_controller::discovery::Discriminator::Long(7)
    );
}

// A custom flow device goes to its URL unless it asks for the Enhanced
// Setup Flow with options this commissioner supports, in which case the
// ESF steps are run instead; options it cannot honour send it to the URL.
// req: CORE-5.7.3-008, CORE-5.7.3-010
#[test]
fn enhanced_setup_or_custom_flow_url() {
    let url = format!("{BASE}?MTop=_");
    let all = esf::TC_ON_INITIAL | esf::NO_REUSE_REQUIRED | esf::NO_REUSE_OPTIONAL;
    let g = |flow, opts, supported| guidance(flow, opts, supported, Some(&url), None, Some("MT:1"));
    assert_eq!(
        g(CommissioningFlow::Custom, None, all),
        Guidance::CustomUrl(format!("{BASE}?MTop=MT%3A1"))
    );
    assert_eq!(
        g(
            CommissioningFlow::Custom,
            Some(esf::TC_ON_INITIAL | esf::NO_REUSE_REQUIRED),
            all
        ),
        Guidance::EnhancedSetup
    );
    assert_eq!(
        g(
            CommissioningFlow::Custom,
            Some(esf::TC_ON_INITIAL | esf::NO_REUSE_BETWEEN_PIDS),
            all
        ),
        Guidance::CustomUrl(format!("{BASE}?MTop=MT%3A1"))
    );
    assert_eq!(g(CommissioningFlow::Standard, None, all), Guidance::Proceed);
    assert_eq!(
        guidance(CommissioningFlow::Custom, None, all, None, None, None),
        Guidance::Unguided
    );
}
