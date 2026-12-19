//! The device commissioning flows as a commissioner meets them: the
//! Custom Commissioning Flow URL and its callback (5.7.3), the Enhanced
//! Setup Flow's Terms and Conditions file and the reuse of a user's
//! answers (5.7.4), the fallback URL (5.7.5), and concatenated onboarding
//! payloads (5.1.6).

use std::collections::BTreeMap;

use weft_onboarding::{CommissioningFlow, Payload};

use crate::discovery::Filter;

// ----- URLs -------------------------------------------------------------------

/// Percent-encodes everything but the RFC 3986 unreserved characters.
pub fn percent_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Undoes percent-encoding; `None` for a bad escape or a result that is
/// not UTF-8.
pub fn percent_decode(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let h = std::str::from_utf8(b.get(i + 1..i + 3)?).ok()?;
            out.push(u8::from_str_radix(h, 16).ok()?);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// A URL cut into the part before the query, the query's pairs in
/// order, and the fragment.
struct Parts<'a> {
    base: &'a str,
    query: Option<Vec<&'a str>>,
    fragment: Option<&'a str>,
}

fn split(url: &str) -> Parts<'_> {
    let (rest, fragment) = match url.split_once('#') {
        Some((r, f)) => (r, Some(f)),
        None => (url, None),
    };
    let (base, query) = match rest.split_once('?') {
        Some((b, q)) => (b, Some(q.split('&').collect())),
        None => (rest, None),
    };
    Parts {
        base,
        query,
        fragment,
    }
}

fn join(base: &str, query: Option<Vec<String>>, fragment: Option<&str>) -> String {
    let mut s = base.to_owned();
    if let Some(q) = query {
        s.push('?');
        s.push_str(&q.join("&"));
    }
    if let Some(f) = fragment {
        s.push('#');
        s.push_str(f);
    }
    s
}

/// The ExpandedCommissioningCustomFlowUrl (5.7.3.1.1): the `MTcu=_`
/// placeholder takes `callback` and the `MTop=_` placeholder takes
/// `payload` (a Manual Pairing Code or an `MT:` QR string), each only when
/// given and only where the placeholder already is. Nothing is appended,
/// and every other pair and the fragment stay as they were, in order.
/// Passing no callback leaves `MTcu=_` alone, as a commissioner that
/// cannot resume from the callback should.
pub fn expand_custom_flow_url(url: &str, callback: Option<&str>, payload: Option<&str>) -> String {
    let p = split(url);
    let query = p.query.map(|pairs| {
        pairs
            .into_iter()
            .map(|kv| match (kv, callback, payload) {
                ("MTcu=_", Some(c), _) => format!("MTcu={}", percent_encode(c)),
                ("MTop=_", _, Some(o)) => format!("MTop={}", percent_encode(o)),
                _ => kv.to_owned(),
            })
            .collect()
    });
    join(p.base, query, p.fragment)
}

/// The CommissioningFallbackUrl, which may use the same placeholders
/// (5.7.5.3), expanded the same way.
pub fn expand_fallback_url(url: &str, callback: Option<&str>, payload: Option<&str>) -> String {
    expand_custom_flow_url(url, callback, payload)
}

/// A CallbackUrl for the manufacturer's flow to return to (5.7.3.2):
/// `base` with `MTrop=_` added to its query when the commissioner can take
/// a returned onboarding payload.
pub fn callback_url(base: &str, returned_payload: bool) -> String {
    let p = split(base);
    let mut q: Vec<String> = p
        .query
        .unwrap_or_default()
        .into_iter()
        .filter(|kv| !kv.is_empty())
        .map(str::to_owned)
        .collect();
    if returned_payload && !q.iter().any(|kv| kv.starts_with("MTrop=")) {
        q.push("MTrop=_".into());
    }
    join(p.base, (!q.is_empty()).then_some(q), p.fragment)
}

/// What an ExpandedCallbackUrl says about the device.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Returned {
    /// `MTrop` is absent: use what the commissioner already has.
    Absent,
    /// `MTrop=_` was left as it was: the manufacturer's flow did not make
    /// the device commissionable, so it must not be looked for.
    NotReady,
    /// The onboarding payload returned, decoded.
    Payload(String),
}

/// Reads the `MTrop` value of an ExpandedCallbackUrl the manufacturer's
/// flow opened.
pub fn returned_payload(expanded_callback: &str) -> Returned {
    let p = split(expanded_callback);
    let Some(v) = p
        .query
        .unwrap_or_default()
        .into_iter()
        .find_map(|kv| kv.strip_prefix("MTrop="))
    else {
        return Returned::Absent;
    };
    if v == "_" {
        return Returned::NotReady;
    }
    percent_decode(v).map_or(Returned::NotReady, Returned::Payload)
}

// ----- concatenated payloads -------------------------------------------------

/// One device of a (possibly concatenated) QR code, ready to commission.
#[derive(Clone, Debug, PartialEq)]
pub struct Onboarding {
    /// How to find it.
    pub filter: Filter,
    /// Its passcode.
    pub passcode: u32,
    /// Its Custom Flow field.
    pub flow: CommissioningFlow,
    /// The payload itself.
    pub payload: Payload,
}

/// The devices of a QR code, in the order they appear: the order to
/// commission them in (5.1.6).
pub fn onboarding_order(qr: &str) -> Result<Vec<Onboarding>, weft_onboarding::Error> {
    Ok(weft_onboarding::parse_qr(qr)?
        .into_iter()
        .map(|p| Onboarding {
            filter: Filter::from_payload(&p),
            passcode: p.passcode.value(),
            flow: p.flow,
            payload: p,
        })
        .collect())
}

/// How to go on with a device, from its Custom Flow field and what the
/// ledger says of it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Guidance {
    /// Commission it directly.
    Proceed,
    /// Commission it directly, running the Enhanced Setup Flow steps.
    EnhancedSetup,
    /// Send the user to this (expanded) Custom Flow URL first.
    CustomUrl(String),
    /// A custom flow with no URL known and no other way to guide the user:
    /// tell the user the device needs its maker's setup first.
    Unguided,
}

/// Decides between the Enhanced Setup Flow and the Custom Flow URL for a
/// device. `esf_options` is the ledger's EnhancedSetupFlowOptions for the
/// device, `supported` the options this commissioner can carry out; the
/// Enhanced Setup Flow is used only when the device asks for it and every
/// option it sets is supported. Otherwise a custom flow device goes to its
/// CommissioningCustomFlowUrl.
pub fn guidance(
    flow: CommissioningFlow,
    esf_options: Option<u8>,
    supported: u8,
    custom_flow_url: Option<&str>,
    callback: Option<&str>,
    payload: Option<&str>,
) -> Guidance {
    let esf = esf_options.filter(|o| o & esf::TC_ON_INITIAL != 0 && o & !supported == 0);
    match (flow, esf) {
        (_, Some(_)) => Guidance::EnhancedSetup,
        (CommissioningFlow::Custom, None) => match custom_flow_url {
            Some(u) => Guidance::CustomUrl(expand_custom_flow_url(u, callback, payload)),
            None => Guidance::Unguided,
        },
        _ => Guidance::Proceed,
    }
}

// ----- Terms and Conditions ------------------------------------------------------

/// The Enhanced Setup Flow Options bits (Table 83).
pub mod esf {
    /// Terms and Conditions on initial commissioning.
    pub const TC_ON_INITIAL: u8 = 1 << 0;
    /// No reuse of answers to required terms.
    pub const NO_REUSE_REQUIRED: u8 = 1 << 1;
    /// No reuse of answers to optional terms.
    pub const NO_REUSE_OPTIONAL: u8 = 1 << 2;
    /// No reuse between Product IDs.
    pub const NO_REUSE_BETWEEN_PIDS: u8 = 1 << 3;
}

/// One text of the file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TcText {
    /// The TCAcknowledgements bit it maps to.
    pub ordinal: u8,
    /// Whether it must be accepted.
    pub required: bool,
    /// Title, with the formatting tags allowed.
    pub title: String,
    /// Text, with the formatting tags allowed.
    pub text: String,
}

/// One country's entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TcCountry {
    /// The language to use when the user's is not there.
    pub default_language: String,
    /// The texts per language code.
    pub languages: BTreeMap<String, Vec<TcText>>,
}

/// A validated Terms and Conditions file (5.7.4.7).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TcFile {
    /// schemaVersion.
    pub schema_version: u64,
    /// esfRevision.
    pub esf_revision: u16,
    /// defaultCountry.
    pub default_country: String,
    /// countryEntries.
    pub countries: BTreeMap<String, TcCountry>,
}

/// Why a downloaded file may not be used; the Custom Commissioning Flow
/// is then the way on (5.7.4.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TcFileError {
    /// Larger than EnhancedSetupFlowTCFileSize.
    Size,
    /// The SHA-256 digest is not EnhancedSetupFlowTCDigest.
    Digest,
    /// Not UTF-8 JSON.
    Json,
    /// A field is missing or of the wrong type.
    Field(&'static str),
    /// esfRevision is not EnhancedSetupFlowTCRevision.
    Revision,
    /// A title or text uses a tag that is not allowed.
    Markup,
}

/// What the ledger says the file should be.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TcExpected {
    /// EnhancedSetupFlowTCDigest: base64 of the SHA-256 digest.
    pub digest: String,
    /// EnhancedSetupFlowTCFileSize.
    pub size: u32,
    /// EnhancedSetupFlowTCRevision.
    pub revision: u16,
}

const TITLE_TAGS: &[&str] = &["b", "em", "i", "small", "strong", "u"];
const TEXT_TAGS: &[&str] = &[
    "b", "br", "em", "h1", "h2", "h3", "h4", "h5", "h6", "hr", "i", "li", "ol", "p", "small",
    "strong", "u", "ul",
];

/// Whether every tag in `s` is one of `allowed`, opening or closing.
fn markup_ok(s: &str, allowed: &[&str]) -> bool {
    let mut rest = s;
    while let Some(i) = rest.find('<') {
        let after = &rest[i + 1..];
        let Some(j) = after.find('>') else {
            return false;
        };
        let inner = after[..j].trim();
        let name = inner
            .trim_start_matches('/')
            .trim_end_matches('/')
            .split_whitespace()
            .next()
            .unwrap_or("")
            .to_ascii_lowercase();
        if !allowed.contains(&name.as_str()) {
            return false;
        }
        rest = &after[j + 1..];
    }
    true
}

/// Checks a downloaded file against the ledger's digest, size and
/// revision, and against the file format.
pub fn parse_tc_file(bytes: &[u8], expected: &TcExpected) -> Result<TcFile, TcFileError> {
    if bytes.len() as u64 > u64::from(expected.size) {
        return Err(TcFileError::Size);
    }
    let digest = crate::revocation::base64_decode(expected.digest.trim());
    if digest.as_deref() != Some(&weft_crypto::hash(bytes)[..]) {
        return Err(TcFileError::Digest);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| TcFileError::Json)?;
    let j = json::parse(text).ok_or(TcFileError::Json)?;
    let obj = j.object().ok_or(TcFileError::Json)?;
    let field = |o: &BTreeMap<String, json::Json>, k: &'static str| {
        o.get(k).cloned().ok_or(TcFileError::Field(k))
    };
    let schema_version = field(obj, "schemaVersion")?
        .uint()
        .ok_or(TcFileError::Field("schemaVersion"))?;
    let esf_revision = field(obj, "esfRevision")?
        .uint()
        .and_then(|v| u16::try_from(v).ok())
        .ok_or(TcFileError::Field("esfRevision"))?;
    if esf_revision != expected.revision {
        return Err(TcFileError::Revision);
    }
    let default_country = field(obj, "defaultCountry")?
        .string()
        .ok_or(TcFileError::Field("defaultCountry"))?;
    let entries = field(obj, "countryEntries")?;
    let entries = entries
        .object()
        .filter(|m| !m.is_empty())
        .ok_or(TcFileError::Field("countryEntries"))?;
    let mut countries = BTreeMap::new();
    for (code, c) in entries {
        let c = c.object().ok_or(TcFileError::Field("countryEntries"))?;
        let default_language = field(c, "defaultLanguage")?
            .string()
            .ok_or(TcFileError::Field("defaultLanguage"))?;
        let langs = field(c, "languageEntries")?;
        let langs = langs
            .object()
            .filter(|m| !m.is_empty())
            .ok_or(TcFileError::Field("languageEntries"))?;
        let mut languages = BTreeMap::new();
        for (lang, list) in langs {
            let list = list.array().ok_or(TcFileError::Field("languageEntries"))?;
            let mut texts = Vec::new();
            for t in list {
                let t = t.object().ok_or(TcFileError::Field("languageEntries"))?;
                let ordinal = field(t, "ordinal")?
                    .uint()
                    .filter(|o| *o < 16)
                    .ok_or(TcFileError::Field("ordinal"))? as u8;
                let required = field(t, "required")?
                    .boolean()
                    .ok_or(TcFileError::Field("required"))?;
                let title = field(t, "title")?
                    .string()
                    .ok_or(TcFileError::Field("title"))?;
                let text = field(t, "text")?
                    .string()
                    .ok_or(TcFileError::Field("text"))?;
                if !markup_ok(&title, TITLE_TAGS) || !markup_ok(&text, TEXT_TAGS) {
                    return Err(TcFileError::Markup);
                }
                texts.push(TcText {
                    ordinal,
                    required,
                    title,
                    text,
                });
            }
            languages.insert(lang.clone(), texts);
        }
        countries.insert(
            code.clone(),
            TcCountry {
                default_language,
                languages,
            },
        );
    }
    Ok(TcFile {
        schema_version,
        esf_revision,
        default_country,
        countries,
    })
}

impl TcFile {
    /// The texts for the country the node is in and the user's language,
    /// falling back to the defaults (5.7.4.8).
    pub fn texts(&self, country: &str, language: &str) -> &[TcText] {
        let c = self
            .countries
            .get(country)
            .or_else(|| self.countries.get(&self.default_country))
            .or_else(|| self.countries.values().next());
        let Some(c) = c else {
            return &[];
        };
        c.languages
            .get(language)
            .or_else(|| c.languages.get(&c.default_language))
            .or_else(|| c.languages.values().next())
            .map_or(&[], Vec::as_slice)
    }
}

/// The user declined a required text: commissioning must end.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RequiredDeclined {
    /// The ordinal of the first required text declined.
    pub ordinal: u8,
}

/// TCAcknowledgements from the user's answer to each text shown, as
/// (ordinal, accepted).
pub fn acknowledgements(texts: &[TcText], answers: &[(u8, bool)]) -> Result<u16, RequiredDeclined> {
    let mut bits = 0u16;
    for t in texts {
        let accepted = answers.iter().any(|(o, a)| *o == t.ordinal && *a);
        if accepted {
            bits |= 1 << t.ordinal;
        } else if t.required {
            return Err(RequiredDeclined { ordinal: t.ordinal });
        }
    }
    Ok(bits)
}

/// A user's answers kept for reuse.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CachedTerms {
    /// The Vendor ID of the product they were given for.
    pub vendor_id: u16,
    /// Its Product ID.
    pub product_id: u16,
    /// EnhancedSetupFlowTCRevision of the file shown.
    pub revision: u16,
    /// EnhancedSetupFlowTCDigest of the file shown.
    pub digest: String,
    /// The bits accepted.
    pub acknowledgements: u16,
    /// Which bits were required texts.
    pub required: u16,
}

/// Which cached answers may be used for a product (Table 84).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct Reuse {
    /// The answers to the required texts.
    pub required: bool,
    /// The answers to the optional texts.
    pub optional: bool,
}

impl CachedTerms {
    /// What may be reused for the product `vendor_id`/`product_id` whose
    /// ledger entry has these options, revision and digest.
    pub fn reuse(
        &self,
        options: u8,
        vendor_id: u16,
        product_id: u16,
        revision: u16,
        digest: &str,
    ) -> Reuse {
        // Another vendor, or a changed file, is never the same T&C.
        if vendor_id != self.vendor_id
            || revision != self.revision
            || digest != self.digest
            || options & esf::NO_REUSE_REQUIRED != 0
        {
            return Reuse::default();
        }
        if product_id != self.product_id && options & esf::NO_REUSE_BETWEEN_PIDS != 0 {
            return Reuse::default();
        }
        Reuse {
            required: true,
            optional: options & esf::NO_REUSE_OPTIONAL == 0,
        }
    }
}

/// The answers a commissioner keeps, which the user can remove or replace
/// (5.7.4.2).
#[derive(Clone, Debug, Default)]
pub struct TermsCache {
    entries: Vec<CachedTerms>,
}

impl TermsCache {
    /// Keeps `c`, replacing an entry for the same product.
    pub fn store(&mut self, c: CachedTerms) {
        self.entries
            .retain(|e| (e.vendor_id, e.product_id) != (c.vendor_id, c.product_id));
        self.entries.push(c);
    }

    /// Every entry, for showing to the user.
    pub fn entries(&self) -> &[CachedTerms] {
        &self.entries
    }

    /// Forgets one product's answers.
    pub fn remove(&mut self, vendor_id: u16, product_id: u16) {
        self.entries
            .retain(|e| (e.vendor_id, e.product_id) != (vendor_id, product_id));
    }

    /// Forgets everything.
    pub fn clear(&mut self) {
        self.entries.clear();
    }

    /// The acknowledgements that may be sent without asking for the
    /// product, given the texts it requires and offers: `None` when the
    /// user has to be asked. Only an entry whose reusable answers cover
    /// every text counts.
    pub fn answers_for(
        &self,
        options: u8,
        vendor_id: u16,
        product_id: u16,
        revision: u16,
        digest: &str,
        texts: &[TcText],
    ) -> Option<u16> {
        // An entry for the same product first.
        let mut order: Vec<&CachedTerms> = self.entries.iter().collect();
        order.sort_by_key(|e| e.product_id != product_id);
        order.into_iter().find_map(|e| {
            let r = e.reuse(options, vendor_id, product_id, revision, digest);
            let mut bits = 0u16;
            for t in texts {
                let may = if t.required { r.required } else { r.optional };
                if !may {
                    return None;
                }
                bits |= e.acknowledgements & (1 << t.ordinal);
            }
            // A required text not accepted would have ended commissioning.
            texts
                .iter()
                .all(|t| !t.required || bits & (1 << t.ordinal) != 0)
                .then_some(bits)
        })
    }
}

/// A small JSON reader for the Terms and Conditions file.
mod json {
    use std::collections::BTreeMap;

    #[derive(Clone, Debug, PartialEq)]
    pub enum Json {
        Null,
        Bool(bool),
        Number(f64),
        String(String),
        Array(Vec<Json>),
        Object(BTreeMap<String, Json>),
    }

    impl Json {
        pub fn object(&self) -> Option<&BTreeMap<String, Json>> {
            match self {
                Json::Object(m) => Some(m),
                _ => None,
            }
        }
        pub fn array(&self) -> Option<&[Json]> {
            match self {
                Json::Array(a) => Some(a),
                _ => None,
            }
        }
        pub fn string(&self) -> Option<String> {
            match self {
                Json::String(s) => Some(s.clone()),
                _ => None,
            }
        }
        pub fn boolean(&self) -> Option<bool> {
            match self {
                Json::Bool(b) => Some(*b),
                _ => None,
            }
        }
        pub fn uint(&self) -> Option<u64> {
            match self {
                Json::Number(n) if *n >= 0.0 && n.fract() == 0.0 && *n < 9.0e15 => Some(*n as u64),
                _ => None,
            }
        }
    }

    struct P<'a> {
        s: &'a [u8],
        i: usize,
        depth: usize,
    }

    pub fn parse(s: &str) -> Option<Json> {
        let mut p = P {
            s: s.as_bytes(),
            i: 0,
            depth: 0,
        };
        // A byte order mark is tolerated.
        if p.s.starts_with(&[0xEF, 0xBB, 0xBF]) {
            p.i = 3;
        }
        let v = p.value()?;
        p.ws();
        (p.i == p.s.len()).then_some(v)
    }

    impl P<'_> {
        fn ws(&mut self) {
            while self
                .s
                .get(self.i)
                .is_some_and(|c| matches!(c, b' ' | b'\t' | b'\n' | b'\r'))
            {
                self.i += 1;
            }
        }

        fn eat(&mut self, c: u8) -> Option<()> {
            self.ws();
            (self.s.get(self.i) == Some(&c)).then(|| self.i += 1)
        }

        fn lit(&mut self, w: &str, v: Json) -> Option<Json> {
            self.s[self.i..].starts_with(w.as_bytes()).then(|| {
                self.i += w.len();
                v
            })
        }

        fn value(&mut self) -> Option<Json> {
            self.ws();
            self.depth += 1;
            if self.depth > 64 {
                return None;
            }
            let v = match *self.s.get(self.i)? {
                b'{' => {
                    self.i += 1;
                    let mut m = BTreeMap::new();
                    self.ws();
                    if self.s.get(self.i) == Some(&b'}') {
                        self.i += 1;
                    } else {
                        loop {
                            self.ws();
                            let k = self.string()?;
                            self.eat(b':')?;
                            let v = self.value()?;
                            if m.insert(k, v).is_some() {
                                return None;
                            }
                            self.ws();
                            match self.s.get(self.i)? {
                                b',' => self.i += 1,
                                b'}' => {
                                    self.i += 1;
                                    break;
                                }
                                _ => return None,
                            }
                        }
                    }
                    Json::Object(m)
                }
                b'[' => {
                    self.i += 1;
                    let mut a = Vec::new();
                    self.ws();
                    if self.s.get(self.i) == Some(&b']') {
                        self.i += 1;
                    } else {
                        loop {
                            a.push(self.value()?);
                            self.ws();
                            match self.s.get(self.i)? {
                                b',' => self.i += 1,
                                b']' => {
                                    self.i += 1;
                                    break;
                                }
                                _ => return None,
                            }
                        }
                    }
                    Json::Array(a)
                }
                b'"' => Json::String(self.string()?),
                b't' => self.lit("true", Json::Bool(true))?,
                b'f' => self.lit("false", Json::Bool(false))?,
                b'n' => self.lit("null", Json::Null)?,
                _ => {
                    let start = self.i;
                    while self.s.get(self.i).is_some_and(|c| {
                        matches!(c, b'0'..=b'9' | b'-' | b'+' | b'.' | b'e' | b'E')
                    }) {
                        self.i += 1;
                    }
                    let t = std::str::from_utf8(&self.s[start..self.i]).ok()?;
                    if t.is_empty() {
                        return None;
                    }
                    Json::Number(t.parse().ok()?)
                }
            };
            self.depth -= 1;
            Some(v)
        }

        fn hex4(&mut self) -> Option<u32> {
            let h = std::str::from_utf8(self.s.get(self.i..self.i + 4)?).ok()?;
            self.i += 4;
            u32::from_str_radix(h, 16).ok()
        }

        fn string(&mut self) -> Option<String> {
            if self.s.get(self.i) != Some(&b'"') {
                return None;
            }
            self.i += 1;
            let mut out = String::new();
            loop {
                let c = *self.s.get(self.i)?;
                self.i += 1;
                match c {
                    b'"' => return Some(out),
                    b'\\' => {
                        let e = *self.s.get(self.i)?;
                        self.i += 1;
                        match e {
                            b'"' => out.push('"'),
                            b'\\' => out.push('\\'),
                            b'/' => out.push('/'),
                            b'b' => out.push('\u{8}'),
                            b'f' => out.push('\u{c}'),
                            b'n' => out.push('\n'),
                            b'r' => out.push('\r'),
                            b't' => out.push('\t'),
                            b'u' => {
                                let mut u = self.hex4()?;
                                if (0xD800..0xDC00).contains(&u) {
                                    if self.s.get(self.i..self.i + 2) != Some(b"\\u") {
                                        return None;
                                    }
                                    self.i += 2;
                                    let lo = self.hex4()?;
                                    if !(0xDC00..0xE000).contains(&lo) {
                                        return None;
                                    }
                                    u = 0x10000 + ((u - 0xD800) << 10) + (lo - 0xDC00);
                                }
                                out.push(char::from_u32(u)?);
                            }
                            _ => return None,
                        }
                    }
                    c if c < 0x20 => return None,
                    _ => {
                        // Copy the whole UTF-8 sequence.
                        let start = self.i - 1;
                        let len = match c {
                            0x00..=0x7F => 1,
                            0xC0..=0xDF => 2,
                            0xE0..=0xEF => 3,
                            _ => 4,
                        };
                        let seq = std::str::from_utf8(self.s.get(start..start + len)?).ok()?;
                        out.push_str(seq);
                        self.i = start + len;
                    }
                }
            }
        }
    }
}
