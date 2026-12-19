//! Text encodings used by ledger records: URLs (RFC 1738 syntax), base64
//! digests, PEM certificates and hexadecimal key identifiers.

use super::Invalid;

/// Most ledger URL fields are limited to 256 ASCII characters (11.23.3.6,
/// 11.23.7.9, 11.23.7.14, 11.23.7.16 to 11.23.7.19, 11.23.7.23,
/// 11.23.7.27, 11.23.8.9, 11.23.8.12, 11.23.11.8).
pub const MAX_URL_LEN: usize = 256;

/// The schemes a ledger URL may use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Schemes {
    /// https only: every URL a user or a device is sent to.
    HttpsOnly,
    /// http or https: revocation DataUrl (11.23.11.8), whose content is
    /// signed on its own.
    HttpOrHttps,
}

fn is_safe_or_extra(b: u8) -> bool {
    // RFC 1738 section 5: alpha, digit, safe and extra make "unreserved".
    b.is_ascii_alphanumeric() || b"$-_.+!*'(),".contains(&b)
}

/// One RFC 1738 hsegment or search: unreserved characters, escapes and
/// the characters `;:@&=`.
fn http_chars(s: &[u8]) -> bool {
    let mut i = 0;
    while i < s.len() {
        let b = s[i];
        if b == b'%' {
            if !(s.get(i + 1).is_some_and(u8::is_ascii_hexdigit)
                && s.get(i + 2).is_some_and(u8::is_ascii_hexdigit))
            {
                return false;
            }
            i += 3;
            continue;
        }
        if !(is_safe_or_extra(b) || b";:@&=".contains(&b)) {
            return false;
        }
        i += 1;
    }
    true
}

/// RFC 1738 host: a dotted hostname of alphanumeric labels with inner
/// hyphens, whose top label starts with a letter, or a dotted IPv4
/// address.
fn host_ok(h: &[u8]) -> bool {
    if h.is_empty() {
        return false;
    }
    let labels: Vec<&[u8]> = h.split(|b| *b == b'.').collect();
    let ipv4 = labels.len() == 4
        && labels
            .iter()
            .all(|l| !l.is_empty() && l.len() <= 3 && l.iter().all(u8::is_ascii_digit));
    if ipv4 {
        return true;
    }
    let label_ok = |l: &[u8]| {
        !l.is_empty()
            && l.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'-')
            && l[0] != b'-'
            && l[l.len() - 1] != b'-'
    };
    // A trailing dot is not part of the RFC 1738 grammar.
    labels.iter().all(|l| label_ok(l)) && labels.last().is_some_and(|t| t[0].is_ascii_alphabetic())
}

/// Checks a URL against the RFC 1738 httpurl syntax, the schemes allowed
/// for the field, and the field's length limit.
///
/// RFC 1738 defines only `http`; the same grammar is applied to `https`.
/// The grammar has no user information and no fragment, and its search
/// part does not allow `/` or `?`; Weft holds URLs to exactly that.
pub fn check_url(url: &str, schemes: Schemes, max: usize) -> Result<(), &'static str> {
    if !url.is_ascii() {
        return Err("URL is not ASCII");
    }
    if url.len() > max {
        return Err("URL too long");
    }
    let rest = if let Some(r) = url.strip_prefix("https://") {
        r
    } else if let Some(r) = url.strip_prefix("http://") {
        if schemes == Schemes::HttpsOnly {
            return Err("URL is not https");
        }
        r
    } else {
        return Err("URL scheme is not allowed");
    };
    let (hostport, path_search) = match rest.find('/') {
        Some(i) => (&rest[..i], Some(&rest[i + 1..])),
        None => (rest, None),
    };
    let (host, port) = match hostport.rfind(':') {
        Some(i) => (&hostport[..i], Some(&hostport[i + 1..])),
        None => (hostport, None),
    };
    if !host_ok(host.as_bytes()) {
        return Err("URL host");
    }
    if port.is_some_and(|p| p.is_empty() || !p.bytes().all(|c| c.is_ascii_digit())) {
        return Err("URL port");
    }
    if let Some(ps) = path_search {
        let (path, search) = match ps.find('?') {
            Some(i) => (&ps[..i], Some(&ps[i + 1..])),
            None => (ps, None),
        };
        if !path.split('/').all(|seg| http_chars(seg.as_bytes())) {
            return Err("URL path");
        }
        if search.is_some_and(|s| !http_chars(s.as_bytes())) {
            return Err("URL search");
        }
    }
    Ok(())
}

/// A URL field: syntax, schemes and length as [`check_url`].
pub(crate) fn url_field(
    field: &'static str,
    url: &Option<String>,
    schemes: Schemes,
) -> Result<(), Invalid> {
    match url {
        Some(u) => check_url(u, schemes, MAX_URL_LEN).map_err(|why| Invalid { field, why }),
        None => Ok(()),
    }
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Standard base64 with padding (RFC 4648 section 4).
pub fn base64_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let n = chunk.len();
        let v = u32::from(chunk[0]) << 16
            | u32::from(*chunk.get(1).unwrap_or(&0)) << 8
            | u32::from(*chunk.get(2).unwrap_or(&0));
        for i in 0..4 {
            if i <= n {
                out.push(B64[(v >> (18 - 6 * i) & 0x3F) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// Decodes standard padded base64 strictly: the length is a multiple of
/// four, padding only at the end, and unused bits zero.
pub fn base64_decode(s: &str) -> Option<Vec<u8>> {
    let b = s.as_bytes();
    if !b.len().is_multiple_of(4) {
        return None;
    }
    let val = |c: u8| B64.iter().position(|x| *x == c).map(|p| p as u32);
    let mut out = Vec::with_capacity(b.len() / 4 * 3);
    for (ci, chunk) in b.chunks(4).enumerate() {
        let last = ci == b.len() / 4 - 1;
        let pad = chunk.iter().rev().take_while(|c| **c == b'=').count();
        if pad > 2 || (pad > 0 && !last) {
            return None;
        }
        let mut v = 0u32;
        for (i, c) in chunk.iter().enumerate() {
            let d = if i >= 4 - pad { 0 } else { val(*c)? };
            v = v << 6 | d;
        }
        let bytes = [(v >> 16) as u8, (v >> 8) as u8, v as u8];
        let keep = 3 - pad;
        // Bits that fall in the padding must be zero for a canonical form.
        if bytes[keep..].iter().any(|x| *x != 0) {
            return None;
        }
        out.extend_from_slice(&bytes[..keep]);
    }
    Some(out)
}

/// The DER of a single PEM `CERTIFICATE` block (RFC 7468 section 5): the
/// encapsulation boundaries, and base64 lines in between. Whitespace
/// around lines is tolerated, anything else is not.
pub fn pem_certificate(pem: &str) -> Option<Vec<u8>> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    let t = pem.trim();
    let body = t.strip_prefix(BEGIN)?.strip_suffix(END)?;
    let joined: String = body.split_whitespace().collect();
    if joined.is_empty() {
        return None;
    }
    base64_decode(&joined)
}

/// A PEM `CERTIFICATE` block with 64-character lines.
pub fn to_pem_certificate(der: &[u8]) -> String {
    let b = base64_encode(der);
    let mut s = String::from("-----BEGIN CERTIFICATE-----\n");
    for line in b.as_bytes().chunks(64) {
        s.push_str(std::str::from_utf8(line).expect("base64 is ASCII"));
        s.push('\n');
    }
    s.push_str("-----END CERTIFICATE-----\n");
    s
}

/// Uppercase hexadecimal without separators, as IssuerSubjectKeyID uses
/// (11.23.11.7).
pub fn hex_upper(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02X}")).collect()
}

/// Parses the strict form of [`hex_upper`]: an even number of characters
/// from `0-9A-F` and nothing else.
pub fn parse_hex_upper(s: &str) -> Option<Vec<u8>> {
    if s.is_empty()
        || !s.len().is_multiple_of(2)
        || !s
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'A'..=b'F').contains(&b))
    {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

/// Parses a key identifier as the ledger's certificate schemas show it:
/// hexadecimal octets, either run together or separated by colons, in
/// either case.
pub fn parse_key_id(s: &str) -> Option<Vec<u8>> {
    let compact: String = if s.contains(':') {
        let parts: Vec<&str> = s.split(':').collect();
        if parts.iter().any(|p| p.len() != 2) {
            return None;
        }
        parts.concat()
    } else {
        s.to_owned()
    };
    parse_hex_upper(&compact.to_ascii_uppercase())
}
