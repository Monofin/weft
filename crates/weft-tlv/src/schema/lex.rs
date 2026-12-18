//! Tokens of the TLV Schema language (B.1).

use super::SchemaError;

/// A token, with the line it starts on.
#[derive(Clone, Debug, PartialEq)]
pub(super) enum Tok {
    /// A name: ASCII alphanumerics, dash and underscore, starting with a
    /// letter or underscore (B.1.3). Keywords are names here; the parser
    /// tells them apart, case-insensitively (B.1.2).
    Name(String),
    /// An integer literal, decimal or 0x hexadecimal, maybe negative.
    Int(i128),
    /// A decimal literal with a fraction.
    Float(f64),
    /// A width constraint: 8-bits, 16-bits, 32-bits or 64-bits (B.5.7).
    Width(u8),
    /// `=>` or `⇒`.
    Arrow,
    LBrace,
    RBrace,
    LBrack,
    RBrack,
    Comma,
    Colon,
    Dot,
    DotDot,
    Star,
    Plus,
    Eq,
    Eof,
}

/// Splits schema text into tokens, dropping comments (B.5.9).
pub(super) fn lex(src: &str) -> Result<Vec<(Tok, usize)>, SchemaError> {
    let b = src.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    let mut line = 1;
    let err = |line: usize, m: &str| SchemaError {
        line,
        message: m.to_string(),
    };
    while i < b.len() {
        let c = b[i];
        match c {
            b'\n' => {
                line += 1;
                i += 1;
            }
            c if c.is_ascii_whitespace() => i += 1,
            b'/' if b.get(i + 1) == Some(&b'/') => {
                while i < b.len() && b[i] != b'\n' {
                    i += 1;
                }
            }
            b'/' if b.get(i + 1) == Some(&b'*') => {
                let start = line;
                i += 2;
                loop {
                    if i + 1 >= b.len() {
                        return Err(err(start, "unterminated comment"));
                    }
                    if b[i] == b'*' && b[i + 1] == b'/' {
                        i += 2;
                        break;
                    }
                    if b[i] == b'\n' {
                        line += 1;
                    }
                    i += 1;
                }
            }
            b'=' if b.get(i + 1) == Some(&b'>') => {
                out.push((Tok::Arrow, line));
                i += 2;
            }
            b'{' | b'}' | b'[' | b']' | b',' | b':' | b'*' | b'+' | b'=' => {
                out.push((
                    match c {
                        b'{' => Tok::LBrace,
                        b'}' => Tok::RBrace,
                        b'[' => Tok::LBrack,
                        b']' => Tok::RBrack,
                        b',' => Tok::Comma,
                        b':' => Tok::Colon,
                        b'*' => Tok::Star,
                        b'+' => Tok::Plus,
                        _ => Tok::Eq,
                    },
                    line,
                ));
                i += 1;
            }
            b'.' => {
                if b.get(i + 1) == Some(&b'.') {
                    out.push((Tok::DotDot, line));
                    i += 2;
                } else {
                    out.push((Tok::Dot, line));
                    i += 1;
                }
            }
            c if c.is_ascii_digit()
                || (c == b'-' && b.get(i + 1).is_some_and(u8::is_ascii_digit)) =>
            {
                let (t, n) = number(&src[i..]).ok_or_else(|| err(line, "bad number"))?;
                out.push((t, line));
                i += n;
            }
            c if c.is_ascii_alphabetic() || c == b'_' => {
                let start = i;
                while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'-' || b[i] == b'_')
                {
                    i += 1;
                }
                out.push((Tok::Name(src[start..i].to_string()), line));
            }
            _ if src[i..].starts_with('⇒') => {
                out.push((Tok::Arrow, line));
                i += '⇒'.len_utf8();
            }
            _ => {
                let ch = src[i..].chars().next().unwrap_or('?');
                return Err(err(line, &format!("unexpected character {ch:?}")));
            }
        }
    }
    out.push((Tok::Eof, line));
    Ok(out)
}

/// A number at the start of `s`, and the bytes it takes.
fn number(s: &str) -> Option<(Tok, usize)> {
    let b = s.as_bytes();
    let neg = b[0] == b'-';
    let mut i = usize::from(neg);
    if b[i..].starts_with(b"0x") || b[i..].starts_with(b"0X") {
        let start = i + 2;
        let mut j = start;
        while j < b.len() && b[j].is_ascii_hexdigit() {
            j += 1;
        }
        let v = i128::from_str_radix(&s[start..j], 16).ok()?;
        return Some((Tok::Int(if neg { -v } else { v }), j));
    }
    while i < b.len() && b[i].is_ascii_digit() {
        i += 1;
    }
    // A width constraint: 8-bits and the like.
    if !neg && s[i..].starts_with("-bits") {
        let w: u8 = s[..i].parse().ok()?;
        return Some((Tok::Width(w), i + 5));
    }
    // A fraction, but not the start of a `..` range.
    if b.get(i) == Some(&b'.') && b.get(i + 1).is_some_and(u8::is_ascii_digit) {
        i += 1;
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
        }
        return Some((Tok::Float(s[..i].parse().ok()?), i));
    }
    Some((Tok::Int(s[..i].parse().ok()?), i))
}
