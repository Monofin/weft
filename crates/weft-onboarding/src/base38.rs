//! Base-38 encoding of the Packed Binary Data Structure (5.1.3.1).

use crate::Error;

/// The alphabet of Table 61: digits, capitals, `-` and `.`.
pub const ALPHABET: &[u8; 38] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ-.";

/// Characters produced for a chunk of 1, 2 or 3 bytes.
const CHARS_FOR_BYTES: [usize; 4] = [0, 2, 4, 5];

/// Encodes bytes: each 3-byte chunk as a little-endian 24-bit value in 5
/// characters, a trailing 2 bytes in 4 and a trailing byte in 2, least
/// significant character first.
pub fn encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 5);
    for chunk in data.chunks(3) {
        let mut v = chunk
            .iter()
            .rev()
            .fold(0u32, |acc, &b| (acc << 8) | u32::from(b));
        for _ in 0..CHARS_FOR_BYTES[chunk.len()] {
            out.push(ALPHABET[(v % 38) as usize] as char);
            v /= 38;
        }
    }
    out
}

/// Decodes a Base-38 string. Rejects characters outside the alphabet,
/// lengths of 1 or 3 modulo 5, and chunks whose value exceeds their byte
/// count.
pub fn decode(s: &str) -> Result<Vec<u8>, Error> {
    let s = s.as_bytes();
    let mut out = Vec::with_capacity(s.len() / 5 * 3 + 2);
    for chunk in s.chunks(5) {
        let bytes = match chunk.len() {
            5 => 3,
            4 => 2,
            2 => 1,
            _ => return Err(Error::Base38),
        };
        let mut v: u32 = 0;
        for &c in chunk.iter().rev() {
            let d = ALPHABET.iter().position(|&a| a == c).ok_or(Error::Base38)? as u32;
            v = v * 38 + d;
        }
        if v >> (8 * bytes) != 0 {
            return Err(Error::Base38);
        }
        out.extend_from_slice(&v.to_le_bytes()[..bytes]);
    }
    Ok(out)
}
