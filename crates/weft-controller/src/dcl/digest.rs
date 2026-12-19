//! Digests named by the IANA Named Information Hash Algorithm Registry
//! (RFC 6920), as OtaChecksumType (11.23.8.9) and DataDigestType
//! (11.23.11.11) use them, and the base64 digest strings they qualify.

use weft_crypto::{Digest, Sha256, Sha384, Sha512};

use super::text::base64_decode;

/// A digest algorithm the ledger may name. Only registry entries with at
/// least 256 bits that are also on the interoperability list
/// `[1, 7, 8, 10, 11, 12]` are representable.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DigestType {
    /// sha-256, registry ID 1.
    Sha256,
    /// sha-384, registry ID 7.
    Sha384,
    /// sha-512, registry ID 8.
    Sha512,
    /// sha3-256, registry ID 10.
    Sha3_256,
    /// sha3-384, registry ID 11.
    Sha3_384,
    /// sha3-512, registry ID 12.
    Sha3_512,
}

/// Why a registry ID is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DigestTypeError {
    /// Not an ID the registry defines.
    Unknown,
    /// A registry entry shorter than 256 bits (IDs 2 to 6 and 9).
    TooShort,
}

impl DigestType {
    /// The algorithm for a registry ID.
    pub fn from_id(id: u32) -> Result<Self, DigestTypeError> {
        match id {
            1 => Ok(Self::Sha256),
            7 => Ok(Self::Sha384),
            8 => Ok(Self::Sha512),
            10 => Ok(Self::Sha3_256),
            11 => Ok(Self::Sha3_384),
            12 => Ok(Self::Sha3_512),
            // sha-256-128, -120, -96, -64, -32 and sha3-224.
            2..=6 | 9 => Err(DigestTypeError::TooShort),
            _ => Err(DigestTypeError::Unknown),
        }
    }

    /// The registry ID.
    pub fn id(self) -> u32 {
        match self {
            Self::Sha256 => 1,
            Self::Sha384 => 7,
            Self::Sha512 => 8,
            Self::Sha3_256 => 10,
            Self::Sha3_384 => 11,
            Self::Sha3_512 => 12,
        }
    }

    /// The digest length in octets.
    pub fn len(self) -> usize {
        match self {
            Self::Sha256 | Self::Sha3_256 => 32,
            Self::Sha384 | Self::Sha3_384 => 48,
            Self::Sha512 | Self::Sha3_512 => 64,
        }
    }

    /// Never true: every digest has a length. Present for symmetry with
    /// [`DigestType::len`].
    pub fn is_empty(self) -> bool {
        false
    }

    /// The digest of `data`.
    pub fn digest(self, data: &[u8]) -> Vec<u8> {
        match self {
            Self::Sha256 => Sha256::digest(data).to_vec(),
            Self::Sha384 => Sha384::digest(data).to_vec(),
            Self::Sha512 => Sha512::digest(data).to_vec(),
            Self::Sha3_256 => sha3(136, 32, data),
            Self::Sha3_384 => sha3(104, 48, data),
            Self::Sha3_512 => sha3(72, 64, data),
        }
    }

    /// Whether `expected`, a base64 digest string, is the digest of
    /// `data`. A string that is not canonical base64 of the right length
    /// never matches.
    pub fn matches(self, expected_b64: &str, data: &[u8]) -> bool {
        base64_decode(expected_b64).is_some_and(|d| d.len() == self.len() && d == self.digest(data))
    }

    /// Whether `b64` is canonical base64 of a digest of this length.
    pub fn well_formed(self, b64: &str) -> bool {
        base64_decode(b64).is_some_and(|d| d.len() == self.len())
    }
}

const RC: [u64; 24] = [
    0x0000_0000_0000_0001,
    0x0000_0000_0000_8082,
    0x8000_0000_0000_808A,
    0x8000_0000_8000_8000,
    0x0000_0000_0000_808B,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8009,
    0x0000_0000_0000_008A,
    0x0000_0000_0000_0088,
    0x0000_0000_8000_8009,
    0x0000_0000_8000_000A,
    0x0000_0000_8000_808B,
    0x8000_0000_0000_008B,
    0x8000_0000_0000_8089,
    0x8000_0000_0000_8003,
    0x8000_0000_0000_8002,
    0x8000_0000_0000_0080,
    0x0000_0000_0000_800A,
    0x8000_0000_8000_000A,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8080,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8008,
];

const RHO: [u32; 24] = [
    1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
];

const PI: [usize; 24] = [
    10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
];

/// Keccak-f[1600] (FIPS 202 section 3).
fn keccak_f(a: &mut [u64; 25]) {
    for rc in RC {
        let mut c = [0u64; 5];
        for x in 0..5 {
            c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
        }
        for x in 0..5 {
            let d = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
            for y in 0..5 {
                a[x + 5 * y] ^= d;
            }
        }
        let mut last = a[1];
        for i in 0..24 {
            let j = PI[i];
            let t = a[j];
            a[j] = last.rotate_left(RHO[i]);
            last = t;
        }
        for y in 0..5 {
            let row = [
                a[5 * y],
                a[5 * y + 1],
                a[5 * y + 2],
                a[5 * y + 3],
                a[5 * y + 4],
            ];
            for x in 0..5 {
                a[5 * y + x] = row[x] ^ (!row[(x + 1) % 5] & row[(x + 2) % 5]);
            }
        }
        a[0] ^= rc;
    }
}

/// SHA-3 with the given rate in octets and output length (FIPS 202
/// section 6.1): the sponge over Keccak-f[1600] with the `01` domain
/// suffix and pad10*1.
fn sha3(rate: usize, out_len: usize, data: &[u8]) -> Vec<u8> {
    let mut st = [0u64; 25];
    let absorb = |st: &mut [u64; 25], block: &[u8]| {
        for (i, lane) in block.chunks(8).enumerate() {
            let mut b = [0u8; 8];
            b[..lane.len()].copy_from_slice(lane);
            st[i] ^= u64::from_le_bytes(b);
        }
        keccak_f(st);
    };
    let mut chunks = data.chunks_exact(rate);
    for block in &mut chunks {
        absorb(&mut st, block);
    }
    let rem = chunks.remainder();
    let mut last = vec![0u8; rate];
    last[..rem.len()].copy_from_slice(rem);
    last[rem.len()] ^= 0x06;
    last[rate - 1] ^= 0x80;
    absorb(&mut st, &last);
    // Every output length used here fits in one squeeze.
    let mut out = Vec::with_capacity(out_len);
    for lane in st.iter() {
        out.extend_from_slice(&lane.to_le_bytes());
        if out.len() >= out_len {
            break;
        }
    }
    out.truncate(out_len);
    out
}
