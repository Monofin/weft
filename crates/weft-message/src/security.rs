//! Message security (Core 4.8) and message privacy (Core 4.9).

use weft_crypto::{
    AEAD_MIC_LENGTH_BYTES, AEAD_NONCE_LENGTH_BYTES, SymmetricKey, aead_decrypt, aead_encrypt, kdf,
    privacy_decrypt, privacy_encrypt,
};

use crate::header::{FixedHeader, FrameError, MessageHeader, SessionType};

/// The AEAD nonce of Table 17: Security Flags, Message Counter and Source
/// Node ID, the scalars little-endian (CORE-4.8.1.1-001 to
/// CORE-4.8.1.1-003).
pub fn nonce(
    security_flags: u8,
    counter: u32,
    source_node_id: u64,
) -> [u8; AEAD_NONCE_LENGTH_BYTES] {
    let mut n = [0u8; AEAD_NONCE_LENGTH_BYTES];
    n[0] = security_flags;
    n[1..5].copy_from_slice(&counter.to_le_bytes());
    n[5..13].copy_from_slice(&source_node_id.to_le_bytes());
    n
}

/// The Privacy Key of an Encryption Key (4.9.1):
/// `Crypto_KDF(EncryptionKey, [], "PrivacyKey", 128)`.
pub fn privacy_key(encryption_key: &SymmetricKey) -> SymmetricKey {
    let mut k = [0u8; 16];
    kdf(&encryption_key.0, &[], b"PrivacyKey", &mut k).expect("16 bytes is within HKDF's limit");
    SymmetricKey(k)
}

/// The Privacy Nonce (4.9.2): the Session ID big-endian, then the last
/// eleven bytes of the MIC (CORE-4.9.2-001).
pub fn privacy_nonce(
    session_id: u16,
    mic: &[u8; AEAD_MIC_LENGTH_BYTES],
) -> [u8; AEAD_NONCE_LENGTH_BYTES] {
    let mut n = [0u8; AEAD_NONCE_LENGTH_BYTES];
    n[..2].copy_from_slice(&session_id.to_be_bytes());
    n[2..].copy_from_slice(&mic[5..]);
    n
}

/// Encodes a message of the unsecured session: header then payload, with
/// no encryption, privacy or MIC (CORE-4.4.1.3-008, CORE-4.4.2.1-001).
pub fn encode_unsecured(header: &MessageHeader, payload: &[u8]) -> Vec<u8> {
    debug_assert!(header.is_unsecured() && !header.privacy);
    let mut out = Vec::with_capacity(header.len() + payload.len());
    header.encode(&mut out);
    out.extend_from_slice(payload);
    out
}

/// 4.8.2 steps 5 to 8, then 4.9.3: encrypts `payload` (the protocol header
/// and application payload) under `key` with the nonce of Table 17, and
/// returns `A || C` with the privacy-covered header fields obfuscated when
/// the P flag is set.
///
/// `nonce_source` is the Operational Node ID of the sender for CASE and
/// group messages, and the Unspecified Node ID for PASE (4.8.1.1).
pub fn seal(
    header: &MessageHeader,
    payload: &[u8],
    key: &SymmetricKey,
    nonce_source: u64,
) -> Vec<u8> {
    debug_assert!(!header.is_unsecured());
    let mut a = Vec::with_capacity(header.len() + payload.len() + AEAD_MIC_LENGTH_BYTES);
    header.encode(&mut a);
    let n = nonce(header.security_flags(), header.counter, nonce_source);
    let c = aead_encrypt(key, payload, &a, &n);
    if header.privacy {
        let mic: &[u8; AEAD_MIC_LENGTH_BYTES] = c[c.len() - AEAD_MIC_LENGTH_BYTES..]
            .try_into()
            .expect("MIC length");
        let fixed = FixedHeader::parse(&a).expect("own header parses");
        let region = 4..4 + fixed.obfuscated_len();
        let cp = privacy_encrypt(
            &privacy_key(key),
            &a[region.clone()],
            &privacy_nonce(header.session_id, mic),
        );
        a[region].copy_from_slice(&cp);
    }
    a.extend_from_slice(&c);
    a
}

/// Where the nonce of an incoming message takes its Source Node ID from
/// (4.8.1.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NonceSource {
    /// A given node ID: the peer of a CASE session, or the Unspecified Node
    /// ID for PASE (CORE-4.8.1.1-005, CORE-4.8.1.1-006).
    Node(u64),
    /// The Source Node ID in the header, for group messages
    /// (CORE-4.8.1.1-007).
    Header,
}

/// Why an incoming secured message was not accepted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpenError {
    /// The frame is malformed.
    Frame(FrameError),
    /// The MIC did not verify: 'message security failed'
    /// (CORE-4.8.3-008).
    Authentication,
    /// A group message without a Source Node ID (CORE-4.8.1.1-008).
    NoSourceNodeId,
}

impl From<FrameError> for OpenError {
    fn from(e: FrameError) -> Self {
        Self::Frame(e)
    }
}

impl core::fmt::Display for OpenError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Frame(e) => write!(f, "{e}"),
            Self::Authentication => f.write_str("message security failed"),
            Self::NoSourceNodeId => f.write_str("group message without a source node ID"),
        }
    }
}

impl std::error::Error for OpenError {}

/// A message that passed security processing (4.8.3 step 5); counter
/// processing has not yet run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Opened {
    /// The header, with privacy removed.
    pub header: MessageHeader,
    /// The decrypted message payload: protocol header and application
    /// payload.
    pub payload: Vec<u8>,
}

/// 4.9.4 then 4.8.3: removes privacy if the P flag is set, then decrypts and
/// authenticates the message under `key`.
pub fn open(
    buf: &[u8],
    key: &SymmetricKey,
    nonce_source: NonceSource,
) -> Result<Opened, OpenError> {
    let fixed = FixedHeader::parse(buf)?;
    let mut clear = buf.to_vec();
    if fixed.privacy() {
        let obf = 4 + fixed.obfuscated_len();
        if buf.len() < obf + AEAD_MIC_LENGTH_BYTES {
            return Err(FrameError::Truncated.into());
        }
        let mic: &[u8; AEAD_MIC_LENGTH_BYTES] = buf[buf.len() - AEAD_MIC_LENGTH_BYTES..]
            .try_into()
            .expect("MIC length");
        let m = privacy_decrypt(
            &privacy_key(key),
            &buf[4..obf],
            &privacy_nonce(fixed.session_id, mic),
        );
        clear[4..obf].copy_from_slice(&m);
    }
    let (header, header_len) = MessageHeader::decode(&clear)?;
    if clear.len() < header_len + AEAD_MIC_LENGTH_BYTES {
        return Err(FrameError::Truncated.into());
    }
    let source = match nonce_source {
        NonceSource::Node(n) => n,
        NonceSource::Header => header.source.ok_or(OpenError::NoSourceNodeId)?,
    };
    if header.session_type == SessionType::Group && header.source.is_none() {
        return Err(OpenError::NoSourceNodeId);
    }
    let (a, c) = clear.split_at(header_len);
    let n = nonce(fixed.security_flags, header.counter, source);
    let payload = aead_decrypt(key, c, a, &n).map_err(|_| OpenError::Authentication)?;
    Ok(Opened { header, payload })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::header::Destination;

    fn key() -> SymmetricKey {
        SymmetricKey(*b"0123456789abcdef")
    }

    fn unicast(privacy: bool) -> MessageHeader {
        MessageHeader {
            session_id: 0x002A,
            session_type: SessionType::Unicast,
            privacy,
            control: false,
            counter: 0x1234_5678,
            source: None,
            destination: Destination::None,
        }
    }

    // req: CORE-4.8.1.1-001, CORE-4.8.1.1-002, CORE-4.8.1.1-003, CORE-13.6.1-006
    #[test]
    fn nonce_layout() {
        assert_eq!(
            nonce(0x81, 0x0403_0201, 0x0C0B_0A09_0807_0605),
            [0x81, 1, 2, 3, 4, 5, 6, 7, 8, 9, 0x0A, 0x0B, 0x0C]
        );
    }

    // The worked example of 4.9.2.
    // req: CORE-4.9.2-001
    #[test]
    fn privacy_nonce_example() {
        let mic = [
            0xc5, 0xa0, 0x06, 0x3a, 0xd5, 0xd2, 0x51, 0x81, 0x91, 0x40, 0x0d, 0xd6, 0x8c, 0x5c,
            0x16, 0x3b,
        ];
        assert_eq!(
            privacy_nonce(42, &mic),
            [
                0x00, 0x2a, 0xd2, 0x51, 0x81, 0x91, 0x40, 0x0d, 0xd6, 0x8c, 0x5c, 0x16, 0x3b
            ]
        );
    }

    // req: CORE-3.6-001, CORE-4.4.2.1-001, CORE-4.8.1-001, CORE-4.8.2-006, CORE-4.8.2-007, CORE-4.8.2-008, CORE-4.8.2-009, CORE-4.8.2-011, CORE-4.8.3-004, CORE-4.8.3-005, CORE-4.8.3-006, CORE-4.8.3-007, CORE-4.8.3-010
    #[test]
    fn seal_and_open() {
        let h = unicast(false);
        let wire = seal(&h, b"payload", &key(), 7);
        let mut a = Vec::new();
        h.encode(&mut a);
        assert_eq!(
            &wire[..a.len()],
            &a[..],
            "the header travels in the clear as the AAD"
        );
        assert_eq!(wire.len(), a.len() + 7 + 16);
        let expected = aead_encrypt(
            &key(),
            b"payload",
            &a,
            &nonce(h.security_flags(), h.counter, 7),
        );
        assert_eq!(&wire[a.len()..], &expected[..]);
        let o = open(&wire, &key(), NonceSource::Node(7)).unwrap();
        assert_eq!(o.header, h);
        assert_eq!(o.payload, b"payload");
    }

    // req: CORE-4.8.3-008, CORE-4.8.1.1-004, CORE-4.8.1.1-005, CORE-4.8.1.1-006
    #[test]
    fn wrong_key_nonce_or_tamper_fails() {
        let wire = seal(&unicast(false), b"payload", &key(), 0);
        assert_eq!(
            open(&wire, &SymmetricKey([9; 16]), NonceSource::Node(0)),
            Err(OpenError::Authentication)
        );
        assert_eq!(
            open(&wire, &key(), NonceSource::Node(1)),
            Err(OpenError::Authentication)
        );
        let mut t = wire.clone();
        t[5] ^= 1; // the counter is authenticated
        assert_eq!(
            open(&t, &key(), NonceSource::Node(0)),
            Err(OpenError::Authentication)
        );
        assert!(open(&wire[..20], &key(), NonceSource::Node(0)).is_err());
    }

    // req: CORE-4.4.1.3-002, CORE-4.9.3-001, CORE-4.9.3-002, CORE-4.9.3-003, CORE-4.9.3-004, CORE-4.9.3-005, CORE-4.9.4-001, CORE-4.9.4-002, CORE-4.9.4-003, CORE-4.9.4-004, CORE-4.9.4-005
    #[test]
    fn privacy_obfuscates_counter_and_ids() {
        let mut h = unicast(true);
        h.session_type = SessionType::Group;
        h.source = Some(0x1122_3344_5566_7788);
        h.destination = Destination::Group(0x0101);
        let wire = seal(&h, b"hello", &key(), 0x1122_3344_5566_7788);
        let mut clear = Vec::new();
        h.encode(&mut clear);
        assert_eq!(wire[..4], clear[..4], "flags and session ID stay clear");
        // counter, source and destination: 4 + 8 + 2 bytes
        let mic: [u8; 16] = wire[wire.len() - 16..].try_into().unwrap();
        let cp = privacy_encrypt(
            &privacy_key(&key()),
            &clear[4..18],
            &privacy_nonce(h.session_id, &mic),
        );
        assert_eq!(wire[4..18], cp[..]);
        assert_ne!(wire[4..18], clear[4..18]);
        let o = open(&wire, &key(), NonceSource::Header).unwrap();
        assert_eq!(o.header, h);
        assert_eq!(o.payload, b"hello");
    }

    // req: CORE-4.8.1.1-007, CORE-4.8.1.1-008
    #[test]
    fn group_nonce_uses_header_source() {
        let mut h = unicast(false);
        h.session_type = SessionType::Group;
        h.source = Some(99);
        h.destination = Destination::Group(1);
        let wire = seal(&h, b"x", &key(), 99);
        assert!(open(&wire, &key(), NonceSource::Header).is_ok());
        h.source = None;
        let wire = seal(&h, b"x", &key(), 99);
        assert_eq!(
            open(&wire, &key(), NonceSource::Header),
            Err(OpenError::NoSourceNodeId)
        );
    }

    #[test]
    fn privacy_key_is_kdf() {
        let mut k = [0u8; 16];
        kdf(&key().0, &[], b"PrivacyKey", &mut k).unwrap();
        assert_eq!(privacy_key(&key()).0, k);
    }
}

#[cfg(test)]
mod extension_tests {
    use super::*;
    use crate::header::PayloadHeader;

    // A peer of a later version sends Message Extensions and Secured
    // Extensions with privacy on. The extension length stays clear, the
    // extensions are part of the AAD, and both are skipped.
    // req: CORE-4.4.1.7-003, CORE-4.4.3.7-003, CORE-4.8.2-009
    #[test]
    fn extensions_with_privacy() {
        let key = SymmetricKey([5; 16]);
        // Message Flags S=1, DSIZ=0; Session 7; Security Flags P|MX, unicast.
        let mut a = vec![0x04, 0x07, 0x00, 0xA0];
        a.extend_from_slice(&9u32.to_le_bytes());
        a.extend_from_slice(&0x55u64.to_le_bytes());
        a.extend_from_slice(&[2, 0, 0xE1, 0xE2]); // Message Extensions
        // Exchange Flags SX; opcode 1; exchange 3; protocol 1; Secured Extensions; payload.
        let p = [0x08, 0x01, 0x03, 0x00, 0x01, 0x00, 0x01, 0x00, 0x77, 0xAB];
        let n = nonce(0xA0, 9, 0x55);
        let c = aead_encrypt(&key, &p, &a, &n);
        let mic: [u8; 16] = c[c.len() - 16..].try_into().unwrap();
        let obf = privacy_encrypt(&privacy_key(&key), &a[4..16], &privacy_nonce(7, &mic));
        let mut wire = a.clone();
        wire[4..16].copy_from_slice(&obf);
        assert_eq!(
            wire[16..18],
            [2, 0],
            "the extension length is not obfuscated"
        );
        wire.extend_from_slice(&c);
        let o = open(&wire, &key, NonceSource::Node(0x55)).unwrap();
        assert_eq!(o.header.counter, 9);
        assert_eq!(o.header.source, Some(0x55));
        let (ph, at) = PayloadHeader::decode(&o.payload).unwrap();
        assert_eq!(ph.exchange_id, 3);
        assert_eq!(&o.payload[at..], &[0xAB]);
        // Tampering with the extension breaks the MIC: it is authenticated.
        let mut t = wire.clone();
        t[18] ^= 1;
        assert_eq!(
            open(&t, &key, NonceSource::Node(0x55)),
            Err(OpenError::Authentication)
        );
    }
}
