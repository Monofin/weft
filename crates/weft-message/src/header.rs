//! The message header and the protocol (payload) header (Core 4.4).
//!
//! All multi-byte fields are little-endian (4.4). Reserved bits are written
//! as zero and ignored on reception (1.8.2, CORE-4.4.1.1-001,
//! CORE-4.4.1.3-001, CORE-4.4.3.1-001).

use crate::ids::ProtocolId;

/// Why a frame could not be parsed. Every one of these means the message is
/// dropped without a message-layer acknowledgement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameError {
    /// The buffer ends inside a field.
    Truncated,
    /// The Version field is not 0 (CORE-4.4.1.1-002, CORE-4.7.2-003).
    UnsupportedVersion,
    /// DSIZ is 3, reserved (CORE-4.4.1.1-005).
    ReservedDestinationSize,
    /// Session Type is 2 or 3, reserved (CORE-4.4.1.3-006).
    ReservedSessionType,
    /// A field combination 4.7.2 step 1 rejects: a Group ID destination on
    /// a unicast session, or a group message without a source or
    /// destination (CORE-4.7.2-004 to CORE-4.7.2-006).
    InvalidAddressing,
}

impl core::fmt::Display for FrameError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Truncated => "truncated frame",
            Self::UnsupportedVersion => "unsupported message format version",
            Self::ReservedDestinationSize => "reserved DSIZ value",
            Self::ReservedSessionType => "reserved session type",
            Self::InvalidAddressing => "invalid source or destination for the session type",
        })
    }
}

impl std::error::Error for FrameError {}

/// Session Type (4.4.1.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SessionType {
    /// 0: a unicast session; with Session ID 0 it is the unsecured session.
    Unicast,
    /// 1: a group session.
    Group,
}

/// The Destination Node ID field, as DSIZ selects it (4.4.1.1, 4.4.1.6).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Destination {
    /// DSIZ 0: no destination field.
    None,
    /// DSIZ 1: a 64-bit Node ID.
    Node(u64),
    /// DSIZ 2: a 16-bit Group ID.
    Group(u16),
}

impl Destination {
    fn dsiz(self) -> u8 {
        match self {
            Self::None => 0,
            Self::Node(_) => 1,
            Self::Group(_) => 2,
        }
    }

    fn len(self) -> usize {
        match self {
            Self::None => 0,
            Self::Node(_) => 8,
            Self::Group(_) => 2,
        }
    }
}

const MF_S: u8 = 1 << 2;
const MF_DSIZ: u8 = 0x03;
const SF_P: u8 = 1 << 7;
const SF_C: u8 = 1 << 6;
const SF_MX: u8 = 1 << 5;
const SF_SESSION_TYPE: u8 = 0x03;

/// The first four octets of a message, which privacy never obfuscates:
/// Message Flags, Session ID and Security Flags (4.4.1, 4.9.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FixedHeader {
    /// Message Flags as received.
    pub message_flags: u8,
    /// Session ID.
    pub session_id: u16,
    /// Security Flags as received.
    pub security_flags: u8,
}

impl FixedHeader {
    /// Parses and checks the fixed part: Version 0, DSIZ and Session Type
    /// not reserved.
    pub fn parse(buf: &[u8]) -> Result<Self, FrameError> {
        if buf.len() < 4 {
            return Err(FrameError::Truncated);
        }
        let h = Self {
            message_flags: buf[0],
            session_id: u16::from_le_bytes([buf[1], buf[2]]),
            security_flags: buf[3],
        };
        if h.message_flags >> 4 != 0 {
            return Err(FrameError::UnsupportedVersion);
        }
        if h.message_flags & MF_DSIZ == 3 {
            return Err(FrameError::ReservedDestinationSize);
        }
        if h.security_flags & SF_SESSION_TYPE > 1 {
            return Err(FrameError::ReservedSessionType);
        }
        Ok(h)
    }

    /// The session type.
    pub fn session_type(&self) -> SessionType {
        if self.security_flags & SF_SESSION_TYPE == 0 {
            SessionType::Unicast
        } else {
            SessionType::Group
        }
    }

    /// Whether this is the unsecured session: Session Type unicast and
    /// Session ID 0 (CORE-4.4.1.3-007).
    pub fn is_unsecured(&self) -> bool {
        self.session_type() == SessionType::Unicast && self.session_id == 0
    }

    /// The P flag (4.4.1.3).
    pub fn privacy(&self) -> bool {
        self.security_flags & SF_P != 0
    }

    /// The C flag (4.4.1.3).
    pub fn control(&self) -> bool {
        self.security_flags & SF_C != 0
    }

    /// The S flag (4.4.1.1).
    pub fn has_source(&self) -> bool {
        self.message_flags & MF_S != 0
    }

    /// The DSIZ field (4.4.1.1).
    pub fn dsiz(&self) -> u8 {
        self.message_flags & MF_DSIZ
    }

    /// Length of the fields privacy covers: Message Counter, Source Node ID
    /// and Destination Node ID when present (4.9.3).
    pub fn obfuscated_len(&self) -> usize {
        4 + if self.has_source() { 8 } else { 0 }
            + match self.dsiz() {
                1 => 8,
                2 => 2,
                _ => 0,
            }
    }

    /// The addressing checks of 4.7.2 step 1 (CORE-4.7.2-004 to
    /// CORE-4.7.2-006).
    pub fn check_addressing(&self) -> Result<(), FrameError> {
        match self.session_type() {
            SessionType::Unicast if self.dsiz() == 2 => Err(FrameError::InvalidAddressing),
            SessionType::Group if self.dsiz() == 0 || !self.has_source() => {
                Err(FrameError::InvalidAddressing)
            }
            _ => Ok(()),
        }
    }
}

/// A message header (4.4.1), without Message Extensions: version 1.0 nodes
/// never send them (CORE-4.4.1.3-005) and skip them on reception
/// (CORE-4.4.1.7-004).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MessageHeader {
    /// Session ID (4.4.1.2).
    pub session_id: u16,
    /// Session Type (4.4.1.3).
    pub session_type: SessionType,
    /// P flag: privacy obfuscation applies (4.4.1.3).
    pub privacy: bool,
    /// C flag: a control message (4.4.1.3).
    pub control: bool,
    /// Message Counter (4.4.1.4).
    pub counter: u32,
    /// Source Node ID; present if and only if the S flag is set
    /// (CORE-4.4.1.1-003, CORE-4.4.1.5-001).
    pub source: Option<u64>,
    /// Destination Node ID (4.4.1.6).
    pub destination: Destination,
}

impl MessageHeader {
    /// The Security Flags octet as sent; it is also the first octet of the
    /// nonce (4.8.1.1).
    pub fn security_flags(&self) -> u8 {
        let st = match self.session_type {
            SessionType::Unicast => 0,
            SessionType::Group => 1,
        };
        (if self.privacy { SF_P } else { 0 }) | (if self.control { SF_C } else { 0 }) | st
    }

    /// Whether this is the unsecured session (CORE-4.4.1.3-007).
    pub fn is_unsecured(&self) -> bool {
        self.session_type == SessionType::Unicast && self.session_id == 0
    }

    /// Encoded length.
    pub fn len(&self) -> usize {
        8 + if self.source.is_some() { 8 } else { 0 } + self.destination.len()
    }

    /// Always false: a header has at least its fixed fields.
    pub fn is_empty(&self) -> bool {
        false
    }

    /// Appends the header. The Version is 0 and reserved bits and MX are
    /// zero (CORE-1.8.2-003, CORE-4.4.1.1-001, CORE-4.4.1.3-001,
    /// CORE-4.4.1.3-005).
    pub fn encode(&self, out: &mut Vec<u8>) {
        let mf = (if self.source.is_some() { MF_S } else { 0 }) | self.destination.dsiz();
        out.push(mf);
        out.extend_from_slice(&self.session_id.to_le_bytes());
        out.push(self.security_flags());
        out.extend_from_slice(&self.counter.to_le_bytes());
        if let Some(s) = self.source {
            out.extend_from_slice(&s.to_le_bytes());
        }
        match self.destination {
            Destination::None => {}
            Destination::Node(n) => out.extend_from_slice(&n.to_le_bytes()),
            Destination::Group(g) => out.extend_from_slice(&g.to_le_bytes()),
        }
    }

    /// Parses a header whose privacy-covered fields are in the clear.
    /// Returns the header and its length including any Message Extensions
    /// block, which is skipped (CORE-4.4.1.7-004). The whole of that length
    /// is the additional data of the AEAD (4.8.2 step 6d).
    pub fn decode(buf: &[u8]) -> Result<(Self, usize), FrameError> {
        let fixed = FixedHeader::parse(buf)?;
        let mut at = 4;
        let take = |at: &mut usize, n: usize| -> Result<&[u8], FrameError> {
            let s = buf.get(*at..*at + n).ok_or(FrameError::Truncated)?;
            *at += n;
            Ok(s)
        };
        let counter = u32::from_le_bytes(take(&mut at, 4)?.try_into().expect("4 bytes"));
        let source = if fixed.has_source() {
            Some(u64::from_le_bytes(
                take(&mut at, 8)?.try_into().expect("8 bytes"),
            ))
        } else {
            None
        };
        let destination = match fixed.dsiz() {
            0 => Destination::None,
            1 => Destination::Node(u64::from_le_bytes(
                take(&mut at, 8)?.try_into().expect("8 bytes"),
            )),
            2 => Destination::Group(u16::from_le_bytes(
                take(&mut at, 2)?.try_into().expect("2 bytes"),
            )),
            _ => unreachable!("checked by FixedHeader::parse"),
        };
        if fixed.security_flags & SF_MX != 0 {
            let n = u16::from_le_bytes(take(&mut at, 2)?.try_into().expect("2 bytes"));
            take(&mut at, usize::from(n))?;
        }
        let header = Self {
            session_id: fixed.session_id,
            session_type: fixed.session_type(),
            privacy: fixed.privacy(),
            control: fixed.control(),
            counter,
            source,
            destination,
        };
        Ok((header, at))
    }
}

const XF_I: u8 = 1 << 0;
const XF_A: u8 = 1 << 1;
const XF_R: u8 = 1 << 2;
const XF_SX: u8 = 1 << 3;
const XF_V: u8 = 1 << 4;

/// The protocol header at the start of the message payload (4.4.3).
/// Secured Extensions are never sent (CORE-4.4.3.1-006) and are skipped on
/// reception (CORE-4.4.3.7-002).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PayloadHeader {
    /// I flag: sent by the exchange initiator (4.4.3.1).
    pub initiator: bool,
    /// R flag: the sender wants an acknowledgement (4.4.3.1).
    pub reliable: bool,
    /// The Acknowledged Message Counter; `Some` sets the A flag
    /// (CORE-4.4.3.6-001).
    pub ack: Option<u32>,
    /// Protocol Opcode (4.4.3.2).
    pub opcode: u8,
    /// Exchange ID (4.4.3.3).
    pub exchange_id: u16,
    /// Protocol Vendor ID and Protocol ID (4.4.3.4, 4.4.3.5).
    pub protocol: ProtocolId,
}

impl PayloadHeader {
    /// Appends the header. The V flag and Protocol Vendor ID are present
    /// only for a non-standard vendor (CORE-4.4.3.5-001).
    pub fn encode(&self, out: &mut Vec<u8>) {
        let mut xf = 0;
        if self.initiator {
            xf |= XF_I;
        }
        if self.ack.is_some() {
            xf |= XF_A;
        }
        if self.reliable {
            xf |= XF_R;
        }
        if self.protocol.vendor != 0 {
            xf |= XF_V;
        }
        out.push(xf);
        out.push(self.opcode);
        out.extend_from_slice(&self.exchange_id.to_le_bytes());
        if self.protocol.vendor != 0 {
            out.extend_from_slice(&self.protocol.vendor.to_le_bytes());
        }
        out.extend_from_slice(&self.protocol.id.to_le_bytes());
        if let Some(a) = self.ack {
            out.extend_from_slice(&a.to_le_bytes());
        }
    }

    /// Parses the header; returns it and the offset of the application
    /// payload.
    pub fn decode(buf: &[u8]) -> Result<(Self, usize), FrameError> {
        let mut at = 0;
        let take = |at: &mut usize, n: usize| -> Result<&[u8], FrameError> {
            let s = buf.get(*at..*at + n).ok_or(FrameError::Truncated)?;
            *at += n;
            Ok(s)
        };
        let xf = take(&mut at, 1)?[0];
        let opcode = take(&mut at, 1)?[0];
        let exchange_id = u16::from_le_bytes(take(&mut at, 2)?.try_into().expect("2"));
        let vendor = if xf & XF_V != 0 {
            u16::from_le_bytes(take(&mut at, 2)?.try_into().expect("2"))
        } else {
            0
        };
        let id = u16::from_le_bytes(take(&mut at, 2)?.try_into().expect("2"));
        let ack = if xf & XF_A != 0 {
            Some(u32::from_le_bytes(take(&mut at, 4)?.try_into().expect("4")))
        } else {
            None
        };
        if xf & XF_SX != 0 {
            let n = u16::from_le_bytes(take(&mut at, 2)?.try_into().expect("2"));
            take(&mut at, usize::from(n))?;
        }
        let h = Self {
            initiator: xf & XF_I != 0,
            reliable: xf & XF_R != 0,
            ack,
            opcode,
            exchange_id,
            protocol: ProtocolId { vendor, id },
        };
        Ok((h, at))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header() -> MessageHeader {
        MessageHeader {
            session_id: 0x1234,
            session_type: SessionType::Unicast,
            privacy: false,
            control: false,
            counter: 0x0102_0304,
            source: None,
            destination: Destination::None,
        }
    }

    // req: CORE-4.4-001, CORE-4.4.1.1-003, CORE-4.4.1.1-004, CORE-4.4.1.3-002, CORE-4.4.1.3-003, CORE-4.4.1.5-001
    #[test]
    fn message_header_layout() {
        let mut h = header();
        let mut b = Vec::new();
        h.encode(&mut b);
        assert_eq!(b, [0x00, 0x34, 0x12, 0x00, 0x04, 0x03, 0x02, 0x01]);
        h.source = Some(0x1122_3344_5566_7788);
        h.destination = Destination::Group(0xABCD);
        h.session_type = SessionType::Group;
        h.privacy = true;
        h.control = true;
        b.clear();
        h.encode(&mut b);
        assert_eq!(
            b,
            [
                0x06, 0x34, 0x12, 0xC1, 0x04, 0x03, 0x02, 0x01, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33,
                0x22, 0x11, 0xCD, 0xAB
            ]
        );
        assert_eq!(MessageHeader::decode(&b).unwrap(), (h, b.len()));
    }

    // req: CORE-1.8.2-001, CORE-1.8.2-003, CORE-4.4.1.1-001, CORE-4.4.1.3-001
    #[test]
    fn reserved_bits_ignored_on_reception() {
        // Message Flags bit 3 and Security Flags bits 2..4 are reserved.
        let b = [0x08, 0x01, 0x00, 0x1C, 1, 0, 0, 0];
        let (h, n) = MessageHeader::decode(&b).unwrap();
        assert_eq!(n, 8);
        assert_eq!(h.session_id, 1);
        assert!(!h.privacy && !h.control);
        // and written as zero
        let mut out = Vec::new();
        h.encode(&mut out);
        assert_eq!(out[0], 0x00);
        assert_eq!(out[3], 0x00);
    }

    // req: CORE-4.4.1.1-002, CORE-4.4.1.1-005, CORE-4.4.1.3-006, CORE-4.7.2-003
    #[test]
    fn reserved_values_dropped() {
        assert_eq!(
            FixedHeader::parse(&[0x10, 0, 0, 0]),
            Err(FrameError::UnsupportedVersion)
        );
        assert_eq!(
            FixedHeader::parse(&[0x03, 0, 0, 0]),
            Err(FrameError::ReservedDestinationSize)
        );
        assert_eq!(
            FixedHeader::parse(&[0x00, 0, 0, 0x02]),
            Err(FrameError::ReservedSessionType)
        );
        assert_eq!(
            FixedHeader::parse(&[0x00, 0, 0, 0x03]),
            Err(FrameError::ReservedSessionType)
        );
    }

    // req: CORE-4.4.1.3-004, CORE-4.4.1.3-005, CORE-4.4.1.7-001, CORE-4.4.1.7-002, CORE-4.4.1.7-004
    #[test]
    fn message_extensions_skipped() {
        let b = [
            0x00, 0x05, 0x00, 0x20, 9, 0, 0, 0, 3, 0, 0xAA, 0xBB, 0xCC, 0xEE,
        ];
        let (h, n) = MessageHeader::decode(&b).unwrap();
        assert_eq!(n, 13);
        assert_eq!(h.counter, 9);
        // MX is never sent
        let mut out = Vec::new();
        h.encode(&mut out);
        assert_eq!(out[3] & SF_MX, 0);
        assert_eq!(MessageHeader::decode(&b[..12]), Err(FrameError::Truncated));
    }

    // req: CORE-4.4.1.3-007, CORE-4.4.1.3-009
    #[test]
    fn unsecured_session_indication() {
        assert!(FixedHeader::parse(&[0, 0, 0, 0]).unwrap().is_unsecured());
        assert!(!FixedHeader::parse(&[0, 1, 0, 0]).unwrap().is_unsecured());
        assert!(!FixedHeader::parse(&[0, 0, 0, 1]).unwrap().is_unsecured());
    }

    // req: CORE-4.7.2-004, CORE-4.7.2-005, CORE-4.7.2-006
    #[test]
    fn addressing_checks() {
        let f = |mf, sf| {
            FixedHeader::parse(&[mf, 1, 0, sf])
                .unwrap()
                .check_addressing()
        };
        assert_eq!(f(0x02, 0x00), Err(FrameError::InvalidAddressing));
        assert_eq!(f(0x04, 0x01), Err(FrameError::InvalidAddressing));
        assert_eq!(f(0x02, 0x01), Err(FrameError::InvalidAddressing));
        assert_eq!(f(0x06, 0x01), Ok(()));
        assert_eq!(f(0x00, 0x00), Ok(()));
        assert_eq!(f(0x01, 0x00), Ok(()));
    }

    // req: CORE-4.4.3.1-002, CORE-4.4.3.1-003, CORE-4.4.3.1-004, CORE-4.4.3.1-007, CORE-4.4.3.5-001, CORE-4.4.3.6-001
    #[test]
    fn payload_header_layout() {
        let mut p = PayloadHeader {
            initiator: true,
            reliable: true,
            ack: Some(0x0A0B_0C0D),
            opcode: 0x20,
            exchange_id: 0xBEEF,
            protocol: ProtocolId::SECURE_CHANNEL,
        };
        let mut b = Vec::new();
        p.encode(&mut b);
        assert_eq!(
            b,
            [0x07, 0x20, 0xEF, 0xBE, 0x00, 0x00, 0x0D, 0x0C, 0x0B, 0x0A]
        );
        assert_eq!(PayloadHeader::decode(&b).unwrap(), (p, b.len()));
        p.protocol = ProtocolId {
            vendor: 0xFFF1,
            id: 0x0102,
        };
        p.ack = None;
        p.initiator = false;
        b.clear();
        p.encode(&mut b);
        assert_eq!(b, [0x14, 0x20, 0xEF, 0xBE, 0xF1, 0xFF, 0x02, 0x01]);
        assert_eq!(PayloadHeader::decode(&b).unwrap(), (p, b.len()));
    }

    // req: CORE-4.4.3.1-001, CORE-4.4.3.1-005, CORE-4.4.3.1-006, CORE-4.4.3.7-001, CORE-4.4.3.7-002
    #[test]
    fn secured_extensions_and_reserved_exchange_flags() {
        // SX set with a 2-byte block, plus reserved bits 5..7.
        let b = [
            0xE8, 0x01, 0x02, 0x00, 0x01, 0x00, 0x02, 0x00, 0x11, 0x22, 0x99,
        ];
        let (p, n) = PayloadHeader::decode(&b).unwrap();
        assert_eq!(n, 10);
        assert_eq!(p.protocol, ProtocolId::INTERACTION_MODEL);
        assert!(!p.initiator && !p.reliable && p.ack.is_none());
        let mut out = Vec::new();
        p.encode(&mut out);
        assert_eq!(out[0], 0);
    }
}
