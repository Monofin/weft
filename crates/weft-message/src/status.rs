//! Status Report messages (Core Appendix D) and the Secure Channel protocol
//! codes (Core 4.11.1).

use crate::header::FrameError;
use crate::ids::ProtocolId;

/// Secure Channel protocol opcodes (Table 18).
pub mod opcode {
    /// MsgCounterSyncReq.
    pub const MSG_COUNTER_SYNC_REQ: u8 = 0x00;
    /// MsgCounterSyncRsp.
    pub const MSG_COUNTER_SYNC_RSP: u8 = 0x01;
    /// MRP Standalone Acknowledgement.
    pub const MRP_STANDALONE_ACK: u8 = 0x10;
    /// PBKDFParamRequest.
    pub const PBKDF_PARAM_REQUEST: u8 = 0x20;
    /// PBKDFParamResponse.
    pub const PBKDF_PARAM_RESPONSE: u8 = 0x21;
    /// PASE Pake1.
    pub const PASE_PAKE1: u8 = 0x22;
    /// PASE Pake2.
    pub const PASE_PAKE2: u8 = 0x23;
    /// PASE Pake3.
    pub const PASE_PAKE3: u8 = 0x24;
    /// CASE Sigma1.
    pub const CASE_SIGMA1: u8 = 0x30;
    /// CASE Sigma2.
    pub const CASE_SIGMA2: u8 = 0x31;
    /// CASE Sigma3.
    pub const CASE_SIGMA3: u8 = 0x32;
    /// CASE Sigma2_Resume.
    pub const CASE_SIGMA2_RESUME: u8 = 0x33;
    /// StatusReport.
    pub const STATUS_REPORT: u8 = 0x40;
    /// ICD Check-In message.
    pub const ICD_CHECK_IN: u8 = 0x50;
}

/// GeneralCode values (D.3.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct GeneralCode(pub u16);

#[allow(missing_docs)]
impl GeneralCode {
    pub const SUCCESS: Self = Self(0);
    pub const FAILURE: Self = Self(1);
    pub const BAD_PRECONDITION: Self = Self(2);
    pub const OUT_OF_RANGE: Self = Self(3);
    pub const BAD_REQUEST: Self = Self(4);
    pub const UNSUPPORTED: Self = Self(5);
    pub const UNEXPECTED: Self = Self(6);
    pub const RESOURCE_EXHAUSTED: Self = Self(7);
    pub const BUSY: Self = Self(8);
    pub const TIMEOUT: Self = Self(9);
    pub const CONTINUE: Self = Self(10);
    pub const ABORTED: Self = Self(11);
    pub const INVALID_ARGUMENT: Self = Self(12);
    pub const NOT_FOUND: Self = Self(13);
    pub const ALREADY_EXISTS: Self = Self(14);
    pub const PERMISSION_DENIED: Self = Self(15);
    pub const DATA_LOSS: Self = Self(16);
    pub const MESSAGE_TOO_LARGE: Self = Self(17);
}

/// Secure Channel ProtocolCode values (Table 19).
pub mod secure_channel_code {
    /// SESSION_ESTABLISHMENT_SUCCESS (GeneralCode SUCCESS, unencrypted).
    pub const SESSION_ESTABLISHMENT_SUCCESS: u16 = 0x0000;
    /// NO_SHARED_TRUST_ROOTS (GeneralCode FAILURE, unencrypted).
    pub const NO_SHARED_TRUST_ROOTS: u16 = 0x0001;
    /// INVALID_PARAMETER (GeneralCode FAILURE, unencrypted).
    pub const INVALID_PARAMETER: u16 = 0x0002;
    /// CLOSE_SESSION (GeneralCode SUCCESS, encrypted only).
    pub const CLOSE_SESSION: u16 = 0x0003;
    /// BUSY (GeneralCode BUSY, unencrypted, with ProtocolData).
    pub const BUSY: u16 = 0x0004;
}

/// ProtocolCode 0x0000: the success placeholder with SUCCESS or CONTINUE
/// (D.3.2).
pub const PROTOCOL_CODE_SUCCESS: u16 = 0x0000;
/// ProtocolCode 0xFFFF: no protocol-specific code (D.3.2).
pub const PROTOCOL_CODE_NONE: u16 = 0xFFFF;

/// A Status Report (D.3): GeneralCode, the fully qualified ProtocolId,
/// ProtocolCode and optional ProtocolData. It is always sent as Secure
/// Channel opcode 0x40 (D.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StatusReport {
    /// GeneralCode.
    pub general: GeneralCode,
    /// The protocol the ProtocolCode belongs to.
    pub protocol: ProtocolId,
    /// ProtocolCode.
    pub code: u16,
    /// ProtocolData; its meaning is defined by `protocol` (D.3.3).
    pub data: Vec<u8>,
}

impl StatusReport {
    /// A Secure Channel status report (4.11.1.3).
    pub fn secure_channel(general: GeneralCode, code: u16) -> Self {
        Self {
            general,
            protocol: ProtocolId::SECURE_CHANNEL,
            code,
            data: Vec::new(),
        }
    }

    /// Checks the ProtocolCode rules of D.3.2: 0x0000 only with SUCCESS or
    /// CONTINUE (CORE-D.3.2-001), 0xFFFF only when there is no specific
    /// code and never with FAILURE (CORE-D.3.2-002, CORE-D.3.2-003,
    /// CORE-D.3.2-005), 0x0001 to 0xFFFE for protocol-specific status
    /// (CORE-D.3.2-004). Weft checks every report it builds against these.
    pub fn is_well_formed(&self) -> bool {
        match self.code {
            PROTOCOL_CODE_SUCCESS => {
                self.general == GeneralCode::SUCCESS || self.general == GeneralCode::CONTINUE
            }
            PROTOCOL_CODE_NONE => self.general != GeneralCode::FAILURE,
            _ => true,
        }
    }

    /// The application payload (D.3), little-endian.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(8 + self.data.len());
        out.extend_from_slice(&self.general.0.to_le_bytes());
        out.extend_from_slice(&self.protocol.to_u32().to_le_bytes());
        out.extend_from_slice(&self.code.to_le_bytes());
        out.extend_from_slice(&self.data);
        out
    }

    /// Parses an application payload: the first eight octets are the
    /// codes, the remaining N - 8 the ProtocolData (D.3.3).
    pub fn decode(payload: &[u8]) -> Result<Self, FrameError> {
        if payload.len() < 8 {
            return Err(FrameError::Truncated);
        }
        Ok(Self {
            general: GeneralCode(u16::from_le_bytes([payload[0], payload[1]])),
            protocol: ProtocolId::from_u32(u32::from_le_bytes(
                payload[2..6].try_into().expect("4 bytes"),
            )),
            code: u16::from_le_bytes([payload[6], payload[7]]),
            data: payload[8..].to_vec(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // The three worked examples of D.4.
    // req: CORE-D.2-001, CORE-D.2-002, CORE-D.3.2-004, CORE-D.3.3-001
    #[test]
    fn appendix_d4_examples() {
        let r = StatusReport {
            general: GeneralCode::FAILURE,
            protocol: ProtocolId::BDX,
            code: 0x0052,
            data: vec![],
        };
        assert_eq!(r.encode(), [0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x52, 0x00]);
        assert_eq!(StatusReport::decode(&r.encode()).unwrap(), r);

        let r = StatusReport {
            general: GeneralCode::SUCCESS,
            protocol: ProtocolId {
                vendor: 0xFFF1,
                id: 0xAABB,
            },
            code: 0,
            data: vec![],
        };
        assert_eq!(r.encode(), [0x00, 0x00, 0xBB, 0xAA, 0xF1, 0xFF, 0x00, 0x00]);

        let r = StatusReport {
            general: GeneralCode::FAILURE,
            protocol: ProtocolId {
                vendor: 0xFFF1,
                id: 0xAABB,
            },
            code: 9921,
            data: vec![0x55, 0x66, 0xEE, 0xFF],
        };
        assert_eq!(
            r.encode(),
            [
                0x01, 0x00, 0xBB, 0xAA, 0xF1, 0xFF, 0xC1, 0x26, 0x55, 0x66, 0xEE, 0xFF
            ]
        );
        assert_eq!(StatusReport::decode(&r.encode()).unwrap(), r);
        assert_eq!(StatusReport::decode(&[0; 7]), Err(FrameError::Truncated));
    }

    // req: CORE-D.3.2-001, CORE-D.3.2-002, CORE-D.3.2-003, CORE-D.3.2-005
    #[test]
    fn protocol_code_rules() {
        let sc = StatusReport::secure_channel;
        assert!(sc(GeneralCode::SUCCESS, PROTOCOL_CODE_SUCCESS).is_well_formed());
        assert!(sc(GeneralCode::CONTINUE, PROTOCOL_CODE_SUCCESS).is_well_formed());
        assert!(!sc(GeneralCode::FAILURE, PROTOCOL_CODE_SUCCESS).is_well_formed());
        assert!(!sc(GeneralCode::FAILURE, PROTOCOL_CODE_NONE).is_well_formed());
        assert!(sc(GeneralCode::BUSY, PROTOCOL_CODE_NONE).is_well_formed());
        assert!(sc(GeneralCode::FAILURE, secure_channel_code::INVALID_PARAMETER).is_well_formed());
    }

    // The BUSY example of 4.11.1.5: wait 500 ms.
    #[test]
    fn busy_example() {
        let mut r = StatusReport::secure_channel(GeneralCode::BUSY, secure_channel_code::BUSY);
        r.data = 500u16.to_le_bytes().to_vec();
        assert_eq!(r.data, [0xF4, 0x01]);
    }
}
