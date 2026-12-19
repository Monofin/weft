//! Certificate Authenticated Session Establishment (Core 4.14.2), with
//! session resumption (4.14.2.2), as pure state machines over message
//! payloads. [`crate::SessionManager`] runs them over exchanges.

use weft_cert::{ChainTime, verify_noc_chain_at};
use weft_crypto::{
    AEAD_MIC_LENGTH_BYTES, Drbg, GROUP_SIZE_BYTES, KeyPair, PUBLIC_KEY_SIZE_BYTES, PublicKey,
    SYMMETRIC_KEY_LENGTH_BYTES, Signature, SymmetricKey, aead_decrypt, aead_encrypt, hash, kdf,
};
use weft_message::status::{GeneralCode, StatusReport, opcode, secure_channel_code};
use weft_tlv::{Tag, Writer};
use zeroize::Zeroizing;

use crate::fabric::OperationalCredentials;
use crate::fields::{Fields, SchemaError, decode};
use crate::params::SessionParameters;
use crate::pase::{SessionKeys, invalid_parameter, session_keys};

/// The length of initiatorRandom and responderRandom.
pub const RANDOM_LEN: usize = 32;
/// The length of a Resumption ID.
pub const RESUMPTION_ID_LEN: usize = 16;
/// The length of a destination identifier (CRYPTO_HASH_LEN_BYTES).
pub const DESTINATION_ID_LEN: usize = 32;
const SIGNATURE_LEN: usize = 2 * GROUP_SIZE_BYTES;

/// TBEData2_Nonce: "NCASE_Sigma2N".
pub const TBE_DATA2_NONCE: &[u8; 13] = b"NCASE_Sigma2N";
/// TBEData3_Nonce: "NCASE_Sigma3N".
pub const TBE_DATA3_NONCE: &[u8; 13] = b"NCASE_Sigma3N";
/// Resume1MIC_Nonce. Both places the spec lists it give the octets of
/// "NCASE_SigmaS1", though one comment reads "NCASE_SigmaR1"; the octets
/// are normative (the development notes).
pub const RESUME1_MIC_NONCE: &[u8; 13] = b"NCASE_SigmaS1";
/// Resume2MIC_Nonce: the octets of "NCASE_SigmaS2", as for
/// [`RESUME1_MIC_NONCE`].
pub const RESUME2_MIC_NONCE: &[u8; 13] = b"NCASE_SigmaS2";
/// S2K_Info.
pub const S2K_INFO: &[u8] = b"Sigma2";
/// S3K_Info.
pub const S3K_INFO: &[u8] = b"Sigma3";
/// S1RK_Info.
pub const S1RK_INFO: &[u8] = b"Sigma1_Resume";
/// S2RK_Info.
pub const S2RK_INFO: &[u8] = b"Sigma2_Resume";
/// SEKeys_Info.
pub const SE_KEYS_INFO: &[u8] = b"SessionKeys";
/// RSEKeys_Info.
pub const RSE_KEYS_INFO: &[u8] = b"SessionResumptionKeys";

/// StatusReport(FAILURE, SECURE_CHANNEL, NO_SHARED_TRUST_ROOTS)
/// (CORE-4.14.2.3-025).
pub fn no_shared_trust_roots() -> StatusReport {
    StatusReport::secure_channel(
        GeneralCode::FAILURE,
        secure_channel_code::NO_SHARED_TRUST_ROOTS,
    )
}

/// SigmaFinished (4.14.2.3.13).
pub fn sigma_finished() -> StatusReport {
    StatusReport::secure_channel(
        GeneralCode::SUCCESS,
        secure_channel_code::SESSION_ESTABLISHMENT_SUCCESS,
    )
}

/// The Session Resumption State of 4.14.2.2.1.
#[derive(Clone)]
pub struct ResumptionState {
    /// ResumptionID.
    pub resumption_id: [u8; RESUMPTION_ID_LEN],
    /// The SharedSecret of the CASE run that first established it
    /// (CORE-4.14.2.2-003, CORE-4.13.2.3-001).
    pub shared_secret: Zeroizing<[u8; GROUP_SIZE_BYTES]>,
    /// Local Fabric Index.
    pub fabric_index: u8,
    /// Peer Node ID.
    pub peer_node_id: u64,
    /// Peer CASE Authenticated Tags.
    pub peer_cats: Vec<u32>,
    /// When the peer's certificates are all valid, as the CASE run that
    /// first established it saw them; `None` when not known.
    pub peer_validity: Option<weft_cert::Validity>,
}

impl core::fmt::Debug for ResumptionState {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ResumptionState")
            .field("fabric_index", &self.fabric_index)
            .field("peer_node_id", &self.peer_node_id)
            .finish_non_exhaustive()
    }
}

/// A successful CASE: keys and the session context of 4.14.2.7.
pub struct CaseEstablished {
    /// Session keys and AttestationChallenge.
    pub keys: SessionKeys,
    /// Local Session Identifier.
    pub local_session_id: u16,
    /// Peer Session Identifier.
    pub peer_session_id: u16,
    /// The peer's session parameters, if it sent them.
    pub peer_params: Option<SessionParameters>,
    /// Local Fabric Index.
    pub fabric_index: u8,
    /// This node's Node ID on the fabric.
    pub local_node_id: u64,
    /// The peer's Node ID.
    pub peer_node_id: u64,
    /// The peer's CASE Authenticated Tags.
    pub peer_cats: Vec<u32>,
    /// What resuming this session later takes.
    pub resumption: ResumptionState,
    /// Whether this session came from resumption.
    pub resumed: bool,
}

fn schema(_: SchemaError) -> StatusReport {
    invalid_parameter()
}

fn key_from(secret: &[u8], salt: &[u8], info: &[u8]) -> SymmetricKey {
    let mut k = [0u8; SYMMETRIC_KEY_LENGTH_BYTES];
    kdf(secret, salt, info, &mut k).expect("16 bytes is within HKDF's limit");
    SymmetricKey(k)
}

fn cat(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}

fn random<const N: usize>(drbg: &mut Drbg) -> [u8; N] {
    let mut r = [0u8; N];
    drbg.generate(&mut r, &[]);
    r
}

fn fixed<const N: usize>(b: &[u8]) -> [u8; N] {
    b.try_into().expect("length checked by the schema")
}

/// sigma-2-tbsdata or sigma-3-tbsdata: the sender's certificates, then
/// the sender's and the receiver's ephemeral keys.
fn tbs(noc: &[u8], icac: Option<&[u8]>, own_eph: &[u8], peer_eph: &[u8]) -> Vec<u8> {
    let mut w = Writer::new();
    let enc = |w: &mut Writer| -> Result<(), weft_tlv::Error> {
        w.start_structure(Tag::Anonymous)?;
        w.bytes(Tag::Context(1), noc)?;
        if let Some(i) = icac {
            w.bytes(Tag::Context(2), i)?;
        }
        w.bytes(Tag::Context(3), own_eph)?;
        w.bytes(Tag::Context(4), peer_eph)?;
        w.end_container()
    };
    enc(&mut w).expect("well-formed by construction");
    w.finish().expect("closed")
}

/// sigma-2-tbedata or sigma-3-tbedata. The certificates are the same
/// octets as in the signed data (CORE-4.14.2.3-035, CORE-4.14.2.3-036,
/// CORE-4.14.2.3-066, CORE-4.14.2.3-067).
fn tbe(noc: &[u8], icac: Option<&[u8]>, sig: &Signature, resumption_id: Option<&[u8]>) -> Vec<u8> {
    let mut w = Writer::new();
    let enc = |w: &mut Writer| -> Result<(), weft_tlv::Error> {
        w.start_structure(Tag::Anonymous)?;
        w.bytes(Tag::Context(1), noc)?;
        if let Some(i) = icac {
            w.bytes(Tag::Context(2), i)?;
        }
        w.bytes(Tag::Context(3), &sig.0)?;
        if let Some(r) = resumption_id {
            w.bytes(Tag::Context(4), r)?;
        }
        w.end_container()
    };
    enc(&mut w).expect("well-formed by construction");
    w.finish().expect("closed")
}

/// The decrypted sender identity of Sigma2 or Sigma3.
struct Tbe {
    noc: Vec<u8>,
    icac: Option<Vec<u8>>,
    signature: Signature,
    resumption_id: Option<[u8; RESUMPTION_ID_LEN]>,
}

fn parse_tbe(buf: &[u8], with_resumption: bool) -> Result<Tbe, SchemaError> {
    let el = decode(buf)?;
    let f = Fields::top(&el)?;
    Ok(Tbe {
        noc: f.req_bytes(1, 1..=usize::MAX, "NOC")?.to_vec(),
        icac: f.bytes(2, 1..=usize::MAX, "ICAC")?.map(<[u8]>::to_vec),
        signature: Signature(fixed(f.req_bytes(
            3,
            SIGNATURE_LEN..=SIGNATURE_LEN,
            "signature",
        )?)),
        resumption_id: if with_resumption {
            Some(fixed(f.req_bytes(
                4,
                RESUMPTION_ID_LEN..=RESUMPTION_ID_LEN,
                "resumptionID",
            )?))
        } else {
            None
        },
    })
}

/// Checks the peer's certificates and its signature over the tbsdata
/// (4.14.2.3.7 steps 5 to 11, 4.14.2.3.9 steps 4 to 10): the chain leads to
/// this fabric's root at `time`, the Fabric ID is this fabric's, and the
/// signature verifies under the NOC's key.
fn verify_peer(
    fabric: &OperationalCredentials,
    t: &Tbe,
    peer_eph: &[u8],
    own_eph: &[u8],
    time: ChainTime,
) -> Result<weft_cert::NodeIdentity, StatusReport> {
    let (rcac, _, _) = fabric.certificates();
    // Crypto_VerifyChain with the DN rules of every element
    // (CORE-4.14.2.3-053..055, CORE-4.14.2.3-057, CORE-4.14.2.3-079..081,
    // CORE-4.14.2.3-083).
    let id = verify_noc_chain_at(&t.noc, t.icac.as_deref(), rcac, time)
        .map_err(|_| invalid_parameter())?;
    if id.fabric_id != fabric.fabric_id() || &id.root_public_key != fabric.root_public_key() {
        return Err(invalid_parameter());
    }
    let key = PublicKey::from_sec1(&id.public_key).map_err(|_| invalid_parameter())?;
    key.verify(
        &tbs(&t.noc, t.icac.as_deref(), peer_eph, own_eph),
        &t.signature,
    )
    .map_err(|_| invalid_parameter())?;
    Ok(id)
}

/// When the peer's NOC, ICAC and this fabric's RCAC are all valid.
fn peer_validity(fabric: &OperationalCredentials, t: &Tbe) -> Option<weft_cert::Validity> {
    let (rcac, _, _) = fabric.certificates();
    let mut certs: Vec<&[u8]> = vec![&t.noc, rcac];
    if let Some(i) = t.icac.as_deref() {
        certs.push(i);
    }
    weft_cert::Validity::of(&certs).ok()
}

/// The fields of Sigma1.
struct Sigma1 {
    random: [u8; RANDOM_LEN],
    session_id: u16,
    destination_id: [u8; DESTINATION_ID_LEN],
    eph: [u8; PUBLIC_KEY_SIZE_BYTES],
    params: Option<SessionParameters>,
    resume: Option<([u8; RESUMPTION_ID_LEN], [u8; AEAD_MIC_LENGTH_BYTES])>,
}

fn parse_sigma1(buf: &[u8]) -> Result<Sigma1, StatusReport> {
    let el = decode(buf).map_err(schema)?;
    let f = Fields::top(&el).map_err(schema)?;
    let rid = f
        .bytes(6, RESUMPTION_ID_LEN..=RESUMPTION_ID_LEN, "resumptionID")
        .map_err(schema)?;
    let mic = f
        .bytes(
            7,
            AEAD_MIC_LENGTH_BYTES..=AEAD_MIC_LENGTH_BYTES,
            "initiatorResumeMIC",
        )
        .map_err(schema)?;
    let resume = match (rid, mic) {
        (Some(r), Some(m)) => Some((fixed(r), fixed(m))),
        (None, None) => None,
        // One without the other (CORE-4.14.2.3-017).
        _ => return Err(invalid_parameter()),
    };
    let session_id = f
        .req_uint(2, u16::MAX.into(), "initiatorSessionId")
        .map_err(schema)? as u16;
    if session_id == 0 {
        return Err(invalid_parameter());
    }
    Ok(Sigma1 {
        random: fixed(
            f.req_bytes(1, RANDOM_LEN..=RANDOM_LEN, "initiatorRandom")
                .map_err(schema)?,
        ),
        session_id,
        destination_id: fixed(
            f.req_bytes(3, DESTINATION_ID_LEN..=DESTINATION_ID_LEN, "destinationId")
                .map_err(schema)?,
        ),
        eph: fixed(
            f.req_bytes(
                4,
                PUBLIC_KEY_SIZE_BYTES..=PUBLIC_KEY_SIZE_BYTES,
                "initiatorEphPubKey",
            )
            .map_err(schema)?,
        ),
        params: f
            .structure(5, "initiatorSessionParams")
            .map_err(schema)?
            .map(|p| SessionParameters::read(&p))
            .transpose()
            .map_err(schema)?,
        resume,
    })
}

/// The resumption MIC of Sigma1 or Sigma2_Resume: an AEAD over nothing,
/// keyed with S1RK or S2RK.
fn resume_mic(
    shared_secret: &[u8],
    initiator_random: &[u8],
    resumption_id: &[u8],
    info: &[u8],
    nonce: &[u8; 13],
) -> Vec<u8> {
    let k = key_from(
        shared_secret,
        &cat(&[initiator_random, resumption_id]),
        info,
    );
    aead_encrypt(&k, &[], &[], nonce)
}

fn check_resume_mic(
    shared_secret: &[u8],
    initiator_random: &[u8],
    resumption_id: &[u8],
    info: &[u8],
    nonce: &[u8; 13],
    mic: &[u8],
) -> bool {
    let k = key_from(
        shared_secret,
        &cat(&[initiator_random, resumption_id]),
        info,
    );
    aead_decrypt(&k, mic, &[], nonce).is_ok_and(|p| p.is_empty())
}

// One per handshake in progress; boxing buys nothing.
#[allow(clippy::large_enum_variant)]
enum ResponderState {
    AwaitSigma3 {
        fabric: Box<OperationalCredentials>,
        eph: KeyPair,
        shared_secret: Zeroizing<[u8; GROUP_SIZE_BYTES]>,
        ipk: [u8; SYMMETRIC_KEY_LENGTH_BYTES],
        initiator_eph: [u8; PUBLIC_KEY_SIZE_BYTES],
        resumption_id: [u8; RESUMPTION_ID_LEN],
        transcript: Vec<u8>,
    },
    AwaitFinished(Box<CaseEstablished>),
}

/// The reply a responder sends to Sigma1.
pub struct Sigma1Reply {
    /// CASE_SIGMA2 or CASE_SIGMA2_RESUME.
    pub opcode: u8,
    /// Its payload.
    pub payload: Vec<u8>,
}

/// The responder side of CASE.
pub struct CaseResponder {
    state: ResponderState,
    local_session_id: u16,
    peer_session_id: u16,
    peer_params: Option<SessionParameters>,
}

impl CaseResponder {
    /// Handles Sigma1 (4.14.2.3.4): resumes when `resumption` finds the
    /// state of the Resumption ID it carries and the MIC verifies, and
    /// otherwise matches the destination identifier against `fabrics` and
    /// answers with Sigma2. `local_session_id` becomes ResponderSessionId.
    #[allow(clippy::result_large_err)]
    pub fn on_sigma1(
        msg1: &[u8],
        local_session_id: u16,
        fabrics: &[OperationalCredentials],
        resumption: impl FnOnce(&[u8; RESUMPTION_ID_LEN]) -> Option<ResumptionState>,
        local_params: &SessionParameters,
        drbg: &mut Drbg,
    ) -> Result<(Self, Sigma1Reply), StatusReport> {
        let s1 = parse_sigma1(msg1)?;
        // CORE-4.14.2.3-018, CORE-4.14.2.3-019
        if let Some((rid, mic)) = &s1.resume
            && let Some(state) = resumption(rid)
            && let Some(fabric) = fabrics
                .iter()
                .find(|f| f.fabric_index() == state.fabric_index)
            && check_resume_mic(
                &state.shared_secret[..],
                &s1.random,
                rid,
                S1RK_INFO,
                RESUME1_MIC_NONCE,
                mic,
            )
        {
            return Ok(Self::resume(
                &s1,
                state,
                fabric,
                local_session_id,
                local_params,
                drbg,
            ));
        }
        // A failed resumption continues as plain Sigma1
        // (CORE-4.14.2.2-002, CORE-4.14.2.3-020, CORE-4.14.2.3-094).
        Self::sigma2(msg1, s1, local_session_id, fabrics, local_params, drbg)
    }

    /// Generates Sigma2_Resume (4.14.2.3.11).
    fn resume(
        s1: &Sigma1,
        old: ResumptionState,
        fabric: &OperationalCredentials,
        local_session_id: u16,
        local_params: &SessionParameters,
        drbg: &mut Drbg,
    ) -> (Self, Sigma1Reply) {
        // CORE-4.14.2.3-097
        let rid: [u8; RESUMPTION_ID_LEN] = random(drbg);
        // CORE-4.14.2.3-101, CORE-4.14.2.3-102
        let mic = resume_mic(
            &old.shared_secret[..],
            &s1.random,
            &rid,
            S2RK_INFO,
            RESUME2_MIC_NONCE,
        );
        let mut w = Writer::new();
        let enc = |w: &mut Writer| -> Result<(), weft_tlv::Error> {
            w.start_structure(Tag::Anonymous)?;
            w.bytes(Tag::Context(1), &rid)?;
            w.bytes(Tag::Context(2), &mic)?;
            w.unsigned(Tag::Context(3), local_session_id.into())?;
            local_params.write(w, Tag::Context(4))?;
            w.end_container()
        };
        enc(&mut w).expect("well-formed by construction");
        // CORE-4.14.2.3-105, CORE-4.14.2.6-016: the salt's ResumptionID
        // is the one Sigma1 carried, the previous session's (see
        // the development notes, "Resumption session keys").
        let keys = session_keys(
            &old.shared_secret[..],
            &cat(&[&s1.random, &old.resumption_id]),
            RSE_KEYS_INFO,
        );
        let est = CaseEstablished {
            keys,
            local_session_id,
            peer_session_id: s1.session_id,
            peer_params: s1.params,
            fabric_index: old.fabric_index,
            local_node_id: fabric.node_id(),
            peer_node_id: old.peer_node_id,
            peer_cats: old.peer_cats.clone(),
            resumption: ResumptionState {
                resumption_id: rid,
                ..old
            },
            resumed: true,
        };
        let me = Self {
            state: ResponderState::AwaitFinished(Box::new(est)),
            local_session_id,
            peer_session_id: s1.session_id,
            peer_params: s1.params,
        };
        let reply = Sigma1Reply {
            opcode: opcode::CASE_SIGMA2_RESUME,
            payload: w.finish().expect("closed"),
        };
        (me, reply)
    }

    /// Validates the destination identifier (4.14.2.3.5) and generates
    /// Sigma2 (4.14.2.3.6).
    #[allow(clippy::result_large_err)]
    fn sigma2(
        msg1: &[u8],
        s1: Sigma1,
        local_session_id: u16,
        fabrics: &[OperationalCredentials],
        local_params: &SessionParameters,
        drbg: &mut Drbg,
    ) -> Result<(Self, Sigma1Reply), StatusReport> {
        // Every IPK of every fabric (CORE-4.14.2.3-021..024).
        let (fabric, ipk) = fabrics
            .iter()
            .find_map(|f| {
                f.ipks()
                    .iter()
                    .find(|ipk| f.destination_id_with(ipk, &s1.random) == s1.destination_id)
                    .map(|ipk| (f, *ipk))
            })
            .ok_or_else(no_shared_trust_roots)?;
        let initiator_eph = PublicKey::from_sec1(&s1.eph).map_err(|_| invalid_parameter())?;
        // CORE-4.14.2.3-027, CORE-4.14.2.3-028
        let rid: [u8; RESUMPTION_ID_LEN] = random(drbg);
        // CORE-4.14.2.3-030, CORE-4.14.2.3-031
        let eph = KeyPair::generate(drbg);
        let shared_secret = eph.ecdh(&initiator_eph);
        let eph_pub = eph.public_key().to_uncompressed();
        // CORE-4.14.2.3-026, CORE-4.14.2.3-029, CORE-4.14.2.3-032..034
        let (_, icac, noc) = fabric.certificates();
        let sig = fabric.key().sign(drbg, &tbs(noc, icac, &eph_pub, &s1.eph));
        let tbe2 = tbe(noc, icac, &sig, Some(&rid));
        // CORE-4.14.2.3-037, CORE-4.14.2.3-038, CORE-4.14.2.6-005,
        // CORE-4.14.2.6-006
        let responder_random: [u8; RANDOM_LEN] = random(drbg);
        let s2k = key_from(
            &shared_secret[..],
            &cat(&[&ipk, &responder_random, &eph_pub, &hash(msg1)]),
            S2K_INFO,
        );
        // CORE-4.14.2.3-039, CORE-4.14.2.3-043
        let encrypted2 = aead_encrypt(&s2k, &tbe2, &[], TBE_DATA2_NONCE);
        let mut w = Writer::new();
        let enc = |w: &mut Writer| -> Result<(), weft_tlv::Error> {
            w.start_structure(Tag::Anonymous)?;
            w.bytes(Tag::Context(1), &responder_random)?;
            w.unsigned(Tag::Context(2), local_session_id.into())?;
            w.bytes(Tag::Context(3), &eph_pub)?;
            w.bytes(Tag::Context(4), &encrypted2)?;
            local_params.write(w, Tag::Context(5))?;
            w.end_container()
        };
        enc(&mut w).expect("well-formed by construction");
        let msg2 = w.finish().expect("closed");
        let me = Self {
            state: ResponderState::AwaitSigma3 {
                fabric: Box::new(fabric.clone()),
                eph,
                shared_secret,
                ipk,
                initiator_eph: s1.eph,
                resumption_id: rid,
                transcript: cat(&[msg1, &msg2]),
            },
            local_session_id,
            peer_session_id: s1.session_id,
            peer_params: s1.params,
        };
        let reply = Sigma1Reply {
            opcode: opcode::CASE_SIGMA2,
            payload: msg2,
        };
        Ok((me, reply))
    }

    /// The Peer Session Identifier: Sigma1.initiatorSessionId.
    pub fn peer_session_id(&self) -> u16 {
        self.peer_session_id
    }

    /// The initiator's session parameters, if Sigma1 carried them.
    pub fn peer_params(&self) -> Option<SessionParameters> {
        self.peer_params
    }

    /// Whether the responder resumed a session and waits for
    /// SigmaFinished.
    pub fn resuming(&self) -> bool {
        matches!(self.state, ResponderState::AwaitFinished(_))
    }

    /// Handles Sigma3 (4.14.2.3.9) and derives the session keys. The caller
    /// then sends SigmaFinished (CORE-4.14.2.3-092).
    #[allow(clippy::result_large_err)]
    pub fn on_sigma3(self, msg3: &[u8], time: ChainTime) -> Result<CaseEstablished, StatusReport> {
        let ResponderState::AwaitSigma3 {
            fabric,
            eph,
            shared_secret,
            ipk,
            initiator_eph,
            resumption_id,
            transcript,
        } = self.state
        else {
            return Err(invalid_parameter());
        };
        let el = decode(msg3).map_err(schema)?;
        let f = Fields::top(&el).map_err(schema)?;
        let encrypted3 = f
            .req_bytes(1, AEAD_MIC_LENGTH_BYTES..=usize::MAX, "encrypted3")
            .map_err(schema)?;
        // CORE-4.14.2.3-074, CORE-4.14.2.6-007, CORE-4.14.2.6-008
        let s3k = key_from(
            &shared_secret[..],
            &cat(&[&ipk, &hash(&transcript)]),
            S3K_INFO,
        );
        // CORE-4.14.2.3-075, CORE-4.14.2.3-076
        let tbe3 = aead_decrypt(&s3k, encrypted3, &[], TBE_DATA3_NONCE)
            .map_err(|_| invalid_parameter())?;
        let t = parse_tbe(&tbe3, false).map_err(schema)?;
        // CORE-4.14.2.3-077, CORE-4.14.2.3-078, CORE-4.14.2.3-082,
        // CORE-4.14.2.3-084..087
        let eph_pub = eph.public_key().to_uncompressed();
        let id = verify_peer(&fabric, &t, &initiator_eph, &eph_pub, time)?;
        let peer_validity = peer_validity(&fabric, &t);
        // CORE-4.14.2.3-088, CORE-4.14.2.6-011, CORE-4.14.2.6-012
        let keys = session_keys(
            &shared_secret[..],
            &cat(&[&ipk, &hash(&cat(&[&transcript, msg3]))]),
            SE_KEYS_INFO,
        );
        Ok(CaseEstablished {
            keys,
            local_session_id: self.local_session_id,
            peer_session_id: self.peer_session_id,
            peer_params: self.peer_params,
            fabric_index: fabric.fabric_index(),
            local_node_id: fabric.node_id(),
            peer_node_id: id.node_id,
            peer_cats: id.cats.clone(),
            resumption: ResumptionState {
                resumption_id,
                shared_secret,
                fabric_index: fabric.fabric_index(),
                peer_node_id: id.node_id,
                peer_cats: id.cats,
                peer_validity,
            },
            resumed: false,
        })
    }

    /// Handles SigmaFinished after Sigma2_Resume (4.14.2.3.13).
    #[allow(clippy::result_large_err)]
    pub fn on_finished(self, status: &StatusReport) -> Result<CaseEstablished, StatusReport> {
        match self.state {
            ResponderState::AwaitFinished(est) if *status == sigma_finished() => Ok(*est),
            _ => Err(invalid_parameter()),
        }
    }
}

enum InitiatorState {
    AwaitSigma2,
    AwaitFinished(Box<CaseEstablished>),
    Done,
}

/// The initiator side of CASE.
pub struct CaseInitiator {
    state: InitiatorState,
    fabric: Box<OperationalCredentials>,
    peer_node_id: u64,
    local_session_id: u16,
    random: [u8; RANDOM_LEN],
    eph: KeyPair,
    msg1: Vec<u8>,
    resume: Option<ResumptionState>,
}

impl CaseInitiator {
    /// Builds Sigma1 (4.14.2.3.3) to `peer_node_id` on `fabric`, with
    /// resumption when `resume` holds the state of an earlier session with
    /// that peer (CORE-4.14.2.2-001).
    pub fn start(
        fabric: &OperationalCredentials,
        peer_node_id: u64,
        local_session_id: u16,
        resume: Option<ResumptionState>,
        local_params: &SessionParameters,
        drbg: &mut Drbg,
    ) -> (Self, Vec<u8>) {
        // CORE-4.14.2.3-008
        let random: [u8; RANDOM_LEN] = random(drbg);
        // CORE-4.14.2.3-011, CORE-4.14.2.6-004
        let dest = crate::fabric::destination_id(
            fabric.initiator_ipk(),
            &random,
            fabric.root_public_key(),
            fabric.fabric_id(),
            peer_node_id,
        );
        // CORE-4.14.2.3-012
        let eph = KeyPair::generate(drbg);
        let resume = resume.filter(|r| r.fabric_index == fabric.fabric_index());
        // CORE-4.14.2.3-014, CORE-4.14.2.6-009
        let mic = resume.as_ref().map(|r| {
            resume_mic(
                &r.shared_secret[..],
                &random,
                &r.resumption_id,
                S1RK_INFO,
                RESUME1_MIC_NONCE,
            )
        });
        let mut w = Writer::new();
        let enc = |w: &mut Writer| -> Result<(), weft_tlv::Error> {
            w.start_structure(Tag::Anonymous)?;
            w.bytes(Tag::Context(1), &random)?;
            w.unsigned(Tag::Context(2), local_session_id.into())?;
            w.bytes(Tag::Context(3), &dest)?;
            w.bytes(Tag::Context(4), &eph.public_key().to_uncompressed())?;
            local_params.write(w, Tag::Context(5))?;
            if let (Some(r), Some(m)) = (&resume, &mic) {
                w.bytes(Tag::Context(6), &r.resumption_id)?;
                w.bytes(Tag::Context(7), m)?;
            }
            w.end_container()
        };
        enc(&mut w).expect("well-formed by construction");
        let msg1 = w.finish().expect("closed");
        let me = Self {
            state: InitiatorState::AwaitSigma2,
            fabric: Box::new(fabric.clone()),
            peer_node_id,
            local_session_id,
            random,
            eph,
            msg1: msg1.clone(),
            resume,
        };
        (me, msg1)
    }

    /// Handles Sigma2 (4.14.2.3.7) and returns Sigma3 (4.14.2.3.8).
    #[allow(clippy::result_large_err)]
    pub fn on_sigma2(
        &mut self,
        msg2: &[u8],
        time: ChainTime,
        drbg: &mut Drbg,
    ) -> Result<Vec<u8>, StatusReport> {
        if !matches!(self.state, InitiatorState::AwaitSigma2) {
            return Err(invalid_parameter());
        }
        self.state = InitiatorState::Done;
        let el = decode(msg2).map_err(schema)?;
        let f = Fields::top(&el).map_err(schema)?;
        let responder_random = f
            .req_bytes(1, RANDOM_LEN..=RANDOM_LEN, "responderRandom")
            .map_err(schema)?;
        let peer_session_id = f
            .req_uint(2, u16::MAX.into(), "responderSessionId")
            .map_err(schema)? as u16;
        let responder_eph = f
            .req_bytes(
                3,
                PUBLIC_KEY_SIZE_BYTES..=PUBLIC_KEY_SIZE_BYTES,
                "responderEphPubKey",
            )
            .map_err(schema)?;
        let encrypted2 = f
            .req_bytes(4, AEAD_MIC_LENGTH_BYTES..=usize::MAX, "encrypted2")
            .map_err(schema)?;
        let peer_params = f
            .structure(5, "responderSessionParams")
            .map_err(schema)?
            .map(|p| SessionParameters::read(&p))
            .transpose()
            .map_err(schema)?;
        if peer_session_id == 0 {
            return Err(invalid_parameter());
        }
        let peer_eph = PublicKey::from_sec1(responder_eph).map_err(|_| invalid_parameter())?;
        // CORE-4.14.2.3-047
        let shared_secret = self.eph.ecdh(&peer_eph);
        let ipk = *self.fabric.initiator_ipk();
        // CORE-4.14.2.3-048
        let s2k = key_from(
            &shared_secret[..],
            &cat(&[&ipk, responder_random, responder_eph, &hash(&self.msg1)]),
            S2K_INFO,
        );
        // CORE-4.14.2.3-049, CORE-4.14.2.3-050
        let tbe2 = aead_decrypt(&s2k, encrypted2, &[], TBE_DATA2_NONCE)
            .map_err(|_| invalid_parameter())?;
        let t = parse_tbe(&tbe2, true).map_err(schema)?;
        let own_eph = self.eph.public_key().to_uncompressed();
        // CORE-4.14.2.3-051..061
        let id = verify_peer(&self.fabric, &t, responder_eph, &own_eph, time)?;
        let peer_validity = peer_validity(&self.fabric, &t);
        if id.node_id != self.peer_node_id {
            return Err(invalid_parameter());
        }
        // Sigma3 (CORE-4.14.2.3-062..069).
        let (_, icac, noc) = self.fabric.certificates();
        let sig = self
            .fabric
            .key()
            .sign(drbg, &tbs(noc, icac, &own_eph, responder_eph));
        let tbe3 = tbe(noc, icac, &sig, None);
        let transcript = cat(&[&self.msg1, msg2]);
        let s3k = key_from(
            &shared_secret[..],
            &cat(&[&ipk, &hash(&transcript)]),
            S3K_INFO,
        );
        let encrypted3 = aead_encrypt(&s3k, &tbe3, &[], TBE_DATA3_NONCE);
        let mut w = Writer::new();
        w.start_structure(Tag::Anonymous).expect("open");
        w.bytes(Tag::Context(1), &encrypted3).expect("bytes");
        w.end_container().expect("close");
        let msg3 = w.finish().expect("closed");
        // CORE-4.14.2.3-072
        let keys = session_keys(
            &shared_secret[..],
            &cat(&[&ipk, &hash(&cat(&[&transcript, &msg3]))]),
            SE_KEYS_INFO,
        );
        let rid = t.resumption_id.expect("parsed with resumption");
        self.state = InitiatorState::AwaitFinished(Box::new(CaseEstablished {
            keys,
            local_session_id: self.local_session_id,
            // CORE-4.14.2.3-013 (Validate Sigma2 step 13)
            peer_session_id,
            peer_params,
            fabric_index: self.fabric.fabric_index(),
            local_node_id: self.fabric.node_id(),
            peer_node_id: id.node_id,
            peer_cats: id.cats.clone(),
            // Validate Sigma2 step 12.
            resumption: ResumptionState {
                resumption_id: rid,
                shared_secret,
                fabric_index: self.fabric.fabric_index(),
                peer_node_id: id.node_id,
                peer_cats: id.cats,
                peer_validity,
            },
            resumed: false,
        }));
        Ok(msg3)
    }

    /// Handles Sigma2_Resume (4.14.2.3.12). The caller then sends
    /// SigmaFinished (CORE-4.14.2.3-116).
    #[allow(clippy::result_large_err)]
    pub fn on_sigma2_resume(self, msg: &[u8]) -> Result<CaseEstablished, StatusReport> {
        let (InitiatorState::AwaitSigma2, Some(old)) = (self.state, self.resume) else {
            return Err(invalid_parameter());
        };
        let el = decode(msg).map_err(schema)?;
        let f = Fields::top(&el).map_err(schema)?;
        let rid: [u8; RESUMPTION_ID_LEN] = fixed(
            f.req_bytes(1, RESUMPTION_ID_LEN..=RESUMPTION_ID_LEN, "resumptionID")
                .map_err(schema)?,
        );
        let mic = f
            .req_bytes(
                2,
                AEAD_MIC_LENGTH_BYTES..=AEAD_MIC_LENGTH_BYTES,
                "sigma2ResumeMIC",
            )
            .map_err(schema)?;
        let peer_session_id = f
            .req_uint(3, u16::MAX.into(), "responderSessionID")
            .map_err(schema)? as u16;
        let peer_params = f
            .structure(4, "responderSessionParams")
            .map_err(schema)?
            .map(|p| SessionParameters::read(&p))
            .transpose()
            .map_err(schema)?;
        // CORE-4.14.2.3-107..109, CORE-4.14.2.6-010
        if peer_session_id == 0
            || !check_resume_mic(
                &old.shared_secret[..],
                &self.random,
                &rid,
                S2RK_INFO,
                RESUME2_MIC_NONCE,
                mic,
            )
        {
            return Err(invalid_parameter());
        }
        // CORE-4.14.2.3-111, CORE-4.14.2.6-016: salted with the
        // previous session's ResumptionID, as Sigma1 sent it.
        let keys = session_keys(
            &old.shared_secret[..],
            &cat(&[&self.random, &old.resumption_id]),
            RSE_KEYS_INFO,
        );
        Ok(CaseEstablished {
            keys,
            local_session_id: self.local_session_id,
            // CORE-4.14.2.3-115
            peer_session_id,
            peer_params,
            fabric_index: old.fabric_index,
            local_node_id: self.fabric.node_id(),
            peer_node_id: old.peer_node_id,
            peer_cats: old.peer_cats.clone(),
            // CORE-4.14.2.3-110
            resumption: ResumptionState {
                resumption_id: rid,
                ..old
            },
            resumed: true,
        })
    }

    /// Handles SigmaFinished after Sigma3.
    #[allow(clippy::result_large_err)]
    pub fn on_finished(self, status: &StatusReport) -> Result<CaseEstablished, StatusReport> {
        match self.state {
            InitiatorState::AwaitFinished(est) if *status == sigma_finished() => Ok(*est),
            _ => Err(invalid_parameter()),
        }
    }

    /// Whether Sigma3 has gone and SigmaFinished is awaited.
    pub fn awaiting_finished(&self) -> bool {
        matches!(self.state, InitiatorState::AwaitFinished(_))
    }

    /// The fabric and peer this attempt is for.
    pub fn target(&self) -> (u8, u64) {
        (self.fabric.fabric_index(), self.peer_node_id)
    }

    /// Whether Sigma1 asked to resume.
    pub fn resuming(&self) -> bool {
        self.resume.is_some()
    }
}

#[cfg(test)]
#[path = "case_tests.rs"]
mod tests;
