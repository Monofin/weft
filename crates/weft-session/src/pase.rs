//! Passcode-Authenticated Session Establishment (Core 4.14.1), as pure
//! state machines over message payloads. [`crate::SessionManager`] runs
//! them over exchanges.

use weft_crypto::spake2p::{self, Prover, ProverValues, Verifier, VerifierPending, VerifierValues};
use weft_crypto::{
    Drbg, HASH_LEN_BYTES, PUBLIC_KEY_SIZE_BYTES, PbkdfParams, SYMMETRIC_KEY_LENGTH_BYTES,
    SymmetricKey, kdf,
};
use weft_message::status::{GeneralCode, StatusReport, secure_channel_code};
use weft_tlv::{Tag, Writer};
use zeroize::Zeroizing;

use crate::fields::{Fields, SchemaError, decode};
use crate::params::SessionParameters;

/// The length of InitiatorRandom and ResponderRandom.
pub const RANDOM_LEN: usize = 32;

/// SEKeys_Info (4.14.1.2): "SessionKeys".
pub const SESSION_KEYS_INFO: &[u8] = b"SessionKeys";

/// StatusReport(FAILURE, SECURE_CHANNEL, INVALID_PARAMETER): the answer to
/// any failed PASE step (CORE-4.14.1.2-021, CORE-4.14.1.2-029,
/// CORE-4.14.1.2-032).
pub fn invalid_parameter() -> StatusReport {
    StatusReport::secure_channel(GeneralCode::FAILURE, secure_channel_code::INVALID_PARAMETER)
}

/// What both sides hold once PASE succeeds.
pub struct SessionKeys {
    /// I2RKey.
    pub i2r: SymmetricKey,
    /// R2IKey.
    pub r2i: SymmetricKey,
    /// AttestationChallenge, for device attestation only
    /// (CORE-4.14.1.2-039).
    pub attestation_challenge: Zeroizing<[u8; SYMMETRIC_KEY_LENGTH_BYTES]>,
}

/// `I2RKey || R2IKey || AttestationChallenge = Crypto_KDF(Ke, [],
/// "SessionKeys", 3 * 128)` (4.14.1.2, Session Encryption Keys).
pub fn session_keys(ke: &[u8], salt: &[u8], info: &[u8]) -> SessionKeys {
    let mut out = Zeroizing::new([0u8; 3 * SYMMETRIC_KEY_LENGTH_BYTES]);
    kdf(ke, salt, info, &mut out[..]).expect("48 bytes is within HKDF's limit");
    let mut i2r = [0u8; 16];
    let mut r2i = [0u8; 16];
    let mut ac = Zeroizing::new([0u8; 16]);
    i2r.copy_from_slice(&out[..16]);
    r2i.copy_from_slice(&out[16..32]);
    ac.copy_from_slice(&out[32..]);
    SessionKeys {
        i2r: SymmetricKey(i2r),
        r2i: SymmetricKey(r2i),
        attestation_challenge: ac,
    }
}

/// A successful PASE: keys and identifiers for the session context.
pub struct Established {
    /// Session keys.
    pub keys: SessionKeys,
    /// Local Session Identifier.
    pub local_session_id: u16,
    /// Peer Session Identifier.
    pub peer_session_id: u16,
    /// The peer's session parameters, if it sent them.
    pub peer_params: Option<SessionParameters>,
}

fn schema_fail(_: SchemaError) -> StatusReport {
    invalid_parameter()
}

/// The PBKDFParamRequest fields the responder uses.
struct ParamRequest {
    initiator_random: Vec<u8>,
    initiator_session_id: u16,
    passcode_id: u16,
    has_pbkdf_parameters: bool,
    params: Option<SessionParameters>,
}

fn parse_param_request(payload: &[u8]) -> Result<ParamRequest, SchemaError> {
    let el = decode(payload)?;
    let f = Fields::top(&el)?;
    Ok(ParamRequest {
        initiator_random: f
            .req_bytes(1, RANDOM_LEN..=RANDOM_LEN, "initiatorRandom")?
            .to_vec(),
        initiator_session_id: f.req_uint(2, u16::MAX.into(), "initiatorSessionId")? as u16,
        passcode_id: f.req_uint(3, u16::MAX.into(), "passcodeId")? as u16,
        has_pbkdf_parameters: f.req_bool(4, "hasPBKDFParameters")?,
        params: f
            .structure(5, "initiatorSessionParams")?
            .map(|p| SessionParameters::read(&p))
            .transpose()?,
    })
}

enum ResponderState {
    AwaitPake1 { request: Vec<u8>, response: Vec<u8> },
    AwaitPake3 { pending: VerifierPending },
}

/// The commissionee side of PASE.
pub struct PaseResponder {
    state: ResponderState,
    verifier: VerifierValues,
    local_session_id: u16,
    peer_session_id: u16,
    peer_params: Option<SessionParameters>,
}

impl PaseResponder {
    /// Handles PBKDFParamRequest (4.14.1.2): checks passcodeId is 0
    /// (CORE-4.14.1.2-015, CORE-4.14.1.2-021), takes `local_session_id` as
    /// ResponderSessionId (CORE-4.14.1.2-022, CORE-4.14.1.2-023) and
    /// returns the PBKDFParamResponse payload. `verifier` and `params` are
    /// those of the open commissioning window.
    #[allow(clippy::result_large_err)]
    pub fn on_param_request(
        request: &[u8],
        local_session_id: u16,
        verifier: &VerifierValues,
        pbkdf: &PbkdfParams,
        local_params: &SessionParameters,
        drbg: &mut Drbg,
    ) -> Result<(Self, Vec<u8>), StatusReport> {
        let req = parse_param_request(request).map_err(schema_fail)?;
        if req.passcode_id != 0 || req.initiator_session_id == 0 {
            return Err(invalid_parameter());
        }
        let mut responder_random = [0u8; RANDOM_LEN];
        drbg.generate(&mut responder_random, &[]);
        let mut w = Writer::new();
        let enc = |w: &mut Writer| -> Result<(), weft_tlv::Error> {
            w.start_structure(Tag::Anonymous)?;
            w.bytes(Tag::Context(1), &req.initiator_random)?;
            w.bytes(Tag::Context(2), &responder_random)?;
            w.unsigned(Tag::Context(3), local_session_id.into())?;
            // With hasPBKDFParameters the set is left out entirely
            // (CORE-4.14.1.2-017, CORE-4.14.1.2-024; the development notes).
            if !req.has_pbkdf_parameters {
                w.start_structure(Tag::Context(4))?;
                w.unsigned(Tag::Context(1), pbkdf.iterations.into())?;
                w.bytes(Tag::Context(2), &pbkdf.salt)?;
                w.end_container()?;
            }
            local_params.write(w, Tag::Context(5))?;
            w.end_container()
        };
        enc(&mut w).expect("well-formed by construction");
        let response = w.finish().expect("closed");
        let me = Self {
            state: ResponderState::AwaitPake1 {
                request: request.to_vec(),
                response: response.clone(),
            },
            verifier: verifier.clone(),
            local_session_id,
            peer_session_id: req.initiator_session_id,
            peer_params: req.params,
        };
        Ok((me, response))
    }

    /// The Peer Session Identifier: PBKDFParamRequest.initiatorSessionId.
    pub fn peer_session_id(&self) -> u16 {
        self.peer_session_id
    }

    /// Handles Pake1 and returns the Pake2 payload (4.14.1.2, On receipt
    /// of Pake1).
    #[allow(clippy::result_large_err)]
    pub fn on_pake1(&mut self, pake1: &[u8], drbg: &mut Drbg) -> Result<Vec<u8>, StatusReport> {
        let ResponderState::AwaitPake1 { request, response } = &self.state else {
            return Err(invalid_parameter());
        };
        let el = decode(pake1).map_err(schema_fail)?;
        let f = Fields::top(&el).map_err(schema_fail)?;
        let pa = f
            .req_bytes(1, PUBLIC_KEY_SIZE_BYTES..=PUBLIC_KEY_SIZE_BYTES, "pA")
            .map_err(schema_fail)?;
        let context = spake2p::context(request, response);
        let verifier = Verifier::new(self.verifier.clone(), drbg);
        let pb = verifier.pb();
        let pending = verifier
            .respond(&context, pa)
            .map_err(|_| invalid_parameter())?;
        let mut w = Writer::new();
        w.start_structure(Tag::Anonymous).expect("open");
        w.bytes(Tag::Context(1), &pb).expect("bytes");
        w.bytes(Tag::Context(2), &pending.cb()).expect("bytes");
        w.end_container().expect("close");
        self.state = ResponderState::AwaitPake3 { pending };
        Ok(w.finish().expect("closed"))
    }

    /// Handles Pake3: verifies cA (CORE-4.14.1.2-031, CORE-4.14.1.2-032)
    /// and derives the session keys. The caller then sends PakeFinished
    /// (CORE-4.14.1.2-034, CORE-4.14.1.2-035).
    #[allow(clippy::result_large_err)]
    pub fn on_pake3(self, pake3: &[u8]) -> Result<Established, StatusReport> {
        let ResponderState::AwaitPake3 { pending } = self.state else {
            return Err(invalid_parameter());
        };
        let el = decode(pake3).map_err(schema_fail)?;
        let f = Fields::top(&el).map_err(schema_fail)?;
        let ca = f
            .req_bytes(1, HASH_LEN_BYTES..=HASH_LEN_BYTES, "cA")
            .map_err(schema_fail)?;
        let ke = pending.confirm(ca).map_err(|_| invalid_parameter())?;
        Ok(Established {
            keys: session_keys(&ke[..], &[], SESSION_KEYS_INFO),
            local_session_id: self.local_session_id,
            peer_session_id: self.peer_session_id,
            peer_params: self.peer_params,
        })
    }
}

enum InitiatorState {
    AwaitParamResponse {
        request: Vec<u8>,
    },
    AwaitPake2 {
        prover: Prover,
        context: [u8; HASH_LEN_BYTES],
    },
    AwaitFinished {
        ke: Zeroizing<[u8; spake2p::KE_SIZE_BYTES]>,
    },
}

/// The commissioner side of PASE. Weft is a commissionee; this side exists
/// to test the responder and for tools.
pub struct PaseInitiator {
    state: InitiatorState,
    passcode: u32,
    known_params: Option<PbkdfParams>,
    local_session_id: u16,
    peer_session_id: u16,
    peer_params: Option<SessionParameters>,
}

impl PaseInitiator {
    /// Builds PBKDFParamRequest with a fresh InitiatorRandom
    /// (CORE-4.14.1.2-010), `local_session_id` as InitiatorSessionId
    /// (CORE-4.14.1.2-011, CORE-4.14.1.2-013) and passcodeId 0
    /// (CORE-4.14.1.2-014). `known_params` sets hasPBKDFParameters
    /// (CORE-4.14.1.2-016).
    pub fn start(
        passcode: u32,
        known_params: Option<PbkdfParams>,
        local_session_id: u16,
        local_params: &SessionParameters,
        drbg: &mut Drbg,
    ) -> (Self, Vec<u8>) {
        let mut random = [0u8; RANDOM_LEN];
        drbg.generate(&mut random, &[]);
        let mut w = Writer::new();
        let enc = |w: &mut Writer| -> Result<(), weft_tlv::Error> {
            w.start_structure(Tag::Anonymous)?;
            w.bytes(Tag::Context(1), &random)?;
            w.unsigned(Tag::Context(2), local_session_id.into())?;
            w.unsigned(Tag::Context(3), 0)?;
            w.bool(Tag::Context(4), known_params.is_some())?;
            local_params.write(w, Tag::Context(5))?;
            w.end_container()
        };
        enc(&mut w).expect("well-formed by construction");
        let request = w.finish().expect("closed");
        let me = Self {
            state: InitiatorState::AwaitParamResponse {
                request: request.clone(),
            },
            passcode,
            known_params,
            local_session_id,
            peer_session_id: 0,
            peer_params: None,
        };
        (me, request)
    }

    /// Handles PBKDFParamResponse and returns Pake1.
    #[allow(clippy::result_large_err)]
    pub fn on_param_response(
        &mut self,
        response: &[u8],
        drbg: &mut Drbg,
    ) -> Result<Vec<u8>, StatusReport> {
        let InitiatorState::AwaitParamResponse { request } = &self.state else {
            return Err(invalid_parameter());
        };
        let el = decode(response).map_err(schema_fail)?;
        let f = Fields::top(&el).map_err(schema_fail)?;
        let sent = decode(request).map_err(schema_fail)?;
        let sent_random = Fields::top(&sent)
            .and_then(|s| s.req_bytes(1, 32..=32, "random"))
            .map_err(schema_fail)?;
        if f.req_bytes(1, 32..=32, "initiatorRandom")
            .map_err(schema_fail)?
            != sent_random
        {
            return Err(invalid_parameter());
        }
        f.req_bytes(2, 32..=32, "responderRandom")
            .map_err(schema_fail)?;
        let peer_session_id = f
            .req_uint(3, u16::MAX.into(), "responderSessionId")
            .map_err(schema_fail)? as u16;
        let params = match (
            &self.known_params,
            f.structure(4, "pbkdf_parameters").map_err(schema_fail)?,
        ) {
            (Some(p), _) => p.clone(),
            (None, Some(s)) => PbkdfParams {
                iterations: s
                    .req_uint(1, u32::MAX.into(), "iterations")
                    .map_err(schema_fail)? as u32,
                salt: s
                    .req_bytes(2, 16..=32, "salt")
                    .map_err(schema_fail)?
                    .to_vec(),
            },
            (None, None) => return Err(invalid_parameter()),
        };
        self.peer_params = f
            .structure(5, "responderSessionParams")
            .map_err(schema_fail)?
            .map(|p| SessionParameters::read(&p))
            .transpose()
            .map_err(schema_fail)?;
        let values =
            ProverValues::derive(self.passcode, &params).map_err(|_| invalid_parameter())?;
        let prover = Prover::new(values, drbg);
        let context = spake2p::context(request, response);
        let mut w = Writer::new();
        w.start_structure(Tag::Anonymous).expect("open");
        w.bytes(Tag::Context(1), &prover.pa()).expect("bytes");
        w.end_container().expect("close");
        self.peer_session_id = peer_session_id;
        self.state = InitiatorState::AwaitPake2 { prover, context };
        Ok(w.finish().expect("closed"))
    }

    /// Handles Pake2: verifies cB (CORE-4.14.1.2-028, CORE-4.14.1.2-029)
    /// and returns Pake3.
    #[allow(clippy::result_large_err)]
    pub fn on_pake2(&mut self, pake2: &[u8]) -> Result<Vec<u8>, StatusReport> {
        let state = std::mem::replace(
            &mut self.state,
            InitiatorState::AwaitParamResponse {
                request: Vec::new(),
            },
        );
        let InitiatorState::AwaitPake2 { prover, context } = state else {
            return Err(invalid_parameter());
        };
        let el = decode(pake2).map_err(schema_fail)?;
        let f = Fields::top(&el).map_err(schema_fail)?;
        let pb = f.req_bytes(1, 65..=65, "pB").map_err(schema_fail)?;
        let cb = f.req_bytes(2, 32..=32, "cB").map_err(schema_fail)?;
        let done = prover
            .finish(&context, pb, cb)
            .map_err(|_| invalid_parameter())?;
        let mut w = Writer::new();
        w.start_structure(Tag::Anonymous).expect("open");
        w.bytes(Tag::Context(1), &done.ca).expect("bytes");
        w.end_container().expect("close");
        self.state = InitiatorState::AwaitFinished { ke: done.ke };
        Ok(w.finish().expect("closed"))
    }

    /// Handles PakeFinished. Only then may the initiator use the session
    /// (CORE-4.14.1.2-030).
    #[allow(clippy::result_large_err)]
    pub fn on_finished(self, status: &StatusReport) -> Result<Established, StatusReport> {
        let InitiatorState::AwaitFinished { ke } = self.state else {
            return Err(invalid_parameter());
        };
        if *status
            != StatusReport::secure_channel(
                GeneralCode::SUCCESS,
                secure_channel_code::SESSION_ESTABLISHMENT_SUCCESS,
            )
        {
            return Err(invalid_parameter());
        }
        Ok(Established {
            keys: session_keys(&ke[..], &[], SESSION_KEYS_INFO),
            local_session_id: self.local_session_id,
            peer_session_id: self.peer_session_id,
            peer_params: self.peer_params,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use weft_tlv::{Element, Value};

    fn window() -> (VerifierValues, PbkdfParams) {
        let p = PbkdfParams {
            iterations: 1000,
            salt: b"SPAKE2P Key Salt".to_vec(),
        };
        (VerifierValues::derive(20202021, &p).unwrap(), p)
    }

    fn run(passcode: u32, known: bool) -> Result<(Established, Established), StatusReport> {
        let mut d = Drbg::new(b"pase test");
        let (v, p) = window();
        let local = SessionParameters::local();
        let (mut ini, req) =
            PaseInitiator::start(passcode, known.then(|| p.clone()), 0x1001, &local, &mut d);
        let (mut res, rsp) = PaseResponder::on_param_request(&req, 0x2002, &v, &p, &local, &mut d)?;
        let pake1 = ini.on_param_response(&rsp, &mut d)?;
        let pake2 = res.on_pake1(&pake1, &mut d)?;
        let pake3 = ini.on_pake2(&pake2)?;
        let r = res.on_pake3(&pake3)?;
        let fin = StatusReport::secure_channel(
            GeneralCode::SUCCESS,
            secure_channel_code::SESSION_ESTABLISHMENT_SUCCESS,
        );
        let i = ini.on_finished(&fin)?;
        Ok((i, r))
    }

    // req: CORE-4.14.1.2-010, CORE-4.14.1.2-011, CORE-4.14.1.2-013, CORE-4.14.1.2-014, CORE-4.14.1.2-016, CORE-4.14.1.2-018, CORE-4.14.1.2-019, CORE-4.14.1.2-020, CORE-4.14.1.2-023, CORE-4.14.1.2-025, CORE-4.14.1.2-026, CORE-4.14.1.2-027, CORE-4.14.1.2-028, CORE-4.14.1.2-031, CORE-4.14.1.2-035, CORE-4.14.1.2-037, CORE-4.14.1.2-038, CORE-4.14.1.2-039
    #[test]
    fn full_handshake() {
        let (i, r) = run(20202021, false).unwrap_or_else(|_| panic!("handshake failed"));
        assert_eq!(i.keys.i2r, r.keys.i2r);
        assert_eq!(i.keys.r2i, r.keys.r2i);
        assert_ne!(i.keys.i2r, i.keys.r2i);
        assert_eq!(*i.keys.attestation_challenge, *r.keys.attestation_challenge);
        assert_eq!((i.local_session_id, i.peer_session_id), (0x1001, 0x2002));
        assert_eq!((r.local_session_id, r.peer_session_id), (0x2002, 0x1001));
        assert_eq!(r.peer_params, Some(SessionParameters::local()));
        assert_eq!(i.peer_params, Some(SessionParameters::local()));
    }

    // req: CORE-4.14.1.2-017, CORE-4.14.1.2-024
    #[test]
    fn known_parameters_are_not_returned() {
        let mut d = Drbg::new(b"pase test");
        let (v, p) = window();
        let local = SessionParameters::local();
        let (_, req) = PaseInitiator::start(20202021, Some(p.clone()), 1, &local, &mut d);
        let (_, rsp) = PaseResponder::on_param_request(&req, 2, &v, &p, &local, &mut d)
            .unwrap_or_else(|_| panic!());
        let el = Element::decode(&rsp).unwrap();
        let Value::Structure(m) = el.value else {
            panic!()
        };
        assert!(m.iter().all(|e| e.tag != Tag::Context(4)));
        assert!(run(20202021, true).is_ok());
    }

    // req: CORE-4.14.1.2-021, CORE-4.14.1.2-029, CORE-4.14.1.2-032, CORE-D.3.1-001
    #[test]
    fn failures_answer_invalid_parameter() {
        // Wrong passcode: the initiator catches it at cB.
        assert_eq!(run(20202022, false).err(), Some(invalid_parameter()));
        let mut d = Drbg::new(b"pase test");
        let (v, p) = window();
        let local = SessionParameters::local();
        // passcodeId other than 0.
        let mut w = Writer::new();
        w.start_structure(Tag::Anonymous).unwrap();
        w.bytes(Tag::Context(1), &[0; 32]).unwrap();
        w.unsigned(Tag::Context(2), 7).unwrap();
        w.unsigned(Tag::Context(3), 1).unwrap();
        w.bool(Tag::Context(4), false).unwrap();
        w.end_container().unwrap();
        let bad = w.finish().unwrap();
        assert_eq!(
            PaseResponder::on_param_request(&bad, 2, &v, &p, &local, &mut d).err(),
            Some(invalid_parameter())
        );
        // A forged cA.
        let (mut ini, req) = PaseInitiator::start(20202021, None, 1, &local, &mut d);
        let (mut res, rsp) = PaseResponder::on_param_request(&req, 2, &v, &p, &local, &mut d)
            .unwrap_or_else(|_| panic!());
        let pake1 = ini
            .on_param_response(&rsp, &mut d)
            .unwrap_or_else(|_| panic!());
        res.on_pake1(&pake1, &mut d).unwrap_or_else(|_| panic!());
        let mut w = Writer::new();
        w.start_structure(Tag::Anonymous).unwrap();
        w.bytes(Tag::Context(1), &[0; 32]).unwrap();
        w.end_container().unwrap();
        assert_eq!(
            res.on_pake3(&w.finish().unwrap()).err(),
            Some(invalid_parameter())
        );
    }

    // Unknown context tags are ignored.
    // req: CORE-4.14.1.2-006
    #[test]
    fn unknown_tags_ignored() {
        let mut d = Drbg::new(b"pase test");
        let (v, p) = window();
        let mut w = Writer::new();
        w.start_structure(Tag::Anonymous).unwrap();
        w.bytes(Tag::Context(1), &[0; 32]).unwrap();
        w.unsigned(Tag::Context(2), 7).unwrap();
        w.unsigned(Tag::Context(3), 0).unwrap();
        w.bool(Tag::Context(4), false).unwrap();
        w.utf8(Tag::Context(9), "future").unwrap();
        w.end_container().unwrap();
        let req = w.finish().unwrap();
        assert!(
            PaseResponder::on_param_request(&req, 2, &v, &p, &SessionParameters::local(), &mut d)
                .is_ok()
        );
    }

    #[test]
    fn session_keys_split() {
        let k = session_keys(&[1; 16], &[], SESSION_KEYS_INFO);
        let mut all = [0u8; 48];
        kdf(&[1; 16], &[], b"SessionKeys", &mut all).unwrap();
        assert_eq!(k.i2r.0, all[..16]);
        assert_eq!(k.r2i.0, all[16..32]);
        assert_eq!(*k.attestation_challenge, all[32..]);
    }
}
