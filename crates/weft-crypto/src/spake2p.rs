//! SPAKE2+ as Matter maps it (3.10): P-256, SHA-256, HKDF and HMAC, with
//! the M and N points of draft-bar-cfrg-spake2plus-02, cofactor h = 1 and
//! no identities.
//!
//! The commissioner is the prover (party A) and the commissionee the
//! verifier (party B). A PASE exchange runs:
//!
//! 1. A: [`Prover::new`], send [`Prover::pa`] in Pake1.
//! 2. B: [`Verifier::new`], [`Verifier::respond`] with pA, send
//!    [`Verifier::pb`] and [`VerifierPending::cb`] in Pake2.
//! 3. A: [`Prover::finish`] with pB and cB, which checks cB and returns
//!    cA and Ke; send cA in Pake3.
//! 4. B: [`VerifierPending::confirm`] with cA, which returns Ke.

use p256::elliptic_curve::Generate;
use p256::elliptic_curve::ff::PrimeField;
use p256::elliptic_curve::group::Group;
use p256::elliptic_curve::ops::Reduce;
use p256::elliptic_curve::sec1::{FromSec1Point, Sec1Point, ToSec1Point};
use p256::{AffinePoint, FieldBytes, ProjectivePoint, Scalar};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use crate::{
    Drbg, Error, GROUP_SIZE_BYTES, HASH_LEN_BYTES, PUBLIC_KEY_SIZE_BYTES, PbkdfParams, hash, hmac,
    kdf, pbkdf,
};

/// CRYPTO_W_SIZE_BYTES (3.10): CRYPTO_GROUP_SIZE_BYTES + 8.
pub const W_SIZE_BYTES: usize = GROUP_SIZE_BYTES + 8;

/// The serialised verification value: w0 followed by L.
pub const VERIFIER_SIZE_BYTES: usize = GROUP_SIZE_BYTES + PUBLIC_KEY_SIZE_BYTES;

/// Length of the session key Ke: CRYPTO_HASH_LEN_BYTES / 2 (3.10.4).
pub const KE_SIZE_BYTES: usize = HASH_LEN_BYTES / 2;

/// ContextPrefixValue (3.10.3). "CHIP" is intentional.
pub const CONTEXT_PREFIX: &[u8; 26] = b"CHIP PAKE V1 Commissioning";

/// M, compressed, from draft-bar-cfrg-spake2plus-02 (3.10).
const M_COMPRESSED: [u8; 33] = [
    0x02, 0x88, 0x6e, 0x2f, 0x97, 0xac, 0xe4, 0x6e, 0x55, 0xba, 0x9d, 0xd7, 0x24, 0x25, 0x79, 0xf2,
    0x99, 0x3b, 0x64, 0xe1, 0x6e, 0xf3, 0xdc, 0xab, 0x95, 0xaf, 0xd4, 0x97, 0x33, 0x3d, 0x8f, 0xa1,
    0x2f,
];

/// N, compressed, from draft-bar-cfrg-spake2plus-02 (3.10).
const N_COMPRESSED: [u8; 33] = [
    0x03, 0xd8, 0xbb, 0xd6, 0xc6, 0x39, 0xc6, 0x29, 0x37, 0xb0, 0x4d, 0x99, 0x7f, 0x38, 0xc3, 0x77,
    0x07, 0x19, 0xc6, 0x29, 0xd7, 0x01, 0x4d, 0x49, 0xa2, 0x4b, 0x4f, 0x98, 0xba, 0xa1, 0x29, 0x2b,
    0x49,
];

/// 2^256 mod n for P-256, so that a 40-byte value hi || lo reduces as
/// lo + hi * 2^256 (mod n).
const TWO_256_MOD_N: [u8; 32] = [
    0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x43, 0x19, 0x05, 0x52, 0x58, 0xe8, 0x61, 0x7b, 0x0c, 0x46, 0x35, 0x3d, 0x03, 0x9c, 0xda, 0xaf,
];

fn point_m() -> ProjectivePoint {
    decode_compressed(&M_COMPRESSED)
}

fn point_n() -> ProjectivePoint {
    decode_compressed(&N_COMPRESSED)
}

fn decode_compressed(bytes: &[u8; 33]) -> ProjectivePoint {
    let enc = Sec1Point::<p256::NistP256>::from_bytes(bytes).expect("constant is valid SEC 1");
    let p: Option<AffinePoint> = AffinePoint::from_sec1_point(&enc).into();
    p.expect("constant is on the curve").into()
}

fn encode(p: &ProjectivePoint) -> [u8; PUBLIC_KEY_SIZE_BYTES] {
    let enc = p.to_affine().to_sec1_point(false);
    let mut out = [0u8; PUBLIC_KEY_SIZE_BYTES];
    out.copy_from_slice(enc.as_bytes());
    out
}

/// Decodes a share received from the peer. Matter sends pA and pB in the
/// uncompressed form (3.10.1, 3.10.2); anything else, a point off the curve
/// or the identity (the h * X = I check of SPAKE2+, with h = 1) is refused.
fn decode_share(bytes: &[u8]) -> Result<ProjectivePoint, Error> {
    if bytes.len() != PUBLIC_KEY_SIZE_BYTES || bytes[0] != 0x04 {
        return Err(Error::InvalidPublicKey);
    }
    let enc =
        Sec1Point::<p256::NistP256>::from_bytes(bytes).map_err(|_| Error::InvalidPublicKey)?;
    let p: Option<AffinePoint> = AffinePoint::from_sec1_point(&enc).into();
    let p = ProjectivePoint::from(p.ok_or(Error::InvalidPublicKey)?);
    if bool::from(p.is_identity()) {
        return Err(Error::InvalidPublicKey);
    }
    Ok(p)
}

/// Reduces a CRYPTO_W_SIZE_BYTES big-endian value modulo the group order.
fn reduce_w(ws: &[u8]) -> Scalar {
    debug_assert_eq!(ws.len(), W_SIZE_BYTES);
    let mut hi = FieldBytes::default();
    hi[GROUP_SIZE_BYTES - 8..].copy_from_slice(&ws[..8]);
    let lo = FieldBytes::try_from(&ws[8..]).expect("32 bytes");
    let r = Option::<Scalar>::from(Scalar::from_repr(TWO_256_MOD_N.into())).expect("below n");
    let hi = <Scalar as Reduce<FieldBytes>>::reduce(&hi);
    let lo = <Scalar as Reduce<FieldBytes>>::reduce(&lo);
    lo + hi * r
}

/// The largest passcode: 8 decimal digits, less the all-nines value
/// (5.1.1.6).
pub const PASSCODE_MAX: u32 = 99_999_998;

/// The passcodes 5.1.7.1 forbids for PASE for being trivial.
pub const INVALID_PASSCODES: [u32; 12] = [
    0, 11_111_111, 22_222_222, 33_333_333, 44_444_444, 55_555_555, 66_666_666, 77_777_777,
    88_888_888, 99_999_999, 12_345_678, 87_654_321,
];

/// Whether a passcode may be used for PASE: in 1..=99999998 (5.1.1.6) and
/// not one of the trivial passcodes of 5.1.7.1.
pub fn passcode_valid(passcode: u32) -> bool {
    (1..=PASSCODE_MAX).contains(&passcode) && !INVALID_PASSCODES.contains(&passcode)
}

/// Runs Crypto_PBKDF for both PAKE value sets and splits the output into
/// w0s and w1s, each CRYPTO_W_SIZE_BYTES (CORE-3.10-002, CORE-3.10-004).
fn derive_w(passcode: u32, params: &PbkdfParams) -> Result<(Scalar, Scalar), Error> {
    if !passcode_valid(passcode) {
        return Err(Error::InvalidPasscode);
    }
    let mut ws = Zeroizing::new([0u8; 2 * W_SIZE_BYTES]);
    // The passcode is serialised little-endian over 4 octets (3.10).
    params.validate()?;
    pbkdf(
        &passcode.to_le_bytes(),
        &params.salt,
        params.iterations,
        &mut ws[..],
    );
    let w0 = reduce_w(&ws[..W_SIZE_BYTES]);
    let w1 = reduce_w(&ws[W_SIZE_BYTES..]);
    Ok((w0, w1))
}

/// Crypto_PAKEValues_Initiator (3.10): the commissioner's (w0, w1).
#[derive(Clone)]
pub struct ProverValues {
    w0: Scalar,
    w1: Scalar,
}

impl ProverValues {
    /// Derives (w0, w1) from the passcode and the PBKDF parameters
    /// (CORE-3.10-001).
    pub fn derive(passcode: u32, params: &PbkdfParams) -> Result<Self, Error> {
        let (w0, w1) = derive_w(passcode, params)?;
        Ok(Self { w0, w1 })
    }

    /// Builds the values from w0 and w1 given directly, each a big-endian
    /// scalar below the group order.
    pub fn from_scalars(
        w0: &[u8; GROUP_SIZE_BYTES],
        w1: &[u8; GROUP_SIZE_BYTES],
    ) -> Result<Self, Error> {
        Ok(Self {
            w0: scalar(w0)?,
            w1: scalar(w1)?,
        })
    }
}

impl Drop for ProverValues {
    fn drop(&mut self) {
        self.w0.zeroize();
        self.w1.zeroize();
    }
}

fn scalar(bytes: &[u8; GROUP_SIZE_BYTES]) -> Result<Scalar, Error> {
    Option::from(Scalar::from_repr((*bytes).into())).ok_or(Error::InvalidPrivateKey)
}

/// Crypto_PAKEValues_Responder (3.10): the commissionee's verification
/// value (w0, L). It never holds w1 (CORE-3.10-005).
#[derive(Clone)]
pub struct VerifierValues {
    w0: Scalar,
    l: ProjectivePoint,
}

impl VerifierValues {
    /// Derives (w0, L = w1 * P) from the passcode and the PBKDF parameters
    /// (CORE-3.10-003). w1 is dropped and zeroed before this returns
    /// (CORE-3.10-005).
    pub fn derive(passcode: u32, params: &PbkdfParams) -> Result<Self, Error> {
        let (w0, mut w1) = derive_w(passcode, params)?;
        let l = ProjectivePoint::generator() * w1;
        w1.zeroize();
        Ok(Self { w0, l })
    }

    /// Parses the stored form `w0 || L`, with L uncompressed.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != VERIFIER_SIZE_BYTES {
            return Err(Error::InvalidLength);
        }
        let w0: &[u8; GROUP_SIZE_BYTES] = bytes[..GROUP_SIZE_BYTES].try_into().expect("split");
        Ok(Self {
            w0: scalar(w0)?,
            l: decode_share(&bytes[GROUP_SIZE_BYTES..])?,
        })
    }

    /// The stored form `w0 || L`, with L uncompressed.
    pub fn to_bytes(&self) -> Zeroizing<[u8; VERIFIER_SIZE_BYTES]> {
        let mut out = Zeroizing::new([0u8; VERIFIER_SIZE_BYTES]);
        out[..GROUP_SIZE_BYTES].copy_from_slice(&self.w0.to_repr());
        out[GROUP_SIZE_BYTES..].copy_from_slice(&encode(&self.l));
        out
    }
}

impl Drop for VerifierValues {
    fn drop(&mut self) {
        self.w0.zeroize();
    }
}

/// The Context of 3.10.3: `Crypto_Hash(ContextPrefixValue ||
/// PBKDFParamRequest || PBKDFParamResponse)`. Pass empty slices when the
/// PBKDF parameter messages were not exchanged (CORE-3.10.3-003).
pub fn context(pbkdf_param_request: &[u8], pbkdf_param_response: &[u8]) -> [u8; HASH_LEN_BYTES] {
    let mut m = Vec::with_capacity(
        CONTEXT_PREFIX.len() + pbkdf_param_request.len() + pbkdf_param_response.len(),
    );
    m.extend_from_slice(CONTEXT_PREFIX);
    m.extend_from_slice(pbkdf_param_request);
    m.extend_from_slice(pbkdf_param_response);
    hash(&m)
}

fn push(tt: &mut Vec<u8>, field: &[u8]) {
    // Lengths are eight-byte little-endian numbers (SPAKE2+, 3.10.3).
    tt.extend_from_slice(&(field.len() as u64).to_le_bytes());
    tt.extend_from_slice(field);
}

/// The SPAKE2+ transcript TT with identities, as the draft defines it. Matter
/// passes empty identities (CORE-3.10.3-002).
#[allow(clippy::too_many_arguments)]
fn transcript(
    context: &[u8],
    id_a: &[u8],
    id_b: &[u8],
    x: &ProjectivePoint,
    y: &ProjectivePoint,
    z: &ProjectivePoint,
    v: &ProjectivePoint,
    w0: &Scalar,
) -> Zeroizing<Vec<u8>> {
    let mut tt = Zeroizing::new(Vec::with_capacity(
        8 * 9 + context.len() + 5 * PUBLIC_KEY_SIZE_BYTES + 32 * 2,
    ));
    push(&mut tt, context);
    push(&mut tt, id_a);
    push(&mut tt, id_b);
    push(&mut tt, &encode(&point_m()));
    push(&mut tt, &encode(&point_n()));
    push(&mut tt, &encode(x));
    push(&mut tt, &encode(y));
    push(&mut tt, &encode(z));
    push(&mut tt, &encode(v));
    push(&mut tt, &w0.to_repr());
    tt
}

/// The keys SPAKE2+ derives from TT (section 4 of the draft, 3.10.4).
struct Schedule {
    ke: Zeroizing<[u8; KE_SIZE_BYTES]>,
    kca: Zeroizing<[u8; HASH_LEN_BYTES / 2]>,
    kcb: Zeroizing<[u8; HASH_LEN_BYTES / 2]>,
}

fn schedule(tt: &[u8]) -> Schedule {
    // Ka || Ke = Hash(TT)
    let h = Zeroizing::new(hash(tt));
    let (ka, ke_half) = h.split_at(HASH_LEN_BYTES / 2);
    let mut ke = Zeroizing::new([0u8; KE_SIZE_BYTES]);
    ke.copy_from_slice(ke_half);
    // KcA || KcB = KDF(nil, Ka, "ConfirmationKeys"), CRYPTO_HASH_LEN_BITS long
    let mut kc = Zeroizing::new([0u8; HASH_LEN_BYTES]);
    kdf(ka, &[], b"ConfirmationKeys", &mut kc[..]).expect("32 bytes is within HKDF's limit");
    let mut kca = Zeroizing::new([0u8; HASH_LEN_BYTES / 2]);
    let mut kcb = Zeroizing::new([0u8; HASH_LEN_BYTES / 2]);
    kca.copy_from_slice(&kc[..HASH_LEN_BYTES / 2]);
    kcb.copy_from_slice(&kc[HASH_LEN_BYTES / 2..]);
    Schedule { ke, kca, kcb }
}

/// The prover (commissioner, party A).
pub struct Prover {
    values: ProverValues,
    x: Scalar,
    pa: ProjectivePoint,
}

/// What the prover holds once pB and cB check out.
pub struct ProverResult {
    /// cA, for Pake3.
    pub ca: [u8; HASH_LEN_BYTES],
    /// The shared secret Ke.
    pub ke: Zeroizing<[u8; KE_SIZE_BYTES]>,
}

impl Prover {
    /// Picks x from the DRBG and computes pA = x * P + w0 * M
    /// (CORE-3.10.1-001).
    pub fn new(values: ProverValues, drbg: &mut Drbg) -> Self {
        let x = Scalar::generate_from_rng(drbg);
        Self::with_scalar(values, x)
    }

    fn with_scalar(values: ProverValues, x: Scalar) -> Self {
        let pa = ProjectivePoint::generator() * x + point_m() * values.w0;
        Self { values, x, pa }
    }

    /// pA, uncompressed (CORE-3.10.1-001).
    pub fn pa(&self) -> [u8; PUBLIC_KEY_SIZE_BYTES] {
        encode(&self.pa)
    }

    /// Takes pB and cB from Pake2, checks cB = HMAC(KcB, pA) and returns cA
    /// = HMAC(KcA, pB) and Ke (CORE-3.10.3-001, CORE-3.10.4-001).
    pub fn finish(self, context: &[u8], pb: &[u8], cb: &[u8]) -> Result<ProverResult, Error> {
        self.finish_with_ids(context, b"", b"", pb, cb)
    }

    fn finish_with_ids(
        self,
        context: &[u8],
        id_a: &[u8],
        id_b: &[u8],
        pb: &[u8],
        cb: &[u8],
    ) -> Result<ProverResult, Error> {
        let y = decode_share(pb)?;
        // Z = h * x * (Y - w0 * N), V = h * w1 * (Y - w0 * N)
        let base = y - point_n() * self.values.w0;
        let z = base * self.x;
        let v = base * self.values.w1;
        let tt = transcript(context, id_a, id_b, &self.pa, &y, &z, &v, &self.values.w0);
        let s = schedule(&tt);
        let expected_cb = hmac(&s.kcb[..], &encode(&self.pa));
        if !bool::from(expected_cb.as_slice().ct_eq(cb)) {
            return Err(Error::ConfirmationFailed);
        }
        Ok(ProverResult {
            ca: hmac(&s.kca[..], &encode(&y)),
            ke: s.ke,
        })
    }
}

impl Drop for Prover {
    fn drop(&mut self) {
        self.x.zeroize();
    }
}

/// The verifier (commissionee, party B).
pub struct Verifier {
    values: VerifierValues,
    y: Scalar,
    pb: ProjectivePoint,
}

/// The verifier after Pake1, waiting for cA.
pub struct VerifierPending {
    cb: [u8; HASH_LEN_BYTES],
    expected_ca: [u8; HASH_LEN_BYTES],
    ke: Zeroizing<[u8; KE_SIZE_BYTES]>,
}

impl Verifier {
    /// Picks y from the DRBG and computes pB = y * P + w0 * N
    /// (CORE-3.10.2-001).
    pub fn new(values: VerifierValues, drbg: &mut Drbg) -> Self {
        let y = Scalar::generate_from_rng(drbg);
        Self::with_scalar(values, y)
    }

    fn with_scalar(values: VerifierValues, y: Scalar) -> Self {
        let pb = ProjectivePoint::generator() * y + point_n() * values.w0;
        Self { values, y, pb }
    }

    /// pB, uncompressed (CORE-3.10.2-001).
    pub fn pb(&self) -> [u8; PUBLIC_KEY_SIZE_BYTES] {
        encode(&self.pb)
    }

    /// Takes pA from Pake1 and computes TT, cB and the expected cA
    /// (CORE-3.10.3-001, CORE-3.10.4-001).
    pub fn respond(self, context: &[u8], pa: &[u8]) -> Result<VerifierPending, Error> {
        self.respond_with_ids(context, b"", b"", pa)
    }

    fn respond_with_ids(
        self,
        context: &[u8],
        id_a: &[u8],
        id_b: &[u8],
        pa: &[u8],
    ) -> Result<VerifierPending, Error> {
        let x = decode_share(pa)?;
        // Z = h * y * (X - w0 * M), V = h * y * L
        let z = (x - point_m() * self.values.w0) * self.y;
        let v = self.values.l * self.y;
        let tt = transcript(context, id_a, id_b, &x, &self.pb, &z, &v, &self.values.w0);
        let s = schedule(&tt);
        Ok(VerifierPending {
            cb: hmac(&s.kcb[..], &encode(&x)),
            expected_ca: hmac(&s.kca[..], &encode(&self.pb)),
            ke: s.ke,
        })
    }
}

impl Drop for Verifier {
    fn drop(&mut self) {
        self.y.zeroize();
    }
}

impl VerifierPending {
    /// cB, for Pake2.
    pub fn cb(&self) -> [u8; HASH_LEN_BYTES] {
        self.cb
    }

    /// Checks cA from Pake3 and returns Ke.
    pub fn confirm(self, ca: &[u8]) -> Result<Zeroizing<[u8; KE_SIZE_BYTES]>, Error> {
        if bool::from(self.expected_ca.as_slice().ct_eq(ca)) {
            Ok(self.ke)
        } else {
            Err(Error::ConfirmationFailed)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        let s: String = s.split_whitespace().collect();
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    fn arr32(s: &str) -> [u8; 32] {
        hex(s).try_into().unwrap()
    }

    struct Vector {
        id_a: &'static str,
        id_b: &'static str,
        x: &'static str,
        xp: &'static str,
        y: &'static str,
        yp: &'static str,
        ke: &'static str,
        ca: &'static str,
        cb: &'static str,
    }

    const W0: &str = "e6887cf9bdfb7579c69bf47928a84514b5e355ac034863f7ffaf4390e67d798c";
    const W1: &str = "24b5ae4abda868ec9336ffc3b78ee31c5755bef1759227ef5372ca139b94e512";
    const L: &str = "0495645cfb74df6e58f9748bb83a86620bab7c82e107f57d6870da8cbcb2ff9f7063a14b6402c62f99afcb9706a4d1a143273259fe76f1c605a3639745a92154b9";
    const CONTEXT: &[u8] = b"SPAKE2+-P256-SHA256-HKDF draft-01";

    // draft-bar-cfrg-spake2plus-02 Appendix B, P256-SHA256-HKDF-HMAC.
    const VECTORS: [Vector; 2] = [
        Vector {
            id_a: "client",
            id_b: "server",
            x: "8b0f3f383905cf3a3bb955ef8fb62e24849dd349a05ca79aafb18041d30cbdb6",
            xp: "04af09987a593d3bac8694b123839422c3cc87e37d6b41c1d630f000dd64980e537ae704bcede04ea3bec9b7475b32fa2ca3b684be14d11645e38ea6609eb39e7e",
            y: "2e0895b0e763d6d5a9564433e64ac3cac74ff897f6c3445247ba1bab40082a91",
            yp: "04417592620aebf9fd203616bbb9f121b730c258b286f890c5f19fea833a9c900cbe9057bc549a3e19975be9927f0e7614f08d1f0a108eede5fd7eb5624584a4f4",
            ke: "801db297654816eb4f02868129b9dc89",
            ca: "d4376f2da9c72226dd151b77c2919071155fc22a2068d90b5faa6c78c11e77dd",
            cb: "0660a680663e8c5695956fb22dff298b1d07a526cf3cc591adfecd1f6ef6e02e",
        },
        Vector {
            id_a: "client",
            id_b: "",
            x: "ec82d9258337f61239c9cd68e8e532a3a6b83d12d2b1ca5d543f44def17dfb8d",
            xp: "04230779960824076d3666a7418e4d433e2fa15b06176eabdd572f43a32ecc79a192b243d2624310a7356273b86e5fd9bd627d3ade762baeff1a320d4ad7a4e47f",
            y: "eac3f7de4b198d5fe25c443c0cd4963807add767815dd02a6f0133b4bc2c9eb0",
            yp: "044558642e71b616b248c9583bd6d7aa1b3952c6df6a9f7492a06035ca5d92522d84443de7aa20a59380fa4de6b7438d925dbfb7f1cfe60d79acf961ee33988c7d",
            ke: "6989d8f9177ef7df67da437987f07255",
            ca: "e1b9258807ba4750dae1d7f3c3c294f13dc4fa60cde346d5de7d200e2f8fd3fc",
            cb: "b9c39dfa49c47757de778d9bedeaca2448b905be19a43b94ee24b770208135e3",
        },
    ];

    fn verifier_values() -> VerifierValues {
        let mut b = arr32(W0).to_vec();
        b.extend(hex(L));
        VerifierValues::from_bytes(&b).unwrap()
    }

    // req: CORE-3.10.1-001, CORE-3.10.2-001, CORE-3.10.3-001, CORE-3.10.4-001
    #[test]
    fn draft_02_vectors() {
        for v in &VECTORS {
            let pv = ProverValues::from_scalars(&arr32(W0), &arr32(W1)).unwrap();
            let prover = Prover::with_scalar(pv, scalar(&arr32(v.x)).unwrap());
            assert_eq!(prover.pa().to_vec(), hex(v.xp));

            let verifier = Verifier::with_scalar(verifier_values(), scalar(&arr32(v.y)).unwrap());
            assert_eq!(verifier.pb().to_vec(), hex(v.yp));

            let pending = verifier
                .respond_with_ids(CONTEXT, v.id_a.as_bytes(), v.id_b.as_bytes(), &hex(v.xp))
                .unwrap();
            assert_eq!(pending.cb().to_vec(), hex(v.cb));

            let done = prover
                .finish_with_ids(
                    CONTEXT,
                    v.id_a.as_bytes(),
                    v.id_b.as_bytes(),
                    &hex(v.yp),
                    &pending.cb(),
                )
                .unwrap();
            assert_eq!(done.ca.to_vec(), hex(v.ca));
            assert_eq!(done.ke.to_vec(), hex(v.ke));
            assert_eq!(pending.confirm(&done.ca).unwrap().to_vec(), hex(v.ke));
        }
    }

    // req: CORE-3.10-003, CORE-3.10-005
    #[test]
    fn l_is_w1_times_p() {
        let w1 = scalar(&arr32(W1)).unwrap();
        assert_eq!(
            encode(&(ProjectivePoint::generator() * w1)).to_vec(),
            hex(L)
        );
        assert_eq!(verifier_values().to_bytes().len(), VERIFIER_SIZE_BYTES);
    }

    // req: CORE-3.10-002, CORE-3.10-004
    #[test]
    fn w_reduction_matches_bigint() {
        // Expected values computed independently with Python integers:
        // (int.from_bytes(ws, "big") % n).to_bytes(32, "big").
        let cases = [
            (
                "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
                "fffffffe00000001431905529c0166cd22159165b6faae70f756a571fc632550",
            ),
            (
                "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f2021222324252627",
                "0c0e101208070605101155b315cb1c6f2586bfe1f3ca45251f4095c70b3528fd",
            ),
            (
                "c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeef",
                "9d9fa1a23f3e3d3d0d7a4ad0bd53bd6067d447255f43839d48486446b3d1ede4",
            ),
        ];
        for (ws, want) in cases {
            assert_eq!(reduce_w(&hex(ws)).to_repr().to_vec(), hex(want));
        }
    }

    // req: CORE-3.10-001
    #[test]
    fn passcode_round_trip() {
        let params = PbkdfParams {
            iterations: 1000,
            salt: b"SPAKE2P Key Salt".to_vec(),
        };
        let pv = ProverValues::derive(20202021, &params).unwrap();
        let vv = VerifierValues::derive(20202021, &params).unwrap();
        let mut drbg = Drbg::new(b"spake2p test");
        let ctx = context(b"req", b"resp");
        let prover = Prover::new(pv, &mut drbg);
        let verifier = Verifier::new(vv, &mut drbg);
        let pb = verifier.pb();
        let pending = verifier.respond(&ctx, &prover.pa()).unwrap();
        let done = prover.finish(&ctx, &pb, &pending.cb()).unwrap();
        assert_eq!(*pending.confirm(&done.ca).unwrap(), *done.ke);
    }

    // Interop check: the SDK's default test verifier for passcode 20202021,
    // salt "SPAKE2P Key Salt", 1000 iterations (connectedhomeip v1.6.1.0,
    // CHIPDeviceConfig.h, made with `spake2p gen-verifier`).
    // req: CORE-3.10-001, CORE-3.10-003
    #[test]
    fn sdk_test_verifier() {
        let params = PbkdfParams {
            iterations: 1000,
            salt: b"SPAKE2P Key Salt".to_vec(),
        };
        let vv = VerifierValues::derive(20202021, &params).unwrap();
        assert_eq!(
            vv.to_bytes().to_vec(),
            hex(
                "b96170aae803346884724fe9a3b287c30330c2a660375d17bb205a8cf1aecb35\
                 0457f8ab79ee253ab6a8e46bb09e543ae422736de501e3db37d441fe344920d0\
                 9548e4c18240630c4ff4913c53513839b7c07fcc0627a1b8573a149fcd1fa466cf"
            )
        );
    }

    #[test]
    fn wrong_passcode_fails_confirmation() {
        let params = PbkdfParams {
            iterations: 1000,
            salt: b"SPAKE2P Key Salt".to_vec(),
        };
        let mut drbg = Drbg::new(b"spake2p test");
        let ctx = context(b"", b"");
        let prover = Prover::new(ProverValues::derive(20202021, &params).unwrap(), &mut drbg);
        let verifier = Verifier::new(
            VerifierValues::derive(20202022, &params).unwrap(),
            &mut drbg,
        );
        let pb = verifier.pb();
        let pending = verifier.respond(&ctx, &prover.pa()).unwrap();
        assert_eq!(
            prover.finish(&ctx, &pb, &pending.cb()).err(),
            Some(Error::ConfirmationFailed)
        );
    }

    #[test]
    fn refuses_identity_and_compressed_shares() {
        let mut drbg = Drbg::new(b"spake2p test");
        let v = Verifier::new(verifier_values(), &mut drbg);
        assert_eq!(
            v.respond(b"", &[0u8; 1]).err(),
            Some(Error::InvalidPublicKey)
        );
        let v = Verifier::new(verifier_values(), &mut drbg);
        assert_eq!(
            v.respond(b"", &M_COMPRESSED).err(),
            Some(Error::InvalidPublicKey)
        );
        let mut off = hex(L);
        off[64] ^= 1;
        let v = Verifier::new(verifier_values(), &mut drbg);
        assert_eq!(v.respond(b"", &off).err(), Some(Error::InvalidPublicKey));
    }

    // req: CORE-3.10.3-002, CORE-3.10.3-003
    #[test]
    fn context_prefix() {
        assert_eq!(
            CONTEXT_PREFIX,
            &[
                0x43, 0x48, 0x49, 0x50, 0x20, 0x50, 0x41, 0x4b, 0x45, 0x20, 0x56, 0x31, 0x20, 0x43,
                0x6f, 0x6d, 0x6d, 0x69, 0x73, 0x73, 0x69, 0x6f, 0x6e, 0x69, 0x6e, 0x67
            ]
        );
        assert_eq!(context(b"a", b"b"), hash(b"CHIP PAKE V1 Commissioningab"));
        // Without PBKDF parameter messages, both are empty strings.
        assert_eq!(context(b"", b""), hash(CONTEXT_PREFIX));
    }
}
