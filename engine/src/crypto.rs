//! RustCrypto implementations used by CMS, rssig's path builder and rssig's
//! CRL signature checks (`signed_by` in `trust.rs`).
use crate::domain::{ErrorCode, Stage, VerificationError, hex};
use alloc::{boxed::Box, vec::Vec};
use anyhow::Result;
use rsa::pkcs8::DecodePublicKey;
use rustls_pki_types::{AlgorithmIdentifier, InvalidSignature, SignatureVerificationAlgorithm};
use sha2::Digest;
use signature::Verifier;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Hash {
    Sha1,
    Sha256,
    Sha384,
    Sha512,
}
impl Hash {
    pub fn from_oid(oid: &[u8]) -> Result<Self> {
        match oid {
            [0x2b, 0x0e, 3, 2, 0x1a] => Ok(Self::Sha1),
            [0x60, 0x86, 0x48, 1, 0x65, 3, 4, 2, 1] => Ok(Self::Sha256),
            [0x60, 0x86, 0x48, 1, 0x65, 3, 4, 2, 2] => Ok(Self::Sha384),
            [0x60, 0x86, 0x48, 1, 0x65, 3, 4, 2, 3] => Ok(Self::Sha512),
            _ => Err(unsupported_algorithm(oid, "unsupported digest OID").into()),
        }
    }
    pub fn hasher(self) -> Box<dyn sha2::digest::DynDigest> {
        match self {
            Self::Sha1 => Box::new(sha1::Sha1::default()),
            Self::Sha256 => Box::new(sha2::Sha256::default()),
            Self::Sha384 => Box::new(sha2::Sha384::default()),
            Self::Sha512 => Box::new(sha2::Sha512::default()),
        }
    }
    /// The documented name a report writes for this digest (LIB-T015).
    pub const fn algorithm(self) -> crate::domain::DigestAlgorithm {
        use crate::domain::DigestAlgorithm as A;
        match self {
            Self::Sha1 => A::Sha1,
            Self::Sha256 => A::Sha256,
            Self::Sha384 => A::Sha384,
            Self::Sha512 => A::Sha512,
        }
    }
    pub fn digest(self, bytes: &[u8]) -> Vec<u8> {
        match self {
            Self::Sha1 => sha1::Sha1::digest(bytes).to_vec(),
            Self::Sha256 => sha2::Sha256::digest(bytes).to_vec(),
            Self::Sha384 => sha2::Sha384::digest(bytes).to_vec(),
            Self::Sha512 => sha2::Sha512::digest(bytes).to_vec(),
        }
    }
}

pub(crate) fn verify_spki(
    spki: &[u8],
    hash: Hash,
    algorithm: &[u8],
    msg: &[u8],
    sig: &[u8],
) -> Result<()> {
    // Do not silently treat RSA-PSS or arbitrary algorithm identifiers as RSA.
    let rsa = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1];
    if algorithm.starts_with(&rsa) {
        let suffix = *algorithm.last().unwrap();
        let expected = match hash {
            Hash::Sha1 => 5,
            Hash::Sha256 => 11,
            Hash::Sha384 => 12,
            Hash::Sha512 => 13,
        };
        if algorithm.len() != 9 || (suffix != 1 && suffix != expected) {
            return Err(unsupported_algorithm(
                algorithm,
                "unsupported or inconsistent RSA signature algorithm",
            )
            .into());
        }
        let key = rsa::RsaPublicKey::from_public_key_der(spki).map_err(crate::compat_error)?;
        use rsa::traits::PublicKeyParts;
        if key.n().bits() < 2048 {
            return Err(VerificationError::new(
                ErrorCode::WeakAlgorithm,
                Stage::Cms,
                "RSA keys shorter than 2048 bits are rejected",
            )
            .detail("key_bits", key.n().bits())
            .detail("minimum_key_bits", 2048)
            .into());
        }
        let sig = rsa::pkcs1v15::Signature::try_from(sig).map_err(crate::compat_error)?;
        match hash {
            Hash::Sha1 => rsa::pkcs1v15::VerifyingKey::<sha1::Sha1>::new(key)
                .verify(msg, &sig)
                .map_err(crate::compat_error)?,
            Hash::Sha256 => rsa::pkcs1v15::VerifyingKey::<sha2::Sha256>::new(key)
                .verify(msg, &sig)
                .map_err(crate::compat_error)?,
            Hash::Sha384 => rsa::pkcs1v15::VerifyingKey::<sha2::Sha384>::new(key)
                .verify(msg, &sig)
                .map_err(crate::compat_error)?,
            Hash::Sha512 => rsa::pkcs1v15::VerifyingKey::<sha2::Sha512>::new(key)
                .verify(msg, &sig)
                .map_err(crate::compat_error)?,
        }
    } else if algorithm == [0x2a, 0x86, 0x48, 0xce, 0x3d, 4, 3, 2] && hash == Hash::Sha256 {
        p256::ecdsa::VerifyingKey::from_public_key_der(spki)
            .map_err(crate::compat_error)?
            .verify(
                msg,
                &p256::ecdsa::Signature::from_der(sig).map_err(crate::compat_error)?,
            )
            .map_err(crate::compat_error)?;
    } else if algorithm == [0x2a, 0x86, 0x48, 0xce, 0x3d, 4, 3, 3] && hash == Hash::Sha384 {
        p384::ecdsa::VerifyingKey::from_public_key_der(spki)
            .map_err(crate::compat_error)?
            .verify(
                msg,
                &p384::ecdsa::Signature::from_der(sig).map_err(crate::compat_error)?,
            )
            .map_err(crate::compat_error)?;
    } else {
        return Err(unsupported_algorithm(algorithm, "unsupported signature algorithm").into());
    }
    Ok(())
}

fn unsupported_algorithm(oid: &[u8], message: &str) -> VerificationError {
    let error = VerificationError::new(ErrorCode::UnsupportedAlgorithm, Stage::Cms, message);
    // The dotted form is written only when the octets are an OID that
    // re-encodes to exactly these bytes (`exact_oid`, the rule an extKeyUsage
    // purpose follows too: ALG-T007, PATH-T044). Otherwise `oid` is left out
    // instead of written as `null` (ALG-T006); `oid_value_hex` always gives
    // the bytes.
    let error = match crate::trust::exact_oid(oid) {
        Some(dotted) => error.detail("oid", dotted),
        None => error,
    };
    error.detail("oid_value_hex", hex(oid))
}

#[derive(Debug)]
struct RustCryptoAlgorithm {
    public: &'static [u8],
    signature: &'static [u8],
    hash: Hash,
    kind: u8,
}
impl SignatureVerificationAlgorithm for RustCryptoAlgorithm {
    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        AlgorithmIdentifier::from_slice(self.public)
    }
    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        AlgorithmIdentifier::from_slice(self.signature)
    }
    fn verify_signature(
        &self,
        key: &[u8],
        msg: &[u8],
        sig: &[u8],
    ) -> core::result::Result<(), InvalidSignature> {
        let result = match self.kind {
            0 => {
                use rsa::pkcs1::DecodeRsaPublicKey;
                let key = rsa::RsaPublicKey::from_pkcs1_der(key).map_err(|_| InvalidSignature)?;
                use rsa::traits::PublicKeyParts;
                if key.n().bits() < 2048 {
                    return Err(InvalidSignature);
                }
                let sig = rsa::pkcs1v15::Signature::try_from(sig).map_err(|_| InvalidSignature)?;
                match self.hash {
                    Hash::Sha1 => {
                        rsa::pkcs1v15::VerifyingKey::<sha1::Sha1>::new(key).verify(msg, &sig)
                    }
                    Hash::Sha256 => {
                        rsa::pkcs1v15::VerifyingKey::<sha2::Sha256>::new(key).verify(msg, &sig)
                    }
                    Hash::Sha384 => {
                        rsa::pkcs1v15::VerifyingKey::<sha2::Sha384>::new(key).verify(msg, &sig)
                    }
                    Hash::Sha512 => {
                        rsa::pkcs1v15::VerifyingKey::<sha2::Sha512>::new(key).verify(msg, &sig)
                    }
                }
            }
            1 => p256::ecdsa::VerifyingKey::from_sec1_bytes(key)
                .map_err(|_| InvalidSignature)?
                .verify(
                    msg,
                    &p256::ecdsa::Signature::from_der(sig).map_err(|_| InvalidSignature)?,
                ),
            _ => p384::ecdsa::VerifyingKey::from_sec1_bytes(key)
                .map_err(|_| InvalidSignature)?
                .verify(
                    msg,
                    &p384::ecdsa::Signature::from_der(sig).map_err(|_| InvalidSignature)?,
                ),
        };
        result.map_err(|_| InvalidSignature)
    }
}

const RSA: &[u8] = &[6, 9, 42, 134, 72, 134, 247, 13, 1, 1, 1, 5, 0];
static RSA256: RustCryptoAlgorithm = RustCryptoAlgorithm {
    public: RSA,
    signature: &[6, 9, 42, 134, 72, 134, 247, 13, 1, 1, 11, 5, 0],
    hash: Hash::Sha256,
    kind: 0,
};
static RSA384: RustCryptoAlgorithm = RustCryptoAlgorithm {
    public: RSA,
    signature: &[6, 9, 42, 134, 72, 134, 247, 13, 1, 1, 12, 5, 0],
    hash: Hash::Sha384,
    kind: 0,
};
static RSA512: RustCryptoAlgorithm = RustCryptoAlgorithm {
    public: RSA,
    signature: &[6, 9, 42, 134, 72, 134, 247, 13, 1, 1, 13, 5, 0],
    hash: Hash::Sha512,
    kind: 0,
};
static EC256: RustCryptoAlgorithm = RustCryptoAlgorithm {
    public: &[
        6, 7, 42, 134, 72, 206, 61, 2, 1, 6, 8, 42, 134, 72, 206, 61, 3, 1, 7,
    ],
    signature: &[6, 8, 42, 134, 72, 206, 61, 4, 3, 2],
    hash: Hash::Sha256,
    kind: 1,
};
static EC384: RustCryptoAlgorithm = RustCryptoAlgorithm {
    public: &[6, 7, 42, 134, 72, 206, 61, 2, 1, 6, 5, 43, 129, 4, 0, 34],
    signature: &[6, 8, 42, 134, 72, 206, 61, 4, 3, 3],
    hash: Hash::Sha384,
    kind: 2,
};
pub(crate) static ALGORITHMS: &[&dyn SignatureVerificationAlgorithm] =
    &[&RSA256, &RSA384, &RSA512, &EC256, &EC384];

/// Fuzzing and tests only, never for a product build: every algorithm of
/// [`ALGORITHMS`], with the same identifiers, accepting any signature. The
/// path differential's fuzz target (`compare_paths`) gives it to both path
/// builders, so that a mutated certificate, which would otherwise fail at its
/// signature, reaches the checks behind it: name constraints, ranking and the
/// search limits. The signature and key algorithm identifiers and the
/// SubjectPublicKeyInfo's structure are still judged; the key itself is not
/// read, and the verification passes.
#[cfg(all(
    feature = "chain-harness",
    feature = "path-differential",
    any(test, feature = "fuzzing")
))]
pub(crate) static ANY_SIGNATURE: &[&dyn SignatureVerificationAlgorithm] = &[
    &AcceptsAny(&RSA256),
    &AcceptsAny(&RSA384),
    &AcceptsAny(&RSA512),
    &AcceptsAny(&EC256),
    &AcceptsAny(&EC384),
];

/// An algorithm of [`ALGORITHMS`] that accepts any signature.
#[cfg(all(
    feature = "chain-harness",
    feature = "path-differential",
    any(test, feature = "fuzzing")
))]
#[derive(Debug)]
struct AcceptsAny(&'static RustCryptoAlgorithm);

#[cfg(all(
    feature = "chain-harness",
    feature = "path-differential",
    any(test, feature = "fuzzing")
))]
impl SignatureVerificationAlgorithm for AcceptsAny {
    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        self.0.public_key_alg_id()
    }
    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        self.0.signature_alg_id()
    }
    fn verify_signature(
        &self,
        _: &[u8],
        _: &[u8],
        _: &[u8],
    ) -> core::result::Result<(), InvalidSignature> {
        Ok(())
    }
}

/// Bridge the existing dynamic hasher to the parser's generic Update sink.
pub(crate) struct DigestSink<'a>(pub &'a mut dyn digest::DynDigest);
impl digest::Update for DigestSink<'_> {
    fn update(&mut self, bytes: &[u8]) {
        self.0.update(bytes);
    }
}

/// Per-request wrapper for the path builder's certificate signatures: it may
/// retry paths, but every primitive consumes the same budget as CMS and
/// timestamp signatures (CRL signature checks charge that budget directly).
#[derive(Debug)]
pub(crate) struct BudgetedAlgorithm<'a> {
    pub(crate) algorithm: &'a dyn SignatureVerificationAlgorithm,
    pub(crate) budget: &'a crate::verify::budget::Budget<'a>,
}
impl SignatureVerificationAlgorithm for BudgetedAlgorithm<'_> {
    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        self.algorithm.public_key_alg_id()
    }
    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        self.algorithm.signature_alg_id()
    }
    fn verify_signature(
        &self,
        key: &[u8],
        msg: &[u8],
        sig: &[u8],
    ) -> core::result::Result<(), InvalidSignature> {
        self.budget.crypto.charge(1).map_err(|_| InvalidSignature)?;
        self.budget
            .hash_bytes
            .charge(msg.len())
            .map_err(|_| InvalidSignature)?;
        self.algorithm.verify_signature(key, msg, sig)
    }
}

#[cfg(test)]
mod tests {
    use super::unsupported_algorithm;
    use alloc::vec::Vec;

    fn oid_detail(octets: &[u8]) -> Option<alloc::string::String> {
        let error = unsupported_algorithm(octets, "unsupported");
        let details = serde_json::to_value(&error).unwrap()["details"].clone();
        assert_eq!(details["oid_value_hex"], crate::domain::hex(octets));
        details.get("oid").map(|v| v.as_str().unwrap().into())
    }

    #[test]
    fn valid_oids_are_written_as_given() {
        for (bytes, dotted) in [
            (&[0x2a][..], "1.2"),
            (&[0x2a, 0x03], "1.2.3"),
            (
                &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01],
                "2.16.840.1.101.3.4.2.1",
            ),
            (&[0x2a, 0xff, 0xff, 0xff, 0xff, 0x0f], "1.2.34359738255"),
            (&[0x2a, 0x90, 0x80, 0x80, 0x80, 0x00], "1.2.4294967296"),
            (&[0x2a, 0x8f, 0xff, 0xff, 0xff, 0x7f], "1.2.4294967295"),
            (&[0x2a, 0x82, 0x00], "1.2.256"),
            (&[0x88, 0x37, 0x03], "2.999.3"),
            (&[0x50], "2.0"),
            (&[0x00], "0.0"),
            (&[0x27], "0.39"),
            (&[0x28], "1.0"),
            (&[0x4f], "1.39"),
        ] {
            assert_eq!(oid_detail(bytes).as_deref(), Some(dotted), "{bytes:02x?}");
        }
    }

    #[test]
    fn an_arc_is_exact_up_to_128_bits_and_has_no_dotted_form_past_it() {
        // 2^128 - 1 is the largest arc; 2^128 is one past it (hex only).
        let largest: Vec<u8> = [0x2a, 0x83]
            .into_iter()
            .chain(core::iter::repeat_n(0xff, 17))
            .chain([0x7f])
            .collect();
        assert_eq!(
            oid_detail(&largest).as_deref(),
            Some("1.2.340282366920938463463374607431768211455")
        );
        let past: Vec<u8> = [0x2a, 0x84]
            .into_iter()
            .chain(core::iter::repeat_n(0x80, 17))
            .chain([0x00])
            .collect();
        assert_eq!(oid_detail(&past), None);
    }

    #[test]
    fn an_oid_of_more_than_39_octets_is_written_as_given() {
        // const-oid's fixed-size decoder refuses more than 39 content octets.
        let mut octets = Vec::from([0x2a]);
        octets.extend((0..45u8).map(|i| i % 100 + 1));
        assert_eq!(octets.len(), 46);
        let dotted = oid_detail(&octets).unwrap();
        assert!(dotted.starts_with("1.2.1.2.3."), "{dotted}");
        assert_eq!(dotted.split('.').count(), 47);
    }

    #[test]
    fn octets_that_do_not_encode_an_oid_have_no_dotted_form() {
        for bytes in [
            &[][..],
            &[0x80, 0x01],       // a leading 0x80 in the first sub-identifier
            &[0x2a, 0x80, 0x01], // a non-minimal arc: const-oid read "1.2.1"
            &[0x2a, 0x80, 0x80, 0x01],
            &[0x2a, 0x81], // truncated
            &[0x2a, 0x86, 0x48, 0x80],
        ] {
            assert_eq!(oid_detail(bytes), None, "{bytes:02x?}");
        }
    }
}
