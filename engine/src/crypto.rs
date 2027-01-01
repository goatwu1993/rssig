//! RustCrypto implementations used by CMS, rssig's path builder and rssig's
//! CRL signature checks (`signed_by` in `trust/loaded_crl.rs`).
use crate::domain::{ErrorCode, Stage, VerificationError};
use crate::quoted::{SHORT, octets};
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
    /// Where a table of four keeps this algorithm's entry (LIMIT-T028).
    pub fn index(self) -> usize {
        match self {
            Self::Sha1 => 0,
            Self::Sha256 => 1,
            Self::Sha384 => 2,
            Self::Sha512 => 3,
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

/// What a signature is verified over: the message, which the algorithm
/// digests, or its digest under the signature's own digest algorithm,
/// computed already (LIMIT-T028).
#[derive(Clone, Copy)]
enum Signed<'a> {
    Message(&'a [u8]),
    Digest(&'a [u8]),
}

/// Whether `sig` is `key`'s signature over `signed`.
fn verify_signed<S, K>(
    key: &K,
    signed: Signed<'_>,
    sig: &S,
) -> core::result::Result<(), signature::Error>
where
    K: Verifier<S> + signature::hazmat::PrehashVerifier<S>,
{
    match signed {
        Signed::Message(msg) => key.verify(msg, sig),
        Signed::Digest(digest) => key.verify_prehash(digest, sig),
    }
}

pub(crate) fn verify_spki(
    spki: &[u8],
    hash: Hash,
    algorithm: &[u8],
    msg: &[u8],
    sig: &[u8],
) -> Result<()> {
    verify_spki_over(spki, hash, algorithm, Signed::Message(msg), sig)
}

/// [`verify_spki`] over a message whose digest under `hash` is `digest`:
/// the same result without digesting the message again (LIMIT-T028).
pub(crate) fn verify_spki_digest(
    spki: &[u8],
    hash: Hash,
    algorithm: &[u8],
    digest: &[u8],
    sig: &[u8],
) -> Result<()> {
    verify_spki_over(spki, hash, algorithm, Signed::Digest(digest), sig)
}

fn verify_spki_over(
    spki: &[u8],
    hash: Hash,
    algorithm: &[u8],
    msg: Signed<'_>,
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
        let key = rsa_key_of_spki(spki).map_err(crate::compat_error)?;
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
            Hash::Sha1 => verify_signed(
                &rsa::pkcs1v15::VerifyingKey::<sha1::Sha1>::new(key),
                msg,
                &sig,
            )
            .map_err(crate::compat_error)?,
            Hash::Sha256 => verify_signed(
                &rsa::pkcs1v15::VerifyingKey::<sha2::Sha256>::new(key),
                msg,
                &sig,
            )
            .map_err(crate::compat_error)?,
            Hash::Sha384 => verify_signed(
                &rsa::pkcs1v15::VerifyingKey::<sha2::Sha384>::new(key),
                msg,
                &sig,
            )
            .map_err(crate::compat_error)?,
            Hash::Sha512 => verify_signed(
                &rsa::pkcs1v15::VerifyingKey::<sha2::Sha512>::new(key),
                msg,
                &sig,
            )
            .map_err(crate::compat_error)?,
        }
    } else if algorithm == [0x2a, 0x86, 0x48, 0xce, 0x3d, 4, 3, 2] && hash == Hash::Sha256 {
        verify_signed(
            &p256::ecdsa::VerifyingKey::from_public_key_der(spki).map_err(crate::compat_error)?,
            msg,
            &p256::ecdsa::Signature::from_der(sig).map_err(crate::compat_error)?,
        )
        .map_err(crate::compat_error)?;
    } else if algorithm == [0x2a, 0x86, 0x48, 0xce, 0x3d, 4, 3, 3] && hash == Hash::Sha384 {
        verify_signed(
            &p384::ecdsa::VerifyingKey::from_public_key_der(spki).map_err(crate::compat_error)?,
            msg,
            &p384::ecdsa::Signature::from_der(sig).map_err(crate::compat_error)?,
        )
        .map_err(crate::compat_error)?;
    } else {
        return Err(unsupported_algorithm(algorithm, "unsupported signature algorithm").into());
    }
    Ok(())
}

/// The most bits of an RSA modulus (ALG-009).
pub(crate) const MAX_RSA_MODULUS_BITS: usize = 16_384;

/// The RSA key of an RSAPublicKey within ALG-009's limits: its modulus odd and
/// of at most [`MAX_RSA_MODULUS_BITS`], its exponent odd, over 1, below the
/// modulus and of at most 64 bits. The `rsa` crate's own constructors stop at
/// an exponent of 33 bits, so each rule they have is made here.
fn rsa_key(der: &[u8]) -> rsa::pkcs8::spki::Result<rsa::RsaPublicKey> {
    use rsa::traits::PublicKeyParts;
    let malformed = rsa::pkcs8::spki::Error::KeyMalformed;
    let key = rsa::pkcs1::RsaPublicKey::try_from(der)?;
    let (modulus, exponent) = (key.modulus.as_bytes(), key.public_exponent.as_bytes());
    if modulus.len() > MAX_RSA_MODULUS_BITS / 8 || exponent.len() > size_of::<u64>() {
        return Err(malformed);
    }
    let odd = |octets: &[u8]| octets.last().is_some_and(|last| last & 1 == 1);
    let key = rsa::RsaPublicKey::new_unchecked(
        rsa::BigUint::from_bytes_be(modulus),
        rsa::BigUint::from_bytes_be(exponent),
    );
    if !odd(modulus) || !odd(exponent) || exponent == [1] || key.e() >= key.n() {
        return Err(malformed);
    }
    Ok(key)
}

/// [`rsa_key`] of a SubjectPublicKeyInfo of rsaEncryption, whose parameters
/// are NULL.
fn rsa_key_of_spki(der: &[u8]) -> rsa::pkcs8::spki::Result<rsa::RsaPublicKey> {
    use rsa::pkcs8::{SubjectPublicKeyInfoRef, der::asn1::Null, spki::Error};
    let spki = SubjectPublicKeyInfoRef::try_from(der)?;
    spki.algorithm
        .assert_algorithm_oid(rsa::pkcs1::ALGORITHM_OID)?;
    if spki.algorithm.parameters_any()? != Null.into() {
        return Err(Error::KeyMalformed);
    }
    rsa_key(
        spki.subject_public_key
            .as_bytes()
            .ok_or(Error::KeyMalformed)?,
    )
}

fn unsupported_algorithm(oid: &[u8], message: &str) -> VerificationError {
    let error = VerificationError::new(ErrorCode::UnsupportedAlgorithm, Stage::Cms, message);
    // The dotted form is written only when the octets are an OID that
    // re-encodes to exactly these bytes (`exact_oid`, the rule an extKeyUsage
    // purpose follows too: ALG-T007, PATH-T044). Otherwise `oid` is left out
    // instead of written as `null` (ALG-T006); `oid_value_hex` gives the
    // bytes. Of a long OID it gives the length and SHA-256, and `oid` is left out
    // (LIMIT-013).
    let dotted = (oid.len() <= SHORT).then(|| crate::oid::exact_oid(oid));
    error
        .detail_if_some("oid", dotted.flatten())
        .detail("oid_value_hex", octets(oid, SHORT))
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
                let key = rsa_key(key).map_err(|_| InvalidSignature)?;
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

#[cfg(test)]
mod tests {
    use super::unsupported_algorithm;
    use super::{Hash, verify_spki, verify_spki_digest};
    use alloc::vec::Vec;

    /// LIMIT-T028: a signature verifies over a message's digest exactly as
    /// it verifies over the message, for each kind of key and each digest
    /// algorithm it is read with, and a digest of another message, or of
    /// another length, fails.
    #[test]
    fn a_signature_verifies_over_the_digest_as_over_the_message() {
        use crate::x509_model::SubjectPublicKeyInfo;
        use ::der::Encode;
        use rand::SeedableRng;
        use signature::{Keypair, SignatureEncoding, Signer};
        let message = b"the settings every signer signs";
        let other = b"other settings";
        let mut rng = rand::rngs::StdRng::seed_from_u64(28);
        let spki = |key: SubjectPublicKeyInfo| key.to_der().unwrap();
        let rsa_private = rsa::RsaPrivateKey::new(&mut rng, 2048).unwrap();
        let rsa_key = rsa::pkcs1v15::SigningKey::<sha2::Sha256>::new(rsa_private.clone());
        let rsa_signature: rsa::pkcs1v15::Signature = rsa_key.sign(message);
        let rsa_spki = || spki(SubjectPublicKeyInfo::from_key(rsa_key.verifying_key()).unwrap());
        let rsa_sha1: rsa::pkcs1v15::Signature =
            rsa::pkcs1v15::SigningKey::<sha1::Sha1>::new(rsa_private.clone()).sign(message);
        let rsa_sha384: rsa::pkcs1v15::Signature =
            rsa::pkcs1v15::SigningKey::<sha2::Sha384>::new(rsa_private.clone()).sign(message);
        let rsa_sha512: rsa::pkcs1v15::Signature =
            rsa::pkcs1v15::SigningKey::<sha2::Sha512>::new(rsa_private).sign(message);
        let p256_key = p256::ecdsa::SigningKey::from_slice(&[7; 32]).unwrap();
        let p256_signature: p256::ecdsa::Signature = p256_key.sign(message);
        let p384_key = p384::ecdsa::SigningKey::from_slice(&[9; 48]).unwrap();
        let p384_signature: p384::ecdsa::Signature = p384_key.sign(message);
        /// A key, its digest and signature algorithms, and its signature.
        type Case = (Vec<u8>, Hash, &'static [u8], Vec<u8>);
        let cases: [Case; 6] = [
            (
                rsa_spki(),
                Hash::Sha256,
                &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 11],
                rsa_signature.to_vec(),
            ),
            (
                rsa_spki(),
                Hash::Sha1,
                &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 5],
                rsa_sha1.to_vec(),
            ),
            (
                rsa_spki(),
                Hash::Sha384,
                &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 12],
                rsa_sha384.to_vec(),
            ),
            (
                rsa_spki(),
                Hash::Sha512,
                &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 13],
                rsa_sha512.to_vec(),
            ),
            (
                spki(SubjectPublicKeyInfo::from_key(*p256_key.verifying_key()).unwrap()),
                Hash::Sha256,
                &[0x2a, 0x86, 0x48, 0xce, 0x3d, 4, 3, 2],
                p256_signature.to_der().to_vec(),
            ),
            (
                spki(SubjectPublicKeyInfo::from_key(*p384_key.verifying_key()).unwrap()),
                Hash::Sha384,
                &[0x2a, 0x86, 0x48, 0xce, 0x3d, 4, 3, 3],
                p384_signature.to_der().to_vec(),
            ),
        ];
        for (spki, hash, algorithm, signature) in &cases {
            verify_spki(spki, *hash, algorithm, message, signature).unwrap();
            verify_spki_digest(spki, *hash, algorithm, &hash.digest(message), signature).unwrap();
            assert!(verify_spki(spki, *hash, algorithm, other, signature).is_err());
            assert!(
                verify_spki_digest(spki, *hash, algorithm, &hash.digest(other), signature).is_err()
            );
            // The message itself is no digest of it.
            assert!(verify_spki_digest(spki, *hash, algorithm, message, signature).is_err());
        }
    }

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
