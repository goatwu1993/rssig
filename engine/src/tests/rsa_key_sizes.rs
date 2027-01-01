//! ALG-006 fixtures: an RSA key whose modulus is 2052 bits, a length that is
//! not a multiple of 8, as the root that signs the signer's certificate and
//! the CRL and as the signer that signs the file (the x509-limbo cases
//! `webpki::forbidden-rsa-not-divisible-by-8-in-root` and
//! `webpki::forbidden-rsa-key-not-divisible-by-8-in-leaf`), the ALG-007
//! fixtures, whose signer's signature is one modulus long, 257 octets, or the
//! same integer in another length, and the ALG-008 fixture, whose signature
//! is that integer plus the modulus, in 257 octets. Public deterministic
//! test-only keys from fixed primes; never execute these files.
use super::*;
use rsa::pkcs1v15::{Signature as RsaSignature, SigningKey as RsaSigner};
use rsa::traits::PublicKeyParts;
use signature::{Keypair, SignatureEncoding};

/// The modulus length of both keys: above ALG-002's 2048 and not a
/// multiple of 8.
const BITS: usize = 2052;

/// The primes of the root's key, in hexadecimal: public test-only values,
/// and the key's provenance. They were made once, when the fixtures were
/// first built, by `rsa::RsaPrivateKey::new` (rsa 0.9.10) for 2052 bits from
/// rand 0.8's `StdRng::seed_from_u64(2052)`, and are written out so that no
/// key is generated in an ordinary test run (two 2052-bit keys take about
/// 8 s in a debug build) and no later `rand` or `rsa` changes them.
const ROOT_PRIMES: [&str; 2] = [
    "373f617536d55d39ba91c137d3d731c7d95350b4dc475f1ab45a47e830929a4029e4cf5b0634e453ea36e28fae5f2feb8fb3bc25c14e432b50ec13fc1b253a19322f17e2f81572ffe464a5c27b49e8bf49be8ad8e9b940f5b7ed7362a5a69f18c1cb2368fc86b49ac4b0bddc9c66e0213e045d1f14a732ccdf9368eb89f76cb27",
    "3fa55808830a6bb52f96d276cca886502937836951195d5efbf46f92dbbed3c9b1ab7dffa6be5e94efd00de002a0127c9b794fd6cc7e480c6adf406ddc2c421c5c8c1d26fd32778583917f4bd40bae37ae892e9bce950b2f0fa163792cf55f50bb9362ad8b65b395037b884ed01724750ba267d1d0c49d764d7cc37e07454ba1f",
];

/// The primes of the signer's key, made as [`ROOT_PRIMES`] were, from seed
/// 2053.
const SIGNER_PRIMES: [&str; 2] = [
    "3b069bcdc11a2f55f65c73632391ccaef864b8c689f15af2a4839deb154ade7d9c6c99430ca2eb37d7a27f5d92b0a948a1d06d4ccbb14d98e87f02905e22603daa642879e1c5ed7d67facd730c5873e6e68dc8347dbe874d253ac295d0ea7e49cb35048710234e59fd38e1b454003ddb8d1491fcfa65bdf12682ba4988fed5149",
    "33119d4764c06f2092da5b403bfbb86cb85137674282c4c79146e8c6d2bf5f0b18979860dee6c8f315aaa4c21250d42f600543e0b42075dcccf45d7bc2aae0320896d5095c2780c6959b368c3d820f02658961754c95077c9399bf06271abc516f4164c6b390d1664972793b967e9afbe83ae87c570d326090bd7ae176f3e0cab",
];

/// The RSA key of `primes`, with exponent 65537.
fn private_key(primes: [&str; 2]) -> rsa::RsaPrivateKey {
    let primes = primes
        .iter()
        .map(|hex| rsa::BigUint::parse_bytes(hex.as_bytes(), 16).unwrap())
        .collect();
    rsa::RsaPrivateKey::from_primes(primes, rsa::BigUint::from(65537u32)).unwrap()
}

/// The signing key of `primes`, checked to be [`BITS`] bits.
fn key(primes: [&str; 2]) -> RsaSigner<sha2::Sha256> {
    let private = private_key(primes);
    assert_eq!(private.n().bits(), BITS);
    RsaSigner::new(private)
}

/// Primes just below 2^1024, each 2^1024 less one of these: public test-only
/// values. None is 1 modulo 3, 5, 17, 257, 641, 65537, 6700417, 274177 or
/// 67280421310721, so that [`Factored`] takes the exponents 65537, 2^64 - 1
/// and 2^64 + 1 with any of them.
const BELOW_2_1024: [u32; 45] = [
    179, 1397, 6083, 9497, 9749, 10139, 10157, 10457, 11549, 12467, 15533, 27569, 32159, 36473,
    37103, 41219, 42497, 44519, 45137, 46847, 47963, 57653, 57977, 58433, 58439, 58619, 60569,
    66737, 68009, 73469, 74159, 75977, 76877, 78569, 79967, 80333, 81527, 81827, 89033, 89159,
    89597, 90419, 91847, 92219, 97877,
];

/// An RSA key of any size and exponent, held as its primes: many short ones
/// sign at 16,384 bits in little time, where two long ones take seconds. The
/// `rsa` crate makes no such key.
#[derive(Clone)]
pub(super) struct Factored {
    primes: Vec<rsa::BigUint>,
    pub(super) exponent: rsa::BigUint,
}

impl Factored {
    /// The key of `count` primes of [`BELOW_2_1024`] from the one at `first`
    /// on: `count` × 1,024 bits.
    pub(super) fn of(first: usize, count: usize, exponent: u128) -> Self {
        let one = rsa::BigUint::from(1u32);
        let below = |less: &u32| (&one << 1024) - rsa::BigUint::from(*less);
        let primes = BELOW_2_1024[first..first + count].iter().map(below);
        Self::new(primes.collect(), exponent)
    }

    pub(super) fn new(primes: Vec<rsa::BigUint>, exponent: u128) -> Self {
        Self {
            primes,
            exponent: rsa::BigUint::from_bytes_be(&exponent.to_be_bytes()),
        }
    }

    /// The key of 16,385 bits, one past ALG-009's limit.
    pub(super) fn of_16385_bits() -> Self {
        let mut key = Self::of(0, 15, 65537);
        let longer = (rsa::BigUint::from(1u32) << 1025) - rsa::BigUint::from(2673u32);
        key.primes.push(longer);
        key
    }

    pub(super) fn modulus(&self) -> rsa::BigUint {
        let one = rsa::BigUint::from(1u32);
        self.primes
            .iter()
            .fold(one, |product, prime| product * prime)
    }

    /// The PKCS#1 v1.5 signature of `message` with SHA-256, one modulus long.
    pub(super) fn sign(&self, message: &[u8]) -> Vec<u8> {
        let (modulus, two) = (self.modulus(), rsa::BigUint::from(2u32));
        let octets = modulus.to_bytes_be().len();
        let info = seq(&[sha256_alg(), tlv(4, &crypto::Hash::Sha256.digest(message))]);
        let mut padded = vec![0, 1];
        padded.resize(octets - info.len() - 1, 0xff);
        padded.push(0);
        padded.extend(info);
        let padded = rsa::BigUint::from_bytes_be(&padded);
        // The root modulo each prime, joined by the Chinese remainder theorem.
        let signature = self
            .primes
            .iter()
            .fold(rsa::BigUint::default(), |sum, prime| {
                let root = (&padded % prime).modpow(&self.private_modulo(prime), prime);
                let others = &modulus / prime;
                let inverse = (&others % prime).modpow(&(prime - &two), prime);
                sum + root * inverse % prime * others
            })
            % &modulus;
        let signature = signature.to_bytes_be();
        [vec![0; octets - signature.len()], signature].concat()
    }

    /// The inverse of the exponent modulo `prime` - 1: (1 + k (prime - 1)) /
    /// exponent, for the k that makes the division exact. An even exponent has
    /// one modulo half of that where the half is odd, and the root it gives is
    /// right for a square.
    fn private_modulo(&self, prime: &rsa::BigUint) -> rsa::BigUint {
        let (one, order) = (rsa::BigUint::from(1u32), prime - rsa::BigUint::from(1u32));
        if self.exponent == one {
            return one;
        }
        let even = (&self.exponent % rsa::BigUint::from(2u32)) == rsa::BigUint::default();
        let order = if even { order >> 1 } else { order };
        let number = |value: &rsa::BigUint| {
            let octets = value.to_bytes_be();
            octets
                .iter()
                .fold(0, |sum, octet| sum << 8 | i128::from(*octet))
        };
        let exponent = number(&self.exponent);
        // Euclid: `inverse` * (`order` mod `exponent`) is `gcd`, modulo `exponent`.
        let (mut gcd, mut next) = (number(&(&order % &self.exponent)), exponent);
        let (mut inverse, mut after) = (1i128, 0i128);
        while next != 0 {
            let times = gcd / next;
            (gcd, next) = (next, gcd - times * next);
            (inverse, after) = (after, inverse - times * after);
        }
        assert_eq!(gcd, 1, "no private exponent");
        let k = (-inverse).rem_euclid(exponent).to_be_bytes();
        (one + rsa::BigUint::from_bytes_be(&k) * order) / &self.exponent
    }
}

fn validity() -> Validity {
    Validity {
        not_before: tm(NOW - 10000),
        not_after: tm(NOW + 10000),
    }
}

/// The root and its key, the signer's certificate and key, and the CRL.
struct Chain {
    root: Certificate,
    signer_key: RsaSigner<sha2::Sha256>,
    signer: Certificate,
    crl: Vec<u8>,
}

fn chain() -> &'static Chain {
    static CHAIN: OnceLock<Chain> = OnceLock::new();
    CHAIN.get_or_init(|| {
        let root_key = key(ROOT_PRIMES);
        let root = CertificateBuilder::new(
            Profile::Root,
            SerialNumber::from(1u32),
            validity(),
            Name::from_str("CN=rssig RSA-2052 test root").unwrap(),
            SubjectPublicKeyInfo::from_key(root_key.verifying_key()).unwrap(),
            &root_key,
        )
        .unwrap()
        .build::<RsaSignature>()
        .unwrap();
        let signer_key = key(SIGNER_PRIMES);
        let mut builder = CertificateBuilder::new(
            Profile::Leaf {
                issuer: root.tbs_certificate.subject.clone(),
                enable_key_agreement: false,
                enable_key_encipherment: false,
            },
            SerialNumber::from(2u32),
            validity(),
            Name::from_str("CN=rssig RSA-2052 test signer").unwrap(),
            SubjectPublicKeyInfo::from_key(signer_key.verifying_key()).unwrap(),
            &root_key,
        )
        .unwrap();
        builder
            .add_extension(&ExtendedKeyUsage(vec![
                ::der::asn1::ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.3"),
            ]))
            .unwrap();
        let signer = builder.build::<RsaSignature>().unwrap();
        let crl = crl(&root, &root_key);
        Chain {
            root,
            signer_key,
            signer,
            crl,
        }
    })
}

/// A current CRL of `root` that lists nothing, signed with its key.
fn crl(root: &Certificate, root_key: &RsaSigner<sha2::Sha256>) -> Vec<u8> {
    use crate::x509_model::{CertificateList, TbsCertList};
    use x509_cert::Version;
    let algorithm = root.signature_algorithm.clone();
    let tbs = TbsCertList {
        version: Version::V2,
        signature: algorithm.clone(),
        issuer: root.tbs_certificate.subject.clone(),
        this_update: tm(NOW - 100),
        next_update: Some(tm(NOW + 1000)),
        revoked_certificates: None,
        crl_extensions: Some(vec![crate::x509_model::Extension {
            extn_id: ::der::asn1::ObjectIdentifier::new_unwrap("2.5.29.20").into(),
            critical: false,
            extn_value: ::der::asn1::OctetString::new([2, 1, 1]).unwrap(),
        }]),
    };
    let signature: RsaSignature = root_key.sign(&tbs.to_der().unwrap());
    CertificateList {
        tbs_cert_list: tbs,
        signature_algorithm: algorithm,
        signature: BitString::from_bytes(&signature.to_vec()).unwrap(),
    }
    .to_der()
    .unwrap()
}

/// A PE image signed by the RSA-2052 signer, with SHA-256 and
/// sha256WithRSAEncryption, carrying the signer's certificate.
fn signed_pe() -> Vec<u8> {
    signed_pe_with(vec![], |signature| signature)
}

/// The signed attributes of [`signed_pe_with`], `extra` among them, in
/// order, and the signature the RSA-2052 signer makes over them, 257 octets.
fn signed_attributes(content: &[u8], extra: Vec<Vec<u8>>) -> (Vec<u8>, Vec<u8>) {
    let mut attrs = extra;
    attrs.extend([
        attr(&[42, 134, 72, 134, 247, 13, 1, 9, 3], oid(cms::INDIRECT)),
        attr(
            &[42, 134, 72, 134, 247, 13, 1, 9, 4],
            tlv(
                4,
                &crypto::Hash::Sha256.digest(der::one(content, 0x30).unwrap().body),
            ),
        ),
    ]);
    attrs.sort();
    let attrs = attrs.concat();
    let signature: RsaSignature = chain().signer_key.sign(&tlv(0x31, &attrs));
    (attrs, signature.to_vec())
}

/// [`signed_pe`] with `extra` among the signed attributes and the SignerInfo
/// signature written by `write` from the one the key makes, 257 octets.
fn signed_pe_with(extra: Vec<Vec<u8>>, write: impl Fn(Vec<u8>) -> Vec<u8>) -> Vec<u8> {
    let chain = chain();
    let base = base_pe(true);
    let content = image_content(&base, true, None);
    let (attrs, signature) = signed_attributes(&content, extra);
    let sid = seq(&[
        chain.signer.tbs_certificate.issuer.to_der().unwrap(),
        chain.signer.tbs_certificate.serial_number.to_der().unwrap(),
    ]);
    let si = seq(&[
        vec![2, 1, 1],
        sid,
        sha256_alg(),
        tlv(0xa0, &attrs),
        seq(&[oid(&[42, 134, 72, 134, 247, 13, 1, 1, 11]), vec![5, 0]]),
        tlv(4, &write(signature)),
    ]);
    let sd = seq(&[
        oid(cms::SIGNED_DATA),
        tlv(
            0xa0,
            &seq(&[
                vec![2, 1, 1],
                tlv(0x31, &sha256_alg()),
                seq(&[oid(cms::INDIRECT), tlv(0xa0, &content)]),
                tlv(0xa0, &chain.signer.to_der().unwrap()),
                tlv(0x31, &si),
            ]),
        ),
    ]);
    attach(base, &sd, true)
}

/// An SpcSpOpusInfo signed attribute (1.3.6.1.4.1.311.2.1.12), which
/// Authenticode signers add and rssig keeps opaque (CMS-011), whose
/// programName is the ASCII `name`.
fn opus_info(name: &str) -> Vec<u8> {
    attr(
        &[43, 6, 1, 4, 1, 130, 55, 2, 1, 12],
        seq(&[tlv(0xa0, &tlv(0x81, name.as_bytes()))]),
    )
}

/// The signature of the ALG-007 fixtures, 257 octets that start with a zero
/// octet, so that the 256-octet form is the same integer, and the
/// programName of their SpcSpOpusInfo that gives it: the first, counting up,
/// whose signature starts so. The search is deterministic, as the key, the
/// image and PKCS#1 v1.5 signing are.
fn leading_zero_signature() -> &'static (String, Vec<u8>) {
    static FOUND: OnceLock<(String, Vec<u8>)> = OnceLock::new();
    FOUND.get_or_init(|| {
        let content = image_content(&base_pe(true), true, None);
        (0u32..)
            .map(|n| {
                let name = format!("rssig ALG-007 {n}");
                let (_, signature) = signed_attributes(&content, vec![opus_info(&name)]);
                (name, signature)
            })
            .find(|(_, signature)| signature[0] == 0)
            .unwrap()
    })
}

/// `signature` plus the RSA-2052 signer's modulus, in the modulus's 257
/// octets: the same residue, not below the modulus. It always fits, as the
/// signature is below the modulus and twice the modulus is below 2^2056.
fn plus_modulus(signature: &[u8]) -> Vec<u8> {
    let modulus = chain().signer_key.as_ref().n();
    let signature = rsa::BigUint::from_bytes_be(signature);
    assert!(&signature < modulus);
    let sum = (signature + modulus).to_bytes_be();
    assert!(sum.len() <= 257);
    [vec![0; 257 - sum.len()], sum].concat()
}

/// Builds the ALG-006, ALG-007 and ALG-008 fixtures.
pub(super) fn write(out: &mut Generated) {
    let chain = chain();
    out.put("alg-rsa-2052.exe", signed_pe());
    out.put("alg-rsa-2052-root.der", chain.root.to_der().unwrap());
    out.put("alg-rsa-2052-root.crl", &chain.crl);
    let opus = || vec![opus_info(&leading_zero_signature().0)];
    out.put(
        "alg-rsa-2052-signature-leading-zero.exe",
        signed_pe_with(opus(), |signature| signature),
    );
    out.put(
        "alg-rsa-2052-signature-short.exe",
        signed_pe_with(opus(), |signature| signature[1..].to_vec()),
    );
    out.put(
        "alg-rsa-2052-signature-long.exe",
        signed_pe_with(opus(), |signature| [vec![0], signature].concat()),
    );
    out.put(
        "alg-rsa-2052-signature-plus-modulus.exe",
        signed_pe_with(opus(), |signature| plus_modulus(&signature)),
    );
}

#[test]
#[ignore = "explicit fixture maintenance"]
fn regenerate_rsa_key_size_fixtures() {
    regenerate("rsa_key_sizes::write");
}

/// Both keys are what the fixtures claim: 2052 bits, not a multiple of 8,
/// with a modulus of 257 octets, so a regeneration with another size fails
/// here.
#[test]
fn both_keys_are_2052_bits() {
    let chain = chain();
    for certificate in [&chain.root, &chain.signer] {
        let spki = certificate
            .tbs_certificate
            .subject_public_key_info
            .to_der()
            .unwrap();
        let key =
            <rsa::RsaPublicKey as rsa::pkcs8::DecodePublicKey>::from_public_key_der(&spki).unwrap();
        assert_eq!(key.n().bits(), 2052);
        assert_ne!(key.n().bits() % 8, 0);
        assert_eq!(key.size(), 257);
    }
}

/// ALG-007: under a 2052-bit key a signature is one modulus long, 257
/// octets (RFC 8017 section 8.2.2 step 1): that one verifies, and the same
/// integer in another length fails for its length alone, written in 258
/// octets (a leading zero added) or in 256 (a leading zero removed, as a
/// signer that strips leading zero octets writes it), both where a signer's
/// or CRL's signature is checked (`verify_spki`) and where a certificate's is
/// (`RustCryptoAlgorithm`).
#[test]
fn a_2052_bit_signature_is_257_octets_and_no_other_length_verifies() {
    let chain = chain();
    let spki = chain
        .signer
        .tbs_certificate
        .subject_public_key_info
        .to_der()
        .unwrap();
    let sha256_rsa = [42, 134, 72, 134, 247, 13, 1, 1, 11];
    // The first message, counting up, whose signature starts with a zero
    // octet, so that the shorter form is the same integer.
    let (message, signature) = (0u32..)
        .map(|n| {
            let message = n.to_be_bytes();
            (message, chain.signer_key.sign(&message).to_vec())
        })
        .find(|(_, signature)| signature[0] == 0)
        .unwrap();
    assert_eq!(signature.len(), 257);
    let verify = |signature: &[u8]| {
        crypto::verify_spki(
            &spki,
            crypto::Hash::Sha256,
            &sha256_rsa,
            &message,
            signature,
        )
    };
    verify(&signature).unwrap();
    // The path builder's check of a certificate's signature reads the
    // signature apart from `verify_spki`: the same lengths, through the
    // sha256WithRSAEncryption algorithm of `ALGORITHMS`.
    let rsa256 = crypto::ALGORITHMS
        .iter()
        .find(|a| {
            a.signature_alg_id().as_ref()
                == [6, 9, 42, 134, 72, 134, 247, 13, 1, 1, 11, 5, 0].as_slice()
        })
        .unwrap();
    let public = chain
        .signer
        .tbs_certificate
        .subject_public_key_info
        .subject_public_key
        .raw_bytes();
    let certificate_check = |signature: &[u8]| rsa256.verify_signature(public, &message, signature);
    certificate_check(&signature).unwrap();
    let mut longer = vec![0];
    longer.extend_from_slice(&signature);
    let shorter = &signature[1..];
    assert_eq!(shorter.len(), 256);
    for wrong in [&longer[..], shorter] {
        assert!(verify(wrong).is_err(), "{} octets", wrong.len());
        assert!(certificate_check(wrong).is_err(), "{} octets", wrong.len());
    }
}

/// ALG-008: under a 2052-bit key a signature that verifies, plus the
/// modulus, written in the same 257 octets, has the signature's residue but
/// is not below the modulus (RFC 8017 section 5.2.2 step 1), and fails both
/// where a signer's or CRL's signature is checked (`verify_spki`) and where a
/// certificate's is (`RustCryptoAlgorithm`).
#[test]
fn a_2052_bit_signature_plus_the_modulus_fails_at_both_checks() {
    let chain = chain();
    let spki = chain
        .signer
        .tbs_certificate
        .subject_public_key_info
        .to_der()
        .unwrap();
    let message = b"rssig ALG-008";
    let signature = chain.signer_key.sign(message).to_vec();
    let plus = plus_modulus(&signature);
    assert_eq!(plus.len(), 257);
    assert_ne!(plus, signature);
    let verify = |signature: &[u8]| {
        crypto::verify_spki(
            &spki,
            crypto::Hash::Sha256,
            &[42, 134, 72, 134, 247, 13, 1, 1, 11],
            message,
            signature,
        )
    };
    let rsa256 = crypto::ALGORITHMS
        .iter()
        .find(|a| {
            a.signature_alg_id().as_ref()
                == [6, 9, 42, 134, 72, 134, 247, 13, 1, 1, 11, 5, 0].as_slice()
        })
        .unwrap();
    let public = chain
        .signer
        .tbs_certificate
        .subject_public_key_info
        .subject_public_key
        .raw_bytes();
    let certificate_check = |signature: &[u8]| rsa256.verify_signature(public, message, signature);
    verify(&signature).unwrap();
    certificate_check(&signature).unwrap();
    assert!(verify(&plus).is_err());
    assert!(certificate_check(&plus).is_err());
}

/// The parts of a PE image [`signed_pe_with`] builds, read back from its
/// bytes: the image before its certificate table, but for the table's size
/// in the security directory, and the WIN_CERTIFICATE's revision and type;
/// the SignedData's fields before its signerInfos; the SignerInfo's fields
/// before its signature; and that signature's octets. It checks that the
/// table ends with the WIN_CERTIFICATE and zero padding alone.
struct SignedParts<'a> {
    image: Vec<&'a [u8]>,
    signed_data: Vec<&'a [u8]>,
    signer_info: Vec<&'a [u8]>,
    signature: &'a [u8],
}

fn signed_parts(pe: &[u8]) -> SignedParts<'_> {
    // The PE32+ security directory, as `attach` writes it.
    let directory = 152 + 144;
    let word = |at: usize| u32::from_le_bytes(pe[at..at + 4].try_into().unwrap()) as usize;
    let (start, size) = (word(directory), word(directory + 4));
    let length = word(start);
    assert_eq!(start + size, pe.len(), "the table ends the file");
    assert!(pe[start + length..].iter().all(|&b| b == 0), "zero padding");
    let blob = &pe[start + 8..start + length];
    let content_info = der::one(blob, 0x30).unwrap().children().unwrap();
    assert_eq!(content_info.len(), 2);
    assert!(der::oid(content_info[0], cms::SIGNED_DATA));
    let signed_data = der::one(content_info[1].expect(0xa0).unwrap().body, 0x30)
        .unwrap()
        .children()
        .unwrap();
    assert_eq!(signed_data.len(), 5);
    let signer_info = der::one(signed_data[4].expect(0x31).unwrap().body, 0x30)
        .unwrap()
        .children()
        .unwrap();
    assert_eq!(signer_info.len(), 6, "no unsigned attributes");
    SignedParts {
        image: vec![
            &pe[..directory + 4],
            &pe[directory + 8..start],
            &pe[start + 4..start + 8],
        ],
        signed_data: signed_data[..4].iter().map(|n| n.full).collect(),
        signer_info: signer_info[..5].iter().map(|n| n.full).collect(),
        signature: signer_info[5].expect(4).unwrap().body,
    }
}

/// ALG-007: the three fixtures carry one signature in three lengths and
/// differ in nothing else. Read back from each file, the image, the
/// SignedData before its signerInfos (the signer's certificate among them)
/// and the SignerInfo before its signature are the same bytes in all three.
/// `alg-rsa-2052-signature-leading-zero.exe` holds the signature as made, 257
/// octets, the modulus's length, starting with a zero octet, and it verifies
/// over the signed attributes; `-short.exe` holds the 256 octets after that
/// zero, the same integer, and `-long.exe` the 258 octets of another zero
/// before it, and neither verifies. So the short and long cases fail for the
/// signature's length alone, and the leading-zero case shows that a
/// signature of k octets whose integer is below the modulus verifies
/// whatever its first octet.
#[test]
fn alg_007_fixtures_hold_one_signature_in_three_lengths() {
    let (_, files) = cli_generator_files()
        .iter()
        .find(|(generator, _)| generator == "rsa_key_sizes::write")
        .unwrap();
    let good = signed_parts(&files["alg-rsa-2052-signature-leading-zero.exe"]);
    let short = signed_parts(&files["alg-rsa-2052-signature-short.exe"]);
    let long = signed_parts(&files["alg-rsa-2052-signature-long.exe"]);
    for (name, other) in [("short", &short), ("long", &long)] {
        assert_eq!(other.image, good.image, "{name}");
        assert_eq!(other.signed_data, good.signed_data, "{name}");
        assert_eq!(other.signer_info, good.signer_info, "{name}");
    }
    assert_eq!(good.signature.len(), 257);
    assert_eq!(good.signature[0], 0);
    assert_eq!(short.signature, &good.signature[1..]);
    assert_eq!(long.signature, [&[0], good.signature].concat());
    let spki = chain()
        .signer
        .tbs_certificate
        .subject_public_key_info
        .to_der()
        .unwrap();
    // The signed attributes, re-tagged as a SET (RFC 5652 section 5.4).
    let attributes = der::one(good.signer_info[3], 0xa0).unwrap().body;
    let verify = |signature: &[u8]| {
        crypto::verify_spki(
            &spki,
            crypto::Hash::Sha256,
            &[42, 134, 72, 134, 247, 13, 1, 1, 11],
            &tlv(0x31, attributes),
            signature,
        )
    };
    verify(good.signature).unwrap();
    assert!(verify(short.signature).is_err());
    assert!(verify(long.signature).is_err());
}

/// ALG-008: `alg-rsa-2052-signature-plus-modulus.exe` differs from
/// `alg-rsa-2052-signature-leading-zero.exe` in its signature's octets alone,
/// read back from both files: the same 257 octets long, they hold s + n,
/// where s is the signature, which verifies over the signed attributes read
/// back, and n the signer's modulus. So the integer has s's residue modulo n
/// and is not below n, and it fails over the same attributes for that alone,
/// not for the signature's length or another field.
#[test]
fn alg_008_fixture_holds_the_signature_plus_the_modulus() {
    let (_, files) = cli_generator_files()
        .iter()
        .find(|(generator, _)| generator == "rsa_key_sizes::write")
        .unwrap();
    let good = signed_parts(&files["alg-rsa-2052-signature-leading-zero.exe"]);
    let plus = signed_parts(&files["alg-rsa-2052-signature-plus-modulus.exe"]);
    assert_eq!(plus.image, good.image);
    assert_eq!(plus.signed_data, good.signed_data);
    assert_eq!(plus.signer_info, good.signer_info);
    assert_eq!(plus.signature.len(), 257);
    let modulus = chain().signer_key.as_ref().n();
    let s = rsa::BigUint::from_bytes_be(good.signature);
    let sum = rsa::BigUint::from_bytes_be(plus.signature);
    assert!(&s < modulus);
    assert_eq!(sum, s + modulus);
    let spki = chain()
        .signer
        .tbs_certificate
        .subject_public_key_info
        .to_der()
        .unwrap();
    // The signed attributes, re-tagged as a SET (RFC 5652 section 5.4).
    let attributes = der::one(good.signer_info[3], 0xa0).unwrap().body;
    let verify = |signature: &[u8]| {
        crypto::verify_spki(
            &spki,
            crypto::Hash::Sha256,
            &[42, 134, 72, 134, 247, 13, 1, 1, 11],
            &tlv(0x31, attributes),
            signature,
        )
    };
    verify(good.signature).unwrap();
    assert!(verify(plus.signature).is_err());
}

/// The PKCS#1 v1.5 check of ALG-009's tests, by both decoders, which must agree:
/// a signer's or CRL's (`verify_spki`) and a certificate's
/// (`RustCryptoAlgorithm`).
fn both_decoders_verify(spki: &[u8], message: &[u8], signature: &[u8]) -> [bool; 2] {
    let sha256_rsa = [42, 134, 72, 134, 247, 13, 1, 1, 11];
    let signer = crypto::verify_spki(spki, crypto::Hash::Sha256, &sha256_rsa, message, signature);
    let key = &der::one(spki, 0x30).unwrap().children().unwrap()[1].body[1..];
    let certificate = crypto::ALGORITHMS[0].verify_signature(key, message, signature);
    [signer.is_ok(), certificate.is_ok()]
}

/// ALG-009: the last modulus and exponent read and the first refused, and an
/// exponent of 1, an even one and an even modulus refused, each with a
/// signature that is right under its key.
#[test]
fn rsa_keys_are_read_up_to_16384_bits_and_an_exponent_of_64() {
    let last = u128::from(u64::MAX);
    let primes = |at: &[usize]| {
        let all = Factored::of(0, 4, 1).primes;
        at.iter().map(|at| all[*at].clone()).collect::<Vec<_>>()
    };
    let even_modulus = [primes(&[0, 1]), vec![rsa::BigUint::from(2u32)]].concat();
    for (key, read) in [
        (Factored::of(0, 16, 65537), true),
        (Factored::of(0, 16, last), true),
        (Factored::of_16385_bits(), false),
        (Factored::of(0, 2, last), true),
        (Factored::of(0, 2, last + 2), false),
        (Factored::of(0, 2, 1), false),
        (Factored::new(even_modulus, 65537), false),
        // Both 3 modulo 4, and the padded digest of the message a square.
        (Factored::new(primes(&[1, 3]), 65536), false),
    ] {
        let what = std::format!("{} bits, {}", key.modulus().bits(), key.exponent);
        let message = 2u32.to_be_bytes();
        let signature = key.sign(&message);
        let raised = rsa::BigUint::from_bytes_be(&signature).modpow(&key.exponent, &key.modulus());
        let digest = crypto::Hash::Sha256.digest(&message);
        assert!(
            raised.to_bytes_be().ends_with(&digest),
            "no signature: {what}"
        );
        let spki = reference_differences::rsa_public_key(&key.modulus(), &key.exponent);
        assert_eq!(
            both_decoders_verify(&spki, &message, &signature),
            [read; 2],
            "{what}"
        );
    }
}

/// A SubjectPublicKeyInfo of rsaEncryption without the NULL parameters RFC 3279
/// section 2.3.1 asks for, or with others, gives no key.
#[test]
fn an_rsa_key_whose_algorithm_has_no_null_is_refused() {
    let key = Factored::of(0, 2, 65537);
    let signature = key.sign(b"rssig");
    let spki = reference_differences::rsa_public_key(&key.modulus(), &key.exponent);
    let bits = der::one(&spki, 0x30).unwrap().children().unwrap()[1].full;
    let rsa = oid(&[42, 134, 72, 134, 247, 13, 1, 1, 1]);
    for (parameters, read) in [(vec![5, 0], true), (vec![], false), (vec![0x30, 0], false)] {
        let spki = seq(&[seq(&[rsa.clone(), parameters]), bits.to_vec()]);
        assert_eq!(both_decoders_verify(&spki, b"rssig", &signature)[0], read);
    }
}

/// ALG-005: an identifier under PKCS#1's arc that goes on past the one it
/// starts with, and ends in the octet of the digest's own, is no RSA signature's.
#[test]
fn an_identifier_longer_than_an_rsa_one_is_unsupported() {
    let key = Factored::of(0, 2, 65537);
    let spki = reference_differences::rsa_public_key(&key.modulus(), &key.exponent);
    let signature = key.sign(b"rssig");
    let verify = |identifier: &[u8]| {
        crypto::verify_spki(
            &spki,
            crypto::Hash::Sha256,
            identifier,
            b"rssig",
            &signature,
        )
    };
    verify(&[42, 134, 72, 134, 247, 13, 1, 1, 11]).unwrap();
    let error = verify(&[42, 134, 72, 134, 247, 13, 1, 1, 11, 11]).unwrap_err();
    let error = error.downcast::<VerificationError>().unwrap();
    assert_eq!(error.code, crate::domain::ErrorCode::UnsupportedAlgorithm);
}

/// ALG-009: an exponent not below the modulus makes no key, so the modulus,
/// as short as it must then be, is not what is reported (ALG-002).
#[test]
fn an_exponent_not_below_the_modulus_is_no_short_key() {
    let verify = |modulus: u32, exponent: u32| {
        let (modulus, exponent) = (modulus.into(), exponent.into());
        let spki = reference_differences::rsa_public_key(&modulus, &exponent);
        let sha256_rsa = [42, 134, 72, 134, 247, 13, 1, 1, 11];
        crypto::verify_spki(&spki, crypto::Hash::Sha256, &sha256_rsa, b"rssig", &[1])
            .unwrap_err()
            .downcast::<VerificationError>()
            .is_ok_and(|error| error.code == crate::domain::ErrorCode::WeakAlgorithm)
    };
    assert!(verify(35, 33));
    assert!(!verify(35, 35));
    assert!(!verify(35, 37));
}
