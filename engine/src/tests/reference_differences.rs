//! Files on which a decision entry says OpenSSL or Bouncy Castle differ from
//! rssig and that no other fixture holds, so that the reference harness
//! (docs/testing.md, "Reference harness") runs both on them. The certificates
//! are written from DER bytes, as most hold what x509-cert does not build.
//! Public deterministic test-only keys; never execute these files.
use super::rsa_key_sizes::Factored;
use super::universal_names::{chain, common_name, names_of, ucs4};
use super::*;
use rsa::BigUint;

/// The seeds of the keys, `[n; 32]`, of the intermediates and the signer.
const INTERMEDIATE_KEYS: u8 = 160;
const SIGNER_KEY: u8 = 150;

const CODE_SIGNING: &[u8] = &[0x2b, 6, 1, 5, 5, 7, 3, 3];
/// An extension rssig does not know, 1.2.3.4.5.
const UNFAMILIAR: &[u8] = &[0x2a, 3, 4, 5];
const KEY_USAGE: &[u8] = &[0x55, 0x1d, 15];
const SUBJECT_ALT_NAME: &[u8] = &[0x55, 0x1d, 17];
const BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 19];
const CRL_NUMBER: &[u8] = &[0x55, 0x1d, 20];
const REASON_CODE: &[u8] = &[0x55, 0x1d, 21];
const INVALIDITY_DATE: &[u8] = &[0x55, 0x1d, 24];
const DELTA_CRL_INDICATOR: &[u8] = &[0x55, 0x1d, 27];
const ISSUING_DISTRIBUTION_POINT: &[u8] = &[0x55, 0x1d, 28];
const NAME_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 30];
const CRL_DISTRIBUTION_POINTS: &[u8] = &[0x55, 0x1d, 31];
const CERTIFICATE_ISSUER: &[u8] = &[0x55, 0x1d, 29];
const CERTIFICATE_POLICIES: &[u8] = &[0x55, 0x1d, 32];
const POLICY_MAPPINGS: &[u8] = &[0x55, 0x1d, 33];
const AUTHORITY_KEY: &[u8] = &[0x55, 0x1d, 35];
const EXTENDED_KEY_USAGE: &[u8] = &[0x55, 0x1d, 37];

/// Two public test-only primes of 2,056 bits, for a modulus of 4,112. They
/// were made once with `openssl prime -generate -bits 2056 -hex`.
const LARGE_PRIMES: [&str; 2] = [
    "e72909850386340e0111de7f71f6af8fb2c60457dac25597e0ef2df14a148b6fcbd9cacb94a053f3c3a62b3db0b88f2fba284de57a3f09fb84c818ea58a7b68ba4dd46f0e87def6577ec5fe059dc31068071e00eebe41701ef06323ba45f92c307d04ee4503f32d01a71d15fd800442d986b7e29d01f16b918a984eab4f0813365234d8a988bc6a8584db9e1c5216c3392a3141331265ae030cd0b2263dd8d1abbfc06d156762a569e7b15fb2beccfa73d30d54528a433773cd660da63235b9f53aa76e680bcb03d52e620a67e88270ea51b20d20a05db995893cadb4ac898850c6d6032310a4856fe9727a2f42891ed6be31c49d7910b9fb8b5c352062b44854b",
    "f12e18554079bd9be602b321da30af28adc3a15da7546de1653459810f9a9bc627860a44d5264a33343a56d09c1d606f18b7530f7770d95f60f6c77813cece5d660e5b34811e29c665bfb6a43cb1f312ea895d779cb46788539cb00fa1175601dda1dee6edd1fd869e8736da9e9f842655dadd06c27d1e0dba5db14d53c5d05993e9818a41f6bccfd4c6fd7702eb0ab90f59e2daf4248a834408b40b2e4f9883bd4bc4c21eafa1dc8c1a5a37269a6e58e5573698118cdd5497522cc97387a2916a939de396e0c6c1da1f50811b52b2cad5d97f4ea62df54b284acdb0d1c3a732cd7325ffc999ffbb3d461fcfcee4f81e43e94e545a078dcd93c32010d1a0ff68a5",
];

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes((&[seed; 32]).into()).unwrap()
}
fn extension(id: &[u8], critical: bool, value: Vec<u8>) -> Vec<u8> {
    let mut fields = vec![oid(id)];
    if critical {
        fields.push(vec![1, 1, 0xff]);
    }
    fields.push(tlv(4, &value));
    seq(&fields)
}
fn utf8_name(text: &str) -> Vec<u8> {
    common_name(0x0c, text.as_bytes())
}
fn p256_key(key: &SigningKey) -> Vec<u8> {
    SubjectPublicKeyInfo::from_key(*key.verifying_key())
        .unwrap()
        .to_der()
        .unwrap()
}
/// `tbs` signed by `key`: a certificate or a CRL.
fn signed(tbs: Vec<u8>, key: &SigningKey) -> Vec<u8> {
    let signature: Signature = key.sign(&tbs);
    let bits = [&[0], signature.to_der().as_bytes()].concat();
    seq(&[tbs, ecdsa_with_sha256(), tlv(3, &bits)])
}
fn ecdsa_with_sha256() -> Vec<u8> {
    seq(&[oid(&[42, 134, 72, 206, 61, 4, 3, 2])])
}

/// A certificate, and what a certificate or a SignerInfo names it by.
struct Made {
    der: Vec<u8>,
    subject: Vec<u8>,
    issuer: Vec<u8>,
    serial: Vec<u8>,
}
fn certificate(
    serial: u8,
    (issuer, issuer_key): (&[u8], &SigningKey),
    subject: Vec<u8>,
    public_key: Vec<u8>,
    extensions: &[Vec<u8>],
) -> Made {
    certificate_with(
        serial,
        (issuer, issuer_key),
        subject,
        public_key,
        vec![],
        extensions,
    )
}
/// [`certificate`] with `after_key` between its key and its extensions.
fn certificate_with(
    serial: u8,
    (issuer, issuer_key): (&[u8], &SigningKey),
    subject: Vec<u8>,
    public_key: Vec<u8>,
    after_key: Vec<u8>,
    extensions: &[Vec<u8>],
) -> Made {
    let serial = tlv(2, &[serial]);
    let validity = [NOW - 10000, NOW + 10000].map(|at| tm(at).to_der().unwrap());
    let tbs = seq(&[
        tlv(0xa0, &[2, 1, 2]),
        serial.clone(),
        ecdsa_with_sha256(),
        issuer.to_vec(),
        seq(&validity),
        subject.clone(),
        public_key,
        after_key,
        tlv(0xa3, &seq(extensions)),
    ]);
    Made {
        der: signed(tbs, issuer_key),
        subject,
        issuer: issuer.to_vec(),
        serial,
    }
}
/// The extensions a code signer needs.
fn signer_extensions() -> Vec<Vec<u8>> {
    vec![
        extension(KEY_USAGE, true, vec![3, 2, 7, 0x80]),
        extension(EXTENDED_KEY_USAGE, false, seq(&[oid(CODE_SIGNING)])),
    ]
}
/// A signer of `issuer` with `public_key`, whose extensions are those a code
/// signer needs and `extra`.
fn signer_with(
    issuer: (&[u8], &SigningKey),
    public_key: Vec<u8>,
    subject: Vec<u8>,
    extra: &[Vec<u8>],
) -> Made {
    let mut extensions = signer_extensions();
    extensions.extend_from_slice(extra);
    certificate(50, issuer, subject, public_key, &extensions)
}
fn signer(issuer: (&[u8], &SigningKey), extra: &[Vec<u8>]) -> Made {
    let subject = utf8_name("rssig difference publisher");
    signer_with(issuer, p256_key(&key(SIGNER_KEY)), subject, extra)
}
/// The CA `number` below `issuer`, and its key.
fn intermediate(number: u8, issuer: (&[u8], &SigningKey), extra: &[Vec<u8>]) -> (Made, SigningKey) {
    let own = key(INTERMEDIATE_KEYS + number);
    let mut extensions = vec![
        extension(BASIC_CONSTRAINTS, true, seq(&[vec![1, 1, 0xff]])),
        extension(KEY_USAGE, true, vec![3, 2, 1, 6]),
    ];
    extensions.extend_from_slice(extra);
    let subject = utf8_name(&format!("rssig difference CA {number}"));
    let made = certificate(number, issuer, subject, p256_key(&own), &extensions);
    (made, own)
}

/// How a SignerInfo digests and signs, as its two AlgorithmIdentifiers say.
struct Signing<'a> {
    digest_algorithm: Vec<u8>,
    digest: &'a dyn Fn(&[u8]) -> Vec<u8>,
    signature_algorithm: Vec<u8>,
    sign: &'a dyn Fn(&[u8]) -> Vec<u8>,
}
/// A PE signed by `signer`, named in the SignerInfo by `issuer`, that embeds
/// it and `others`.
fn pe_signed(signer: &Made, issuer: &[u8], others: &[&Made], signing: &Signing<'_>) -> Vec<u8> {
    let base = base_pe(true);
    let content = image_content(&base, true, None);
    let digest = (signing.digest)(der::one(&content, 0x30).unwrap().body);
    let attributes = [
        attr(&[42, 134, 72, 134, 247, 13, 1, 9, 3], oid(cms::INDIRECT)),
        attr(&[42, 134, 72, 134, 247, 13, 1, 9, 4], tlv(4, &digest)),
    ]
    .concat();
    let signer_info = seq(&[
        vec![2, 1, 1],
        seq(&[issuer.to_vec(), signer.serial.clone()]),
        signing.digest_algorithm.clone(),
        tlv(0xa0, &attributes),
        signing.signature_algorithm.clone(),
        tlv(4, &(signing.sign)(&tlv(0x31, &attributes))),
    ]);
    let certificates = core::iter::once(&signer.der)
        .chain(others.iter().map(|made| &made.der))
        .flatten()
        .copied()
        .collect();
    let signed_data = signed_data_parts(
        core::slice::from_ref(&signing.digest_algorithm),
        seq(&[oid(cms::INDIRECT), tlv(0xa0, &content)]),
        certificates,
        signer_info,
    );
    attach(base, &signed_data, true)
}
/// [`pe_signed`] by the P-256 key of [`signer`].
fn pe_of(signer: &Made, others: &[&Made]) -> Vec<u8> {
    pe_naming(signer, &signer.issuer, others)
}
fn pe_naming(signer: &Made, issuer: &[u8], others: &[&Made]) -> Vec<u8> {
    let signing = Signing {
        digest_algorithm: sha256_alg(),
        digest: &|content| crypto::Hash::Sha256.digest(content),
        signature_algorithm: ecdsa_with_sha256(),
        sign: &|message| {
            let signature: Signature = key(SIGNER_KEY).sign(message);
            signature.to_der().as_bytes().to_vec()
        },
    };
    pe_signed(signer, issuer, others, &signing)
}

pub(super) fn rsa_public_key(modulus: &BigUint, exponent: &BigUint) -> Vec<u8> {
    let integer = |value: &BigUint| {
        let mut octets = value.to_bytes_be();
        if octets[0] & 0x80 != 0 {
            octets.insert(0, 0);
        }
        tlv(2, &octets)
    };
    let key = seq(&[integer(modulus), integer(exponent)]);
    let algorithm = seq(&[oid(&[42, 134, 72, 134, 247, 13, 1, 1, 1]), vec![5, 0]]);
    seq(&[algorithm, tlv(3, &[&[0][..], &key].concat())])
}
/// A PE signed with SHA-256 and PKCS#1 v1.5 by `key`, which `root` certified.
fn rsa_pe(root: (&[u8], &SigningKey), key: &Factored) -> Vec<u8> {
    let made = signer_with(
        root,
        rsa_public_key(&key.modulus(), &key.exponent),
        utf8_name("rssig difference RSA publisher"),
        &[],
    );
    let signing = Signing {
        digest_algorithm: sha256_alg(),
        digest: &|content| crypto::Hash::Sha256.digest(content),
        signature_algorithm: seq(&[oid(&[42, 134, 72, 134, 247, 13, 1, 1, 11]), vec![5, 0]]),
        sign: &|message| key.sign(message),
    };
    pe_signed(&made, &made.issuer, &[], &signing)
}
/// A PE the RSA publisher signs with RSASSA-PSS, SHA-256 and a salt of 32
/// octets, as RFC 4055 writes them.
fn pss_pe() -> Vec<u8> {
    use rand::SeedableRng;
    use rsa::signature::{RandomizedSigner, SignatureEncoding};
    let mgf1 = seq(&[oid(&[42, 134, 72, 134, 247, 13, 1, 1, 8]), sha256_alg()]);
    let parameters = seq(&[
        tlv(0xa0, &sha256_alg()),
        tlv(0xa1, &mgf1),
        tlv(0xa2, &[2, 1, 32]),
    ]);
    let publisher = rsa_publisher();
    let signing = Signing {
        digest_algorithm: sha256_alg(),
        digest: &|content| crypto::Hash::Sha256.digest(content),
        signature_algorithm: seq(&[oid(&[42, 134, 72, 134, 247, 13, 1, 1, 10]), parameters]),
        sign: &|message| {
            rsa::pss::SigningKey::<sha2::Sha256>::new(publisher.key.clone())
                .sign_with_rng(&mut rand::rngs::StdRng::seed_from_u64(1), message)
                .to_vec()
        },
    };
    let made = held(&publisher.cert);
    pe_signed(&made, &made.issuer, &[], &signing)
}
/// A PE the RSA publisher digests and signs with SHA-224.
fn sha224_pe() -> Vec<u8> {
    use rsa::signature::SignatureEncoding;
    use sha2::Digest;
    let publisher = rsa_publisher();
    let signing = Signing {
        digest_algorithm: seq(&[oid(&[96, 134, 72, 1, 101, 3, 4, 2, 4]), vec![5, 0]]),
        digest: &|content| sha2::Sha224::digest(content).to_vec(),
        signature_algorithm: seq(&[oid(&[42, 134, 72, 134, 247, 13, 1, 1, 14]), vec![5, 0]]),
        sign: &|message| {
            rsa::pkcs1v15::SigningKey::<sha2::Sha224>::new(publisher.key.clone())
                .sign(message)
                .to_vec()
        },
    };
    let made = held(&publisher.cert);
    pe_signed(&made, &made.issuer, &[], &signing)
}
fn held(certificate: &Certificate) -> Made {
    let fields = &certificate.tbs_certificate;
    Made {
        der: certificate.to_der().unwrap(),
        subject: fields.subject.to_der().unwrap(),
        issuer: fields.issuer.to_der().unwrap(),
        serial: fields.serial_number.to_der().unwrap(),
    }
}

/// What a current CRL of the test root holds.
#[derive(Clone)]
struct Crl {
    /// `None`: left out.
    version: Option<u8>,
    algorithm: Vec<u8>,
    issuer: Vec<u8>,
    /// How long before the time of the cases thisUpdate is.
    age: u64,
    entries: Vec<Vec<u8>>,
    extensions: Option<Vec<Vec<u8>>>,
}
impl Crl {
    fn signed(&self, key: &SigningKey) -> Vec<u8> {
        let mut fields = Vec::new();
        if let Some(version) = self.version {
            fields.push(vec![2, 1, version]);
        }
        fields.extend([
            self.algorithm.clone(),
            self.issuer.clone(),
            tm(NOW - self.age).to_der().unwrap(),
            tm(NOW + 1000).to_der().unwrap(),
        ]);
        if !self.entries.is_empty() {
            fields.push(seq(&self.entries));
        }
        if let Some(extensions) = &self.extensions {
            fields.push(tlv(0xa0, &seq(extensions)));
        }
        let tbs = seq(&fields);
        let signature: Signature = key.sign(&tbs);
        let bits = [&[0], signature.to_der().as_bytes()].concat();
        seq(&[tbs, self.algorithm.clone(), tlv(3, &bits)])
    }
}
/// A CRL entry of the certificate `serial` (a DER INTEGER).
fn entry(serial: &[u8], extensions: &[Vec<u8>]) -> Vec<u8> {
    let mut fields = vec![serial.to_vec(), tm(NOW - 1000).to_der().unwrap()];
    if !extensions.is_empty() {
        fields.push(seq(extensions));
    }
    seq(&fields)
}
fn reason(critical: bool, code: u8) -> Vec<u8> {
    extension(REASON_CODE, critical, tlv(0x0a, &[code]))
}
/// An invalidityDate, a GeneralizedTime in 2026.
fn invalid_since(critical: bool) -> Vec<u8> {
    extension(INVALIDITY_DATE, critical, tlv(0x18, b"20260101000000Z"))
}
/// The same date as a UTCTime, which RFC 5280 does not allow.
fn invalid_since_utc() -> Vec<u8> {
    extension(INVALIDITY_DATE, false, tlv(0x17, b"260101000000Z"))
}

/// `certificate` whose outer length is written in one octet more than DER's.
fn length_padded(certificate: &[u8]) -> Vec<u8> {
    let content = der::one(certificate, 0x30).unwrap().body;
    let length = (content.len() as u32).to_be_bytes();
    [&[0x30, 0x84][..], &length, content].concat()
}

/// One RDN of two commonNames, and the attributes alone.
fn attributes(texts: &[&str]) -> Vec<Vec<u8>> {
    texts
        .iter()
        .map(|text| seq(&[oid(&[0x55, 4, 3]), tlv(0x0c, text.as_bytes())]))
        .collect()
}

pub(super) fn write(out: &mut Generated) {
    let root_key = &identity().root_key;
    let root_der = out.read("root.der");
    let (_, root_name) = names_of(&root_der);
    let root = (&root_name[..], root_key);

    // PATH-011, PATH-014: the test root's name and key, an extension twice.
    let twice = extension(UNFAMILIAR, false, vec![5, 0]);
    let repeating = certificate(
        1,
        root,
        root_name.clone(),
        p256_key(root_key),
        &[
            extension(BASIC_CONSTRAINTS, true, seq(&[vec![1, 1, 0xff]])),
            twice.clone(),
            twice,
        ],
    );
    out.put("root-repeated-extension.der", repeating.der);
    // PATH-013: the same root with an x400Address in its subjectAltName.
    let named = certificate(
        1,
        root,
        root_name.clone(),
        p256_key(root_key),
        &[
            extension(BASIC_CONSTRAINTS, true, seq(&[vec![1, 1, 0xff]])),
            extension(SUBJECT_ALT_NAME, false, seq(&[x400_address()])),
        ],
    );
    out.put("root-san-x400-address.der", named.der);
    // An AuthorityKeyIdentifier of the root, its issuer named by an x400Address.
    let root_serial = held(&crate::oid::certificate_from_der(&root_der).unwrap()).serial;
    let root_serial = tlv(0x82, der::one(&root_serial, 2).unwrap().body);
    let x400_issuer = seq(&[tlv(0xa1, &x400_address()), root_serial.clone()]);

    // One defect or form in a signer that the root issued.
    let points = seq(&[
        // reasons: keyCompromise.
        seq(&[single_uri_point(POINT), tlv(0x81, &[6, 0x40])]),
        seq(&[single_uri_point(POINT)]),
    ]);
    let two_points = [REVOKING_POINT, CLEAN_POINT].map(|uri| seq(&[single_uri_point(uri)]));
    let any_policy = || oid(&[0x55, 0x1d, 32, 0]);
    for (name, extra) in [
        // PATH-016.
        (
            "bad-difference-leaf-past-65535-octets.exe",
            vec![extension(UNFAMILIAR, false, tlv(4, &vec![0; 65_536]))],
        ),
        // PATH-027.
        (
            "good-difference-leaf-maps-any-policy.exe",
            vec![
                extension(CERTIFICATE_POLICIES, false, seq(&[seq(&[any_policy()])])),
                extension(
                    POLICY_MAPPINGS,
                    false,
                    seq(&[seq(&[any_policy(), oid(&[42, 3, 4])])]),
                ),
            ],
        ),
        // PATH-013: an x400Address, of no attribute.
        (
            "good-difference-leaf-san-x400-address.exe",
            vec![extension(
                SUBJECT_ALT_NAME,
                false,
                seq(&[tlv(0xa3, &seq(&[]))]),
            )],
        ),
        (
            "good-difference-leaf-aki-x400-address.exe",
            vec![extension(AUTHORITY_KEY, false, x400_issuer.clone())],
        ),
        // CRL-010.
        (
            "good-crl-point-x400-address.exe",
            vec![extension(
                CRL_DISTRIBUTION_POINTS,
                false,
                seq(&[point_of(&x400_address())]),
            )],
        ),
        // PATH-034: a point named by a UniversalString.
        (
            "good-leaf-point-universal-string.exe",
            vec![extension(
                CRL_DISTRIBUTION_POINTS,
                false,
                seq(&[seq(&[directory_point(0x1c, &ucs4(POINT_NAME))])]),
            )],
        ),
        // PATH-034: a directoryName whose commonName is a UniversalString.
        (
            "good-leaf-san-universal-string.exe",
            vec![extension(
                SUBJECT_ALT_NAME,
                false,
                seq(&[tlv(0xa4, &common_name(0x1c, &ucs4("rssig")))]),
            )],
        ),
        // PATH-033: a noncritical extension 1.2.3, an OID of two octets.
        (
            "good-difference-leaf-extension-oid-short.exe",
            vec![extension(&[42, 3], false, vec![5, 0])],
        ),
        // CRL-010.
        (
            "good-crl-point-of-some-reasons-then-of-all.exe",
            vec![extension(CRL_DISTRIBUTION_POINTS, false, points)],
        ),
        // CRL-061.
        (
            "good-crl-two-points.exe",
            vec![extension(CRL_DISTRIBUTION_POINTS, false, seq(&two_points))],
        ),
    ] {
        out.put(name, pe_of(&signer(root, &extra), &[]));
    }
    let plain = signer(root, &[]);
    out.put(
        "bad-difference-leaf-length-padded.exe",
        pe_of(
            &Made {
                der: length_padded(&plain.der),
                ..signer(root, &[])
            },
            &[],
        ),
    );
    // CMS-003: the signer's issuer as a PrintableString, in the SignerInfo.
    let printable = common_name(0x13, b"rssig test root");
    out.put(
        "good-cms-signer-issuer-printable.exe",
        pe_naming(&plain, &printable, &[]),
    );
    // PATH-048: the signer's subject, one attribute twice in its RDN.
    let repeated = attributes(&["rssig difference publisher"; 2]).concat();
    let subject = seq(&[tlv(0x31, &repeated)]);
    let made = signer_with(root, p256_key(&key(SIGNER_KEY)), subject, &[]);
    out.put(
        "good-difference-leaf-name-attribute-repeated.exe",
        pe_of(&made, &[]),
    );
    // PATH-048: a root of such a name, a signer it issued and its CRLs; and a
    // signer whose issuer holds the attribute once, which is another name.
    let twice_key = key(INTERMEDIATE_KEYS);
    let common = attributes(&["rssig repeated root"; 2]);
    let twice = seq(&[tlv(0x31, &common.concat())]);
    let named_twice = certificate(
        1,
        (&twice, &twice_key),
        twice.clone(),
        p256_key(&twice_key),
        &[
            extension(BASIC_CONSTRAINTS, true, seq(&[vec![1, 1, 0xff]])),
            extension(KEY_USAGE, true, vec![3, 2, 1, 6]),
        ],
    );
    out.put("root-name-attribute-repeated.der", named_twice.der);
    for (name, issuer) in [
        ("good-issuer-name-attribute-repeated.exe", &twice),
        (
            "bad-issuer-name-attribute-once.exe",
            &seq(&[tlv(0x31, &common[0])]),
        ),
    ] {
        out.put(name, pe_of(&signer((issuer, &twice_key), &[]), &[]));
    }
    for (name, entries) in [
        ("crl-issuer-name-attribute-repeated.crl", vec![]),
        (
            "crl-issuer-name-attribute-repeated-revoking.crl",
            vec![entry(&[2, 1, 50], &[])],
        ),
    ] {
        let crl = Crl {
            version: Some(1),
            algorithm: ecdsa_with_sha256(),
            issuer: twice.clone(),
            age: 100,
            entries,
            extensions: Some(vec![extension(CRL_NUMBER, false, vec![2, 1, 1])]),
        };
        out.put(name, crl.signed(&twice_key));
    }

    // PATH-034: a UniversalString in an RDN of two attributes.
    let subject = seq(&[tlv(
        0x31,
        &[
            seq(&[oid(&[0x55, 4, 3]), tlv(0x1c, &ucs4("rssig"))]),
            seq(&[oid(&[0x55, 4, 10]), tlv(0x1c, &ucs4("rssig"))]),
        ]
        .concat(),
    )]);
    let made = signer_with(root, p256_key(&key(SIGNER_KEY)), subject, &[]);
    out.put(
        "good-leaf-universal-strings-in-one-rdn.exe",
        pe_of(&made, &[]),
    );
    // The same in the name of an issuer: a UniversalString that the tag it is
    // read under moves past the BMPString beside it.
    let unit = |tag, text: &[u8]| seq(&[oid(&[0x55, 4, 11]), tlv(tag, text)]);
    let units = [unit(0x1c, &ucs4("a")), unit(0x1e, &[0, b'b', 0, b'c'])];
    let name = seq(&[tlv(0x31, &units.concat())]);
    let bytes = chain(out, &root_name, &name, &name);
    out.put("good-issuer-universal-string-in-one-rdn.exe", bytes);
    // PATH-049: a [0] after the signer's key, where [1] may stand.
    let made = certificate_with(
        50,
        root,
        utf8_name("rssig difference publisher"),
        p256_key(&key(SIGNER_KEY)),
        tlv(0xa0, &[5, 0]),
        &signer_extensions(),
    );
    out.put("cms-signer-stray-field.exe", pe_of(&made, &[]));
    // PATH-050: a root without a name, and so a signer without an issuer's.
    let nameless_key = key(INTERMEDIATE_KEYS);
    let empty = seq(&[]);
    let nameless = certificate(
        1,
        (&empty, &nameless_key),
        empty.clone(),
        p256_key(&nameless_key),
        &[
            extension(BASIC_CONSTRAINTS, true, seq(&[vec![1, 1, 0xff]])),
            extension(KEY_USAGE, true, vec![3, 2, 1, 6]),
        ],
    );
    out.put("root-without-a-name.der", nameless.der);
    out.put(
        "difference-leaf-without-an-issuer-name.exe",
        pe_of(&signer((&empty, &nameless_key), &[]), &[]),
    );
    // PATH-050, PATH-009: an intermediate of that root, alone and beside one of
    // its name and key that the test root issued.
    let (unnamed, ca_key) = intermediate(1, (&empty, &nameless_key), &[]);
    let (named, _) = intermediate(1, root, &[]);
    let leaf = signer((&unnamed.subject, &ca_key), &[]);
    for (name, others) in [
        ("bad-ca-without-an-issuer-name.exe", &[&unnamed][..]),
        (
            "good-ca-without-an-issuer-name-first.exe",
            &[&unnamed, &named],
        ),
    ] {
        out.put(name, pe_of(&leaf, others));
    }

    // One form in an intermediate, and what the signer needs to meet it.
    let uri = |value: &str| extension(SUBJECT_ALT_NAME, false, seq(&[uri_general_name(value)]));
    let excluded = |subtree: Vec<Vec<u8>>| {
        extension(NAME_CONSTRAINTS, true, seq(&[tlv(0xa1, &seq(&subtree))]))
    };
    let below = || excluded(vec![uri_general_name(".example.com")]);
    for (name, extra, of_signer) in [
        // PATH-006.
        (
            "good-difference-ca-critical-eku.exe",
            extension(EXTENDED_KEY_USAGE, true, seq(&[oid(CODE_SIGNING)])),
            vec![],
        ),
        (
            "good-difference-ca-critical-crldp.exe",
            extension(
                CRL_DISTRIBUTION_POINTS,
                true,
                seq(&[seq(&[single_uri_point(POINT)])]),
            ),
            vec![],
        ),
        // PATH-013, PATH-022: no name of the form below it, and one.
        (
            "good-difference-ca-constraint-x400-address.exe",
            excluded(vec![x400_address()]),
            vec![],
        ),
        (
            "bad-difference-x400-address-under-its-constraint.exe",
            excluded(vec![x400_address()]),
            vec![extension(SUBJECT_ALT_NAME, false, seq(&[x400_address()]))],
        ),
        // PATH-023: `minimum` 0, DER's default, written out.
        (
            "bad-difference-ca-constraint-minimum-zero.exe",
            excluded(vec![tlv(0x82, b"example.com"), tlv(0x80, &[0])]),
            vec![],
        ),
        // PATH-034, PATH-022: the signer's subject, and another name, as
        // UniversalStrings.
        (
            "bad-ca-excludes-a-universal-string-name.exe",
            excluded(vec![directory_name(
                0x1c,
                &ucs4("rssig difference publisher"),
            )]),
            vec![],
        ),
        (
            "good-ca-excludes-another-universal-string-name.exe",
            excluded(vec![directory_name(0x1c, &ucs4("rssig another publisher"))]),
            vec![],
        ),
        // PATH-022.
        (
            "bad-difference-uri-ipv4-host.exe",
            below(),
            vec![uri("http://192.0.2.1/")],
        ),
        (
            "bad-difference-uri-one-label-host.exe",
            below(),
            vec![uri("http://server/")],
        ),
    ] {
        let (ca, ca_key) = intermediate(1, root, &[extra]);
        let leaf = signer((&ca.subject, &ca_key), &of_signer);
        out.put(name, pe_of(&leaf, &[&ca]));
    }

    // PATH-024: a path of as many intermediates as rssig takes, and of one more.
    for (name, count) in [
        ("good-difference-six-intermediates.exe", 6),
        ("bad-difference-seven-intermediates.exe", 7),
    ] {
        let mut path: Vec<(Made, SigningKey)> = Vec::new();
        for number in 1..=count {
            let above = path.last().map_or(root, |(ca, key)| (&ca.subject[..], key));
            let next = intermediate(number, above, &[]);
            path.push(next);
        }
        let (last, last_key) = path.last().unwrap();
        let leaf = signer((&last.subject, last_key), &[]);
        let others: Vec<&Made> = path.iter().map(|(ca, _)| ca).collect();
        out.put(name, pe_of(&leaf, &others));
    }

    // PATH-037: the signer's issuer in another order of RDNs than the
    // intermediate's subject, and with a tab where that has a space.
    let rdns = |texts: &[&str]| -> Vec<u8> {
        let rdns: Vec<_> = attributes(texts).iter().map(|one| tlv(0x31, one)).collect();
        seq(&rdns)
    };
    for (name, subject, issuer) in [
        (
            "bad-issuer-name-rdn-order.exe",
            rdns(&["rssig", "intermediate"]),
            rdns(&["intermediate", "rssig"]),
        ),
        (
            "good-issuer-name-tab.exe",
            utf8_name("rssig intermediate"),
            utf8_name("rssig\tintermediate"),
        ),
    ] {
        let bytes = chain(out, &root_name, &subject, &issuer);
        out.put(name, bytes);
    }

    // ALG-009: keys at, within and past each limit, and an exponent of 1.
    let large = LARGE_PRIMES
        .map(|prime| BigUint::parse_bytes(prime.as_bytes(), 16).unwrap())
        .to_vec();
    let small = {
        use rsa::traits::PrivateKeyParts;
        rsa_publisher().key.primes().to_vec()
    };
    const LAST_EXPONENT: u128 = (1 << 64) - 1;
    for (name, key) in [
        ("good-alg-rsa-exponent.exe", Factored::new(small, EXPONENT)),
        ("good-alg-rsa-4112.exe", Factored::new(large, 65537)),
        ("good-alg-rsa-16384.exe", Factored::of(0, 16, 65537)),
        ("bad-alg-rsa-16385.exe", Factored::of_16385_bits()),
        (
            "good-alg-rsa-exponent-64-bits.exe",
            Factored::of(0, 2, LAST_EXPONENT),
        ),
        (
            "bad-alg-rsa-exponent-65-bits.exe",
            Factored::of(0, 2, LAST_EXPONENT + 2),
        ),
        ("bad-alg-rsa-exponent-1.exe", Factored::of(0, 2, 1)),
    ] {
        out.put(name, rsa_pe(root, &key));
    }
    out.put("bad-alg-rsa-pss.exe", pss_pe());
    out.put("bad-alg-sha224.exe", sha224_pe());

    // CRLs of the test root.
    let number = |number: u8| extension(CRL_NUMBER, false, vec![2, 1, number]);
    let names_root = {
        let key_id = extension_value_of(&root_der, SKI_OID);
        seq(&[tlv(0x80, der::one(&key_id, 4).unwrap().body)])
    };
    let clean = Crl {
        version: Some(1),
        algorithm: ecdsa_with_sha256(),
        issuer: root_name.clone(),
        age: 100,
        entries: vec![],
        extensions: Some(vec![number(1)]),
    };
    let with = |more: Vec<u8>| Some(vec![number(1), more]);
    // A cRLNumber with the `critical FALSE` that DER leaves out.
    let written_false = Some(vec![seq(&[
        oid(CRL_NUMBER),
        vec![1, 1, 0],
        tlv(4, &[2, 1, 1]),
    ])]);
    let listed = identity()
        .cert
        .tbs_certificate
        .serial_number
        .to_der()
        .unwrap();
    let indirect = seq(&[tlv(0x84, &[0xff])]);
    let named_point = extension(
        ISSUING_DISTRIBUTION_POINT,
        true,
        seq(&[directory_point(0x0c, POINT_NAME.as_bytes())]),
    );
    let names_root_so = seq(&[
        der::one(&names_root, 0x30).unwrap().body.to_vec(),
        tlv(0xa1, &directory_name(0x1c, &ucs4("rssig test root"))),
        root_serial,
    ]);
    let another_ca = extension(
        CERTIFICATE_ISSUER,
        true,
        seq(&[tlv(0xa4, &utf8_name("rssig another CA"))]),
    );
    for (name, crl) in [
        // CRL-052.
        (
            "crl-root-critical-aki.crl",
            Crl {
                extensions: with(extension(AUTHORITY_KEY, true, names_root.clone())),
                ..clean.clone()
            },
        ),
        // CRL-072.
        (
            "crl-root-critical-reason-code.crl",
            Crl {
                entries: vec![entry(&[2, 1, 99], &[reason(true, 1)])],
                ..clean.clone()
            },
        ),
        (
            "crl-root-critical-invalidity-date.crl",
            Crl {
                entries: vec![entry(&[2, 1, 99], &[invalid_since(true)])],
                ..clean.clone()
            },
        ),
        // Older than good.crl, which a source gives.
        (
            "crl-root-critical-reason-code-of-the-signer.crl",
            Crl {
                age: 500,
                entries: vec![entry(&listed, &[reason(true, 1)])],
                ..clean.clone()
            },
        ),
        // CRL-071, CRL-075. The two that list the signer are older than good.crl.
        (
            "crl-root-utctime-invalidity-date.crl",
            Crl {
                entries: vec![entry(&[2, 1, 99], &[invalid_since_utc()])],
                ..clean.clone()
            },
        ),
        (
            "crl-root-utctime-invalidity-date-of-the-signer.crl",
            Crl {
                age: 500,
                entries: vec![entry(&listed, &[invalid_since_utc()])],
                ..clean.clone()
            },
        ),
        (
            "crl-root-written-out-false.crl",
            Crl {
                extensions: written_false.clone(),
                ..clean.clone()
            },
        ),
        (
            "crl-root-written-out-false-listing-the-signer.crl",
            Crl {
                age: 500,
                entries: vec![entry(&listed, &[])],
                extensions: written_false,
                ..clean.clone()
            },
        ),
        // CRL-077.
        (
            "crl-root-v1.crl",
            Crl {
                version: None,
                extensions: None,
                ..clean.clone()
            },
        ),
        (
            "crl-root-no-extensions.crl",
            Crl {
                extensions: None,
                ..clean.clone()
            },
        ),
        (
            "crl-root-v1-version-written.crl",
            Crl {
                version: Some(0),
                extensions: None,
                ..clean.clone()
            },
        ),
        (
            "crl-root-empty-extensions.crl",
            Crl {
                extensions: Some(vec![]),
                ..clean.clone()
            },
        ),
        (
            "crl-root-v1-listing-the-signer.crl",
            Crl {
                version: None,
                entries: vec![entry(&listed, &[])],
                extensions: None,
                ..clean.clone()
            },
        ),
        (
            "crl-root-v1-with-extensions.crl",
            Crl {
                version: None,
                ..clean.clone()
            },
        ),
        (
            "crl-root-v1-with-entry-extensions.crl",
            Crl {
                version: None,
                entries: vec![entry(&[2, 1, 99], &[reason(false, 1)])],
                extensions: None,
                ..clean.clone()
            },
        ),
        // CRL-076: a serial number of 22 octets, one more than x509-cert reads.
        (
            "crl-root-long-serial.crl",
            Crl {
                entries: vec![entry(&tlv(2, &[1; 22]), &[])],
                ..clean.clone()
            },
        ),
        (
            "crl-root-long-serial-and-the-signer.crl",
            Crl {
                entries: vec![entry(&tlv(2, &[1; 22]), &[]), entry(&listed, &[])],
                ..clean.clone()
            },
        ),
        // CRL-010: for the point of
        // `good-crl-point-of-some-reasons-then-of-all.exe`.
        (
            "crl-root-point-of-some-reasons-then-of-all.crl",
            Crl {
                extensions: with(extension(
                    ISSUING_DISTRIBUTION_POINT,
                    true,
                    seq(&[single_uri_point(POINT)]),
                )),
                ..clean.clone()
            },
        ),
        // PATH-034: for the point of `good-leaf-point-universal-string.exe`.
        (
            "crl-root-point-of-a-universal-string.crl",
            Crl {
                extensions: with(named_point.clone()),
                ..clean.clone()
            },
        ),
        (
            "crl-root-point-of-a-universal-string-revoking.crl",
            Crl {
                entries: vec![entry(&plain.serial, &[])],
                extensions: with(named_point),
                ..clean.clone()
            },
        ),
        // PATH-034: an authorityCertIssuer of a UniversalString.
        (
            "crl-root-aki-universal-string.crl",
            Crl {
                extensions: with(extension(AUTHORITY_KEY, false, names_root_so.clone())),
                ..clean.clone()
            },
        ),
        (
            "crl-root-aki-universal-string-revoking.crl",
            Crl {
                entries: vec![entry(&listed, &[])],
                extensions: with(extension(AUTHORITY_KEY, false, names_root_so)),
                ..clean.clone()
            },
        ),
        // CRL-010: for the point of `good-crl-point-x400-address.exe`, and for
        // an iPAddress of the same contents.
        (
            "crl-root-point-x400-address.crl",
            Crl {
                extensions: with(scope_of(&x400_address())),
                ..clean.clone()
            },
        ),
        (
            "crl-root-point-x400-address-revoked.crl",
            Crl {
                entries: vec![entry(&plain.serial, &[])],
                extensions: with(scope_of(&x400_address())),
                ..clean.clone()
            },
        ),
        (
            "crl-root-point-ip-address-of-an-x400-address.crl",
            Crl {
                extensions: with(scope_of(&tlv(
                    0x87,
                    der::one(&x400_address(), 0xa3).unwrap().body,
                ))),
                ..clean.clone()
            },
        ),
        // CRL-005.
        (
            "crl-root-aki-x400-address.crl",
            Crl {
                extensions: with(extension(AUTHORITY_KEY, false, x400_issuer.clone())),
                ..clean.clone()
            },
        ),
        (
            "crl-root-aki-x400-address-revoked.crl",
            Crl {
                entries: vec![entry(&listed, &[])],
                extensions: with(extension(AUTHORITY_KEY, false, x400_issuer)),
                ..clean.clone()
            },
        ),
        // CRL-016: entries that revoke in no reference, nor beside a full CRL here.
        (
            "crl-root-delta-removing-signer.crl",
            Crl {
                entries: vec![entry(&listed, &[reason(false, 8)])],
                extensions: Some(vec![
                    number(2),
                    extension(DELTA_CRL_INDICATOR, true, vec![2, 1, 1]),
                ]),
                ..clean.clone()
            },
        ),
        (
            "crl-root-indirect-entry-of-another-ca.crl",
            Crl {
                entries: vec![entry(&listed, &[another_ca])],
                extensions: with(extension(ISSUING_DISTRIBUTION_POINT, true, indirect)),
                ..clean.clone()
            },
        ),
        // CRL-061.
        (
            "crl-root-revoking-in-segments.crl",
            Crl {
                // The root's name, its UTF8String constructed of one segment.
                issuer: common_name(0x2c, &tlv(4, b"rssig test root")),
                age: 50,
                entries: vec![entry(&plain.serial, &[])],
                extensions: Some(vec![number(2)]),
                ..clean.clone()
            },
        ),
        // CRL-003: ecdsa-with-SHA224, and another key's identifier, then the
        // root's own.
        (
            "crl-root-unsupported-algorithm-of-another-key.crl",
            Crl {
                algorithm: seq(&[oid(&[42, 134, 72, 206, 61, 4, 3, 1])]),
                age: 50,
                extensions: with(extension(AUTHORITY_KEY, false, seq(&[tlv(0x80, &[7; 20])]))),
                ..clean.clone()
            },
        ),
        (
            "crl-root-unsupported-algorithm-of-its-own-key.crl",
            Crl {
                algorithm: seq(&[oid(&[42, 134, 72, 206, 61, 4, 3, 1])]),
                age: 50,
                extensions: with(extension(AUTHORITY_KEY, false, names_root)),
                ..clean.clone()
            },
        ),
    ] {
        out.put(name, crl.signed(root_key));
    }
}

/// An x400Address, `[3]` IMPLICIT ORAddress, of the country name `XX`.
fn x400_address() -> Vec<u8> {
    tlv(0xa3, &seq(&[tlv(0x61, &tlv(0x13, b"XX"))]))
}
/// A DistributionPoint, or an IssuingDistributionPoint, of this name alone.
fn point_of(name: &[u8]) -> Vec<u8> {
    seq(&[tlv(0xa0, &tlv(0xa0, name))])
}
fn scope_of(name: &[u8]) -> Vec<u8> {
    extension(ISSUING_DISTRIBUTION_POINT, true, point_of(name))
}

/// A directoryName of `CN=` and a value of this tag.
fn directory_name(tag: u8, content: &[u8]) -> Vec<u8> {
    tlv(0xa4, &common_name(tag, content))
}
/// A distributionPoint of that name alone.
fn directory_point(tag: u8, content: &[u8]) -> Vec<u8> {
    tlv(0xa0, &tlv(0xa0, &directory_name(tag, content)))
}
const POINT_NAME: &str = "rssig point";
const REVOKING_POINT: &str = "http://crl.example.invalid/revoking.crl";
const CLEAN_POINT: &str = "http://crl.example.invalid/clean.crl";
const POINT: &str = "http://crl.example.invalid/point.crl";
/// One of 34 bits.
const EXPONENT: u128 = (1 << 33) + 1;

fn extension_value_of(certificate: &[u8], id: ::der::asn1::ObjectIdentifier) -> Vec<u8> {
    let certificate = crate::oid::certificate_from_der(certificate).unwrap();
    let extensions = certificate.tbs_certificate.extensions.as_ref().unwrap();
    let found = extensions.iter().find(|one| one.extn_id == id).unwrap();
    found.extn_value.as_bytes().to_vec()
}

#[test]
#[ignore = "regenerates the fixtures of the known differences; review the binaries and update manifest"]
fn regenerate_reference_difference_fixtures() {
    regenerate("reference_differences::write");
}
