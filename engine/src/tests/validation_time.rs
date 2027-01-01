//! TIME-T001 deterministic lifetime-signing and time-boundary fixtures.
use super::*;
use ::der::asn1::ObjectIdentifier;

const LIFETIME_SIGNING: &str = "1.3.6.1.4.1.311.10.3.13";
const SIGNING_TIME: &[u8] = &[42, 134, 72, 134, 247, 13, 1, 9, 5];
const LEAF_SERIAL: u32 = 902;
/// Serial of the second rolled-over intermediate (901 + 10 * index).
const VALID_ROLLOVER_SERIAL: u32 = 911;

enum Stamp {
    None,
    Rfc(i64, Option<&'static str>),
    Counter(i64, Option<&'static str>),
}

/// One embedded intermediate CA.
struct Ca {
    window: (i64, i64),
    key_cert_sign: bool,
    /// PATH-T039: a critical certificatePolicies value the CA carries.
    policies: Option<Vec<u8>>,
    /// TIME-T008: signed by a key that is not its issuer's.
    wrong_signature: bool,
}

fn ca(not_before: i64, not_after: i64) -> Ca {
    Ca {
        window: (not_before, not_after),
        key_cert_sign: true,
        policies: None,
        wrong_signature: false,
    }
}

fn no_cert_sign(not_before: i64, not_after: i64) -> Ca {
    Ca {
        key_cert_sign: false,
        ..ca(not_before, not_after)
    }
}

fn wrongly_signed(not_before: i64, not_after: i64) -> Ca {
    Ca {
        wrong_signature: true,
        ..ca(not_before, not_after)
    }
}

/// The key a wrongly signed CA is signed with: no certificate's.
fn wrong_key() -> SigningKey {
    SigningKey::from_bytes((&[66u8; 32]).into()).unwrap()
}

/// Who issues the leaf, in embedded order.
enum Issuers {
    /// The configured root.
    Root,
    /// Intermediates sharing one subject and key, each issued by the root.
    /// The first embedded one is tried first.
    Rollover(Vec<Ca>),
    /// One path of distinct intermediates: the first issues the leaf and the
    /// last is issued by the root.
    Chain(Vec<Ca>),
    /// As `Rollover`, but left out of the file: the leaf's issuer is unknown.
    Unembedded(Vec<Ca>),
    /// As `Rollover`, but named as the root that issues them: a
    /// self-issued key rollover (CRL-008).
    SelfIssued(Vec<Ca>),
}

impl Issuers {
    fn cas(&self) -> &[Ca] {
        match self {
            Self::Root => &[],
            Self::Rollover(cas)
            | Self::Chain(cas)
            | Self::Unembedded(cas)
            | Self::SelfIssued(cas) => cas,
        }
    }

    /// Whether the intermediates are embedded in the file.
    fn embedded(&self) -> bool {
        !matches!(self, Self::Unembedded(_))
    }
}

/// What carries the TIME-T001 signer.
#[derive(Clone, Copy, PartialEq)]
enum Container {
    /// The only signature of a PE.
    Pe,
    /// The nested signature of a PE whose primary signer is the ordinary
    /// test publisher.
    NestedPe,
    /// A direct RDP signature over the canonical settings.
    Rdp,
}

struct Spec {
    label: &'static str,
    container: Container,
    leaf: (i64, i64),
    lifetime: bool,
    issuers: Issuers,
    stamp: Stamp,
    /// Rolled-over intermediates (one subject and key, each issued by the
    /// root) that issue the TSA, in embedded order; empty for the ordinary
    /// test TSA, which the root issues.
    tsa_issuers: Vec<Ca>,
}

pub(super) const LABELS: &[&str] = &[
    "expired-timestamped",
    "lifetime-expired",
    "lifetime-counter-expired",
    "lifetime-valid",
    "lifetime-before-not-before",
    // PATH-006: the same signer with a critical unfamiliar extension, which
    // is judged before the lifetime signing-time check.
    "lifetime-before-not-before-critical-extension",
    "timestamp-before-not-before",
    "lifetime-untimestamped",
    "leaf-not-after-exact",
    "leaf-not-after-fraction",
    "leaf-not-before-fraction-inside",
    "leaf-not-before-fraction-early",
    "intermediate-not-after-exact",
    "intermediate-not-after-fraction",
    "intermediate-expired",
    "intermediate-not-before-fraction-inside",
    "intermediate-not-before-fraction-early",
    "intermediate-not-after-fraction-rollover",
    "intermediate-rollover-not-after-fraction",
    "rdp-intermediate-not-after-fraction",
    "rdp-intermediate-not-after-fraction-rollover",
    "tsa-intermediate-not-after-fraction",
    "tsa-intermediate-not-after-fraction-rollover",
    "root-not-after-fraction",
    "chain-ca-usage-not-after-fraction",
    "chain-not-after-fraction-ca-usage",
    "intermediate-expired-then-not-after-fraction",
    "untimestamped",
    "counter-expired-timestamped",
    // TIME-004 (TIME-T018): the same signer, countersigned half a second
    // later.
    "counter-timestamp-fraction",
    "lifetime-intermediate-late",
    "lifetime-intermediate-rollover",
    "lifetime-intermediate-late-ca-usage",
    "lifetime-intermediate-ca-usage-late",
    "lifetime-chain-ca-usage-late",
    "lifetime-chain-late-ca-usage",
    "nested-expired-timestamped",
    "lifetime-nested-expired",
    "rdp-expired-timestamped",
    "lifetime-rdp-expired",
    "lifetime-leaf-not-before-exact",
    "lifetime-leaf-not-before-early",
    "lifetime-intermediate-not-before-exact",
    "lifetime-intermediate-not-before-early",
    // TIME-T008: a leaf issued after signing, by an embedded intermediate and
    // by one left out; and an issuer issued after signing beside a wrongly
    // signed one.
    "lifetime-leaf-late-intermediate",
    "lifetime-leaf-late-unknown-issuer",
    "lifetime-wrongly-signed-intermediate-late",
    "lifetime-self-issued-rollover",
    "lifetime-self-issued-rollover-untimestamped",
    // PATH-T039: a TSA issued by an intermediate shaped like Microsoft
    // Time-Stamp PCA 2010, with a critical certificatePolicies holding one
    // policy and a CPS qualifier; then one that does not decode, and one
    // whose qualifier does not.
    "tsa-ca-critical-policies-cps",
    "tsa-ca-critical-policies-malformed",
    "tsa-ca-critical-policies-bad-qualifier",
    // PATH-T042: the same intermediate naming its policy twice (PATH-028).
    "tsa-ca-critical-policies-repeated",
];

fn spec(label: &'static str) -> Spec {
    use Issuers::{Chain, Rollover, Root, SelfIssued, Unembedded};
    let (leaf, lifetime, issuers, stamp) = match label {
        // The same pair in a nested PE signature and in an RDP signature.
        "expired-timestamped" | "nested-expired-timestamped" | "rdp-expired-timestamped" => {
            ((-9000, -1000), false, Root, Stamp::Rfc(-5000, None))
        }
        "lifetime-expired" | "lifetime-nested-expired" | "lifetime-rdp-expired" => {
            ((-9000, -1000), true, Root, Stamp::Rfc(-5000, None))
        }
        "lifetime-counter-expired" => ((-9000, -1000), true, Root, Stamp::Counter(-5000, None)),
        "lifetime-valid" => ((-9000, 0), true, Root, Stamp::Rfc(-5000, None)),
        "lifetime-before-not-before" | "lifetime-before-not-before-critical-extension" => {
            ((-4000, 9000), true, Root, Stamp::Rfc(-5000, None))
        }
        "timestamp-before-not-before" => ((-4000, 9000), false, Root, Stamp::Rfc(-5000, None)),
        "lifetime-untimestamped" => ((-9000, 9000), true, Root, Stamp::None),
        "leaf-not-after-exact" => ((-9000, -2000), false, Root, Stamp::Rfc(-2000, None)),
        "leaf-not-after-fraction" => ((-9000, -2000), false, Root, Stamp::Rfc(-2000, Some("5"))),
        "leaf-not-before-fraction-inside" => {
            ((-3000, 9000), false, Root, Stamp::Rfc(-3000, Some("5")))
        }
        "leaf-not-before-fraction-early" => {
            ((-3000, 9000), false, Root, Stamp::Rfc(-3001, Some("5")))
        }
        "intermediate-not-after-exact" => (
            (-9000, 9000),
            false,
            Rollover(vec![ca(-9000, -2000)]),
            Stamp::Rfc(-2000, None),
        ),
        "intermediate-not-after-fraction" => (
            (-9000, 9000),
            false,
            Rollover(vec![ca(-9000, -2000)]),
            Stamp::Rfc(-2000, Some("5")),
        ),
        // TIME-T005: a same-key issuer valid at the fractional time is
        // embedded after, or before, the one expiring in that second.
        "intermediate-not-after-fraction-rollover"
        | "rdp-intermediate-not-after-fraction-rollover" => (
            (-9000, 9000),
            false,
            Rollover(vec![ca(-9000, -2000), ca(-9000, 9000)]),
            Stamp::Rfc(-2000, Some("5")),
        ),
        "intermediate-rollover-not-after-fraction" => (
            (-9000, 9000),
            false,
            Rollover(vec![ca(-9000, 9000), ca(-9000, -2000)]),
            Stamp::Rfc(-2000, Some("5")),
        ),
        "rdp-intermediate-not-after-fraction" => (
            (-9000, 9000),
            false,
            Rollover(vec![ca(-9000, -2000)]),
            Stamp::Rfc(-2000, Some("5")),
        ),
        // The same boundary on the TSA's own chain.
        "tsa-intermediate-not-after-fraction" | "tsa-intermediate-not-after-fraction-rollover" => {
            ((-9000, 9000), false, Root, Stamp::Rfc(-2000, Some("5")))
        }
        // The configured root's notAfter plus .5 seconds: an anchor is not
        // checked against the fraction.
        "root-not-after-fraction" => ((-9000, 20000), false, Root, Stamp::Rfc(10000, Some("5"))),
        // TIME-014: one path with both a missing keyCertSign and an issuer
        // expiring in the timestamp's second, in either position.
        "chain-ca-usage-not-after-fraction" => (
            (-9000, 9000),
            false,
            Chain(vec![no_cert_sign(-9000, 9000), ca(-9000, -2000)]),
            Stamp::Rfc(-2000, Some("5")),
        ),
        "chain-not-after-fraction-ca-usage" => (
            (-9000, 9000),
            false,
            Chain(vec![ca(-9000, -2000), no_cert_sign(-9000, 9000)]),
            Stamp::Rfc(-2000, Some("5")),
        ),
        // TIME-014: an issuer already expired at the whole second is embedded
        // before the one expiring within it.
        "intermediate-expired-then-not-after-fraction" => (
            (-9000, 9000),
            false,
            Rollover(vec![ca(-9500, -3000), ca(-9000, -2000)]),
            Stamp::Rfc(-2000, Some("5")),
        ),
        "intermediate-expired" => (
            (-9000, 9000),
            false,
            Rollover(vec![ca(-9000, -2000)]),
            Stamp::Rfc(-1999, None),
        ),
        "intermediate-not-before-fraction-inside" => (
            (-9000, 9000),
            false,
            Rollover(vec![ca(-3000, 9000)]),
            Stamp::Rfc(-3000, Some("5")),
        ),
        "intermediate-not-before-fraction-early" => (
            (-9000, 9000),
            false,
            Rollover(vec![ca(-3000, 9000)]),
            Stamp::Rfc(-3001, Some("5")),
        ),
        "untimestamped" => ((-100, 100), false, Root, Stamp::None),
        "counter-expired-timestamped" => ((-9000, -1000), false, Root, Stamp::Counter(-5000, None)),
        "counter-timestamp-fraction" => (
            (-9000, -1000),
            false,
            Root,
            Stamp::Counter(-5000, Some("5")),
        ),
        "lifetime-intermediate-late" => (
            (-9000, 9000),
            true,
            Rollover(vec![ca(-4000, 9000)]),
            Stamp::Rfc(-5000, None),
        ),
        // The issuer valid at signing lacks keyCertSign, in either order.
        "lifetime-intermediate-late-ca-usage" => (
            (-9000, 9000),
            true,
            Rollover(vec![ca(-4000, 9000), no_cert_sign(-9000, 9000)]),
            Stamp::Rfc(-5000, None),
        ),
        "lifetime-intermediate-ca-usage-late" => (
            (-9000, 9000),
            true,
            Rollover(vec![no_cert_sign(-9000, 9000), ca(-4000, 9000)]),
            Stamp::Rfc(-5000, None),
        ),
        // Both defects on one path: leaf <- first <- second <- root.
        "lifetime-chain-ca-usage-late" => (
            (-9000, 9000),
            true,
            Chain(vec![no_cert_sign(-9000, 9000), ca(-4000, 9000)]),
            Stamp::Rfc(-5000, None),
        ),
        "lifetime-chain-late-ca-usage" => (
            (-9000, 9000),
            true,
            Chain(vec![ca(-4000, 9000), no_cert_sign(-9000, 9000)]),
            Stamp::Rfc(-5000, None),
        ),
        // A rollover issuer valid now but issued after signing is tried first.
        "lifetime-intermediate-rollover" => (
            (-9000, 9000),
            true,
            Rollover(vec![ca(-4000, 9000), ca(-9000, 9000)]),
            Stamp::Rfc(-5000, None),
        ),
        // The signing-time check is inclusive: notBefore equal to the
        // timestamp is valid, one second later is not.
        "lifetime-leaf-not-before-exact" => ((-5000, 9000), true, Root, Stamp::Rfc(-5000, None)),
        "lifetime-leaf-not-before-early" => ((-4999, 9000), true, Root, Stamp::Rfc(-5000, None)),
        "lifetime-intermediate-not-before-exact" => (
            (-9000, 9000),
            true,
            Rollover(vec![ca(-5000, 9000)]),
            Stamp::Rfc(-5000, None),
        ),
        "lifetime-intermediate-not-before-early" => (
            (-9000, 9000),
            true,
            Rollover(vec![ca(-4999, 9000)]),
            Stamp::Rfc(-5000, None),
        ),
        // The leaf check runs before path building (TIME-009): an issuer
        // without a CRL, or one left out of the file, is not reached.
        "lifetime-leaf-late-intermediate" => (
            (-4000, 9000),
            true,
            Rollover(vec![ca(-9000, 9000)]),
            Stamp::Rfc(-5000, None),
        ),
        "lifetime-leaf-late-unknown-issuer" => (
            (-4000, 9000),
            true,
            Unembedded(vec![ca(-9000, 9000)]),
            Stamp::Rfc(-5000, None),
        ),
        // The issuer valid at signing is tried first and is wrongly signed;
        // the other was issued after signing (TIME-011).
        "lifetime-wrongly-signed-intermediate-late" => (
            (-9000, 9000),
            true,
            Rollover(vec![wrongly_signed(-9000, 9000), ca(-4000, 9000)]),
            Stamp::Rfc(-5000, None),
        ),
        // TIME-013: a lifetime signer whose path only CRL-008 rejects, two
        // issuers of the root's name with different keys.
        "lifetime-self-issued-rollover" => (
            (-9000, 9000),
            true,
            SelfIssued(vec![ca(-9000, 9000)]),
            Stamp::Rfc(-5000, None),
        ),
        "lifetime-self-issued-rollover-untimestamped" => (
            (-9000, 9000),
            true,
            SelfIssued(vec![ca(-9000, 9000)]),
            Stamp::None,
        ),
        "tsa-ca-critical-policies-cps"
        | "tsa-ca-critical-policies-malformed"
        | "tsa-ca-critical-policies-bad-qualifier"
        | "tsa-ca-critical-policies-repeated" => {
            ((-9000, 9000), false, Root, Stamp::Rfc(-2000, None))
        }
        _ => unreachable!("{label}"),
    };
    let container = match label {
        "nested-expired-timestamped" | "lifetime-nested-expired" => Container::NestedPe,
        "rdp-expired-timestamped"
        | "lifetime-rdp-expired"
        | "rdp-intermediate-not-after-fraction"
        | "rdp-intermediate-not-after-fraction-rollover" => Container::Rdp,
        _ => Container::Pe,
    };
    let tsa_issuers = match label {
        "tsa-intermediate-not-after-fraction" => vec![ca(-9000, -2000)],
        "tsa-intermediate-not-after-fraction-rollover" => {
            vec![ca(-9000, -2000), ca(-9000, 9000)]
        }
        // A TSA that outlives the root, for a timestamp at the root's notAfter.
        "root-not-after-fraction" => vec![ca(-9000, 20000)],
        "tsa-ca-critical-policies-cps" => {
            vec![with_policies(certificate_paths::certificate_policies(&[(
                "1.3.6.1.4.1.311.46.3",
                Some("https://cps.invalid/pkiops/repository.htm"),
            )]))]
        }
        "tsa-ca-critical-policies-repeated" => {
            let cps = Some("https://cps.invalid/pkiops/repository.htm");
            vec![with_policies(certificate_paths::certificate_policies(&[
                ("1.3.6.1.4.1.311.46.3", cps),
                ("1.3.6.1.4.1.311.46.3", cps),
            ]))]
        }
        // SEQUENCE { NULL }: no PolicyInformation.
        "tsa-ca-critical-policies-malformed" => vec![with_policies(vec![0x30, 0x02, 0x05, 0x00])],
        "tsa-ca-critical-policies-bad-qualifier" => vec![with_policies(
            certificate_paths::certificate_policies_bad_qualifier("1.3.6.1.4.1.311.46.3"),
        )],
        _ => vec![],
    };
    Spec {
        label,
        container,
        leaf,
        lifetime,
        issuers,
        stamp,
        tsa_issuers,
    }
}

fn at(offset: i64) -> u64 {
    NOW.checked_add_signed(offset).unwrap()
}

fn validity((not_before, not_after): (i64, i64)) -> Validity {
    Validity {
        not_before: tm(at(not_before)),
        not_after: tm(at(not_after)),
    }
}

/// A TSA intermediate valid throughout, with a critical certificatePolicies.
fn with_policies(value: Vec<u8>) -> Ca {
    Ca {
        policies: Some(value),
        ..ca(-9000, 9000)
    }
}

fn file_name(spec: &Spec) -> String {
    let extension = match spec.container {
        Container::Rdp => "rdp",
        Container::Pe | Container::NestedPe => "exe",
    };
    format!("time-{}.{extension}", spec.label)
}

fn intermediate_key(spec: &Spec, index: usize) -> SigningKey {
    let chained = matches!(spec.issuers, Issuers::Chain(_));
    let byte = if chained && index > 0 { 63 } else { 61 };
    SigningKey::from_bytes((&[byte; 32]).into()).unwrap()
}

fn leaf_key() -> SigningKey {
    SigningKey::from_bytes((&[62u8; 32]).into()).unwrap()
}

/// The TIME-T001 signer identity and its embedded intermediates.
fn signer(spec: &Spec) -> (Identity, Vec<Certificate>) {
    let root = identity();
    let root_name = root.root.tbs_certificate.subject.clone();
    let cas = spec.issuers.cas();
    let chained = matches!(spec.issuers, Issuers::Chain(_));
    let keys: Vec<_> = (0..cas.len())
        .map(|index| intermediate_key(spec, index))
        .collect();
    let name = |index: usize| {
        if chained {
            Name::from_str(&format!("CN=SEC-09 intermediate {index}")).unwrap()
        } else if matches!(spec.issuers, Issuers::SelfIssued(_)) {
            root_name.clone()
        } else {
            Name::from_str("CN=SEC-09 intermediate").unwrap()
        }
    };
    let intermediates: Vec<Certificate> = (0..cas.len())
        .map(|index| {
            let (issuer_name, issuer_key) = if chained && index + 1 < cas.len() {
                (name(index + 1), &keys[index + 1])
            } else {
                (root_name.clone(), &root.root_key)
            };
            let mut cert = CertificateBuilder::new(
                Profile::SubCA {
                    issuer: issuer_name,
                    path_len_constraint: None,
                },
                SerialNumber::from(901 + 10 * index as u32),
                validity(cas[index].window),
                name(index),
                SubjectPublicKeyInfo::from_key(*keys[index].verifying_key()).unwrap(),
                issuer_key,
            )
            .unwrap()
            .build::<p256::ecdsa::DerSignature>()
            .unwrap();
            if !cas[index].key_cert_sign {
                let ku = cert
                    .tbs_certificate
                    .extensions
                    .as_mut()
                    .unwrap()
                    .iter_mut()
                    .find(|e| e.extn_id.to_string() == "2.5.29.15")
                    .unwrap();
                ku.extn_value = ::der::asn1::OctetString::new(
                    x509_cert::ext::pkix::KeyUsage(
                        x509_cert::ext::pkix::KeyUsages::DigitalSignature.into(),
                    )
                    .to_der()
                    .unwrap(),
                )
                .unwrap();
                let sig: Signature = issuer_key.sign(&cert.tbs_certificate.to_der().unwrap());
                cert.signature = BitString::from_bytes(sig.to_der().as_bytes()).unwrap();
            }
            if cas[index].wrong_signature {
                let sig: Signature = wrong_key().sign(&cert.tbs_certificate.to_der().unwrap());
                cert.signature = BitString::from_bytes(sig.to_der().as_bytes()).unwrap();
            }
            cert
        })
        .collect();
    let (issuer, issuer_key) = match intermediates.first() {
        Some(cert) => (cert.tbs_certificate.subject.clone(), &keys[0]),
        None => (root_name, &root.root_key),
    };
    let key = leaf_key();
    let mut builder = CertificateBuilder::new(
        Profile::Leaf {
            issuer,
            enable_key_agreement: false,
            enable_key_encipherment: false,
        },
        SerialNumber::from(LEAF_SERIAL),
        validity(spec.leaf),
        Name::from_str(&format!("CN=SEC-09 {}", spec.label)).unwrap(),
        SubjectPublicKeyInfo::from_key(*key.verifying_key()).unwrap(),
        issuer_key,
    )
    .unwrap();
    let mut usages = vec![ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.3")];
    if spec.lifetime {
        usages.push(ObjectIdentifier::new_unwrap(LIFETIME_SIGNING));
    }
    builder.add_extension(&ExtendedKeyUsage(usages)).unwrap();
    let mut cert = builder.build::<p256::ecdsa::DerSignature>().unwrap();
    if spec.label.ends_with("-critical-extension") {
        cert.tbs_certificate
            .extensions
            .as_mut()
            .unwrap()
            .push(crate::x509_model::Extension {
                extn_id: "1.2.3.4.5".parse().unwrap(),
                critical: true,
                extn_value: ::der::asn1::OctetString::new([0x05, 0x00]).unwrap(),
            });
        let sig: Signature = issuer_key.sign(&cert.tbs_certificate.to_der().unwrap());
        cert.signature = BitString::from_bytes(sig.to_der().as_bytes()).unwrap();
    }
    let id = Identity {
        key,
        cert,
        root_key: root.root_key.clone(),
        root: root.root.clone(),
    };
    (id, intermediates)
}

/// The TSA and the intermediates that issue it: the ordinary test TSA, or
/// one issued by `spec.tsa_issuers`.
fn tsa(spec: &Spec) -> (Identity, Vec<Certificate>) {
    if spec.tsa_issuers.is_empty() {
        return (tsa_identity(), vec![]);
    }
    let root = identity();
    let ca_key = SigningKey::from_bytes((&[64u8; 32]).into()).unwrap();
    let ca_name = Name::from_str("CN=SEC-09 TSA intermediate").unwrap();
    let intermediates = spec
        .tsa_issuers
        .iter()
        .enumerate()
        .map(|(index, ca)| {
            let mut cert = CertificateBuilder::new(
                Profile::SubCA {
                    issuer: root.root.tbs_certificate.subject.clone(),
                    path_len_constraint: None,
                },
                SerialNumber::from(1921 + 10 * index as u32),
                validity(ca.window),
                ca_name.clone(),
                SubjectPublicKeyInfo::from_key(*ca_key.verifying_key()).unwrap(),
                &root.root_key,
            )
            .unwrap()
            .build::<p256::ecdsa::DerSignature>()
            .unwrap();
            if let Some(policies) = &ca.policies {
                cert.tbs_certificate.extensions.as_mut().unwrap().push(
                    crate::x509_model::Extension {
                        extn_id: "2.5.29.32".parse().unwrap(),
                        critical: true,
                        extn_value: ::der::asn1::OctetString::new(policies.clone()).unwrap(),
                    },
                );
                let sig: Signature = root.root_key.sign(&cert.tbs_certificate.to_der().unwrap());
                cert.signature = BitString::from_bytes(sig.to_der().as_bytes()).unwrap();
            }
            cert
        })
        .collect();
    let key = SigningKey::from_bytes((&[65u8; 32]).into()).unwrap();
    let mut builder = CertificateBuilder::new(
        Profile::Leaf {
            issuer: ca_name,
            enable_key_agreement: false,
            enable_key_encipherment: false,
        },
        SerialNumber::from(903u32),
        validity((-10000, 20000)),
        Name::from_str("CN=SEC-09 TSA").unwrap(),
        SubjectPublicKeyInfo::from_key(*key.verifying_key()).unwrap(),
        &ca_key,
    )
    .unwrap();
    builder
        .add_extension(&ExtendedKeyUsage(vec![ObjectIdentifier::new_unwrap(
            "1.3.6.1.5.5.7.3.8",
        )]))
        .unwrap();
    let id = Identity {
        key,
        cert: builder.build::<p256::ecdsa::DerSignature>().unwrap(),
        root_key: root.root_key.clone(),
        root: root.root.clone(),
    };
    (id, intermediates)
}

/// A DER GeneralizedTime `offset` seconds from `NOW`, with `fraction` as its
/// fractional digits.
fn generalized_time(offset: i64, fraction: Option<&str>) -> Vec<u8> {
    let encoded = tm(at(offset)).to_der().unwrap();
    let mut text = der::one(&encoded, 0x18).unwrap().body[..14].to_vec();
    if let Some(fraction) = fraction {
        text.push(b'.');
        text.extend(fraction.as_bytes());
    }
    text.push(b'Z');
    tlv(0x18, &text)
}

/// Unsigned timestamp attributes over the parent signature value.
fn timestamp(spec: &Spec, parent: &[u8]) -> Vec<Vec<u8>> {
    let (tsa, tsa_intermediates) = tsa(spec);
    match spec.stamp {
        Stamp::None => vec![],
        Stamp::Rfc(offset, fraction) => {
            let info = seq(&[
                tlv(2, &[1]),
                oid(&[42, 3, 4]),
                seq(&[sha256_alg(), tlv(4, &crypto::Hash::Sha256.digest(parent))]),
                tlv(2, &[9]),
                generalized_time(offset, fraction),
            ]);
            let token = signed_data_extra(
                &tsa,
                tlv(4, &info),
                cms::TST_INFO,
                token_signer_info(&tsa, &info, vec![], vec![]),
                tsa_intermediates
                    .iter()
                    .map(|c| c.to_der().unwrap())
                    .collect(),
            );
            vec![attr(cms::RFC3161, token)]
        }
        Stamp::Counter(offset, fraction) => vec![attr(
            cms::COUNTERSIGN,
            signer_info(
                &tsa,
                parent,
                None,
                // A UTCTime, as RFC 5652 section 11.3 asks of a time before
                // 2050; one has no fraction, so a fraction takes the
                // GeneralizedTime TSA-005 rejects.
                vec![attr(
                    SIGNING_TIME,
                    match fraction {
                        None => utc_time(at(offset)),
                        Some(_) => generalized_time(offset, fraction),
                    },
                )],
                vec![],
            ),
        )],
    }
}

fn artifact(spec: &Spec) -> Vec<u8> {
    let (id, intermediates) = signer(spec);
    let mut extra: Vec<Vec<u8>> = intermediates
        .iter()
        .filter(|_| spec.issuers.embedded())
        .map(|c| c.to_der().unwrap())
        .collect();
    if !matches!(spec.stamp, Stamp::None) {
        let (tsa, tsa_intermediates) = tsa(spec);
        extra.push(tsa.cert.to_der().unwrap());
        extra.extend(tsa_intermediates.iter().map(|c| c.to_der().unwrap()));
    }
    if spec.container == Container::Rdp {
        let hash = crypto::Hash::Sha256;
        let direct = rdp_fixtures::signer(
            &id.cert,
            hash,
            false,
            |bytes| {
                let signature: Signature = id.key.sign(bytes);
                signature.to_der().as_bytes().to_vec()
            },
            false,
        );
        let mut parts = rdp_fixtures::fields(&direct);
        let parent = der::one(parts.last().unwrap(), 4).unwrap().body.to_vec();
        let unsigned = timestamp(spec, &parent);
        if !unsigned.is_empty() {
            parts.push(tlv(0xa1, &unsigned.concat()));
        }
        let cms = rdp_fixtures::envelope(&id.cert, hash, &seq(&parts), &extra);
        return rdp_fixtures::frame(&cms).into_bytes();
    }
    let base = base_pe(true);
    let content = image_content(&base, true, None);
    let body = der::one(&content, 0x30).unwrap().body;
    let parent_si = signer_info(&id, body, Some(cms::INDIRECT), vec![], vec![]);
    let parent = der::one(&parent_si, 0x30).unwrap().children().unwrap()[5].body;
    let si = signer_info(
        &id,
        body,
        Some(cms::INDIRECT),
        vec![],
        timestamp(spec, parent),
    );
    let signature = signed_data_extra(&id, content.clone(), cms::INDIRECT, si, extra);
    let signature = match spec.container {
        Container::NestedPe => {
            let outer = identity();
            let nested = vec![attr(cms::NESTED, signature)];
            let si = signer_info(outer, body, Some(cms::INDIRECT), vec![], nested);
            signed_data(outer, content, cms::INDIRECT, si)
        }
        Container::Pe | Container::Rdp => signature,
    };
    attach(base, &signature, true)
}

/// CRLs for the rolled-over TIME-T001 intermediate (and root CRLs), so
/// lifetime cases can run with revocation checked, and the root CRLs of
/// TIME-015.
fn crls() -> Vec<(&'static str, Vec<u8>)> {
    let rollover = spec("lifetime-intermediate-rollover");
    let (_, intermediates) = signer(&rollover);
    let root = identity();
    let crl = |issuer: &Certificate, key: &SigningKey, revoked: Option<u32>| {
        listing(
            issuer,
            key,
            revoked.map(|serial| Listing::plain(serial, NOW - 50)),
        )
    };
    let intermediate = &intermediates[0];
    let key = intermediate_key(&rollover, 0);
    let mut crls = vec![
        ("time-intermediate.crl", crl(intermediate, &key, None)),
        (
            "time-intermediate-revoked-leaf.crl",
            crl(intermediate, &key, Some(LEAF_SERIAL)),
        ),
        // Revokes only the rolled-over intermediate that is valid at signing.
        (
            "time-root-revoked-intermediate.crl",
            crl(&root.root, &root.root_key, Some(VALID_ROLLOVER_SERIAL)),
        ),
    ];
    // TIME-015 (TIME-T012) and TIME-017 (TSA-T013): root CRLs listing one
    // certificate, once or twice (TIME-T017), with entries dated against its
    // file's signing time, with each reason.
    for (name, entries) in revoked_after_signing_crls() {
        crls.push((name, listings(&root.root, &root.root_key, entries)));
    }
    for (name, entry) in role_only_listings() {
        crls.push((
            name,
            listings_scoped(&root.root, &root.root_key, vec![entry], true),
        ));
    }
    // TIME-017 (TSA-T013): a root CRL that lists nothing, and the CRLs of the
    // TSA intermediate of `tsa-intermediate-not-after-fraction-rollover`,
    // listing nothing or its TSA one second after the token's genTime.
    crls.push(("time-root.crl", listing(&root.root, &root.root_key, None)));
    // TIME-013, CRL-008: the CRL of the self-issued rollover certificate's
    // key, under the root's name and naming no key, as the root's CRL does.
    let self_issued = spec("lifetime-self-issued-rollover");
    let (_, self_issued_intermediates) = signer(&self_issued);
    crls.push((
        "time-self-issued-rollover.crl",
        listing(
            &self_issued_intermediates[0],
            &intermediate_key(&self_issued, 0),
            None,
        ),
    ));
    let (_, tsa_intermediates) = tsa(&spec("tsa-intermediate-not-after-fraction-rollover"));
    let tsa_intermediate = &tsa_intermediates[1];
    let tsa_intermediate_key = SigningKey::from_bytes((&[64u8; 32]).into()).unwrap();
    crls.push((
        "time-tsa-intermediate.crl",
        listing(tsa_intermediate, &tsa_intermediate_key, None),
    ));
    crls.push((
        "time-tsa-intermediate-revoked-tsa-superseded-after.crl",
        listing(
            tsa_intermediate,
            &tsa_intermediate_key,
            Some(Listing::reason(
                INTERMEDIATE_ISSUED_TSA_SERIAL,
                TSA_INTERMEDIATE_STAMPED_AT + 1,
                4,
            )),
        ),
    ));
    // Revocation dates are whole seconds: one in the fractional genTime's
    // own second precedes it, so it revokes the TSA.
    crls.push((
        "time-tsa-intermediate-revoked-tsa-superseded-in-fraction-second.crl",
        listing(
            tsa_intermediate,
            &tsa_intermediate_key,
            Some(Listing::reason(
                INTERMEDIATE_ISSUED_TSA_SERIAL,
                TSA_INTERMEDIATE_STAMPED_AT,
                4,
            )),
        ),
    ));
    crls
}

/// One CRL entry a TIME-015 CRL lists: the serial, its revocationDate, and
/// its reasonCode and invalidityDate entry extensions when present.
struct Listing {
    serial: u32,
    revoked_at: u64,
    reason: Option<u8>,
    invalid_at: Option<u64>,
}

impl Listing {
    fn plain(serial: u32, revoked_at: u64) -> Self {
        Self {
            serial,
            revoked_at,
            reason: None,
            invalid_at: None,
        }
    }

    fn reason(serial: u32, revoked_at: u64, reason: u8) -> Self {
        Self {
            reason: Some(reason),
            ..Self::plain(serial, revoked_at)
        }
    }
}

/// The signing time of `expired-timestamped`, `lifetime-valid`,
/// `counter-expired-timestamped`, `nested-expired-timestamped` and
/// `rdp-expired-timestamped`, whose signer (serial 902) the root issues.
const STAMPED_AT: u64 = NOW - 5000;
/// The signing time of `intermediate-not-after-exact`, whose intermediate
/// (serial 901) the root issues.
const INTERMEDIATE_STAMPED_AT: u64 = NOW - 2000;
/// The serial of the root-issued intermediate of `intermediate-not-after-exact`.
const INTERMEDIATE_SERIAL: u32 = 901;
/// The whole second of the fractional signing time (`.5`) of
/// `leaf-not-before-fraction-inside`, whose signer (serial 902) the root
/// issues.
const FRACTION_STAMPED_AT: u64 = NOW - 3000;
/// The serial of the ordinary test TSA, which the root issues.
const TSA_SERIAL: u32 = 3;
/// The whole second of the fractional genTime (`.5`) of
/// `tsa-intermediate-not-after-fraction-rollover`.
const TSA_INTERMEDIATE_STAMPED_AT: u64 = NOW - 2000;
/// The serial of that file's TSA intermediate valid at its genTime (1921 +
/// 10 * index), which the root issues.
const VALID_TSA_INTERMEDIATE_SERIAL: u32 = 1931;
/// The serial of that file's TSA, which the intermediate issues.
const INTERMEDIATE_ISSUED_TSA_SERIAL: u32 = 903;

/// TIME-015 (TIME-T012) and TIME-017 (TSA-T013): each root CRL's name and
/// the one entry it lists. "after" is one second after the signing time of
/// its file (a TSA's, its token's genTime), "at" that time; the TSA
/// intermediate's entry is dated against its own file's genTime,
/// `TSA_INTERMEDIATE_STAMPED_AT`.
fn revoked_after_signing_listings() -> Vec<(&'static str, Listing)> {
    let after = STAMPED_AT + 1;
    vec![
        (
            "time-root-revoked-leaf-affiliation-changed-after.crl",
            Listing::reason(LEAF_SERIAL, after, 3),
        ),
        (
            "time-root-revoked-leaf-superseded-after.crl",
            Listing::reason(LEAF_SERIAL, after, 4),
        ),
        (
            "time-root-revoked-leaf-cessation-after.crl",
            Listing::reason(LEAF_SERIAL, after, 5),
        ),
        (
            "time-root-revoked-leaf-superseded-at-signing.crl",
            Listing::reason(LEAF_SERIAL, STAMPED_AT, 4),
        ),
        (
            "time-root-revoked-leaf-superseded-after-invalid-at-signing.crl",
            Listing {
                invalid_at: Some(STAMPED_AT),
                ..Listing::reason(LEAF_SERIAL, after, 4)
            },
        ),
        // An invalidityDate after the signing time too, one second before
        // the revocationDate: discounted, and reported.
        (
            "time-root-revoked-leaf-superseded-after-invalid-after.crl",
            Listing {
                invalid_at: Some(after),
                ..Listing::reason(LEAF_SERIAL, after + 1, 4)
            },
        ),
        // A revocationDate after the CRL's own thisUpdate (NOW - 100): the
        // CRL cannot attest it, so it revokes.
        (
            "time-root-revoked-leaf-superseded-after-crl-this-update.crl",
            Listing::reason(LEAF_SERIAL, NOW - 50, 4),
        ),
        (
            "time-root-revoked-leaf-no-reason-after.crl",
            Listing::plain(LEAF_SERIAL, after),
        ),
        (
            "time-root-revoked-leaf-unspecified-after.crl",
            Listing::reason(LEAF_SERIAL, after, 0),
        ),
        (
            "time-root-revoked-leaf-key-compromise-after.crl",
            Listing::reason(LEAF_SERIAL, after, 1),
        ),
        (
            "time-root-revoked-leaf-certificate-hold-after.crl",
            Listing::reason(LEAF_SERIAL, after, 6),
        ),
        (
            "time-root-revoked-leaf-privilege-withdrawn-after.crl",
            Listing::reason(LEAF_SERIAL, after, 9),
        ),
        // Revocation dates are whole seconds: one in the fractional signing
        // time's own second precedes it, the next second follows it.
        (
            "time-root-revoked-leaf-superseded-in-fraction-second.crl",
            Listing::reason(LEAF_SERIAL, FRACTION_STAMPED_AT, 4),
        ),
        (
            "time-root-revoked-leaf-superseded-after-fraction-second.crl",
            Listing::reason(LEAF_SERIAL, FRACTION_STAMPED_AT + 1, 4),
        ),
        // TIME-017 (TSA-T013): the ordinary test TSA, against the same
        // signing time, which is its token's genTime.
        (
            "time-root-revoked-tsa-superseded-after.crl",
            Listing::reason(TSA_SERIAL, after, 4),
        ),
        (
            "time-root-revoked-tsa-affiliation-changed-after.crl",
            Listing::reason(TSA_SERIAL, after, 3),
        ),
        (
            "time-root-revoked-tsa-cessation-after.crl",
            Listing::reason(TSA_SERIAL, after, 5),
        ),
        (
            "time-root-revoked-tsa-superseded-at-gen-time.crl",
            Listing::reason(TSA_SERIAL, STAMPED_AT, 4),
        ),
        (
            "time-root-revoked-tsa-no-reason-after.crl",
            Listing::plain(TSA_SERIAL, after),
        ),
        (
            "time-root-revoked-tsa-unspecified-after.crl",
            Listing::reason(TSA_SERIAL, after, 0),
        ),
        (
            "time-root-revoked-tsa-key-compromise-after.crl",
            Listing::reason(TSA_SERIAL, after, 1),
        ),
        // The valid intermediate of `tsa-intermediate-not-after-fraction-rollover`,
        // one second after its token's genTime.
        (
            "time-root-revoked-tsa-intermediate-superseded-after.crl",
            Listing::reason(
                VALID_TSA_INTERMEDIATE_SERIAL,
                TSA_INTERMEDIATE_STAMPED_AT + 1,
                4,
            ),
        ),
        (
            "time-root-revoked-intermediate-superseded-after.crl",
            Listing::reason(INTERMEDIATE_SERIAL, INTERMEDIATE_STAMPED_AT + 1, 4),
        ),
    ]
}

/// TIME-015 and TIME-017 (TIME-T017): root CRLs that list one certificate
/// twice (CRL-064), each name with its two entries in the CRL's order. A
/// certificate is discounted only when every entry for it qualifies, so a
/// pair with one entry that revokes revokes in either order.
fn listed_twice_listings() -> Vec<(&'static str, Vec<Listing>)> {
    let after = STAMPED_AT + 1;
    vec![
        (
            "time-root-revoked-leaf-twice-superseded-and-cessation-after.crl",
            vec![
                Listing::reason(LEAF_SERIAL, after, 4),
                Listing::reason(LEAF_SERIAL, after + 1, 5),
            ],
        ),
        (
            "time-root-revoked-leaf-twice-superseded-then-key-compromise-after.crl",
            vec![
                Listing::reason(LEAF_SERIAL, after, 4),
                Listing::reason(LEAF_SERIAL, after + 1, 1),
            ],
        ),
        (
            "time-root-revoked-leaf-twice-key-compromise-then-superseded-after.crl",
            vec![
                Listing::reason(LEAF_SERIAL, after + 1, 1),
                Listing::reason(LEAF_SERIAL, after, 4),
            ],
        ),
        (
            "time-root-revoked-tsa-twice-unspecified-and-superseded-after.crl",
            vec![
                Listing::reason(TSA_SERIAL, after, 0),
                Listing::reason(TSA_SERIAL, after + 1, 4),
            ],
        ),
        (
            "time-root-revoked-tsa-twice-unspecified-after-then-superseded-before-gen-time.crl",
            vec![
                Listing::reason(TSA_SERIAL, after, 0),
                Listing::reason(TSA_SERIAL, STAMPED_AT - 1, 4),
            ],
        ),
        (
            "time-root-revoked-tsa-twice-superseded-before-then-unspecified-after-gen-time.crl",
            vec![
                Listing::reason(TSA_SERIAL, STAMPED_AT - 1, 4),
                Listing::reason(TSA_SERIAL, after, 0),
            ],
        ),
    ]
}

/// CRL-T153: root CRLs scoped by onlyContainsUserCerts alone (CRL-006), each
/// with the entry of its namesake without a scope.
fn role_only_listings() -> [(&'static str, Listing); 2] {
    let after = STAMPED_AT + 1;
    [
        (
            "time-root-idp-user-certs-leaf-superseded-after.crl",
            Listing::reason(LEAF_SERIAL, after, 4),
        ),
        (
            "time-root-idp-user-certs-tsa-superseded-after.crl",
            Listing::reason(TSA_SERIAL, after, 4),
        ),
    ]
}

/// The root CRLs that list a certificate dated against its file's signing
/// time (TIME-015, TIME-017): those of `revoked_after_signing_listings`, one
/// entry each, then those of `listed_twice_listings`.
fn revoked_after_signing_crls() -> Vec<(&'static str, Vec<Listing>)> {
    revoked_after_signing_listings()
        .into_iter()
        .map(|(name, entry)| (name, vec![entry]))
        .chain(listed_twice_listings())
        .collect()
}

/// A CRL of `issuer`, signed with `key`, current at `NOW`, listing `entry`.
fn listing(issuer: &Certificate, key: &SigningKey, entry: Option<Listing>) -> Vec<u8> {
    listings(issuer, key, entry.into_iter().collect())
}

/// A CRL of `issuer`, signed with `key`, current at `NOW`, listing `entries`
/// in order (none: no revokedCertificates).
fn listings(issuer: &Certificate, key: &SigningKey, entries: Vec<Listing>) -> Vec<u8> {
    listings_scoped(issuer, key, entries, false)
}

/// As [`listings`]; `user_certs` scopes the CRL by onlyContainsUserCerts alone.
fn listings_scoped(
    issuer: &Certificate,
    key: &SigningKey,
    entries: Vec<Listing>,
    user_certs: bool,
) -> Vec<u8> {
    use crate::x509_model::{CertificateList, RevokedCert, TbsCertList};
    use x509_cert::Version;
    let extension = |id: &str, value: Vec<u8>| crate::x509_model::Extension {
        extn_id: ObjectIdentifier::new_unwrap(id).into(),
        critical: false,
        extn_value: ::der::asn1::OctetString::new(value).unwrap(),
    };
    let entry_extensions = |entry: &Listing| {
        let mut extensions = Vec::new();
        if let Some(reason) = entry.reason {
            extensions.push(extension("2.5.29.21", vec![0x0a, 1, reason]));
        }
        if let Some(at) = entry.invalid_at {
            let time =
                ::der::asn1::GeneralizedTime::from_unix_duration(Duration::from_secs(at)).unwrap();
            extensions.push(extension("2.5.29.24", time.to_der().unwrap()));
        }
        (!extensions.is_empty()).then_some(extensions)
    };
    {
        let algorithm = issuer.signature_algorithm.clone();
        let tbs = TbsCertList {
            version: Version::V2,
            signature: algorithm.clone(),
            issuer: issuer.tbs_certificate.subject.clone(),
            this_update: tm(NOW - 100),
            next_update: Some(tm(NOW + 1000)),
            revoked_certificates: (!entries.is_empty()).then(|| {
                entries
                    .iter()
                    .map(|entry| RevokedCert {
                        serial_number: crate::x509_model::tests::listed(SerialNumber::from(
                            entry.serial,
                        )),
                        revocation_date: tm(entry.revoked_at),
                        crl_entry_extensions: entry_extensions(entry),
                    })
                    .collect()
            }),
            crl_extensions: Some(
                [extension("2.5.29.20", vec![2, 1, 1])]
                    .into_iter()
                    .chain(user_certs.then(|| crate::x509_model::Extension {
                        critical: true,
                        ..extension("2.5.29.28", vec![0x30, 3, 0x81, 1, 0xff])
                    }))
                    .collect(),
            ),
        };
        let sig: Signature = key.sign(&tbs.to_der().unwrap());
        CertificateList {
            tbs_cert_list: tbs,
            signature_algorithm: algorithm,
            signature: BitString::from_bytes(sig.to_der().as_bytes()).unwrap(),
        }
        .to_der()
        .unwrap()
    }
}

pub(super) fn write(out: &mut Generated) {
    for label in LABELS {
        let spec = spec(label);
        out.put(file_name(&spec), artifact(&spec));
    }
    for (name, bytes) in crls() {
        out.put(name, bytes);
    }
}

#[test]
#[ignore = "explicit fixture maintenance"]
fn regenerate_time_fixtures() {
    regenerate("validation_time::write");
}

fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(generated_fixtures::fixtures_dir().join(name)).unwrap()
}

fn verify_certificate(cert: &Certificate, issuer: &Certificate) {
    crypto::verify_spki(
        &issuer
            .tbs_certificate
            .subject_public_key_info
            .to_der()
            .unwrap(),
        crypto::Hash::Sha256,
        cert.signature_algorithm.oid.as_bytes(),
        &cert.tbs_certificate.to_der().unwrap(),
        cert.signature.as_bytes().unwrap(),
    )
    .unwrap();
}

/// Whether `cert` is signed by `key`.
fn signed_with(cert: &Certificate, key: &SigningKey) -> bool {
    crypto::verify_spki(
        &SubjectPublicKeyInfo::from_key(*key.verifying_key())
            .unwrap()
            .to_der()
            .unwrap(),
        crypto::Hash::Sha256,
        cert.signature_algorithm.oid.as_bytes(),
        &cert.tbs_certificate.to_der().unwrap(),
        cert.signature.as_bytes().unwrap(),
    )
    .is_ok()
}

/// Verify one SignerInfo. `direct` is the signed content when there are no
/// signed attributes (RDP); otherwise the signed attributes are the message.
fn math(si: der::Node<'_>, cert: &Certificate, direct: Option<&[u8]>) {
    let f = si.children().unwrap();
    let (message, algorithm) = match direct {
        Some(content) => (content.to_vec(), 3),
        None => {
            let mut signed = f[3].full.to_vec();
            signed[0] = 0x31;
            (signed, 4)
        }
    };
    crypto::verify_spki(
        &cert
            .tbs_certificate
            .subject_public_key_info
            .to_der()
            .unwrap(),
        crypto::Hash::Sha256,
        f[algorithm].children().unwrap()[0].body,
        &message,
        f[algorithm + 1].body,
    )
    .unwrap();
}

/// Check the TIME-T001 signer, its embedded certificates and its timestamp
/// against the specification. Embedded order is leaf, root, intermediates,
/// then the TSA.
fn check_signer(spec: &Spec, certs: &[Certificate], si: der::Node<'_>, direct: Option<&[u8]>) {
    let label = spec.label;
    let lifetime = ObjectIdentifier::new_unwrap(LIFETIME_SIGNING);
    let leaf = &certs[0];
    math(si, leaf, direct);
    let window = &leaf.tbs_certificate.validity;
    assert_eq!(
        (
            window.not_before.to_unix_duration().as_secs(),
            window.not_after.to_unix_duration().as_secs()
        ),
        (at(spec.leaf.0), at(spec.leaf.1)),
        "{label}"
    );
    let (_, usage) = leaf
        .tbs_certificate
        .get::<ExtendedKeyUsage>()
        .unwrap()
        .unwrap();
    assert_eq!(usage.0.contains(&lifetime), spec.lifetime, "{label}");
    let cas = spec.issuers.cas();
    let root = &certs[1].tbs_certificate.subject;
    let chained = matches!(spec.issuers, Issuers::Chain(_));
    // The intermediates as generated; the file holds them after the leaf and
    // the root unless they are left out, and then holds none of their names.
    let (_, generated) = signer(spec);
    let intermediates = if spec.issuers.embedded() {
        assert_eq!(&certs[2..2 + cas.len()], &generated[..], "{label}");
        &certs[2..2 + cas.len()]
    } else {
        for cert in &generated {
            let subject = &cert.tbs_certificate.subject;
            assert!(
                certs.iter().all(|c| &c.tbs_certificate.subject != subject),
                "{label}"
            );
        }
        &generated[..]
    };
    let issuer_of_leaf = intermediates
        .first()
        .map_or(root, |cert| &cert.tbs_certificate.subject);
    assert_eq!(&leaf.tbs_certificate.issuer, issuer_of_leaf, "{label}");
    for (index, ca) in cas.iter().enumerate() {
        let cert = &intermediates[index].tbs_certificate;
        let window = &cert.validity;
        assert_eq!(
            (
                window.not_before.to_unix_duration().as_secs(),
                window.not_after.to_unix_duration().as_secs()
            ),
            (at(ca.window.0), at(ca.window.1)),
            "{label} intermediate {index}"
        );
        let (_, usage) = cert
            .get::<x509_cert::ext::pkix::KeyUsage>()
            .unwrap()
            .unwrap();
        assert_eq!(usage.key_cert_sign(), ca.key_cert_sign, "{label}");
        let issuer = if chained && index + 1 < cas.len() {
            &intermediates[index + 1].tbs_certificate.subject
        } else {
            root
        };
        assert_eq!(&cert.issuer, issuer, "{label} intermediate {index}");
        // CRL-008: a self-issued rollover has the root's name and another key.
        if matches!(spec.issuers, Issuers::SelfIssued(_)) {
            assert_eq!(&cert.subject, root, "{label}");
            assert_ne!(
                cert.subject_public_key_info, certs[1].tbs_certificate.subject_public_key_info,
                "{label}"
            );
        }
        // Rolled-over intermediates share the first one's subject and key.
        if !chained {
            let first = &intermediates[0].tbs_certificate;
            assert_eq!(cert.subject, first.subject, "{label}");
            assert_eq!(
                cert.subject_public_key_info, first.subject_public_key_info,
                "{label}"
            );
        }
    }
    // Every certificate signature is genuine under its named issuer, but for
    // a wrongly signed CA's, which is not, and is under `wrong_key`.
    let wrongly_signed: Vec<_> = cas
        .iter()
        .zip(intermediates)
        .filter(|(ca, _)| ca.wrong_signature)
        .map(|(_, cert)| cert)
        .collect();
    for cert in certs.iter().chain(&generated) {
        if wrongly_signed.contains(&cert) {
            assert!(signed_with(cert, &wrong_key()), "{label}");
            assert!(!signed_with(cert, &identity().root_key), "{label}");
            continue;
        }
        // A rolled-over CA's subject and key are shared, so the leaf's
        // signature is checked under a correctly signed one. A self-issued
        // rollover shares the root's name, so the leaf is named apart.
        let issuer = if matches!(spec.issuers, Issuers::SelfIssued(_)) && cert == leaf {
            &intermediates[0]
        } else {
            certs
                .iter()
                .chain(&generated)
                .filter(|c| !wrongly_signed.contains(c))
                .find(|c| c.tbs_certificate.subject == cert.tbs_certificate.issuer)
                .unwrap()
        };
        verify_certificate(cert, issuer);
    }
    let fields = si.children().unwrap();
    let unsigned = if direct.is_some() { 5 } else { 6 };
    if matches!(spec.stamp, Stamp::None) {
        assert_eq!(fields.len(), unsigned, "{label}");
        return;
    }
    let parent = fields[unsigned - 1].body;
    let tsa = tsa_identity().cert;
    for attr in fields[unsigned].children().unwrap() {
        let attr = attr.children().unwrap();
        for value in attr[1].children().unwrap() {
            if attr[0].body == cms::COUNTERSIGN {
                math(value, &tsa, None);
                let Stamp::Counter(offset, fraction) = spec.stamp else {
                    unreachable!()
                };
                let signed = value.children().unwrap()[3].children().unwrap();
                let time = signed
                    .iter()
                    .map(|attr| attr.children().unwrap())
                    .find(|attr| attr[0].body == SIGNING_TIME)
                    .unwrap()[1]
                    .children()
                    .unwrap()[0];
                let time = crate::parse::ParsedTime::parse(time.full).unwrap();
                assert_eq!(time.unix_seconds(), at(offset), "{label}");
                assert_eq!(time.fractional_seconds(), fraction, "{label}");
            } else {
                let token = cms::SignedData::parse_timestamp_token(value.full).unwrap();
                token.verify(token.signers[0], false).unwrap();
                let info = crate::parse::TstInfo::parse(token.content.full).unwrap();
                let Stamp::Rfc(offset, fraction) = spec.stamp else {
                    unreachable!()
                };
                assert_eq!(info.parsed_time.unix_seconds(), at(offset), "{label}");
                assert_eq!(info.parsed_time.fractional_seconds(), fraction, "{label}");
                // The token embeds its TSA, the root, then the TSA's issuers.
                assert_eq!(token.certs.len(), 2 + spec.tsa_issuers.len(), "{label}");
                for (ca, issuer) in spec.tsa_issuers.iter().zip(&token.certs[2..]) {
                    let cert = &issuer.tbs_certificate;
                    assert_eq!(token.certs[0].tbs_certificate.issuer, cert.subject);
                    assert_eq!(
                        (
                            cert.validity.not_before.to_unix_duration().as_secs(),
                            cert.validity.not_after.to_unix_duration().as_secs()
                        ),
                        (at(ca.window.0), at(ca.window.1)),
                        "{label} TSA intermediate"
                    );
                    verify_certificate(&token.certs[0], issuer);
                }
                // The token is bound to this signer's signature value.
                let imprint = token.content.children().unwrap()[2].children().unwrap()[1].body;
                assert_eq!(imprint, crypto::Hash::Sha256.digest(parent), "{label}");
            }
        }
    }
}

#[test]
fn time_committed_fixtures_preserve_image_signatures_and_times() {
    for label in LABELS {
        let spec = spec(label);
        let bytes = fixture(&file_name(&spec));
        if spec.container == Container::Rdp {
            let rdp = crate::parse::Rdp::parse(&bytes).unwrap();
            let sd = cms::DetachedData::parse(rdp.signature()).unwrap();
            check_signer(
                &spec,
                &plain(&sd.certs),
                sd.signers[0],
                Some(rdp.canonical_bytes()),
            );
            continue;
        }
        let pe = pe::Pe::parse(&bytes).unwrap();
        let sd = cms::SignedData::parse(pe.certificate().unwrap()).unwrap();
        let (hash, expected) = sd.image_digest().unwrap();
        assert_eq!(pe.digest(hash).unwrap(), expected, "{label}");
        if spec.container == Container::Pe {
            check_signer(&spec, &plain(&sd.certs), sd.signers[0], None);
            continue;
        }
        // The primary signer is the ordinary publisher; the TIME-T001 signer is
        // its single nested signature over the same image digest.
        math(sd.signers[0], &identity().cert, None);
        let outer = sd.signers[0].children().unwrap();
        let attributes = outer[6].children().unwrap();
        assert_eq!(attributes.len(), 1, "{label}");
        let nested = attributes[0].children().unwrap();
        assert_eq!(nested[0].body, cms::NESTED, "{label}");
        let nested = cms::SignedData::parse(nested[1].children().unwrap()[0].full).unwrap();
        assert_eq!(nested.image_digest().unwrap(), (hash, expected), "{label}");
        check_signer(&spec, &plain(&nested.certs), nested.signers[0], None);
    }
}

#[test]
fn time_committed_crls_are_signed_and_scoped() {
    use crate::x509_model::CertificateList;
    use ::der::Decode;
    let (_, intermediates) = signer(&spec("lifetime-intermediate-rollover"));
    let root = &identity().root;
    for (name, issuer, revoked) in [
        ("time-intermediate.crl", &intermediates[0], None),
        (
            "time-intermediate-revoked-leaf.crl",
            &intermediates[0],
            Some(LEAF_SERIAL),
        ),
        (
            "time-root-revoked-intermediate.crl",
            root,
            Some(VALID_ROLLOVER_SERIAL),
        ),
    ] {
        let crl = CertificateList::from_der(&fixture(name)).unwrap();
        let tbs = &crl.tbs_cert_list;
        assert_eq!(tbs.issuer, issuer.tbs_certificate.subject, "{name}");
        crypto::verify_spki(
            &issuer
                .tbs_certificate
                .subject_public_key_info
                .to_der()
                .unwrap(),
            crypto::Hash::Sha256,
            crl.signature_algorithm.oid.as_bytes(),
            &tbs.to_der().unwrap(),
            crl.signature.as_bytes().unwrap(),
        )
        .unwrap();
        let serials: Vec<_> = tbs
            .revoked_certificates
            .iter()
            .flatten()
            .map(|entry| entry.serial_number.clone())
            .collect();
        let expected: Vec<_> = revoked
            .into_iter()
            .map(SerialNumber::from)
            .map(crate::x509_model::tests::listed)
            .collect();
        assert_eq!(serials, expected, "{name}");
    }
    // The revoked intermediate is the one valid at the rollover signing time.
    assert_eq!(
        intermediates[1].tbs_certificate.serial_number,
        SerialNumber::from(VALID_ROLLOVER_SERIAL)
    );
    assert_eq!(not_before_offset(&intermediates[1]), -9000);
}

/// TIME-015 (TIME-T012) and TIME-017 (TSA-T013): each committed CRL lists
/// the entries its name says, in order, and the files the cases pair them with have the
/// signing time and serials the entries are dated against, so a stale
/// fixture fails here instead of passing for another reason.
#[test]
fn revoked_after_signing_crls_are_dated_against_their_files() {
    use crate::x509_model::CertificateList;
    use ::der::Decode;
    for label in [
        "expired-timestamped",
        "lifetime-valid",
        "counter-expired-timestamped",
        "nested-expired-timestamped",
        "rdp-expired-timestamped",
    ] {
        let spec = spec(label);
        let at = match spec.stamp {
            Stamp::Rfc(at, None) | Stamp::Counter(at, None) => at,
            _ => panic!("{label} has a whole-second timestamp"),
        };
        assert_eq!(NOW as i64 + at, STAMPED_AT as i64, "{label}");
        assert!(matches!(spec.issuers, Issuers::Root), "{label}");
        let (identity, _) = signer(&spec);
        assert_eq!(
            identity.cert.tbs_certificate.serial_number,
            SerialNumber::from(LEAF_SERIAL),
            "{label}"
        );
    }
    let fraction = spec("leaf-not-before-fraction-inside");
    assert!(
        matches!(fraction.stamp, Stamp::Rfc(at, Some("5")) if NOW as i64 + at == FRACTION_STAMPED_AT as i64)
    );
    assert!(matches!(fraction.issuers, Issuers::Root));
    assert_eq!(
        signer(&fraction).0.cert.tbs_certificate.serial_number,
        SerialNumber::from(LEAF_SERIAL)
    );
    let untimestamped = spec("untimestamped");
    assert!(matches!(untimestamped.stamp, Stamp::None));
    assert!(matches!(untimestamped.issuers, Issuers::Root));
    assert_eq!(
        signer(&untimestamped).0.cert.tbs_certificate.serial_number,
        SerialNumber::from(LEAF_SERIAL)
    );
    let exact = spec("intermediate-not-after-exact");
    assert!(
        matches!(exact.stamp, Stamp::Rfc(at, None) if NOW as i64 + at == INTERMEDIATE_STAMPED_AT as i64)
    );
    let (_, intermediates) = signer(&exact);
    assert_eq!(intermediates.len(), 1);
    assert_eq!(
        intermediates[0].tbs_certificate.serial_number,
        SerialNumber::from(INTERMEDIATE_SERIAL)
    );
    assert_eq!(
        tsa_identity().cert.tbs_certificate.serial_number,
        SerialNumber::from(TSA_SERIAL)
    );
    let root = &identity().root;
    for (name, listed) in revoked_after_signing_crls() {
        let crl = CertificateList::from_der(&fixture(name)).unwrap();
        let tbs = &crl.tbs_cert_list;
        assert_eq!(tbs.issuer, root.tbs_certificate.subject, "{name}");
        crypto::verify_spki(
            &root
                .tbs_certificate
                .subject_public_key_info
                .to_der()
                .unwrap(),
            crypto::Hash::Sha256,
            crl.signature_algorithm.oid.as_bytes(),
            &tbs.to_der().unwrap(),
            crl.signature.as_bytes().unwrap(),
        )
        .unwrap();
        let entries: Vec<_> = tbs.revoked_certificates.iter().flatten().collect();
        assert_eq!(entries.len(), listed.len(), "{name}");
        for (found, entry) in entries.iter().zip(&listed) {
            assert_eq!(
                found.serial_number,
                crate::x509_model::tests::listed(SerialNumber::from(entry.serial)),
                "{name}"
            );
            assert_eq!(
                found.revocation_date.to_unix_duration().as_secs(),
                entry.revoked_at,
                "{name}"
            );
            assert_eq!(
                found.crl_entry_extensions.iter().flatten().count(),
                usize::from(entry.reason.is_some()) + usize::from(entry.invalid_at.is_some()),
                "{name}"
            );
            assert_eq!(
                entry_values(found),
                (entry.reason, entry.invalid_at),
                "{name}"
            );
        }
    }
    // TIME-017 (TSA-T013): the files whose TSA the CRLs list are stamped by
    // the ordinary test TSA, and the TSA intermediate file at the time and
    // with the serials its CRLs are dated against.
    for label in ["expired-timestamped", "counter-expired-timestamped"] {
        assert!(spec(label).tsa_issuers.is_empty(), "{label}");
    }
    let rollover = spec("tsa-intermediate-not-after-fraction-rollover");
    assert!(
        matches!(rollover.stamp, Stamp::Rfc(at, Some("5")) if NOW as i64 + at == TSA_INTERMEDIATE_STAMPED_AT as i64)
    );
    assert!(matches!(rollover.issuers, Issuers::Root));
    let (tsa, tsa_intermediates) = tsa(&rollover);
    assert_eq!(
        tsa.cert.tbs_certificate.serial_number,
        SerialNumber::from(INTERMEDIATE_ISSUED_TSA_SERIAL)
    );
    let rollover_tsa = tsa.cert;
    assert_eq!(
        tsa_intermediates[1].tbs_certificate.serial_number,
        SerialNumber::from(VALID_TSA_INTERMEDIATE_SERIAL)
    );
    // The first intermediate expired by the genTime, so the path is through
    // the second.
    assert!(
        tsa_intermediates[0]
            .tbs_certificate
            .validity
            .not_after
            .to_unix_duration()
            .as_secs()
            <= TSA_INTERMEDIATE_STAMPED_AT
    );
    // The reject cases pin the revoked certificate by its SHA-256: the
    // ordinary test TSA, and the TSA intermediate valid at the genTime.
    let sha256 = |cert: &Certificate| {
        crate::domain::hex(&crypto::Hash::Sha256.digest(&cert.to_der().unwrap()))
    };
    assert_eq!(
        sha256(&tsa_identity().cert),
        "1cf96e8602f698babc145f570772149e09a3adaef25b2f4cc91d04f07cebc3a8"
    );
    assert_eq!(
        sha256(&tsa_intermediates[1]),
        "c0b820887eecda2c12943e1b855d11992ddb9665b3833837ba9ae14be6657d16"
    );
    assert_eq!(
        sha256(&rollover_tsa),
        "9c173110035fc0b766767149658f8a63e516df716eeee44b0f0325c900cc3ff9"
    );
    let tsa_intermediate = &tsa_intermediates[1];
    for (name, issuer, listed) in [
        ("time-root.crl", root, None),
        ("time-tsa-intermediate.crl", tsa_intermediate, None),
        (
            "time-tsa-intermediate-revoked-tsa-superseded-after.crl",
            tsa_intermediate,
            Some((
                INTERMEDIATE_ISSUED_TSA_SERIAL,
                TSA_INTERMEDIATE_STAMPED_AT + 1,
            )),
        ),
        (
            "time-tsa-intermediate-revoked-tsa-superseded-in-fraction-second.crl",
            tsa_intermediate,
            Some((INTERMEDIATE_ISSUED_TSA_SERIAL, TSA_INTERMEDIATE_STAMPED_AT)),
        ),
    ] {
        let crl = CertificateList::from_der(&fixture(name)).unwrap();
        let tbs = &crl.tbs_cert_list;
        assert_eq!(tbs.issuer, issuer.tbs_certificate.subject, "{name}");
        crypto::verify_spki(
            &issuer
                .tbs_certificate
                .subject_public_key_info
                .to_der()
                .unwrap(),
            crypto::Hash::Sha256,
            crl.signature_algorithm.oid.as_bytes(),
            &tbs.to_der().unwrap(),
            crl.signature.as_bytes().unwrap(),
        )
        .unwrap();
        let entries: Vec<_> = tbs.revoked_certificates.iter().flatten().collect();
        assert_eq!(
            entries
                .iter()
                .map(|entry| (
                    entry.serial_number.clone(),
                    entry.revocation_date.to_unix_duration().as_secs(),
                    entry_values(entry),
                    entry.crl_entry_extensions.iter().flatten().count()
                ))
                .collect::<Vec<_>>(),
            listed
                .map(|(serial, revoked_at)| (
                    crate::x509_model::tests::listed(SerialNumber::from(serial)),
                    revoked_at,
                    (Some(4), None),
                    1
                ))
                .into_iter()
                .collect::<Vec<_>>(),
            "{name}"
        );
    }
}

/// A CRL entry's reasonCode value and invalidityDate, as the fixtures
/// encode them.
fn entry_values(entry: &crate::x509_model::RevokedCert) -> (Option<u8>, Option<u64>) {
    use ::der::Decode;
    let mut values = (None, None);
    for extension in entry.crl_entry_extensions.iter().flatten() {
        match extension.extn_id.to_string().as_str() {
            "2.5.29.21" => match extension.extn_value.as_bytes() {
                [0x0a, 1, code] => values.0 = Some(*code),
                other => panic!("reasonCode {other:02x?}"),
            },
            "2.5.29.24" => {
                let time = ::der::asn1::GeneralizedTime::from_der(extension.extn_value.as_bytes())
                    .unwrap();
                values.1 = Some(time.to_unix_duration().as_secs());
            }
            other => panic!("unexpected entry extension {other}"),
        }
    }
    values
}

fn not_before_offset(cert: &Certificate) -> i64 {
    let seconds = cert
        .tbs_certificate
        .validity
        .not_before
        .to_unix_duration()
        .as_secs();
    seconds as i64 - NOW as i64
}
