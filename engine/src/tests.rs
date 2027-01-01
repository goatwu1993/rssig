mod answer_bounds;
pub(crate) mod appx_fixtures;
mod bundle_report_figures;
mod cab_fixtures;
mod catalog;
mod catalog_fixtures;
mod certificate_choices;
mod certificate_limits;
mod certificate_oids;
mod certificate_paths;
mod cms_audit;
mod crl_applicability;
mod crl_fetch_fixtures;
mod crl_signer_figures;
mod crl_signer_fixtures;
#[cfg(feature = "retrieval")]
mod crl_signer_retrieval;
mod digest_algorithms;
mod error_certificates;
mod failure_certificates;
mod fixture_faults;
mod generated_fixtures;
mod held_memory;
mod issuer_names;
mod listed;
mod msi_fixtures;
mod msp_fixtures;
mod navx_fixtures;
mod noncanonical_certificates;
mod parser_boundaries;
mod path_limit_certificates;
mod powershell_fixtures;
mod psxml_fixtures;
mod quoted_values;
mod rdp_fixtures;
mod reference_differences;
mod rsa_key_sizes;
mod set_aside_figures;
mod set_order;
mod sha1_digests;
mod signature_policy;
mod signed_data_version;
mod signer_selection;
mod signer_views;
mod signing_certificates;
mod timestamp_structure;
mod trust_loading;
pub(crate) mod tsa_name_seeds;
mod universal_names;
mod validation_time;
mod vocabularies;
mod wsh_fixtures;
mod xml_shapes;

use super::*;
use crate::x509_model::tests::{CertificateBuilder, Profile};
use crate::x509_model::{Certificate, Name, SubjectPublicKeyInfo};
use ::der::{Encode, asn1::BitString};
use generated_fixtures::{Files, Generated, Generator, assert_committed_files_match, put};
use p256::ecdsa::{Signature, SigningKey};
use signature::Signer;
use std::{str::FromStr, sync::OnceLock, time::Duration};
use x509_cert::{
    ext::pkix::ExtendedKeyUsage, serial_number::SerialNumber, time::Time, time::Validity,
};

const NOW: u64 = 1_800_000_000;
/// The decoded certificates of `certificates`, without the bytes they were
/// decoded from, for a test that edits or compares them.
fn plain(certificates: &[report::DecodedCertificate]) -> Vec<Certificate> {
    certificates.iter().map(|c| (**c).clone()).collect()
}
fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    if body.len() < 128 {
        out.push(body.len() as u8);
    } else {
        let len = (body.len() as u32).to_be_bytes();
        let first = len.iter().position(|b| *b != 0).unwrap();
        out.push(0x80 | (4 - first) as u8);
        out.extend(&len[first..]);
    }
    out.extend(body);
    out
}
fn seq(parts: &[Vec<u8>]) -> Vec<u8> {
    tlv(0x30, &parts.concat())
}
fn oid(value: &[u8]) -> Vec<u8> {
    tlv(6, value)
}
/// `[0] distributionPoint` holding a fullName with these GeneralNames.
fn dp_full_name(names: &[Vec<u8>]) -> Vec<u8> {
    tlv(0xa0, &tlv(0xa0, &names.concat()))
}
/// A uniformResourceIdentifier GeneralName.
fn uri_general_name(value: &str) -> Vec<u8> {
    tlv(0x86, value.as_bytes())
}
/// A distributionPoint holding one URI: the single-point encoding every CRL
/// builder shares (a cRLDistributionPoints entry, or an IDP's body).
fn single_uri_point(value: &str) -> Vec<u8> {
    dp_full_name(&[uri_general_name(value)])
}
/// The subjectKeyIdentifier extension OID, 2.5.29.14.
const SKI_OID: ::der::asn1::ObjectIdentifier =
    ::der::asn1::ObjectIdentifier::new_unwrap("2.5.29.14");
fn sha256_alg() -> Vec<u8> {
    seq(&[oid(&[96, 134, 72, 1, 101, 3, 4, 2, 1]), vec![5, 0]])
}
fn attr(id: &[u8], value: Vec<u8>) -> Vec<u8> {
    seq(&[oid(id), tlv(0x31, &value)])
}
fn tm(seconds: u64) -> Time {
    Time::GeneralTime(
        ::der::asn1::GeneralizedTime::from_unix_duration(Duration::from_secs(seconds)).unwrap(),
    )
}

/// The DER of the UTCTime a PKCS#9 signingTime writes for a time before 2050
/// (RFC 5652 section 11.3, TSA-005).
fn utc_time(seconds: u64) -> Vec<u8> {
    ::der::asn1::UtcTime::from_unix_duration(Duration::from_secs(seconds))
        .unwrap()
        .to_der()
        .unwrap()
}

struct Identity {
    key: SigningKey,
    cert: Certificate,
    root_key: SigningKey,
    root: Certificate,
}
fn identity() -> &'static Identity {
    static ID: OnceLock<Identity> = OnceLock::new();
    ID.get_or_init(|| {
        let root_key = SigningKey::from_bytes((&[7u8; 32]).into()).unwrap();
        let key = SigningKey::from_bytes((&[9u8; 32]).into()).unwrap();
        let validity = Validity {
            not_before: tm(NOW - 10000),
            not_after: tm(NOW + 10000),
        };
        let name = Name::from_str("CN=rssig test root").unwrap();
        let root = CertificateBuilder::new(
            Profile::Root,
            SerialNumber::from(1u32),
            validity,
            name.clone(),
            SubjectPublicKeyInfo::from_key(*root_key.verifying_key()).unwrap(),
            &root_key,
        )
        .unwrap()
        .build::<p256::ecdsa::DerSignature>()
        .unwrap();
        let mut builder = CertificateBuilder::new(
            Profile::Leaf {
                issuer: name,
                enable_key_agreement: false,
                enable_key_encipherment: false,
            },
            SerialNumber::from(2u32),
            validity,
            Name::from_str("CN=rssig test publisher").unwrap(),
            SubjectPublicKeyInfo::from_key(*key.verifying_key()).unwrap(),
            &root_key,
        )
        .unwrap();
        builder
            .add_extension(&ExtendedKeyUsage(vec![
                ::der::asn1::ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.3"),
            ]))
            .unwrap();
        let cert = builder.build::<p256::ecdsa::DerSignature>().unwrap();
        Identity {
            key,
            cert,
            root_key,
            root,
        }
    })
}

fn signer_info(
    id: &Identity,
    content: &[u8],
    content_type: Option<&[u8]>,
    extra_attrs: Vec<Vec<u8>>,
    unsigned: Vec<Vec<u8>>,
) -> Vec<u8> {
    let digest = crypto::Hash::Sha256.digest(content);
    signer_info_of(id, &digest, content_type, extra_attrs, unsigned)
}
/// [`signer_info`] whose messageDigest is `digest`.
fn signer_info_of(
    id: &Identity,
    digest: &[u8],
    content_type: Option<&[u8]>,
    extra_attrs: Vec<Vec<u8>>,
    unsigned: Vec<Vec<u8>>,
) -> Vec<u8> {
    let mut attrs = extra_attrs;
    if let Some(ct) = content_type {
        attrs.push(attr(&[42, 134, 72, 134, 247, 13, 1, 9, 3], oid(ct)));
    }
    attrs.push(attr(&[42, 134, 72, 134, 247, 13, 1, 9, 4], tlv(4, digest)));
    attrs.sort();
    let encoded = tlv(0x31, &attrs.concat());
    let signature: Signature = id.key.sign(&encoded);
    let sid = seq(&[
        crate::universal_string::name_der(&id.cert.tbs_certificate.issuer).unwrap(),
        id.cert.tbs_certificate.serial_number.to_der().unwrap(),
    ]);
    let mut parts = vec![
        vec![2, 1, 1],
        sid,
        sha256_alg(),
        tlv(0xa0, &attrs.concat()),
        seq(&[oid(&[42, 134, 72, 206, 61, 4, 3, 2])]),
        tlv(4, signature.to_der().as_bytes()),
    ];
    if !unsigned.is_empty() {
        parts.push(tlv(0xa1, &unsigned.concat()));
    }
    seq(&parts)
}
/// The signingCertificateV2 attribute that names `cert` by its SHA-256.
fn signing_certificate_v2(cert: &Certificate) -> Vec<u8> {
    let hash = crypto::Hash::Sha256.digest(&cert.to_der().unwrap());
    let certificates = seq(&[seq(&[tlv(4, &hash)])]);
    attr(cms::SIGNING_CERTIFICATE_V2, seq(&[certificates]))
}
/// The SignerInfo of an RFC 3161 token over the TSTInfo `info`, whose signed
/// attributes are `extra` and those a token needs (TSA-011).
fn token_signer_info(
    id: &Identity,
    info: &[u8],
    mut extra: Vec<Vec<u8>>,
    unsigned: Vec<Vec<u8>>,
) -> Vec<u8> {
    extra.push(signing_certificate_v2(&id.cert));
    signer_info(id, info, Some(cms::TST_INFO), extra, unsigned)
}
/// The DER AlgorithmIdentifier of `hash`, with NULL parameters.
fn hash_alg(hash: crypto::Hash) -> Vec<u8> {
    let id = match hash {
        crypto::Hash::Sha1 => vec![43, 14, 3, 2, 26],
        crypto::Hash::Sha256 => vec![96, 134, 72, 1, 101, 3, 4, 2, 1],
        crypto::Hash::Sha384 => vec![96, 134, 72, 1, 101, 3, 4, 2, 2],
        crypto::Hash::Sha512 => vec![96, 134, 72, 1, 101, 3, 4, 2, 3],
    };
    seq(&[oid(&id), vec![5, 0]])
}

/// A second test publisher, an RSA key under the test root with the P-256
/// publisher's subject, for SignerInfos whose digest is not SHA-256: the
/// P-256 key signs with SHA-256 alone (`crypto::verify_spki`), and an
/// Authenticode signer digests with the algorithm its content names
/// (CMS-018).
struct RsaPublisher {
    key: rsa::RsaPrivateKey,
    cert: Certificate,
}
fn rsa_publisher() -> &'static RsaPublisher {
    static ID: OnceLock<RsaPublisher> = OnceLock::new();
    ID.get_or_init(|| {
        use rand::SeedableRng;
        let mut rng = rand::rngs::StdRng::seed_from_u64(18);
        let key = rsa::RsaPrivateKey::new(&mut rng, 2048).unwrap();
        let cert = rsa_leaf(&key, 18, "CN=rssig test publisher", "1.3.6.1.5.5.7.3.3");
        RsaPublisher { key, cert }
    })
}

/// A leaf certificate for `key` under the test root, whose extKeyUsage holds
/// `usage` alone.
fn rsa_leaf(key: &rsa::RsaPrivateKey, serial: u32, subject: &str, usage: &str) -> Certificate {
    let public = rsa::pkcs1v15::VerifyingKey::<sha2::Sha256>::new(key.to_public_key());
    let id = identity();
    let mut builder = CertificateBuilder::new(
        Profile::Leaf {
            issuer: id.root.tbs_certificate.subject.clone(),
            enable_key_agreement: false,
            enable_key_encipherment: false,
        },
        SerialNumber::from(serial),
        Validity {
            not_before: tm(NOW - 10000),
            not_after: tm(NOW + 10000),
        },
        Name::from_str(subject).unwrap(),
        SubjectPublicKeyInfo::from_key(public).unwrap(),
        &id.root_key,
    )
    .unwrap();
    builder
        .add_extension(&ExtendedKeyUsage(vec![
            ::der::asn1::ObjectIdentifier::new_unwrap(usage),
        ]))
        .unwrap();
    builder.build::<p256::ecdsa::DerSignature>().unwrap()
}

/// A SignerInfo like `signer_info`'s, with no other attributes, by the RSA
/// publisher, digesting `content` and signing with `hash`.
fn rsa_signer_info(hash: crypto::Hash, content: &[u8], unsigned: Vec<Vec<u8>>) -> Vec<u8> {
    let signed = vec![attr(
        &[42, 134, 72, 134, 247, 13, 1, 9, 3],
        oid(cms::INDIRECT),
    )];
    rsa_signer_info_by(&rsa_publisher().cert, hash, content, signed, unsigned)
}

/// A SignerInfo by `cert`, a certificate of the RSA publisher's key,
/// digesting `content` and signing with `hash`, whose signed attributes are
/// `signed` and messageDigest.
fn rsa_signer_info_by(
    cert: &Certificate,
    hash: crypto::Hash,
    content: &[u8],
    signed: Vec<Vec<u8>>,
    unsigned: Vec<Vec<u8>>,
) -> Vec<u8> {
    use rsa::pkcs1v15::SigningKey as RsaSigner;
    use signature::SignatureEncoding;
    let mut attrs = signed;
    attrs.push(attr(
        &[42, 134, 72, 134, 247, 13, 1, 9, 4],
        tlv(4, &hash.digest(content)),
    ));
    attrs.sort();
    let encoded = tlv(0x31, &attrs.concat());
    let key = rsa_publisher().key.clone();
    let (signature, suffix) = match hash {
        crypto::Hash::Sha1 => (RsaSigner::<sha1::Sha1>::new(key).sign(&encoded).to_vec(), 5),
        crypto::Hash::Sha256 => (
            RsaSigner::<sha2::Sha256>::new(key).sign(&encoded).to_vec(),
            11,
        ),
        crypto::Hash::Sha384 => (
            RsaSigner::<sha2::Sha384>::new(key).sign(&encoded).to_vec(),
            12,
        ),
        crypto::Hash::Sha512 => (
            RsaSigner::<sha2::Sha512>::new(key).sign(&encoded).to_vec(),
            13,
        ),
    };
    let sid = seq(&[
        crate::universal_string::name_der(&cert.tbs_certificate.issuer).unwrap(),
        cert.tbs_certificate.serial_number.to_der().unwrap(),
    ]);
    let mut parts = vec![
        vec![2, 1, 1],
        sid,
        hash_alg(hash),
        tlv(0xa0, &attrs.concat()),
        seq(&[oid(&[42, 134, 72, 134, 247, 13, 1, 1, suffix]), vec![5, 0]]),
        tlv(4, &signature),
    ];
    if !unsigned.is_empty() {
        parts.push(tlv(0xa1, &unsigned.concat()));
    }
    seq(&parts)
}

/// An Authenticode SignedData over `content`, an SpcIndirectDataContent
/// whose DigestInfo names `hash`, by a test publisher that digests with
/// `hash` too, as CMS-018 requires: for SHA-256 exactly the P-256
/// publisher's `signed_data`, otherwise the RSA publisher's, with `hash`
/// alone in digestAlgorithms.
fn signed_with(hash: crypto::Hash, content: Vec<u8>) -> Vec<u8> {
    signed_with_unsigned(hash, content, vec![])
}

/// `signed_with`, carrying `unsigned` in the SignerInfo.
fn signed_with_unsigned(hash: crypto::Hash, content: Vec<u8>, unsigned: Vec<Vec<u8>>) -> Vec<u8> {
    let body = der::one(&content, 0x30).unwrap().body.to_vec();
    if hash == crypto::Hash::Sha256 {
        let si = signer_info(identity(), &body, Some(cms::INDIRECT), vec![], unsigned);
        return signed_data(identity(), content, cms::INDIRECT, si);
    }
    let si = rsa_signer_info(hash, &body, unsigned);
    let certificates = [
        rsa_publisher().cert.to_der().unwrap(),
        identity().root.to_der().unwrap(),
    ]
    .concat();
    signed_data_parts(
        &[hash_alg(hash)],
        seq(&[oid(cms::INDIRECT), tlv(0xa0, &content)]),
        certificates,
        si,
    )
}

/// A SignedData, version 1, with `digest_algorithms`, the ContentInfo `ci`,
/// the concatenated `certificates` and the SignerInfos `signers`.
fn signed_data_parts(
    digest_algorithms: &[Vec<u8>],
    ci: Vec<u8>,
    certificates: Vec<u8>,
    signers: Vec<u8>,
) -> Vec<u8> {
    seq(&[
        oid(cms::SIGNED_DATA),
        tlv(
            0xa0,
            &seq(&[
                vec![2, 1, 1],
                tlv(0x31, &digest_algorithms.concat()),
                ci,
                tlv(0xa0, &certificates),
                tlv(0x31, &signers),
            ]),
        ),
    ])
}
fn signed_data(id: &Identity, content: Vec<u8>, content_type: &[u8], signer: Vec<u8>) -> Vec<u8> {
    signed_data_extra(id, content, content_type, signer, vec![])
}
fn signed_data_extra(
    id: &Identity,
    content: Vec<u8>,
    content_type: &[u8],
    signer: Vec<u8>,
    extra: Vec<Vec<u8>>,
) -> Vec<u8> {
    let ci = seq(&[oid(content_type), tlv(0xa0, &content)]);
    let certificates = [
        vec![id.cert.to_der().unwrap(), id.root.to_der().unwrap()],
        extra,
    ]
    .concat()
    .concat();
    signed_data_parts(&[sha256_alg()], ci, certificates, signer)
}
fn base_pe(plus: bool) -> Vec<u8> {
    let mut bytes = vec![0; 1024];
    bytes[..2].copy_from_slice(b"MZ");
    bytes[0x3c..0x40].copy_from_slice(&128u32.to_le_bytes());
    bytes[128..132].copy_from_slice(b"PE\0\0");
    bytes[132..134].copy_from_slice(&0x8664u16.to_le_bytes());
    bytes[134..136].copy_from_slice(&1u16.to_le_bytes());
    let opt = 152;
    let opt_len = if plus { 240 } else { 224 };
    bytes[148..150].copy_from_slice(&(opt_len as u16).to_le_bytes());
    bytes[opt..opt + 2].copy_from_slice(&(if plus { 0x20bu16 } else { 0x10bu16 }).to_le_bytes());
    bytes[opt + 36..opt + 40].copy_from_slice(&512u32.to_le_bytes());
    bytes[opt + 60..opt + 64].copy_from_slice(&512u32.to_le_bytes());
    let num = opt + if plus { 108 } else { 92 };
    bytes[num..num + 4].copy_from_slice(&16u32.to_le_bytes());
    let section = opt + opt_len;
    bytes[section + 16..section + 20].copy_from_slice(&512u32.to_le_bytes());
    bytes[section + 20..section + 24].copy_from_slice(&512u32.to_le_bytes());
    bytes[512..].fill(0xab);
    bytes
}
fn attach(mut bytes: Vec<u8>, signature: &[u8], plus: bool) -> Vec<u8> {
    let directory = 152 + if plus { 144 } else { 128 };
    let start = bytes.len();
    let len = 8 + signature.len();
    let size = (len + 7) & !7;
    bytes[directory..directory + 4].copy_from_slice(&(start as u32).to_le_bytes());
    bytes[directory + 4..directory + 8].copy_from_slice(&(size as u32).to_le_bytes());
    bytes.extend((len as u32).to_le_bytes());
    bytes.extend([0, 2, 2, 0]);
    bytes.extend(signature);
    bytes.resize(start + size, 0);
    bytes
}
fn image_content(bytes: &[u8], plus: bool, pages: Option<Vec<u8>>) -> Vec<u8> {
    let d = 152 + if plus { 144 } else { 128 };
    let digest =
        crypto::Hash::Sha256.digest(&[&bytes[..216], &bytes[220..d], &bytes[d + 8..]].concat());
    let link = match pages {
        None => tlv(0xa2, &tlv(0x80, &[])),
        Some(pages) => {
            let hashes = tlv(
                0x31,
                &seq(&[
                    oid(&[43, 6, 1, 4, 1, 130, 55, 2, 3, 2]),
                    tlv(0x31, &tlv(4, &pages)),
                ]),
            );
            tlv(
                0xa1,
                &[
                    tlv(
                        4,
                        &[
                            0xa6, 0xb5, 0x86, 0xd5, 0xb4, 0xa1, 0x24, 0x66, 0xae, 5, 0xa2, 0x17,
                            0xda, 0x8e, 0x60, 0xd6,
                        ],
                    ),
                    tlv(4, &hashes),
                ]
                .concat(),
            )
        }
    };
    seq(&[
        seq(&[
            oid(&[43, 6, 1, 4, 1, 130, 55, 2, 1, 15]),
            seq(&[vec![3, 1, 0], tlv(0xa0, &link)]),
        ]),
        seq(&[sha256_alg(), tlv(4, &digest)]),
    ])
}
fn make_pe(plus: bool, pages: bool, nested: bool) -> Vec<u8> {
    sign_pe(base_pe(plus), plus, pages, nested)
}
fn sign_pe(base: Vec<u8>, plus: bool, pages: bool, nested: bool) -> Vec<u8> {
    let id = identity();
    let page_hashes = if pages {
        Some(
            pe::Pe::parse(&attach(base.clone(), &[0x30, 0], plus))
                .unwrap()
                .page_hashes(crypto::Hash::Sha256)
                .unwrap(),
        )
    } else {
        None
    };
    let content = image_content(&base, plus, page_hashes);
    let content_body = der::one(&content, 0x30).unwrap().body;
    let unsigned = if nested {
        let inner = signer_info(id, content_body, Some(cms::INDIRECT), vec![], vec![]);
        vec![attr(
            cms::NESTED,
            signed_data(id, content.clone(), cms::INDIRECT, inner),
        )]
    } else {
        vec![]
    };
    let si = signer_info(id, content_body, Some(cms::INDIRECT), vec![], unsigned);
    attach(base, &signed_data(id, content, cms::INDIRECT, si), plus)
}
fn opts(trust: Option<&TrustStore>, revocation: bool) -> VerifyOptions<'_> {
    VerifyOptions {
        trust,
        check_revocation: revocation,
        allow_sha1: false,
        require_critical_tsa_eku: false,
        allow_countersignature_content_type: false,
        now: NOW,
        signatures: crate::domain::SignaturePolicy::All,
    }
}
fn trust() -> TrustStore {
    let mut trust = TrustStore::default();
    trust.add_roots(&identity().root.to_der().unwrap()).unwrap();
    trust
}

#[test]
fn verifies_pe32_and_pe32plus_and_nested_signatures() {
    for plus in [false, true] {
        let reports = verify_pe(&make_pe(plus, false, true), &opts(Some(&trust()), false)).unwrap();
        assert_eq!(reports.verified().count(), 2);
        assert_eq!(reports.policy().trust, crate::domain::PolicyTrust::Roots);
        assert!(reports.verified().all(|r| r.path().is_some()));
        assert!(reports.signatures()[1].is_verified());
        assert_eq!(reports.signatures()[1].nested_depth(), 1);
    }
}
#[test]
fn validates_page_hashes_and_image_integrity() {
    let mut bytes = make_pe(true, true, false);
    verify_pe(&bytes, &opts(Some(&trust()), false)).unwrap();
    bytes[700] ^= 1;
    assert!(
        verify_pe(&bytes, &opts(None, false))
            .unwrap_err()
            .to_string()
            .contains("image digest mismatch")
    );
}
/// SHA-1 page hashes beside a SHA-256 image digest need `allow_sha1` too
/// (ALG-001).
#[test]
fn sha1_page_hashes_are_refused_unless_allowed() {
    let id = identity();
    let base = base_pe(true);
    let pages = pe::Pe::parse(&attach(base.clone(), &[0x30, 0], true))
        .unwrap()
        .page_hashes(crypto::Hash::Sha1)
        .unwrap();
    let mut content = image_content(&base, true, Some(pages));
    let sha256 = oid(&[43, 6, 1, 4, 1, 130, 55, 2, 3, 2]);
    let at = content.windows(sha256.len()).position(|one| one == sha256);
    content[at.unwrap() + sha256.len() - 1] = 1;
    let held = [id.cert.to_der().unwrap()];
    let signature = failure_certificates::signed_over(id, content, &held, vec![]);
    let file = attach(base, &signature, true);
    let mut options = opts(None, false);
    let error = verify_pe(&file, &options).unwrap_err().to_string();
    assert!(error.contains("SHA-1 page hashes"), "{error}");
    options.allow_sha1 = true;
    verify_pe(&file, &options).unwrap();
}
/// Every PE fixture has one section and one machine type.
#[test]
fn a_second_section_and_the_page_size_of_the_machine_are_read() {
    use crate::pe::Pe;
    let pe = make_pe(false, false, false);
    let u32_at = |at: usize| u32::from_le_bytes(pe[at..at + 4].try_into().unwrap());
    let header = u32_at(0x3c) as usize;
    let optional = usize::from(u16::from_le_bytes([pe[header + 20], pe[header + 21]]));
    let table = header + 24 + optional;
    let (size, start) = (u32_at(table + 16), u32_at(table + 20));
    assert!(size > 16);
    let split = |second: u32| {
        let mut image = pe.to_vec();
        image[header + 6] = 2;
        for (at, value) in [
            (table + 16, 16),
            (table + 40 + 16, size - 16),
            (table + 40 + 20, second),
        ] {
            image[at..at + 4].copy_from_slice(&value.to_le_bytes());
        }
        Pe::parse_inner(&image)
            .map(|_| ())
            .map_err(|e| e.to_string())
    };
    assert_eq!(split(start + 16), Ok(()));
    for overlap_or_gap in [start + 8, start + 24] {
        assert_eq!(
            split(overlap_or_gap),
            Err("unsupported overlapping or noncontiguous PE sections".to_owned())
        );
    }

    for (machine, page) in [
        (0x8664_u16, 4096),
        (0x200, 8192),
        (0x184, 8192),
        (0x284, 8192),
    ] {
        let mut image = pe.to_vec();
        image[header + 4..header + 6].copy_from_slice(&machine.to_le_bytes());
        assert_eq!(Pe::parse_inner(&image).unwrap().page_size, page);
    }
}

#[test]
fn checksum_is_excluded_but_section_data_is_not() {
    let mut bytes = make_pe(false, false, false);
    bytes[216..220].copy_from_slice(&[1, 2, 3, 4]);
    verify_pe(&bytes, &opts(None, false)).unwrap();
    bytes[900] ^= 1;
    assert!(verify_pe(&bytes, &opts(None, false)).is_err());
}
#[test]
fn rejects_signature_tampering_untrusted_and_expired_certificates() {
    let bytes = make_pe(true, false, false);
    assert!(verify_pe(&bytes, &opts(Some(&TrustStore::default()), false)).is_err());
    let store = trust();
    let mut options = opts(Some(&store), false);
    options.now += 20000;
    assert!(verify_pe(&bytes, &options).is_err());
    let mut bytes = bytes;
    let last = bytes.iter().rposition(|b| *b != 0).unwrap();
    bytes[last] ^= 1;
    assert!(verify_pe(&bytes, &opts(None, false)).is_err());
}
fn crl(revoked: bool, expired: bool) -> Vec<u8> {
    crl_listing(revoked, expired, 0)
}
/// [`crl`] with `others` more entries before the signer's, each for a serial
/// number no test certificate has.
fn crl_listing(revoked: bool, expired: bool, others: u32) -> Vec<u8> {
    use crate::x509_model::{CertificateList, RevokedCert, TbsCertList};
    use x509_cert::Version;
    let id = identity();
    let mut entries: Vec<RevokedCert> = (0..others)
        .map(|other| RevokedCert {
            serial_number: crate::x509_model::tests::listed(
                x509_cert::serial_number::SerialNumber::from(100_000 + other),
            ),
            revocation_date: tm(NOW - 50),
            crl_entry_extensions: None,
        })
        .collect();
    if revoked {
        entries.push(RevokedCert {
            serial_number: crate::x509_model::tests::listed(
                id.cert.tbs_certificate.serial_number.clone(),
            ),
            revocation_date: tm(NOW - 50),
            crl_entry_extensions: None,
        });
    }
    let algorithm = id.root.signature_algorithm.clone();
    let tbs = TbsCertList {
        version: Version::V2,
        signature: algorithm.clone(),
        issuer: id.root.tbs_certificate.subject.clone(),
        this_update: tm(NOW - 100),
        next_update: Some(tm(if expired { NOW - 1 } else { NOW + 1000 })),
        revoked_certificates: (!entries.is_empty()).then_some(entries),
        crl_extensions: Some(vec![crate::x509_model::Extension {
            extn_id: ::der::asn1::ObjectIdentifier::new_unwrap("2.5.29.20").into(),
            critical: false,
            extn_value: ::der::asn1::OctetString::new([2, 1, 1]).unwrap(),
        }]),
    };
    let sig: Signature = id.root_key.sign(&tbs.to_der().unwrap());
    CertificateList {
        tbs_cert_list: tbs,
        signature_algorithm: algorithm,
        signature: BitString::from_bytes(sig.to_der().as_bytes()).unwrap(),
    }
    .to_der()
    .unwrap()
}
/// CRL-065: a failure that names a CRL names it by digest, issuer and dates, so
/// its report grows with the entries that list the certificate, here one, and
/// not with the CRL's other entries. The CLI keeps 64 KiB for
/// a failure's report (LIMIT-007), and a CRL in full, its hex alone twice
/// its DER and its entries more again, passed that from 32 KiB of DER at
/// most, so the failure was reported as
/// `resource_limit_exceeded` (`failure_report_bytes`) in place of its own
/// code. Here the signer is revoked by a CRL of 3,001 entries, over 64 KiB
/// of DER, and the error holds the one entry that lists it.
#[test]
fn a_revocation_by_a_large_crl_is_reported_small() {
    let bytes = make_pe(true, false, false);
    let large = crl_listing(true, false, 3000);
    assert!(large.len() > 64 * 1024, "{}", large.len());
    let mut trust = trust();
    trust.add_crl(&large).unwrap();
    let error = verify_pe(&bytes, &opts(Some(&trust), true))
        .unwrap_err()
        .into_error();
    assert_eq!(error.code, crate::domain::ErrorCode::CertificateRevoked);
    assert_eq!(
        error.details()["crl"]["sha256"],
        crate::domain::hex(&crate::crypto::Hash::Sha256.digest(&large))
    );
    assert_eq!(error.details()["crl_entries"].as_array().unwrap().len(), 1);
    let report = serde_json::to_string(&error).unwrap();
    assert!(report.len() < 8 * 1024, "{}", report.len());
}
#[test]
fn crls_are_required_authenticated_fresh_and_enforced() {
    let bytes = make_pe(true, false, false);
    assert!(verify_pe(&bytes, &opts(Some(&trust()), true)).is_err());
    for (revoked, expired, valid) in [
        (false, false, true),
        (true, false, false),
        (false, true, false),
    ] {
        let mut trust = trust();
        trust.add_crl(&crl(revoked, expired)).unwrap();
        let result = verify_pe(&bytes, &opts(Some(&trust), true));
        assert_eq!(result.is_ok(), valid, "{result:?}");
    }
    let mut forged = crl(false, false);
    *forged.last_mut().unwrap() ^= 1;
    let mut trust = trust();
    trust.add_crl(&forged).unwrap();
    assert!(verify_pe(&bytes, &opts(Some(&trust), true)).is_err());
}
#[test]
fn truncated_and_malformed_files_never_panic() {
    let bytes = make_pe(true, false, false);
    for n in 0..bytes.len() {
        assert!(verify_pe(&bytes[..n], &opts(None, false)).is_err());
    }
    let mut overlap = bytes.clone();
    overlap[392 + 20..392 + 24].copy_from_slice(&4u32.to_le_bytes());
    assert!(verify_pe(&overlap, &opts(None, false)).is_err());
    let mut trailer = bytes;
    trailer.push(0);
    assert!(verify_pe(&trailer, &opts(None, false)).is_err());
}
#[test]
fn strict_der_rejects_indefinite_and_nonminimal_lengths() {
    for input in [
        &[0x30, 0x80][..],
        &[4, 0x81, 0][..],
        &[4, 0x82, 0, 0x80][..],
        &[4, 0xff][..],
    ] {
        assert!(der::take(&mut &input[..]).is_err());
    }
}

fn tsa_identity() -> Identity {
    let root = identity();
    let key = SigningKey::from_bytes((&[11u8; 32]).into()).unwrap();
    let mut builder = CertificateBuilder::new(
        Profile::Leaf {
            issuer: root.root.tbs_certificate.subject.clone(),
            enable_key_agreement: false,
            enable_key_encipherment: false,
        },
        SerialNumber::from(3u32),
        Validity {
            not_before: tm(NOW - 10000),
            not_after: tm(NOW + 10000),
        },
        Name::from_str("CN=rssig test TSA").unwrap(),
        SubjectPublicKeyInfo::from_key(*key.verifying_key()).unwrap(),
        &root.root_key,
    )
    .unwrap();
    builder
        .add_extension(&ExtendedKeyUsage(vec![
            ::der::asn1::ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.8"),
        ]))
        .unwrap();
    let cert = builder.build::<p256::ecdsa::DerSignature>().unwrap();
    Identity {
        key,
        cert,
        root: root.root.clone(),
        root_key: root.root_key.clone(),
    }
}
fn timestamped_pe(legacy: bool, bad_imprint: bool, wrong_eku: bool, time: u64) -> Vec<u8> {
    let id = identity();
    let tsa = tsa_identity();
    let tsa = if wrong_eku { id } else { &tsa };
    let base = base_pe(true);
    let content = image_content(&base, true, None);
    let content_body = der::one(&content, 0x30).unwrap().body;
    let si = signer_info(id, content_body, Some(cms::INDIRECT), vec![], vec![]);
    let parent = der::one(&si, 0x30).unwrap().children().unwrap()[5].body;
    let mut digest = crypto::Hash::Sha256.digest(parent);
    if bad_imprint {
        digest[0] ^= 1;
    }
    let timestamp = if legacy {
        attr(
            cms::COUNTERSIGN,
            signer_info(
                tsa,
                if bad_imprint { &digest } else { parent },
                None,
                vec![attr(&[42, 134, 72, 134, 247, 13, 1, 9, 5], utc_time(time))],
                vec![],
            ),
        )
    } else {
        let info = seq(&[
            vec![2, 1, 1],
            oid(&[42, 3, 4]),
            seq(&[sha256_alg(), tlv(4, &digest)]),
            vec![2, 1, 1],
            tm(time).to_der().unwrap(),
        ]);
        let ts = token_signer_info(tsa, &info, vec![], vec![]);
        attr(
            cms::RFC3161,
            signed_data(tsa, tlv(4, &info), cms::TST_INFO, ts),
        )
    };
    let si = signer_info(
        id,
        content_body,
        Some(cms::INDIRECT),
        vec![],
        vec![timestamp],
    );
    attach(
        base,
        &signed_data_extra(
            id,
            content,
            cms::INDIRECT,
            si,
            vec![tsa.cert.to_der().unwrap()],
        ),
        true,
    )
}
/// The `signatures_and_timestamps` budget (docs/verification-budgets.md), reached with one
/// SignerInfo per SignedData (CMS-017): a primary signature of
/// `base_pe(true)` carrying `nested` nested signatures, every one of them the
/// test publisher's over the same image with a PKCS#9 countersignature by the
/// test TSA, so each SignedData is two reports and one CMS object.
/// Thirty-two signatures are 64 reports (and, trusted, 64 path searches, the
/// signer's and the TSA's); the 33rd signature's own report is the 65th.
fn countersigned_signature(nested: usize) -> Vec<u8> {
    timestamped_signatures(nested, false)
}
/// LIMIT-003: `countersigned_signature`, but each
/// signature's timestamp is an RFC 3161 token by the test TSA, a SignedData
/// of its own. Thirty-two signatures are 64 reports; the 33rd signature's own
/// is the 65th.
fn rfc3161_signatures(nested: usize) -> Vec<u8> {
    timestamped_signatures(nested, true)
}
fn timestamped_signatures(nested: usize, rfc3161: bool) -> Vec<u8> {
    timestamped_with(nested, rfc3161, vec![])
}
/// `timestamped_signatures`, the primary carrying the nested signatures
/// `more` after its `nested` ones.
fn timestamped_with(nested: usize, rfc3161: bool, more: Vec<u8>) -> Vec<u8> {
    let id = identity();
    let tsa = tsa_identity();
    let base = base_pe(true);
    let content = image_content(&base, true, None);
    let body = der::one(&content, 0x30).unwrap().body;
    // RFC 6979 signing is deterministic, so the SignerInfo without unsigned
    // attributes ends with the signature the timestamp signs.
    let plain = signer_info(id, body, Some(cms::INDIRECT), vec![], vec![]);
    let parent = der::one(&plain, 0x30).unwrap().children().unwrap()[5]
        .body
        .to_vec();
    let timestamp = if rfc3161 {
        let info = seq(&[
            vec![2, 1, 1],
            oid(&[42, 3, 4]),
            seq(&[sha256_alg(), tlv(4, &crypto::Hash::Sha256.digest(&parent))]),
            vec![2, 1, 1],
            tm(NOW).to_der().unwrap(),
        ]);
        let token = token_signer_info(&tsa, &info, vec![], vec![]);
        // The token holds no certificates: the TSA's is the signature's own
        // (`verify_timestamp` adds those to the token's), which keeps each
        // signature small. Version 3, as RFC 5652 derives it (CMS-010).
        attr(
            cms::RFC3161,
            seq(&[
                oid(cms::SIGNED_DATA),
                tlv(
                    0xa0,
                    &seq(&[
                        vec![2, 1, 3],
                        tlv(0x31, &sha256_alg()),
                        seq(&[oid(cms::TST_INFO), tlv(0xa0, &tlv(4, &info))]),
                        tlv(0x31, &token),
                    ]),
                ),
            ]),
        )
    } else {
        attr(
            cms::COUNTERSIGN,
            signer_info(
                &tsa,
                &parent,
                None,
                vec![attr(&[42, 134, 72, 134, 247, 13, 1, 9, 5], utc_time(NOW))],
                vec![],
            ),
        )
    };
    let signature = |nested: Vec<Vec<u8>>| {
        let mut unsigned = [vec![timestamp.clone()], nested].concat();
        unsigned.sort();
        signed_data_extra(
            id,
            content.clone(),
            cms::INDIRECT,
            signer_info(id, body, Some(cms::INDIRECT), vec![], unsigned),
            vec![tsa.cert.to_der().unwrap()],
        )
    };
    if nested == 0 && more.is_empty() {
        return signature(vec![]);
    }
    let mut values: Vec<u8> = (0..nested).flat_map(|_| signature(vec![])).collect();
    values.extend(more);
    signature(vec![attr(cms::NESTED, values)])
}
/// LIMIT-003's files of many certificates: the test publisher's signature
/// over `base_pe(true)` whose SignedData holds its certificate, the test root and then
/// `others` OtherCertificateFormat choices (`[3]`, format 1.2.3.4, a NULL
/// value), which rssig carries as unverified choices (CMS-012).
fn signature_with_other_choices(others: usize) -> Vec<u8> {
    let id = identity();
    let base = base_pe(true);
    let content = image_content(&base, true, None);
    let body = der::one(&content, 0x30).unwrap().body;
    let other = tlv(0xa3, &[oid(&[42, 3, 4]), vec![5, 0]].concat());
    signed_data_extra(
        id,
        content.clone(),
        cms::INDIRECT,
        signer_info(id, body, Some(cms::INDIRECT), vec![], vec![]),
        vec![other; others],
    )
}
/// The files of 66 reports (LIMIT-003), 33 signatures each with a
/// countersignature or an RFC 3161 token, are refused by the count alone: they
/// verify once it allows them.
#[test]
fn timestamped_signatures_verify_below_the_count_of_reports() {
    use crate::verify::budget::{Budget, Counter};
    let store = trust();
    for (signatures, fixture) in [
        (
            countersigned_signature(32),
            include_bytes!("../../tests/fixtures/limit-reports-65.exe").as_slice(),
        ),
        (
            rfc3161_signatures(32),
            include_bytes!("../../tests/fixtures/limit-cms-objects-65.exe").as_slice(),
        ),
    ] {
        let file = attach(base_pe(true), &signatures, true);
        assert_eq!(file, fixture);
        let budget = Budget {
            signatures_and_timestamps: Counter::new("signatures_and_timestamps", 66),
            ..Budget::default()
        };
        let report = crate::verify::verify_inner_budget(
            &file,
            &opts(Some(&store), false),
            crate::format::Format::Pe,
            &budget,
        )
        .unwrap();
        assert_eq!(report.verified().count(), 33);
        assert!(report.verified().all(|s| s.timestamp().is_some()));
        assert_eq!(budget.tally.searches.get(), 66);
    }
}
#[test]
fn rfc3161_and_legacy_timestamps_authenticate_time_and_extend_validity() {
    let store = trust();
    for legacy in [false, true] {
        let bytes = timestamped_pe(legacy, false, false, NOW);
        let mut options = opts(Some(&store), false);
        options.now += 20000; // Both leaf and TSA certificates have expired now.
        let report = verify_pe(&bytes, &options).unwrap();
        let signature = report.signatures[0].result().unwrap();
        let timestamp = signature
            .timestamp()
            .map(|timestamp| timestamp.signing_time());
        assert_eq!(timestamp, Some(NOW));
        for bytes in [
            timestamped_pe(legacy, true, false, NOW),
            timestamped_pe(legacy, false, true, NOW),
            timestamped_pe(legacy, false, false, NOW + 50000),
        ] {
            assert!(verify_pe(&bytes, &options).is_err());
        }
    }
}

#[test]
fn rsa_pkcs1_signature_and_chain_use_rustcrypto() {
    use rand::SeedableRng;
    use rsa::pkcs1v15::{Signature as RsaSignature, SigningKey as RsaSigner};
    use signature::{Keypair, SignatureEncoding};
    let mut rng = rand::rngs::StdRng::seed_from_u64(42);
    let key = RsaSigner::<sha2::Sha256>::new(rsa::RsaPrivateKey::new(&mut rng, 2048).unwrap());
    let public = SubjectPublicKeyInfo::from_key(key.verifying_key()).unwrap();
    let valid = Validity {
        not_before: tm(NOW - 100),
        not_after: tm(NOW + 100),
    };
    let root = CertificateBuilder::new(
        Profile::Root,
        SerialNumber::from(1u32),
        valid,
        Name::from_str("CN=RSA test root").unwrap(),
        public.clone(),
        &key,
    )
    .unwrap()
    .build::<RsaSignature>()
    .unwrap();
    let mut builder = CertificateBuilder::new(
        Profile::Leaf {
            issuer: root.tbs_certificate.subject.clone(),
            enable_key_agreement: false,
            enable_key_encipherment: false,
        },
        SerialNumber::from(2u32),
        valid,
        Name::from_str("CN=RSA test signer").unwrap(),
        public,
        &key,
    )
    .unwrap();
    builder
        .add_extension(&ExtendedKeyUsage(vec![
            ::der::asn1::ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.3"),
        ]))
        .unwrap();
    let cert = builder.build::<RsaSignature>().unwrap();
    let base = base_pe(true);
    let content = image_content(&base, true, None);
    let mut attrs = [
        attr(&[42, 134, 72, 134, 247, 13, 1, 9, 3], oid(cms::INDIRECT)),
        attr(
            &[42, 134, 72, 134, 247, 13, 1, 9, 4],
            tlv(
                4,
                &crypto::Hash::Sha256.digest(der::one(&content, 0x30).unwrap().body),
            ),
        ),
    ];
    attrs.sort();
    let signature: RsaSignature = key.sign(&tlv(0x31, &attrs.concat()));
    let sid = seq(&[
        cert.tbs_certificate.issuer.to_der().unwrap(),
        cert.tbs_certificate.serial_number.to_der().unwrap(),
    ]);
    let si = seq(&[
        vec![2, 1, 1],
        sid,
        sha256_alg(),
        tlv(0xa0, &attrs.concat()),
        seq(&[oid(&[42, 134, 72, 134, 247, 13, 1, 1, 1]), vec![5, 0]]),
        tlv(4, &signature.to_vec()),
    ]);
    let ci = seq(&[oid(cms::INDIRECT), tlv(0xa0, &content)]);
    let sd = seq(&[
        oid(cms::SIGNED_DATA),
        tlv(
            0xa0,
            &seq(&[
                vec![2, 1, 1],
                tlv(0x31, &sha256_alg()),
                ci,
                tlv(
                    0xa0,
                    &[cert.to_der().unwrap(), root.to_der().unwrap()].concat(),
                ),
                tlv(0x31, &si),
            ]),
        ),
    ]);
    let bytes = attach(base, &sd, true);
    let mut store = TrustStore::default();
    store.add_roots(&root.to_der().unwrap()).unwrap();
    assert!(verify_pe(&bytes, &opts(Some(&store), false)).is_ok());
    // Exercise the other advertised RSA digest algorithms directly.
    for (hash, alg, sig) in [
        (crypto::Hash::Sha384, 12, {
            let k = RsaSigner::<sha2::Sha384>::new(key.as_ref().clone());
            let s: RsaSignature = k.sign(b"message");
            s.to_vec()
        }),
        (crypto::Hash::Sha512, 13, {
            let k = RsaSigner::<sha2::Sha512>::new(key.as_ref().clone());
            let s: RsaSignature = k.sign(b"message");
            s.to_vec()
        }),
    ] {
        crypto::verify_spki(
            &cert
                .tbs_certificate
                .subject_public_key_info
                .to_der()
                .unwrap(),
            hash,
            &[42, 134, 72, 134, 247, 13, 1, 1, alg],
            b"message",
            &sig,
        )
        .unwrap();
    }
}

/// The fixture generators `regenerate_cli_fixtures` runs, in order, each
/// named; each reads only the files of those before it (`generate`). A
/// maintenance run of one (`regenerate`) builds those before it first.
const CLI_GENERATORS: &[(&str, Generator)] = &[
    ("timestamp_structure::write", timestamp_structure::write),
    ("validation_time::write", validation_time::write),
    ("fixture_faults::write", fixture_faults::write),
    ("crl_fetch_fixtures::write", crl_fetch_fixtures::write),
    ("cms_audit::write", cms_audit::write),
    (
        "cms_audit::write_attribute_multiplicity",
        cms_audit::write_attribute_multiplicity,
    ),
    (
        "cms_audit::write_countersignature_content_type",
        cms_audit::write_countersignature_content_type,
    ),
    (
        "cms_audit::write_countersignature_signing_time",
        cms_audit::write_countersignature_signing_time,
    ),
    (
        "cms_audit::write_attribute_placement",
        cms_audit::write_attribute_placement,
    ),
    (
        "cms_audit::write_guarded_attributes",
        cms_audit::write_guarded_attributes,
    ),
    ("signing_certificates::write", signing_certificates::write),
    ("cms_audit::write_signed_set", cms_audit::write_signed_set),
    (
        "cms_audit::write_attribute_order",
        cms_audit::write_attribute_order,
    ),
    ("signer_selection::write", signer_selection::write),
    ("crl_applicability::write", crl_applicability::write),
    ("signature_policy::write", signature_policy::write),
    ("rsa_key_sizes::write", rsa_key_sizes::write),
    (
        "rdp_fixtures::write_eku_retry_fixtures",
        rdp_fixtures::write_eku_retry_fixtures,
    ),
    ("certificate_paths::write", certificate_paths::write),
    ("crl_signer_fixtures::write", crl_signer_fixtures::write),
    ("write_core_fixtures", write_core_fixtures),
    ("certificate_choices::write", certificate_choices::write),
    (
        "noncanonical_certificates::write",
        noncanonical_certificates::write,
    ),
    ("universal_names::write", universal_names::write),
    ("issuer_names::write", issuer_names::write),
    ("reference_differences::write", reference_differences::write),
    (
        "path_limit_certificates::write",
        path_limit_certificates::write,
    ),
    ("msi_fixtures::write", msi_fixtures::write),
    ("cab_fixtures::write", cab_fixtures::write),
    ("signer_views::write", signer_views::write),
    ("msp_fixtures::write", msp_fixtures::write),
    ("navx_fixtures::write", navx_fixtures::write),
    ("powershell_fixtures::write", powershell_fixtures::write),
    ("psxml_fixtures::write", psxml_fixtures::write),
    ("rdp_fixtures::write", rdp_fixtures::write),
    ("wsh_fixtures::write", wsh_fixtures::write),
    ("digest_algorithms::write", digest_algorithms::write),
    ("sha1_digests::write", sha1_digests::write),
    ("trust_loading::write", trust_loading::write),
    ("catalog_fixtures::write", catalog_fixtures::write),
    // Last but the seeds' generator, as they read committed jsign-signed
    // fixtures, so that a run of a generator before them does not need those
    // (a run of the AppX one still builds the MSP mutation first).
    (
        "msp_fixtures::write_jsign_mutation",
        msp_fixtures::write_jsign_mutation,
    ),
    ("appx_fixtures::write", appx_fixtures::write),
    // After every format's generator, whose recipes it signs with a
    // SignedData of another version (CMS-010).
    ("signed_data_version::write", signed_data_version::write),
    ("certificate_limits::write", certificate_limits::write),
    ("error_certificates::write", error_certificates::write),
    ("xml_shapes::write", xml_shapes::write),
    (
        "catalog_fixtures::write_listing",
        catalog_fixtures::write_listing,
    ),
    // Last of all: it verifies every committed fixture, so it reads the
    // files of every generator before it.
    ("tsa_name_seeds::write", tsa_name_seeds::write),
];

/// Explicit maintenance command; never runs during ordinary tests. It writes
/// every generator's files, and fails before writing any when two
/// generators build one name.
#[test]
#[ignore = "regenerates committed binary fixtures; run explicitly and review the diff"]
fn regenerate_cli_fixtures() {
    generated_fixtures::write_generated(CLI_GENERATORS);
}

/// Explicit maintenance run of the generator `name` in `CLI_GENERATORS`: it
/// writes that generator's files only, after building those of the
/// generators before it, which it may read.
fn regenerate(name: &str) {
    generated_fixtures::write_generated_one(CLI_GENERATORS, name);
}

/// Explicit maintenance run of the PE fixtures, roots and CRLs built here.
#[test]
#[ignore = "regenerates committed binary fixtures; run explicitly and review the diff"]
fn regenerate_core_fixtures() {
    regenerate("write_core_fixtures");
}

/// An ignored maintenance test `regenerate_<name>` in the engine's sources:
/// its source path relative to the package, its `<name>`, and the generator
/// it runs, none for `regenerate_cli_fixtures`, which runs them all.
struct MaintenanceTest {
    path: String,
    name: String,
    generator: Option<String>,
}

/// Every maintenance test in the engine's sources, each checked to be
/// `#[ignore]`d and to run one generator by a literal name. The sources are
/// read as rustfmt lays them out: each maintenance test a top-level function
/// ending in a `}` at a line start, its attributes on the lines above. A test
/// laid out otherwise fails here rather than passing unchecked. Read once per
/// test run.
fn maintenance_tests() -> &'static [MaintenanceTest] {
    static TESTS: OnceLock<Vec<MaintenanceTest>> = OnceLock::new();
    TESTS.get_or_init(read_maintenance_tests)
}

fn read_maintenance_tests() -> Vec<MaintenanceTest> {
    // Split so this function's own source does not match.
    let (call, test) = (concat!("regenerate", "(\""), concat!("fn regenerate", "_"));
    let mut found = Vec::new();
    for (path, text) in generated_fixtures::rust_sources() {
        let mut chunks = text.split(test);
        let mut before = chunks.next().unwrap();
        for chunk in chunks {
            let name = &chunk[..chunk.find('(').expect("a parameter list")];
            let end = chunk.find("\n}").unwrap_or_else(|| {
                panic!("{path}: regenerate_{name} has no closing brace at a line start")
            });
            let body = &chunk[..end];
            // Ignored, so the ordinary suite never writes fixtures: one of the
            // attributes and comments right above it is `#[ignore`.
            let ignored = before
                .trim_end()
                .lines()
                .rev()
                .map(str::trim_start)
                .take_while(|line| line.starts_with("#[") || line.starts_with("//"))
                .any(|line| line.starts_with("#[ignore"));
            assert!(ignored, "{path}: regenerate_{name} is not #[ignore]d");
            before = chunk;
            let generator = if name == "cli_fixtures" {
                assert!(
                    body.contains(concat!("write_generated", "(CLI_GENERATORS)")),
                    "{body}"
                );
                None
            } else {
                // Exactly one run.
                let runs_in: Vec<&str> = body
                    .split(call)
                    .skip(1)
                    .map(|run| &run[..run.find('"').expect("a closing quote")])
                    .collect();
                assert_eq!(runs_in.len(), 1, "{path}: regenerate_{name}");
                Some(runs_in[0].to_owned())
            };
            found.push(MaintenanceTest {
                path: path.clone(),
                name: name.to_owned(),
                generator,
            });
        }
    }
    found
}

/// Each name in `CLI_GENERATORS` is distinct, and is run by exactly one
/// maintenance test (`regenerate`), which names a listed generator, so
/// `cargo test` fails on a name only an ignored test would otherwise find
/// wrong, and each generator has one test the manifest can name.
#[test]
fn every_maintenance_run_names_one_listed_generator() {
    let listed: Vec<&str> = CLI_GENERATORS.iter().map(|(name, _)| *name).collect();
    let distinct: std::collections::BTreeSet<&str> = listed.iter().copied().collect();
    assert_eq!(distinct.len(), listed.len(), "{listed:?}");
    let tests = maintenance_tests();
    let mut runs = std::collections::BTreeMap::<&str, Vec<&str>>::new();
    for test in tests {
        if let Some(generator) = &test.generator {
            assert!(
                distinct.contains(generator.as_str()),
                "{}: {generator}",
                test.path
            );
            runs.entry(generator).or_default().push(&test.name);
        }
    }
    for generator in &listed {
        assert_eq!(
            runs.get(generator).map_or(0, Vec::len),
            1,
            "maintenance tests of {generator}: {:?}",
            runs.get(generator)
        );
    }
    let (call, test) = (concat!("regenerate", "(\""), concat!("fn regenerate", "_"));
    for (path, text) in generated_fixtures::rust_sources() {
        let runs = tests
            .iter()
            .filter(|t| t.path == path && t.generator.is_some())
            .count();
        // No run outside a maintenance test, nor one whose name is not a
        // literal: every call of `regenerate` is a checked one.
        assert_eq!(text.matches(call).count(), runs, "{path}");
        let definition = usize::from(path == "src/tests.rs");
        assert_eq!(
            text.matches(concat!("regenerate", "(")).count(),
            runs + definition,
            "{path}"
        );
        // Nor a write but through `regenerate` and `regenerate_cli_fixtures`.
        for writer in [
            concat!("write_generated_one", "("),
            concat!("write_generated", "("),
        ] {
            let expected = match path.as_str() {
                // The definition, and the one call.
                "src/tests/generated_fixtures.rs" | "src/tests.rs" => 1,
                _ => 0,
            };
            assert_eq!(text.matches(writer).count(), expected, "{path}: {writer}");
        }
    }
    let names: Vec<&str> = tests.iter().map(|t| t.name.as_str()).collect();
    assert!(names.contains(&"cli_fixtures"), "{names:?}");
    // No source calls a maintenance test: only its definition names it.
    let sources = generated_fixtures::rust_sources();
    for name in &names {
        let named = format!("{}{name}(", &test[3..]);
        let count: usize = sources
            .iter()
            .map(|(_, text)| text.matches(&named).count())
            .sum();
        assert_eq!(count, 1, "regenerate_{name}");
    }
}

/// Each generator in `CLI_GENERATORS`, in order, with the files it builds,
/// built once per test run (`generate_each`) and shared by the tests that
/// need them.
fn cli_generator_files() -> &'static [(String, Files)] {
    static FILES: OnceLock<Vec<(String, Files)>> = OnceLock::new();
    FILES.get_or_init(|| {
        let mut each = Vec::new();
        generated_fixtures::generate_each(CLI_GENERATORS, |generator, files, _| {
            each.push((generator.to_owned(), files.clone()));
        });
        each
    })
}

/// Every listed generator builds in the ordinary suite, so a name two of them
/// build, a file read before a generator builds it, or a committed input a
/// generator builds fails `cargo test`, not only the next maintenance run.
#[test]
fn cli_generators_build_distinct_files() {
    assert_eq!(cli_generator_files().len(), CLI_GENERATORS.len());
    assert!(
        cli_generator_files()
            .iter()
            .all(|(_, files)| !files.is_empty())
    );
}

/// The fixture-name prefixes a generator owns: every manifest file with one
/// is that generator's (`assert_committed_files_match`). Generators not
/// named here own none.
const OWNED_PREFIXES: &[(&str, &[&str])] = &[
    ("timestamp_structure::write", &["tsa-"]),
    ("tsa_name_seeds::write", &[tsa_name_seeds::PREFIX]),
    ("validation_time::write", &["time-"]),
    ("signature_policy::write", &["policy-"]),
    ("rsa_key_sizes::write", &["alg-rsa-"]),
    (
        "certificate_paths::write",
        &["path-", "good-path-", "bad-path-", "crl-path-"],
    ),
];

/// The committed fixtures signed outside the repository, by jsign, signtool,
/// nfedera/rdpsign, RAWeb or Azure Virtual Desktop, whose bytes no generator
/// can build.
const SIGNED_OUTSIDE: &[&str] = &[
    "appx-independent-jsign.msix",
    "appx-independent-signtool.msix",
    "appxbundle-independent-jsign.msixbundle",
    "cab-independent-jsign.cab",
    "msi-independent-jsign.msi",
    "msi-independent-signtool.msi",
    "msp-independent-jsign.msp",
    "navx-independent-jsign.navx",
    "powershell-independent-jsign-utf16be.ps1",
    "powershell-independent-jsign-utf16le.ps1",
    "powershell-independent-jsign.ps1",
    "psxml-independent-jsign-ascii.ps1xml",
    "psxml-independent-jsign-utf16be.ps1xml",
    "psxml-independent-jsign-utf16le.ps1xml",
    "psxml-independent-jsign-utf8-bom.ps1xml",
    "psxml-independent-jsign-windows1252.ps1xml",
    "rdp-independent-azure-virtual-desktop.rdp",
    "rdp-independent-nfedera.rdp",
    "rdp-independent-raweb.rdp",
    "wsh-independent-jsign-utf8-bom.js",
    "wsh-independent-jsign-utf8-bom.vbs",
    "wsh-independent-jsign-utf8-bom.wsf",
    "wsh-independent-jsign.js",
    "wsh-independent-jsign.jse",
    "wsh-independent-jsign.vbe",
    "wsh-independent-jsign.vbs",
    "wsh-independent-jsign-package.wsf",
    "wsh-independent-jsign.wsf",
];

/// The committed fixtures made by hand, written directly or derived from
/// generated ones or from those signed outside the repository, which no
/// listed generator builds yet; TEST-T029 builds each in a generator, as
/// `msp_fixtures::write_jsign_mutation` builds its mutation.
const HAND_DERIVED: &[&str] = &[
    "bad-appx-independent-payload.msix",
    "bad-appxbundle-independent-payload.msixbundle",
    "bad-cab-independent-digest.cab",
    "bad-cms-eoc-parameter.der",
    "bad-navx-independent-digest.navx",
    "bad-pe-certificate-range.exe",
    "bad-pe-gap-overlay-digest.exe",
    "bad-pe-header-offset.exe",
    "bad-powershell-independent-digest.ps1",
    "bad-psxml-independent-digest.ps1xml",
    "bad-rdp-azure-virtual-desktop-setting.rdp",
    "bad-rdp-independent-setting.rdp",
    "bad-wsh-independent-digest-utf8-bom.js",
    "bad-wsh-independent-digest-utf8-bom.vbs",
    "bad-wsh-independent-digest-utf8-bom.wsf",
    "bad-wsh-independent-digest.js",
    "bad-wsh-independent-digest.jse",
    "bad-wsh-independent-digest.vbe",
    "bad-wsh-independent-digest.vbs",
    "bad-wsh-independent-digest.wsf",
    "cli-missing-files.json",
    "good-rdp-independent-unsigned-change.rdp",
    "limit-depth-8.exe",
    "limit-depth-9-malformed.exe",
    "limit-rdp-searches-32.rdp",
    "limit-rdp-searches-33.rdp",
    "limit-wide-64.exe",
    "pe-008-65-entries.exe",
];

/// Each committed fixture a listed generator builds holds exactly what it
/// builds, and the manifest attributes it to that generator's one
/// maintenance test (`assert_committed_files_match`), so a change to a
/// generator fails here until its fixtures are regenerated and reviewed. Every
/// other manifest fixture is listed, in `SIGNED_OUTSIDE` or `HAND_DERIVED`,
/// so none, a `crl-` file or any other, escapes the comparison by being
/// attributed to no generator, or to one that does not build it.
#[test]
fn committed_fixtures_match_their_generators() {
    let tests = maintenance_tests();
    let manifest = generated_fixtures::manifest();
    let mut built = std::collections::BTreeSet::new();
    // Every generator is compared, each printing its own failure, so one
    // run names every generator whose fixtures need regenerating.
    let mut failed = Vec::new();
    for (generator, files) in cli_generator_files() {
        let test = tests
            .iter()
            .find(|t| t.generator.as_ref() == Some(generator))
            .unwrap_or_else(|| panic!("{generator} has no maintenance test"));
        let owned = OWNED_PREFIXES
            .iter()
            .find(|(name, _)| name == generator)
            .map_or(&[][..], |(_, prefixes)| prefixes);
        let compared = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            assert_committed_files_match(
                &manifest,
                &format!("engine/{}::regenerate_{}", test.path, test.name),
                owned,
                files,
            )
        }));
        if compared.is_err() {
            failed.push(generator.as_str());
        }
        built.extend(files.keys().map(String::as_str));
    }
    assert_eq!(
        failed,
        Vec::<&str>::new(),
        "generators whose committed fixtures do not match, each reported above"
    );
    let owners: std::collections::BTreeSet<&str> =
        OWNED_PREFIXES.iter().map(|(name, _)| *name).collect();
    assert_eq!(
        owners.len(),
        OWNED_PREFIXES.len(),
        "a generator listed twice"
    );
    for (generator, _) in OWNED_PREFIXES {
        assert!(
            CLI_GENERATORS.iter().any(|(name, _)| name == generator),
            "{generator} is not a listed generator"
        );
    }
    let mut not_built: Vec<&str> = manifest["artifacts"]
        .as_array()
        .unwrap()
        .iter()
        .map(generated_fixtures::file)
        .filter(|file| !built.contains(file))
        .collect();
    not_built.sort_unstable();
    let mut listed: Vec<&str> = SIGNED_OUTSIDE.iter().chain(HAND_DERIVED).copied().collect();
    listed.sort_unstable();
    assert_eq!(
        not_built, listed,
        "manifest fixtures no listed generator builds, then those SIGNED_OUTSIDE and \
         HAND_DERIVED list"
    );
}

/// The PE fixtures, roots and CRLs built here rather than in a module.
fn write_core_fixtures(out: &mut Generated) {
    let mut write = |name: &str, bytes: &[u8]| out.put(name, bytes);
    let good = make_pe(true, false, false);
    let mutate_oid = |needle: &[u8]| {
        let mut bytes = good.clone();
        let at = bytes
            .windows(needle.len())
            .rposition(|w| w == needle)
            .unwrap();
        bytes[at + needle.len() - 1] = 127;
        bytes
    };
    write(
        "unsupported-signature-algorithm.exe",
        &mutate_oid(&[6, 8, 42, 134, 72, 206, 61, 4, 3, 2]),
    );
    write(
        "unsupported-digest-algorithm.exe",
        &mutate_oid(&[6, 9, 96, 134, 72, 1, 101, 3, 4, 2, 1]),
    );
    let length = u32::from_le_bytes(good[1024..1028].try_into().unwrap()) as usize;
    let mut payload = good[1032..1024 + length].to_vec();
    payload.push(1);
    write(
        "bad-certificate-payload.exe",
        &attach(base_pe(true), &payload, true),
    );
    write("good-pe32.exe", &make_pe(false, false, false));
    write("good-pe64.exe", &good);
    write(
        "limit-reports-64.exe",
        &attach(base_pe(true), &countersigned_signature(31), true),
    );
    // The 65th report is the 33rd signature's own: a PE has one
    // certificate-table entry (PE-008) holding one SignerInfo (CMS-017), so
    // every report is that primary's or its nested signatures'.
    write(
        "limit-reports-65.exe",
        &attach(base_pe(true), &countersigned_signature(32), true),
    );
    // LIMIT-003's `signatures_and_timestamps`: a countersigned primary takes two, and each
    // nested signature `any` sets aside whole one, so 62 verify and the 63rd
    // is refused; those of two SignerInfos are CMS-017's.
    for (kind, nested) in [
        ("unparsable", set_aside_figures::Kind::Empty),
        ("two-signers", set_aside_figures::Kind::TwoSigners),
    ] {
        for count in [62, 63] {
            let signature = timestamped_with(0, false, nested.der().repeat(count));
            write(
                &format!("limit-set-aside-{kind}-{count}.exe"),
                &attach(base_pe(true), &signature, true),
            );
        }
    }
    // LIMIT-003: 32 signatures, each with an RFC 3161 token, are 64 reports
    // and verify; with 33, the 33rd signature's own is the 65th.
    write(
        "limit-cms-objects-64.exe",
        &attach(base_pe(true), &rfc3161_signatures(31), true),
    );
    write(
        "limit-cms-objects-65.exe",
        &attach(base_pe(true), &rfc3161_signatures(32), true),
    );
    // LIMIT-003: 256 and 257 certificate choices verify, as nothing counts
    // them.
    write(
        "limit-certificates-256.exe",
        &attach(base_pe(true), &signature_with_other_choices(254), true),
    );
    write(
        "limit-certificates-257.exe",
        &attach(base_pe(true), &signature_with_other_choices(255), true),
    );
    let parsed = crate::parse::Pe::parse(&good).unwrap();
    let cms = parsed.signature().unwrap();
    write("parse-attached-cms.der", cms);
    write("parse-truncated-cms.der", &cms[..cms.len() - 1]);
    let needle = [6, 9, 96, 134, 72, 1, 101, 3, 4, 2, 1];
    let at = good
        .windows(needle.len())
        .position(|w| w == needle)
        .unwrap();
    let mut unknown_digest = good.clone();
    unknown_digest[at + needle.len() - 1] = 127;
    write("parse-unknown-digest.exe", &unknown_digest);
    write("good-intermediate.exe", &intermediate_pe(false));
    write("bad-ca-key-usage.exe", &intermediate_pe(true));
    write("good-page-hashes.exe", &make_pe(true, true, false));
    write("good-nested.exe", &make_pe(true, false, true));
    write(
        "good-rfc3161.exe",
        &timestamped_pe(false, false, false, NOW),
    );
    write(
        "good-countersignature.exe",
        &timestamped_pe(true, false, false, NOW),
    );
    write(
        "bad-timestamp-imprint.exe",
        &timestamped_pe(false, true, false, NOW),
    );
    write(
        "bad-timestamp-eku.exe",
        &timestamped_pe(false, false, true, NOW),
    );
    write(
        "bad-future-timestamp.exe",
        &timestamped_pe(false, false, false, NOW + 50000),
    );
    let mut modified = good.clone();
    modified[700] ^= 1;
    write("bad-image-digest.exe", &modified);
    let mut modified = good.clone();
    let end = modified.iter().rposition(|b| *b != 0).unwrap();
    modified[end] ^= 1;
    write("bad-cms-signature.exe", &modified);
    let mut modified = good.clone();
    modified[216..220].copy_from_slice(&[1, 2, 3, 4]);
    write("good-modified-checksum.exe", &modified);
    let mut modified = good.clone();
    modified.push(0);
    write("bad-trailing-data.exe", &modified);
    write("bad-truncated.exe", &good[..200]);
    write("unsigned.exe", &base_pe(true));
    write("not-pe.bin", b"not a Windows executable\n");
    write("root.der", &identity().root.to_der().unwrap());
    write("good.crl", &crl(false, false));
    write("revoked.crl", &crl(true, false));
    write("expired.crl", &crl(false, true));
    let mut forged = crl(false, false);
    *forged.last_mut().unwrap() ^= 1;
    write("forged.crl", &forged);
    let key = SigningKey::from_bytes((&[13u8; 32]).into()).unwrap();
    let root = CertificateBuilder::new(
        Profile::Root,
        SerialNumber::from(1u32),
        Validity {
            not_before: tm(NOW - 10000),
            not_after: tm(NOW + 10000),
        },
        Name::from_str("CN=unrelated test root").unwrap(),
        SubjectPublicKeyInfo::from_key(*key.verifying_key()).unwrap(),
        &key,
    )
    .unwrap()
    .build::<p256::ecdsa::DerSignature>()
    .unwrap();
    write("unrelated-root.der", &root.to_der().unwrap());
    // A valid CMS signature containing deliberately wrong page hashes.
    let base = base_pe(true);
    let content = image_content(&base, true, Some(vec![0; 72]));
    let si = signer_info(
        identity(),
        der::one(&content, 0x30).unwrap().body,
        Some(cms::INDIRECT),
        vec![],
        vec![],
    );
    write(
        "bad-page-hashes.exe",
        &attach(
            base,
            &signed_data(identity(), content, cms::INDIRECT, si),
            true,
        ),
    );
}

fn intermediate_pe(bad_key_usage: bool) -> Vec<u8> {
    use x509_cert::ext::pkix::{KeyUsage, KeyUsages};
    let id = identity();
    let ca_key = SigningKey::from_bytes((&[15u8; 32]).into()).unwrap();
    let name = Name::from_str("CN=rssig intermediate").unwrap();
    let validity = Validity {
        not_before: tm(NOW - 10000),
        not_after: tm(NOW + 10000),
    };
    let mut ca = CertificateBuilder::new(
        Profile::SubCA {
            issuer: id.root.tbs_certificate.subject.clone(),
            path_len_constraint: Some(0),
        },
        SerialNumber::from(4u32),
        validity,
        name.clone(),
        SubjectPublicKeyInfo::from_key(*ca_key.verifying_key()).unwrap(),
        &id.root_key,
    )
    .unwrap()
    .build::<p256::ecdsa::DerSignature>()
    .unwrap();
    if bad_key_usage {
        let ku = ca
            .tbs_certificate
            .extensions
            .as_mut()
            .unwrap()
            .iter_mut()
            .find(|ext| ext.extn_id.to_string() == "2.5.29.15")
            .unwrap();
        ku.extn_value = ::der::asn1::OctetString::new(
            KeyUsage(KeyUsages::DigitalSignature.into())
                .to_der()
                .unwrap(),
        )
        .unwrap();
        let sig: Signature = id.root_key.sign(&ca.tbs_certificate.to_der().unwrap());
        ca.signature = BitString::from_bytes(sig.to_der().as_bytes()).unwrap();
    }
    let mut builder = CertificateBuilder::new(
        Profile::Leaf {
            issuer: name,
            enable_key_agreement: false,
            enable_key_encipherment: false,
        },
        SerialNumber::from(5u32),
        validity,
        id.cert.tbs_certificate.subject.clone(),
        id.cert.tbs_certificate.subject_public_key_info.clone(),
        &ca_key,
    )
    .unwrap();
    builder
        .add_extension(&ExtendedKeyUsage(vec![
            ::der::asn1::ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.3"),
        ]))
        .unwrap();
    let cert = builder.build::<p256::ecdsa::DerSignature>().unwrap();
    let publisher = Identity {
        key: id.key.clone(),
        cert,
        root: ca,
        root_key: ca_key,
    };
    let base = base_pe(true);
    let content = image_content(&base, true, None);
    let si = signer_info(
        &publisher,
        der::one(&content, 0x30).unwrap().body,
        Some(cms::INDIRECT),
        vec![],
        vec![],
    );
    attach(
        base,
        &signed_data(&publisher, content, cms::INDIRECT, si),
        true,
    )
}

fn assert_problem(value: &serde_json::Value, code: &str) {
    assert_eq!(
        value["type"],
        format!("https://github.com/goatwu1993/rssig/blob/main/docs/problems.md#{code}")
    );
    assert!(value["title"].as_str().is_some_and(|s| !s.is_empty()));
    assert!(value["detail"].as_str().is_some_and(|s| !s.is_empty()));
    assert!(
        value.get("status").is_none(),
        "CLI exit codes are not HTTP statuses"
    );
}

#[test]
fn problem_details_preserve_typed_causes_and_roundtrip() {
    use crate::domain::{ErrorCode, Stage, VerificationError};
    let original = VerificationError::new(
        ErrorCode::ImageDigestMismatch,
        Stage::ImageDigest,
        "PE image digest mismatch",
    )
    .detail(
        "digest",
        serde_json::json!({"expected": "b", "computed": "a"}),
    );
    let error = VerificationError::from_internal(
        anyhow::Error::new(original).context("verifying signed image"),
        ErrorCode::InternalError,
        Stage::Input,
    );
    let value = serde_json::to_value(&error).unwrap();
    assert_problem(&value, "image_digest_mismatch");
    assert_eq!(value["title"], "PE image digest mismatch");
    assert_eq!(value["detail"], value["message"]);
    assert_eq!(value["causes"][0], "verifying signed image");
    assert_eq!(value["details"]["digest"]["computed"], "a");
    let roundtrip: VerificationError = serde_json::from_value(value.clone()).unwrap();
    assert_eq!(serde_json::to_value(roundtrip).unwrap(), value);
    let different = VerificationError::new(
        ErrorCode::ImageDigestMismatch,
        Stage::ImageDigest,
        "A different image has a digest mismatch",
    );
    assert_eq!(error.problem.type_uri, different.problem.type_uri);
    assert_eq!(error.problem.title, different.problem.title);
    assert_ne!(error.problem.detail, different.problem.detail);
}

/// A second conversion, as at a public `verify_*` boundary, keeps the causes
/// the first reported and puts the contexts added since in front (CLI-T004).
#[test]
fn converting_again_keeps_the_causes_an_earlier_conversion_reported() {
    use crate::domain::{ErrorCode, Stage, VerificationError};
    let convert =
        |error| VerificationError::from_internal(error, ErrorCode::InternalError, Stage::Input);
    let inner = anyhow::anyhow!("root cause").context("inner context");
    let once = convert(inner);
    assert_eq!(once.causes, vec!["inner context", "root cause"]);
    // Converted again with nothing added: the same causes.
    let twice = convert(anyhow::Error::new(once.clone()));
    assert_eq!(twice.causes, once.causes);
    assert_eq!(twice.message, once.message);
    // Contexts added between the conversions come first.
    let wrapped = convert(anyhow::Error::new(once.clone()).context("outer"));
    assert_eq!(wrapped.causes, vec!["outer", "inner context", "root cause"]);
    assert_eq!(wrapped.code, once.code);
    assert_eq!(wrapped.message, once.message);
    // A typed error no conversion has reported yet ends in its message.
    let fresh = VerificationError::new(ErrorCode::InvalidSignature, Stage::Cms, "fresh");
    // `from_internal` stops at a typed error: it has no source to walk.
    assert!(std::error::Error::source(&fresh).is_none());
    let reported = convert(anyhow::Error::new(fresh).context("outer"));
    assert_eq!(reported.causes, vec!["outer", "fresh"]);
}

/// `Retrieval` rewords a `limit()` error before recording it. The new text
/// is the error's `message` and its `detail` alike, as for every emitted
/// error, and a cause a conversion recorded from the old message follows it;
/// code, stage and details stay (CRL-T060).
#[cfg(feature = "retrieval")]
#[test]
fn rewording_an_error_keeps_its_detail_and_recorded_cause_in_step() {
    use crate::domain::{ErrorCode, Stage, VerificationError};
    let limit = crate::retrieval::limit("r", 1, 1, 1);
    // Built directly: no conversion has recorded a cause.
    assert!(limit.causes.is_empty());
    let reworded = limit.clone().with_message("not tried");
    assert_eq!(reworded.message, "not tried");
    assert_eq!(reworded.problem.detail, "not tried");
    assert!(reworded.causes.is_empty());
    assert_eq!(reworded.code, limit.code);
    assert_eq!(reworded.stage, limit.stage);
    assert_eq!(reworded.details(), limit.details());
    assert_eq!(reworded.problem.type_uri, limit.problem.type_uri);
    assert_eq!(reworded.problem.title, limit.problem.title);
    // A conversion records the message as the last cause, under the
    // contexts above it: that cause is reworded, the contexts are not.
    let convert = |error: anyhow::Error| {
        VerificationError::from_internal(error, ErrorCode::InternalError, Stage::Input)
    };
    let converted = convert(anyhow::Error::new(limit.clone()).context("outer"));
    assert_eq!(
        converted.causes,
        vec!["outer", "CRL retrieval budget exhausted"]
    );
    let reworded = converted.with_message("not tried");
    assert_eq!(reworded.causes, vec!["outer", "not tried"]);
    assert_eq!(reworded.problem.detail, reworded.message);
    // Causes an earlier conversion kept instead of the message are left.
    let mut kept = limit;
    kept.causes = vec!["inner context".into(), "root cause".into()];
    let reworded = convert(anyhow::Error::new(kept).context("outer")).with_message("not tried");
    assert_eq!(
        reworded.causes,
        vec!["outer", "inner context", "root cause"]
    );
    // A kept last cause with the message's text cannot be told from one a
    // conversion recorded: it says the same, so it is reworded too.
    let mut same = crate::retrieval::limit("r", 1, 1, 1);
    same.causes = vec!["inner context".into(), same.message.clone()];
    let reworded = same.with_message("not tried");
    assert_eq!(reworded.causes, vec!["inner context", "not tried"]);
}
