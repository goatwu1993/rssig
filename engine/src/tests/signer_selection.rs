use super::universal_names::{common_name, names_of, renamed};
use super::*;

fn conflict(same_key: bool) -> Certificate {
    let id = identity();
    let mut cert = id.cert.clone();
    if same_key {
        cert.tbs_certificate.subject = Name::from_str("CN=conflicting publisher").unwrap();
    } else {
        cert.tbs_certificate.subject_public_key_info = tsa_identity()
            .cert
            .tbs_certificate
            .subject_public_key_info
            .clone();
    }
    let signature: Signature = id.root_key.sign(&cert.tbs_certificate.to_der().unwrap());
    cert.signature = BitString::from_bytes(signature.to_der().as_bytes()).unwrap();
    cert
}

/// `signer` with its certificate's issuer named as `issuer`.
fn naming(signer: &[u8], issuer: &[u8]) -> Vec<u8> {
    let mut fields = rdp_fixtures::fields(signer);
    let serial = rdp_fixtures::fields(&fields[1]).remove(1);
    fields[1] = seq(&[issuer.to_vec(), serial]);
    seq(&fields)
}

/// A PE the test signer signed, its SignerInfo `signer` of the one that names
/// the signer's issuer as its certificate does, embedding `certificates`.
fn pe_of(signer: impl Fn(&[u8]) -> Vec<u8>, certificates: &[Vec<u8>]) -> Vec<u8> {
    let base = base_pe(true);
    let content = image_content(&base, true, None);
    let body = der::one(&content, 0x30).unwrap().body;
    let made = signer_info(identity(), body, Some(cms::INDIRECT), vec![], vec![]);
    let encapsulated = seq(&[oid(cms::INDIRECT), tlv(0xa0, &content)]);
    let algorithms = [sha256_alg()];
    let cms = signed_data_parts(
        &algorithms,
        encapsulated,
        certificates.concat(),
        signer(&made),
    );
    attach(base, &cms, true)
}

/// The root's name in another case.
fn another_case() -> Vec<u8> {
    common_name(0x0c, b"RSSIG Test ROOT")
}

/// One RDN of two attributes, in DER order or, as
/// `issuer-name-set-order-rollover-root.der` names itself, out of it.
fn pair(sorted: bool) -> Vec<u8> {
    let attribute = |id: u8, text: &[u8]| seq(&[oid(&[0x55, 4, id]), tlv(0x0c, text)]);
    let mut attributes = [attribute(10, b"rssig"), attribute(3, b"rssig intermediate")];
    assert!(attributes[0] < attributes[1]);
    if !sorted {
        attributes.reverse();
    }
    seq(&[tlv(0x31, &attributes.concat())])
}

pub(super) fn write(out: &mut Generated) {
    let id = identity();
    let der = |certificate: &Certificate| certificate.to_der().unwrap();
    let (own, root) = (der(&id.cert), der(&id.root));
    for (name, certificates) in [
        (
            "good-cms-signer-duplicate.exe",
            vec![own.clone(), own.clone(), root.clone()],
        ),
        (
            "good-cms-signer-reordered.exe",
            vec![root.clone(), own.clone(), own.clone()],
        ),
        (
            "bad-cms-signer-key-first.exe",
            vec![der(&conflict(false)), own.clone(), root.clone()],
        ),
        (
            "bad-cms-signer-key-last.exe",
            vec![own.clone(), der(&conflict(false)), root.clone()],
        ),
        (
            "bad-cms-signer-policy-first.exe",
            vec![der(&conflict(true)), own.clone(), root.clone()],
        ),
        (
            "bad-cms-signer-policy-last.exe",
            vec![own.clone(), der(&conflict(true)), root.clone()],
        ),
        ("bad-cms-signer-missing.exe", vec![root.clone()]),
    ] {
        out.put(name, pe_of(<[u8]>::to_vec, &certificates));
    }

    // CMS-003: the issuer in the SignerInfo, and in the signer's certificate.
    let utf8 = |text: &str| common_name(0x0c, text.as_bytes());
    let rdns = |texts: [&str; 2]| {
        let rdns = texts.map(|text| der::one(&utf8(text), 0x30).unwrap().body.to_vec());
        seq(&rdns)
    };
    let issued = |issuer: &[u8]| renamed(&own, Some(issuer), None, &id.root_key);
    for (name, named, issuer) in [
        (
            "good-cms-signer-issuer-case.exe",
            another_case(),
            names_of(&own).0,
        ),
        (
            "good-cms-signer-issuer-spaces.exe",
            utf8("  rssig   test root "),
            names_of(&own).0,
        ),
        (
            "good-cms-signer-issuer-set-order.exe",
            pair(false),
            pair(true),
        ),
        (
            "good-cms-signer-issuer-set-order-both.exe",
            pair(false),
            pair(false),
        ),
        (
            "bad-cms-signer-issuer-non-ascii-case.exe",
            utf8("ZO\u{cb} root"),
            utf8("Zo\u{eb} root"),
        ),
        (
            "bad-cms-signer-issuer-rdn-order.exe",
            rdns(["rssig", "root"]),
            rdns(["root", "rssig"]),
        ),
        (
            "bad-cms-signer-issuer-visible-string.exe",
            common_name(0x1a, b"rssig test root"),
            names_of(&own).0,
        ),
    ] {
        out.put(
            name,
            pe_of(|signer| naming(signer, &named), &[issued(&issuer)]),
        );
    }
    // CMS-004: two certificates of one serial, each naming the root its way.
    let respelled = issued(&another_case());
    for (name, certificates) in [
        (
            "bad-cms-signer-issuer-twice-first.exe",
            [respelled.clone(), own.clone()],
        ),
        (
            "bad-cms-signer-issuer-twice-last.exe",
            [own.clone(), respelled.clone()],
        ),
    ] {
        out.put(name, pe_of(<[u8]>::to_vec, &certificates));
    }
    for (name, legacy) in [
        ("good-cms-timestamp-signer-issuer-case.exe", false),
        ("good-cms-countersigner-issuer-case.exe", true),
    ] {
        let edit = |signer: &[u8]| naming(signer, &another_case());
        out.put(name, fixture_faults::with_timestamp_signer(legacy, edit));
    }
    let signer = naming(&rdp_fixtures::ec_signer(&id.cert, false), &another_case());
    let cms = rdp_fixtures::envelope(&id.cert, crypto::Hash::Sha256, &signer, &[]);
    out.put(
        "good-cms-rdp-signer-issuer-case.rdp",
        rdp_fixtures::frame(&cms).into_bytes(),
    );
}
#[test]
#[ignore = "explicit fixture maintenance"]
fn regenerate_cms_signer_fixtures() {
    regenerate("signer_selection::write");
}

#[test]
fn cms_signer_selection_shared_timestamp_and_detached() {
    let id = identity();
    for name in [
        "good-cms-signer-duplicate.exe",
        "bad-cms-signer-key-first.exe",
        "bad-cms-signer-key-last.exe",
        "bad-cms-signer-policy-first.exe",
        "bad-cms-signer-policy-last.exe",
    ] {
        let bytes = std::fs::read(generated_fixtures::fixtures_dir().join(name)).unwrap();
        let pe = pe::Pe::parse(&bytes).unwrap();
        let original = cms::SignedData::parse(pe.certificate().unwrap()).unwrap();
        let content = seq(&[tlv(2, &[1])]);
        let counter = signer_info(id, &content, None, vec![], vec![]);
        let counter_result = cms::verify_countersigner(
            &original.certs,
            der::one(&counter, 0x30).unwrap(),
            &content,
            false,
            true,
        );
        let certs = original
            .certs
            .iter()
            .flat_map(|c| c.to_der().unwrap())
            .collect::<Vec<_>>();
        let ts_signer = token_signer_info(id, &content, vec![], vec![]);
        let token_bytes = seq(&[
            oid(cms::SIGNED_DATA),
            tlv(
                0xa0,
                &seq(&[
                    tlv(2, &[3]),
                    tlv(0x31, &sha256_alg()),
                    seq(&[oid(cms::TST_INFO), tlv(0xa0, &tlv(4, &content))]),
                    tlv(0xa0, &certs),
                    tlv(0x31, &ts_signer),
                ]),
            ),
        ]);
        let token = cms::SignedData::parse_timestamp_token(&token_bytes).unwrap();
        let timestamp_result = token.verify(token.signers[0], false);
        // A direct detached signature exercises RDP's attribute-free path.
        let signature: Signature = id.key.sign(&content);
        let direct = seq(&[
            tlv(2, &[1]),
            seq(&[
                id.cert.tbs_certificate.issuer.to_der().unwrap(),
                id.cert.tbs_certificate.serial_number.to_der().unwrap(),
            ]),
            sha256_alg(),
            seq(&[oid(&[42, 134, 72, 206, 61, 4, 3, 2])]),
            tlv(4, signature.to_der().as_bytes()),
        ]);
        let detached_bytes = seq(&[
            oid(cms::SIGNED_DATA),
            tlv(
                0xa0,
                &seq(&[
                    tlv(2, &[1]),
                    tlv(0x31, &sha256_alg()),
                    seq(&[oid(cms::DATA)]),
                    tlv(0xa0, &certs),
                    tlv(0x31, &direct),
                ]),
            ),
        ]);
        let detached = cms::DetachedData::parse(&detached_bytes).unwrap();
        let detached_result =
            detached.verify(detached.signers[0], &cms::Content::new(&content), false);
        for result in [counter_result, timestamp_result, detached_result] {
            if name.starts_with("good") {
                assert!(result.is_ok());
            } else {
                let error = result.err().unwrap();
                let typed = error.downcast_ref::<domain::VerificationError>().unwrap();
                assert_eq!(typed.code, domain::ErrorCode::AmbiguousSignerCertificate);
            }
        }
    }
}

/// CMS-004, PATH-020: two certificates of the signer's issuer and serial that
/// x509-cert decodes alike, for one is dated before 1970 and the other with
/// the year that stands in for it, are two, in either order.
#[test]
fn a_signer_dated_before_1970_and_its_stand_in_are_ambiguous() {
    use ::der::Decode;
    let good = include_bytes!("../../../tests/fixtures/good-pe64.exe");
    let dated = |certificate: &[u8], year: &[u8]| {
        let decoded = Certificate::from_der(certificate).unwrap();
        let not_before = decoded.tbs_certificate.validity.not_before.to_der();
        let not_before = not_before.unwrap();
        assert_eq!(not_before[0], 0x17);
        let at = certificate
            .windows(not_before.len())
            .position(|octets| octets == not_before)
            .unwrap();
        let mut certificate = certificate.to_vec();
        certificate[at + 2..at + 4].copy_from_slice(year);
        certificate
    };
    for years in [[b"50", b"30"], [b"30", b"50"]] {
        let bytes = noncanonical_certificates::rewrite_certificates(good, true, |certificate| {
            years.map(|year| dated(certificate, year)).concat()
        });
        let error =
            verify::verify_pe(&bytes, &verify::VerifyOptions::integrity_only(NOW)).unwrap_err();
        let error = error.error();
        assert_eq!(error.code, domain::ErrorCode::AmbiguousSignerCertificate);
        assert_eq!(error.details()["matching_certificates"], 2);
    }
}

#[test]
fn cms_signer_embedded_duplicates_do_not_supply_trust() {
    let bytes = include_bytes!("../../../tests/fixtures/good-cms-signer-duplicate.exe");
    let empty = trust::TrustStore::default();
    let error = verify::verify_pe(bytes, &verify::VerifyOptions::trusted(&empty, NOW)).unwrap_err();
    assert_eq!(error.error().code, domain::ErrorCode::UntrustedRoot);
}

/// CMS-003: a name with a value of a type OpenSSL reads in no name matches its
/// own octets alone, whatever its other attributes; one it reads matches as
/// `NameDigest::of` has it.
#[test]
fn a_signers_issuer_openssl_does_not_read_matches_its_octets_alone() {
    use crate::trust::NameDigest;
    let name = |tag: u8, text: &[u8]| {
        let rdn =
            |id: u8, tag, text: &[u8]| tlv(0x31, &seq(&[oid(&[0x55, 4, id]), tlv(tag, text)]));
        seq(&[rdn(10, tag, &[0]), rdn(3, 0x0c, text)])
    };
    // BIT STRING, OCTET STRING, UTF8String, and the string types but those
    // of several octets a character.
    for tag in [3, 4, 12, 18, 19, 20, 21, 22, 25, 26, 27] {
        let (own, other) = (name(tag, b"root"), name(tag, b"ROOT"));
        assert!(NameDigest::of_signer(&own) == NameDigest::of_signer(&own.clone()));
        let read = ![4, 21, 25, 26, 27].contains(&tag);
        assert_eq!(
            NameDigest::of_signer(&own) == NameDigest::of_signer(&other),
            read,
            "{tag}"
        );
    }
}

/// CMS-003: what a SignerInfo's issuer costs: one over the 1 MiB a
/// certificate's may have is not read, and one of a certificate is read once
/// for all the signers that ask.
#[test]
fn a_signers_issuer_is_read_within_its_bound_and_a_certificates_once() {
    use crate::parse::CertificateLimit;
    use crate::set_order::elements;
    let id = identity();
    let certificates = [report::DecodedCertificate::decode(&id.cert.to_der().unwrap()).unwrap()];
    let content = b"signature";
    let made = signer_info(id, content, None, vec![], vec![]);
    let read = |issuer: &[u8]| {
        let signer = naming(&made, issuer);
        let signer = der::one(&signer, 0x30).unwrap();
        elements::take();
        let result = cms::verify_countersigner(&certificates, signer, content, false, true);
        (result.is_ok(), elements::take().1)
    };
    // The RDN of each name, and then of the SignerInfo's alone.
    assert_eq!(read(&another_case()), (true, 2));
    assert_eq!(read(&another_case()), (true, 1));
    let long = |octets: usize| {
        let name = |spaces: usize| {
            common_name(
                0x0c,
                &[&b"rssig test root"[..], &vec![b' '; spaces]].concat(),
            )
        };
        let header = name(octets).len() - octets;
        let name = name(octets - header);
        assert_eq!(name.len(), octets);
        name
    };
    assert_eq!(read(&long(CertificateLimit::NAME_OCTETS)), (true, 1));
    assert_eq!(read(&long(CertificateLimit::NAME_OCTETS + 1)), (false, 0));
}

/// CMS-002: the parameters of a signature algorithm are absent or NULL, which
/// has no contents.
#[test]
fn a_signature_algorithms_parameters_are_an_empty_null() {
    let id = identity();
    let certificates = [report::DecodedCertificate::decode(&id.cert.to_der().unwrap()).unwrap()];
    let content = b"signature";
    let made = signer_info(id, content, None, vec![], vec![]);
    let refused = |parameters: &[u8]| {
        let mut fields = rdp_fixtures::fields(&made);
        let rsa = oid(&[42, 134, 72, 134, 247, 13, 1, 1, 1]);
        fields[4] = seq(&[rsa, parameters.to_vec()]);
        let signer = seq(&fields);
        let signer = der::one(&signer, 0x30).unwrap();
        let result = cms::verify_countersigner(&certificates, signer, content, false, true);
        let error = result.err().expect("the key is no RSA key");
        alloc::format!("{error:#}").contains("unsupported signature parameters")
    };
    assert!(!refused(&[5, 0]));
    assert!(refused(&[5, 1, 0]));
    assert!(refused(&[4, 0]));
}
