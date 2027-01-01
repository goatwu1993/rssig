//! PATH-013: which extensions are judged, and what decodes.
use crate::trust::extensions::*;
use crate::trust::path::{Decisive, PathRejection, SearchFailure};
use crate::trust::path_check::PathState;
use crate::trust::revocation::tests::code_signer;
use crate::trust::*;
use ::der::{Decode, Encode};
use alloc::boxed::Box;

#[test]
fn only_the_extensions_rssig_or_webpki_decode_are_judged() {
    let issuer = include_bytes!("../../../../tests/fixtures/path-issuer.der");
    let issuer = Certificate::from_der(issuer).unwrap();
    assert_eq!(malformed_extension(&issuer), None);
    let with = |oid: &str, value: &[u8]| {
        let mut cert = issuer.clone();
        let extensions = cert.tbs_certificate.extensions.as_mut().unwrap();
        extensions.retain(|e| e.extn_id.to_string() != oid);
        extensions.push(crate::x509_model::Extension {
            extn_id: oid.parse().unwrap(),
            critical: false,
            extn_value: ::der::asn1::OctetString::new(value).unwrap(),
        });
        cert
    };
    let malformed = [0x30, 0x02, 0x05, 0x00];
    for oid in [
        "2.5.29.19",
        "2.5.29.15",
        "2.5.29.37",
        "2.5.29.17",
        "2.5.29.30",
        "2.5.29.31",
        "2.5.29.14",
        "2.5.29.35",
        // PATH-028: the policy extensions.
        "2.5.29.32",
        "2.5.29.33",
        "2.5.29.36",
        "2.5.29.54",
    ] {
        assert_eq!(
            malformed_extension(&with(oid, &malformed)),
            Some((oid.parse().unwrap(), policy::DOES_NOT_DECODE)),
            "{oid}"
        );
    }
    // A policy extension that is DER of its type but breaks a rule of RFC
    // 5280 is found by the same read that names the rule (PATH-028).
    let one_policy = [0x30, 0x05, 0x06, 0x03, 0x2a, 0x03, 0x01];
    let twice = [&[0x30, 0x0e][..], &one_policy, &one_policy].concat();
    assert_eq!(
        malformed_extension(&with("2.5.29.32", &twice)),
        Some(("2.5.29.32".parse().unwrap(), "names a policy twice"))
    );
    assert_eq!(
        malformed_extension(&with("2.5.29.36", &[0x30, 0x00])),
        Some(("2.5.29.36".parse().unwrap(), "is an empty SEQUENCE"))
    );
    // PATH-038: a cRLDistributionPoints that decodes but holds a point
    // with neither a distributionPoint nor a cRLIssuer that names
    // something is found by the same read, whichever point it is; a
    // point with either, or an empty fullName, passes.
    let crldp = "2.5.29.31";
    let nameless = Some((crldp.parse().unwrap(), NAMELESS_DISTRIBUTION_POINT));
    let full_name = [0x30, 0x06, 0xa0, 0x04, 0xa0, 0x02, 0x86, 0x00];
    let crl_issuer = [0x30, 0x04, 0xa2, 0x02, 0x86, 0x00];
    for (points, expected) in [
        (&[0x30, 0x02, 0x30, 0x00][..], nameless.clone()),
        (&[0x30, 0x04, 0x30, 0x02, 0xa2, 0x00][..], nameless.clone()),
        (
            &[0x30, 0x06, 0x30, 0x04, 0x81, 0x02, 0x06, 0x40][..],
            nameless.clone(),
        ),
        (
            &[&[0x30, 0x0c][..], &full_name, &[0x30, 0x02, 0xa2, 0x00]].concat(),
            nameless.clone(),
        ),
        (&[&[0x30, 0x08][..], &full_name].concat(), None),
        (&[&[0x30, 0x06][..], &crl_issuer].concat(), None),
        // A name beside an empty cRLIssuer in one point is a name.
        (
            &[
                0x30, 0x0a, 0x30, 0x08, 0xa0, 0x04, 0xa0, 0x02, 0x86, 0x00, 0xa2, 0x00,
            ][..],
            None,
        ),
        // A name with an empty reasons is not judged here.
        (
            &[
                0x30, 0x0b, 0x30, 0x09, 0xa0, 0x04, 0xa0, 0x02, 0x86, 0x00, 0x81, 0x01, 0x00,
            ][..],
            None,
        ),
        (&[0x30, 0x06, 0x30, 0x04, 0xa0, 0x02, 0xa0, 0x00][..], None),
    ] {
        assert_eq!(
            malformed_extension(&with(crldp, points)),
            expected,
            "{points:02x?}"
        );
    }
    // Critical or not.
    let mut critical = with(crldp, &[0x30, 0x02, 0x30, 0x00]);
    for extension in critical.tbs_certificate.extensions.iter_mut().flatten() {
        if extension.extn_id.to_string() == crldp {
            extension.critical = true;
        }
    }
    assert_eq!(malformed_extension(&critical), nameless);
    assert_eq!(
        certificate_defect(&critical),
        nameless.map(|(oid, words)| CertificateDefect::Malformed(oid, words))
    );
    // An extension neither decodes is PATH-006's, however malformed.
    for oid in ["1.3.6.1.5.5.7.1.1", "1.2.3.4.5"] {
        assert_eq!(malformed_extension(&with(oid, &malformed)), None, "{oid}");
    }
    // Well-formed values of the judged extensions pass.
    let ski = with("2.5.29.14", &[0x04, 0x01, 0x07]);
    let san = with("2.5.29.17", &[0x30, 0x03, 0x82, 0x01, b'a']);
    assert_eq!(malformed_extension(&ski), None);
    assert_eq!(malformed_extension(&san), None);
    // An IA5String holds 7-bit characters only.
    let non_ascii = with("2.5.29.17", &[0x30, 0x03, 0x81, 0x01, 0xe9]);
    assert!(malformed_extension(&non_ascii).is_some());
    // x509-cert bounds what OpenSSL does not (PATH-013, "Not followed"):
    // an authorityCertSerialNumber of 25 octets. A ReasonFlags bit past
    // aACompromise still decodes, as in OpenSSL.
    let mut aki = vec![
        0x30, 0x21, 0xa1, 0x04, 0xa4, 0x02, 0x30, 0x00, 0x82, 0x19, 0x01,
    ];
    aki.extend([0x02; 24]);
    assert!(malformed_extension(&with("2.5.29.35", &aki)).is_some());
    let mut short = vec![
        0x30, 0x0d, 0xa1, 0x04, 0xa4, 0x02, 0x30, 0x00, 0x82, 0x05, 0x01,
    ];
    short.extend([0x02; 4]);
    assert_eq!(malformed_extension(&with("2.5.29.35", &short)), None);
    // Each point names a CRL too, which PATH-038 asks of it.
    let reasons = |last: u8| {
        [
            0x30, 0x0d, 0x30, 0x0b, 0xa0, 0x04, 0xa0, 0x02, 0x86, 0x00, 0x81, 0x03, 0x07, 0x00,
            last,
        ]
    };
    assert_eq!(
        malformed_extension(&with("2.5.29.31", &reasons(0x80))),
        None
    );
    let past = [
        0x30, 0x0d, 0x30, 0x0b, 0xa0, 0x04, 0xa0, 0x02, 0x86, 0x00, 0x81, 0x03, 0x06, 0x00, 0x40,
    ];
    assert_eq!(malformed_extension(&with("2.5.29.31", &past)), None);
}

/// PATH-013 (PATH-T012, owner, 2027-01-01): an x400Address, which x509-cert
/// has no choice for, is read in each extension that holds names, and one that
/// is empty, or not DER at some depth, is malformed there.
#[test]
fn an_x400_address_is_read_in_each_extension_that_holds_names() {
    use crate::trust::path_forge::tlv;
    let values = |name: &[u8]| {
        let names = tlv(0xa0, &tlv(0xa0, name));
        let subtrees = |tag| tlv(0x30, &tlv(tag, &tlv(0x30, name)));
        [
            (17, tlv(0x30, name)),
            (17, tlv(0x30, &[&[0x82, 1, b'a'], name].concat())),
            (30, subtrees(0xa0)),
            (30, subtrees(0xa1)),
            (31, tlv(0x30, &tlv(0x30, &names))),
            (31, tlv(0x30, &tlv(0x30, &tlv(0xa2, name)))),
            (
                35,
                tlv(0x30, &[&tlv(0xa1, name)[..], &[0x82, 1, 2]].concat()),
            ),
        ]
    };
    for (contents, read) in [
        (&[0x30, 0][..], true),
        // A country name, then an extension attribute.
        (&[0x30, 6, 0x61, 4, 0x13, 2, b'X', b'X', 0x31, 0], true),
        (&[], false),
        // A length past the end, and an INTEGER of no octet.
        (&[0x30, 1], false),
        (&[0x30, 2, 2, 0], false),
    ] {
        for (id, value) in values(&tlv(0xa3, contents)) {
            let cert = holding(id, &value);
            assert_eq!(
                malformed_extension(&cert).is_none(),
                read,
                "{id} {value:02x?}"
            );
            assert_eq!(
                undecodable_extension(&cert).is_none(),
                read,
                "{id} {value:02x?}"
            );
        }
        // Its tag as DER writes it, constructed.
        for (id, value) in values(&tlv(0x83, contents)) {
            assert!(
                malformed_extension(&holding(id, &value)).is_some(),
                "{id} {value:02x?}"
            );
        }
    }
}

/// PATH-013 (PATH-T071): a field that stands twice or out of order in an
/// extension that holds names is malformed, though x509-cert decodes the value
/// without that field.
#[test]
fn an_extension_whose_fields_do_not_ascend_is_malformed() {
    let issuer = include_bytes!("../../../../tests/fixtures/path-issuer.der");
    let issuer = Certificate::from_der(issuer).unwrap();
    let judged = |oid: &str, value: &[u8]| {
        let mut cert = issuer.clone();
        let extensions = cert.tbs_certificate.extensions.as_mut().unwrap();
        extensions.retain(|e| e.extn_id.to_string() != oid);
        extensions.push(crate::x509_model::Extension {
            extn_id: oid.parse().unwrap(),
            critical: false,
            extn_value: ::der::asn1::OctetString::new(value).unwrap(),
        });
        malformed_extension(&cert)
    };
    let malformed = |oid: &str| Some((oid.parse().unwrap(), policy::DOES_NOT_DECODE));
    // fullName [0] twice; keyIdentifier [0] after authorityCertIssuer [1];
    // permittedSubtrees [0] twice.
    let name = [0xa0, 0x04, 0xa0, 0x02, 0x86, 0x00];
    let subtrees = [0xa0, 0x05, 0x30, 0x03, 0x82, 0x01, b'a'];
    for (oid, once, value) in [
        (
            "2.5.29.31",
            [&[0x30, 0x08, 0x30, 0x06][..], &name].concat(),
            [&[0x30, 0x0e, 0x30, 0x0c][..], &name, &name].concat(),
        ),
        (
            "2.5.29.35",
            vec![0x30, 0x07, 0x80, 0x01, 0x07, 0xa1, 0x02, 0x86, 0x00],
            vec![0x30, 0x07, 0xa1, 0x02, 0x86, 0x00, 0x80, 0x01, 0x07],
        ),
        (
            "2.5.29.30",
            [&[0x30, 0x07][..], &subtrees].concat(),
            [&[0x30, 0x0e][..], &subtrees, &subtrees].concat(),
        ),
    ] {
        assert_eq!(judged(oid, &once), None, "{oid}");
        assert_eq!(judged(oid, &value), malformed(oid), "{oid}");
    }
}

/// PATH-006: a critical extension is judged unless rssig or webpki
/// processes it on a path, and rssig rejects at least every critical
/// extension the resolved webpki rejects, so it never accepts one webpki
/// would not.
#[test]
fn only_the_extensions_rssig_or_webpki_process_may_be_critical() {
    let issuer = include_bytes!("../../../../tests/fixtures/path-issuer.der");
    let issuer = Certificate::from_der(issuer).unwrap();
    assert_eq!(unknown_critical_extension(&issuer), None);
    assert_eq!(certificate_defect(&issuer), None);
    // The fixture marks a processed extension critical, so the check
    // above reads the flag.
    assert!(
        issuer
            .tbs_certificate
            .extensions
            .iter()
            .flatten()
            .any(|e| e.critical)
    );
    // A value of the type rssig (PATH-013) or webpki reads it as, where
    // either does (an empty SEQUENCE is an authorityKeyIdentifier; webpki
    // 0.103.17 reads an SCT list as an OCTET STRING), so only the
    // critical flag is judged.
    let with = |oid: &str, critical: bool| {
        let mut cert = issuer.clone();
        let extensions = cert.tbs_certificate.extensions.as_mut().unwrap();
        extensions.retain(|e| e.extn_id.to_string() != oid);
        let value: &[u8] = match oid {
            "2.5.29.14" => &[0x04, 0x01, 0x07],
            // digitalSignature.
            "2.5.29.15" => &[0x03, 0x02, 0x07, 0x80],
            "1.3.6.1.4.1.11129.2.4.2" => &[0x04, 0x00],
            // One policy, 1.2.3; 1.2.3 mapped to 1.3; inhibitAnyPolicy 0;
            "2.5.29.32" => &[0x30, 0x06, 0x30, 0x04, 0x06, 0x02, 0x2a, 0x03],
            "2.5.29.33" => &[0x30, 0x08, 0x30, 0x06, 0x06, 0x01, 0x2a, 0x06, 0x01, 0x2b],
            "2.5.29.54" => &[0x02, 0x01, 0x00],
            // requireExplicitPolicy 0.
            "2.5.29.36" => &[0x30, 0x03, 0x80, 0x01, 0x00],
            _ => &[0x30, 0x00],
        };
        extensions.push(crate::x509_model::Extension {
            extn_id: oid.parse().unwrap(),
            critical,
            extn_value: ::der::asn1::OctetString::new(value).unwrap(),
        });
        cert
    };
    let processed = [
        "2.5.29.19",
        "2.5.29.15",
        "2.5.29.37",
        "2.5.29.17",
        "2.5.29.30",
        "2.5.29.31",
        "2.5.29.32",
        "2.5.29.33",
        "2.5.29.36",
        "2.5.29.54",
    ];
    assert_eq!(
        PROCESSED_EXTENSIONS.map(|oid| oid.to_string()),
        processed.map(|oid| oid.to_string())
    );
    let webpki_parse = |cert: &Certificate| {
        webpki::EndEntityCert::try_from(&CertificateDer::from(cert.to_der().unwrap())).map(|_| ())
    };
    for oid in processed {
        let critical = with(oid, true);
        assert_eq!(unknown_critical_extension(&critical), None, "{oid}");
        assert_eq!(certificate_defect(&critical), None, "{oid}");
        // webpki accepts the first six critical too. The four policy
        // extensions, which rssig's check processes (PATH-027), it
        // rejects critical: the path differential's predicted difference,
        // the one critical extension rssig accepts that webpki does not.
        let policy = ["2.5.29.32", "2.5.29.33", "2.5.29.36", "2.5.29.54"];
        let expected = if policy.contains(&oid) {
            Err(webpki::Error::UnsupportedCriticalExtension)
        } else {
            Ok(())
        };
        assert_eq!(webpki_parse(&critical), expected, "{oid}");
    }
    for oid in [
        // Decoded by rssig only to match CRLs, and never critical (RFC
        // 5280 sections 4.2.1.1 and 4.2.1.2).
        "2.5.29.14",
        "2.5.29.35",
        // subjectDirectoryAttributes, freshestCRL.
        "2.5.29.9",
        "2.5.29.46",
        // authorityInfoAccess, subjectInfoAccess, an RFC 3779 address
        // block, proxyCertInfo, OCSP no-check.
        "1.3.6.1.5.5.7.1.1",
        "1.3.6.1.5.5.7.1.11",
        "1.3.6.1.5.5.7.1.7",
        "1.3.6.1.5.5.7.1.14",
        "1.3.6.1.5.5.7.48.1.5",
        // The SCT list and the precertificate poison (RFC 6962).
        "1.3.6.1.4.1.11129.2.4.2",
        "1.3.6.1.4.1.11129.2.4.3",
        // Netscape certificate type, and an OID nothing knows.
        "2.16.840.1.113730.1.1",
        "1.2.3.4.5",
    ] {
        let critical = with(oid, true);
        assert_eq!(
            unknown_critical_extension(&critical),
            Some(oid.parse().unwrap()),
            "{oid}"
        );
        assert_eq!(
            certificate_defect(&critical),
            Some(CertificateDefect::UnknownCritical(oid.parse().unwrap())),
            "{oid}"
        );
        assert_eq!(unknown_critical_extension(&with(oid, false)), None, "{oid}");
        // webpki rejects it as an unsupported critical extension, the
        // value aside, so an intermediate with it fails in webpki with
        // that message before the path callback (PATH-006). webpki
        // 0.103.17 accepts a critical SCT list, which rssig rejects all
        // the same; 0.103.16 rejects it too.
        let parsed = webpki_parse(&critical);
        if oid == "1.3.6.1.4.1.11129.2.4.2" {
            assert!(
                matches!(
                    parsed,
                    Ok(()) | Err(webpki::Error::UnsupportedCriticalExtension)
                ),
                "{oid}: {parsed:?}"
            );
        } else {
            assert_eq!(
                parsed,
                Err(webpki::Error::UnsupportedCriticalExtension),
                "{oid}"
            );
        }
    }
    // A value that does not decode is reported first (PATH-013), and a
    // repeat before that (PATH-014).
    let mut both = with("1.2.3.4.5", true);
    let extensions = both.tbs_certificate.extensions.as_mut().unwrap();
    extensions.retain(|e| e.extn_id.to_string() != "2.5.29.14");
    extensions.push(crate::x509_model::Extension {
        extn_id: "2.5.29.14".parse().unwrap(),
        critical: false,
        extn_value: ::der::asn1::OctetString::new([0x05, 0x00]).unwrap(),
    });
    assert_eq!(
        certificate_defect(&both),
        Some(CertificateDefect::Malformed(
            "2.5.29.14".parse().unwrap(),
            policy::DOES_NOT_DECODE
        ))
    );
    let last = both.tbs_certificate.extensions.as_ref().unwrap()[0].clone();
    both.tbs_certificate
        .extensions
        .as_mut()
        .unwrap()
        .push(last.clone());
    assert_eq!(
        certificate_defect(&both),
        Some(CertificateDefect::Repeated(last.extn_id))
    );
}

/// PATH-006 for an intermediate: rssig's check rejects an intermediate
/// with a critical extension rssig does not process through
/// `certificate_defect`, as PATH-013's, and `path_error` names it. webpki
/// 0.103.16 rejects such an intermediate itself before the callback, so
/// no fixture reaches this branch with the locked webpki; 0.103.17 does
/// for a critical SCT list (`path-006-bad-ca-critical-sct`).
#[test]
fn an_intermediate_with_an_unknown_critical_extension_is_named() {
    let issuer = include_bytes!("../../../../tests/fixtures/path-issuer.der");
    let leaf = include_bytes!("../../../../tests/fixtures/path-leaf.der");
    let (mut intermediate, leaf) = (
        Certificate::from_der(issuer).unwrap(),
        DecodedCertificate::decode(leaf).unwrap(),
    );
    let oid: ::der::asn1::ObjectIdentifier = "1.3.6.1.4.1.11129.2.4.2".parse().unwrap();
    intermediate
        .tbs_certificate
        .extensions
        .as_mut()
        .unwrap()
        .push(crate::x509_model::Extension {
            extn_id: oid.into(),
            critical: true,
            extn_value: ::der::asn1::OctetString::new([0x04, 0x00]).unwrap(),
        });
    let defect = certificate_defect(&intermediate).unwrap();
    assert_eq!(defect, CertificateDefect::UnknownCritical(oid.into()));
    let failure = SearchFailure {
        rejections: vec![PathRejection::CertificateDefect(
            Box::new(DecodedCertificate::from_certificate(intermediate.clone())),
            defect,
        )],
        decisive: Decisive::Rejection(0),
        report: VerificationError::new(ErrorCode::UntrustedRoot, Stage::CertificateChain, "x"),
        too_deep: false,
    };
    let requirements = code_signer(false);
    let error = path_error(
        &failure,
        &PathState::default(),
        &[],
        &requirements,
        None,
        &leaf,
    );
    assert_eq!(error.code, ErrorCode::CertificateChainInvalid);
    assert_eq!(error.stage, Stage::CertificateChain);
    let details = serde_json::to_value(error.details()).unwrap();
    assert_eq!(details["reason"], "unknown_critical_extension");
    assert_eq!(details["extension"], oid.to_string());
    let sha256 =
        crate::domain::hex(&crate::crypto::Hash::Sha256.digest(&intermediate.to_der().unwrap()));
    assert_eq!(details["certificate_sha256"], sha256);
    // details.certificate is the signer, as in every error a failed path
    // search reports but the signing-time and fractional-expiry ones
    // (TIME-013).
    assert_eq!(details["certificate"]["sha256"], leaf.scope().sha256(&leaf));
    assert_ne!(leaf.scope().sha256(&leaf), sha256);
    assert_eq!(details["required_eku"], "1.3.6.1.5.5.7.3.3");
}

/// PATH-050: a name of no RDN, or of RDNs without an attribute, is empty, and
/// any defect of an extension is reported before it.
#[test]
fn an_issuer_name_without_an_attribute_is_a_defect() {
    let issuer = include_bytes!("../../../../tests/fixtures/path-issuer.der");
    let mut cert = Certificate::from_der(issuer).unwrap();
    let named = cert.tbs_certificate.issuer.clone();
    for name in [
        &[0x30, 0][..],
        &[0x30, 2, 0x31, 0],
        &[0x30, 4, 0x31, 0, 0x31, 0],
    ] {
        cert.tbs_certificate.issuer = crate::x509_model::Name::from_der(name).unwrap();
        let defect = Some(CertificateDefect::EmptyIssuer);
        assert_eq!(certificate_defect(&cert), defect, "{name:02x?}");
    }
    let extensions = cert.tbs_certificate.extensions.as_mut().unwrap();
    let repeated = extensions[0].clone();
    let oid = repeated.extn_id.clone();
    extensions.push(repeated);
    assert_eq!(
        certificate_defect(&cert),
        Some(CertificateDefect::Repeated(oid))
    );
    // An unfamiliar critical extension, and a keyUsage that is no BIT STRING.
    let extensions = cert.tbs_certificate.extensions.as_mut().unwrap();
    let kept = std::mem::take(extensions);
    for (id, malformed) in [("1.2.3.4.5", false), ("2.5.29.15", true)] {
        let oid: Oid = id.parse().unwrap();
        cert.tbs_certificate.extensions = Some(vec![crate::x509_model::Extension {
            extn_id: oid.clone(),
            critical: true,
            extn_value: ::der::asn1::OctetString::new([0x05, 0x00]).unwrap(),
        }]);
        match certificate_defect(&cert) {
            Some(CertificateDefect::Malformed(found, _)) => assert!(malformed && found == oid),
            Some(CertificateDefect::UnknownCritical(found)) => assert!(!malformed && found == oid),
            other => panic!("{id}: {other:?}"),
        }
    }
    // An RDN without an attribute beside one that has one.
    cert.tbs_certificate.extensions = Some(kept);
    cert.tbs_certificate.extensions.as_mut().unwrap().pop();
    cert.tbs_certificate.issuer = named;
    let rdns = &mut cert.tbs_certificate.issuer.0;
    rdns.insert(0, crate::x509_model::RelativeDistinguishedName::default());
    assert_eq!(certificate_defect(&cert), None);
}

/// PATH-014: any OID an earlier extension carries, whatever the values.
#[test]
fn a_repeat_of_any_extension_is_found_and_reported_first() {
    use CertificateDefect::{Malformed, Repeated};
    let issuer = include_bytes!("../../../../tests/fixtures/path-issuer.der");
    let issuer = Certificate::from_der(issuer).unwrap();
    assert_eq!(certificate_defect(&issuer), None);
    let adding = |added: &[(&str, &[u8])]| {
        let mut cert = issuer.clone();
        let extensions = cert.tbs_certificate.extensions.as_mut().unwrap();
        for (oid, value) in added {
            extensions.push(crate::x509_model::Extension {
                extn_id: oid.parse().unwrap(),
                critical: false,
                extn_value: ::der::asn1::OctetString::new(*value).unwrap(),
            });
        }
        cert
    };
    let oid = |text: &str| text.parse::<::der::asn1::ObjectIdentifier>().unwrap();
    let null: &[u8] = &[0x05, 0x00];
    // One noncritical instance of an unfamiliar extension is no defect
    // (PATH-006 judges only a critical one; `adding` adds noncritical). Two are
    // a repeat, with equal values or different ones, also of an OID of two
    // octets (PATH-033, ALG-T009).
    for id in ["1.2.3.4.5", "1.2.3"] {
        assert_eq!(certificate_defect(&adding(&[(id, null)])), None);
        for second in [null, &[0x04, 0x00]] {
            assert_eq!(
                certificate_defect(&adding(&[(id, null), (id, second)])),
                Some(Repeated(id.parse().unwrap()))
            );
        }
    }
    // An extension the certificate already has, repeated once.
    let has = |cert: &Certificate, id: &str| {
        let extensions = cert.tbs_certificate.extensions.as_ref().unwrap();
        extensions.iter().filter(|e| e.extn_id == oid(id)).count()
    };
    assert_eq!(has(&issuer, "2.5.29.14"), 1);
    let ski: &[u8] = &[0x04, 0x01, 0x07];
    assert_eq!(
        certificate_defect(&adding(&[("2.5.29.14", ski)])),
        Some(Repeated(oid("2.5.29.14").into()))
    );
    // The repeat is reported before a value that does not decode,
    // wherever each sits; without a repeat the malformed value is.
    let malformed: &[u8] = &[0x30, 0x02, 0x05, 0x00];
    assert_eq!(has(&issuer, "2.5.29.30"), 0);
    assert_eq!(
        certificate_defect(&adding(&[("2.5.29.30", malformed)])),
        Some(Malformed(oid("2.5.29.30").into(), policy::DOES_NOT_DECODE))
    );
    assert_eq!(
        certificate_defect(&adding(&[
            ("2.5.29.30", malformed),
            ("1.2.3.4.5", null),
            ("1.2.3.4.5", null),
        ])),
        Some(Repeated(oid("1.2.3.4.5").into()))
    );
    assert_eq!(
        certificate_defect(&adding(&[
            ("2.5.29.30", malformed),
            ("2.5.29.30", malformed)
        ])),
        Some(Repeated(oid("2.5.29.30").into()))
    );
    // PATH-038: a cRLDistributionPoints with a point that names no CRL
    // is judged in the same read, by the certificate's extension order:
    // before an extKeyUsage that does not decode after it, after one
    // before it, and after a repeat wherever it sits.
    let nameless: &[u8] = &[0x30, 0x02, 0x30, 0x00];
    let nameless_point = Some(Malformed(
        oid("2.5.29.31").into(),
        NAMELESS_DISTRIBUTION_POINT,
    ));
    assert_eq!(has(&issuer, "2.5.29.31"), 0);
    assert_eq!(has(&issuer, "2.5.29.37"), 0);
    assert_eq!(
        certificate_defect(&adding(&[
            ("2.5.29.31", nameless),
            ("2.5.29.37", malformed)
        ])),
        nameless_point
    );
    assert_eq!(
        certificate_defect(&adding(&[
            ("2.5.29.37", malformed),
            ("2.5.29.31", nameless)
        ])),
        Some(Malformed(oid("2.5.29.37").into(), policy::DOES_NOT_DECODE))
    );
    assert_eq!(
        certificate_defect(&adding(&[
            ("2.5.29.31", nameless),
            ("1.2.3.4.5", null),
            ("1.2.3.4.5", null),
        ])),
        Some(Repeated(oid("1.2.3.4.5").into()))
    );
}

/// PATH-014 and PATH-013 for a configured root (PATH-011): any extension that
/// is there twice counts, critical or not, before one that does not decode,
/// and an unknown critical one (PATH-006) does not.
#[test]
fn a_root_has_a_repeat_before_an_extension_that_does_not_decode() {
    use CertificateDefect::{Malformed, Repeated};
    let root = include_bytes!("../../../../tests/fixtures/path-root.der");
    let root = Certificate::from_der(root).unwrap();
    let adding = |added: &[(&str, &[u8])], critical: bool| {
        let mut cert = root.clone();
        let extensions = cert.tbs_certificate.extensions.as_mut().unwrap();
        extensions.retain(|e| added.iter().all(|(oid, _)| e.extn_id.to_string() != *oid));
        extensions.extend(
            added
                .iter()
                .map(|(oid, value)| crate::x509_model::Extension {
                    extn_id: oid.parse().unwrap(),
                    critical,
                    extn_value: ::der::asn1::OctetString::new(*value).unwrap(),
                }),
        );
        root_defect(&cert)
    };
    let (ski, unfamiliar) = ("2.5.29.14", "1.2.3.4.5");
    let (key_identifier, malformed): (&[u8], &[u8]) = (&[4, 1, 7], &[0x30, 2, 5, 0]);
    assert_eq!(root_defect(&root), None);
    for critical in [false, true] {
        assert_eq!(adding(&[(unfamiliar, malformed)], critical), None);
        for (oid, first, second) in [
            (ski, key_identifier, key_identifier),
            (ski, malformed, key_identifier),
            (unfamiliar, key_identifier, malformed),
        ] {
            assert_eq!(
                adding(&[(oid, first), (oid, second)], critical),
                Some(Repeated(oid.parse().unwrap()))
            );
        }
        assert_eq!(
            adding(
                &[
                    (ski, malformed),
                    (unfamiliar, malformed),
                    (unfamiliar, malformed)
                ],
                critical
            ),
            Some(Repeated(unfamiliar.parse().unwrap()))
        );
        assert_eq!(
            adding(&[(ski, malformed)], critical),
            Some(Malformed(ski.parse().unwrap(), policy::DOES_NOT_DECODE))
        );
    }
}

/// PATH-013 for a configured root (PATH-011): the eight extensions count when
/// they do not decode, whichever instance it is, and nothing else does: a
/// repeat, which `root_defect` judges, a point that names no CRL (PATH-038), a policy extension
/// (PATH-028) or an unknown critical one (PATH-006).
#[test]
fn only_the_eight_extensions_that_do_not_decode_count_for_a_root() {
    let root = include_bytes!("../../../../tests/fixtures/path-root.der");
    let root = Certificate::from_der(root).unwrap();
    assert_eq!(undecodable_extension(&root), None);
    let with = |oid: &str, critical: bool, values: &[&[u8]]| {
        let mut cert = root.clone();
        let extensions = cert.tbs_certificate.extensions.as_mut().unwrap();
        extensions.retain(|e| e.extn_id.to_string() != oid);
        extensions.extend(values.iter().map(|value| crate::x509_model::Extension {
            extn_id: oid.parse().unwrap(),
            critical,
            extn_value: ::der::asn1::OctetString::new(*value).unwrap(),
        }));
        undecodable_extension(&cert).map(|oid| oid.to_string())
    };
    let malformed: &[u8] = &[0x30, 0x02, 0x05, 0x00];
    let key_identifier: &[u8] = &[0x04, 0x01, 0x07];
    for critical in [false, true] {
        for oid in [
            "2.5.29.19",
            "2.5.29.15",
            "2.5.29.37",
            "2.5.29.17",
            "2.5.29.30",
            "2.5.29.31",
            "2.5.29.14",
            "2.5.29.35",
        ] {
            assert_eq!(with(oid, critical, &[malformed]).as_deref(), Some(oid));
        }
        for oid in [
            "2.5.29.32",
            "2.5.29.33",
            "2.5.29.36",
            "2.5.29.54",
            "1.2.3.4.5",
        ] {
            assert_eq!(with(oid, critical, &[malformed]), None, "{oid}");
        }
        assert_eq!(
            with("2.5.29.31", critical, &[&[0x30, 0x02, 0x30, 0x00]]),
            None
        );
        let ski = "2.5.29.14";
        assert_eq!(with(ski, critical, &[key_identifier, key_identifier]), None);
        assert_eq!(
            with(ski, critical, &[key_identifier, malformed]).as_deref(),
            Some(ski)
        );
    }
    // A name of a UTF8String that is Unicode text, and one that is not
    // (PATH-T069).
    let named = |text: u8| {
        let value = [
            0x30, 16, 0xa4, 14, 0x30, 12, 0x31, 10, 0x30, 8, 6, 3, 0x55, 4, 3, 0x0c, 1, text,
        ];
        with("2.5.29.17", false, &[&value])
    };
    assert_eq!(named(b'a'), None);
    assert_eq!(named(0xff).as_deref(), Some("2.5.29.17"));
    // A purpose that is no DER OID, first or last, and one that is.
    let code_signing: &[u8] = &[6, 8, 0x2b, 6, 1, 5, 5, 7, 3, 3];
    let padded: &[u8] = &[6, 9, 0x2b, 6, 1, 5, 5, 7, 3, 0x80, 8];
    let purposes = |purposes: &[&[u8]]| {
        let mut value = purposes.concat();
        value.splice(0..0, [0x30, u8::try_from(value.len()).unwrap()]);
        with("2.5.29.37", false, &[&value])
    };
    assert_eq!(purposes(&[code_signing]), None);
    for eku in [[code_signing, padded], [padded, code_signing]] {
        assert_eq!(purposes(&eku).as_deref(), Some("2.5.29.37"));
    }
    // The same value in an extension that is none of the eight.
    let list = [&[0x30, 0x0b][..], padded].concat();
    assert_eq!(with("1.2.3.4.5", false, &[&list]), None);
    // Of several, the first in the root is named.
    let (eku, aki) = ("2.5.29.37", "2.5.29.35");
    for order in [
        [(eku, &list[..]), (aki, malformed)],
        [(aki, malformed), (eku, &list)],
    ] {
        let mut cert = root.clone();
        let extensions = cert.tbs_certificate.extensions.as_mut().unwrap();
        extensions.retain(|e| ![eku, aki].contains(&&*e.extn_id.to_string()));
        for (oid, value) in order {
            extensions.push(crate::x509_model::Extension {
                extn_id: oid.parse().unwrap(),
                critical: false,
                extn_value: ::der::asn1::OctetString::new(value).unwrap(),
            });
        }
        let named = undecodable_extension(&cert).unwrap().to_string();
        assert_eq!(named, order[0].0);
    }
    // A nameConstraints is read whole, where the path builder reads the
    // values of dNSName and iPAddress only: an otherName, an ediPartyName and
    // a registeredID that do not decode, an x400Address of no field, and a
    // byte above 0x7F in a dNSName, an rfc822Name and a URI.
    let excluded = |name: &[u8]| {
        let mut value = name.to_vec();
        for tag in [0x30, 0xa1, 0x30] {
            value.splice(0..0, [tag, u8::try_from(value.len()).unwrap()]);
        }
        with("2.5.29.30", false, &[&value])
    };
    for name in [
        &[0xa0, 0x02, 0x05, 0x00][..],
        &[0xa5, 0x02, 0x05, 0x00],
        &[0x88, 0x00],
        &[0xa3, 0x00],
        &[0x82, 0x01, 0xe9],
        &[0x81, 0x01, 0xe9],
        &[0x86, 0x01, 0xe9],
    ] {
        assert_eq!(excluded(name).as_deref(), Some("2.5.29.30"), "{name:02x?}");
    }
    assert_eq!(excluded(&[0x82, 0x01, b'a']), None);
}

/// A certificate with one extension more, `2.5.29.id`.
fn holding(id: u8, value: &[u8]) -> Certificate {
    let issuer = include_bytes!("../../../../tests/fixtures/path-issuer.der");
    let mut cert = Certificate::from_der(issuer).unwrap();
    let oid = ::der::asn1::ObjectIdentifier::from_bytes(&[0x55, 0x1d, id]).unwrap();
    let extensions = cert.tbs_certificate.extensions.as_mut().unwrap();
    extensions.retain(|held| held.extn_id != oid);
    extensions.push(crate::x509_model::Extension {
        extn_id: oid.into(),
        critical: false,
        extn_value: ::der::asn1::OctetString::new(value).unwrap(),
    });
    cert
}

/// LIMIT-T061: an extension that lists names, points or subtrees is judged one
/// element at a time. The most held at once is the depth of its lists, however
/// many there are, and each is read once, so one read any other way fails here
/// too. What an element's own reading keeps in another form (slices, a joined
/// text) is not counted: `a_certificate_filled_with_names_holds_a_few_times_its_octets`
/// (`tests/held_memory/names.rs`) measures the process.
#[test]
fn judging_an_extension_holds_one_name_at_a_time() {
    use crate::{set_order::elements, trust::path_forge::tlv};
    const N: usize = 1_000;
    let many = |one: &[u8]| one.repeat(N);
    let rdn = tlv(0x31, &tlv(0x30, &[6, 3, 0x55, 4, 3, 0x0c, 1, b'a']));
    let directory = tlv(0xa4, &tlv(0x30, &rdn));
    let point = |field: u8, names: &[u8]| tlv(0x30, &tlv(field, names));
    let full_name = |names: &[u8]| point(0xa0, &tlv(0xa0, names));
    let subtrees = |tag, base: &[u8]| tlv(tag, &many(&tlv(0x30, base)));
    // The extension, its content, the depth of its lists and their elements.
    let mut values: Vec<(u8, Vec<u8>, usize, usize)> = Vec::new();
    for (name, depth, read) in [
        (&[0x81, 0][..], 1, N),
        (&[0x82, 0], 1, N),
        (&[0x86, 0], 1, N),
        (&[0x86, 1, b'a'], 1, N),
        (&[0x87, 0], 1, N),
        (&[0x88, 3, 0x2a, 3, 4], 1, N),
        (&[0xa5, 4, 0xa1, 2, 0x0c, 0], 1, N),
        (&[0xa0, 9, 6, 3, 0x2a, 3, 4, 0xa0, 2, 5, 0], 1, N),
        (&[0xa4, 2, 0x30, 0], 1, N),
        (&directory, 2, 2 * N),
    ] {
        let names = many(name);
        values.push((17, names.clone(), depth, read));
        values.push((35, tlv(0xa1, &names), depth, read));
        values.push((31, full_name(&names), depth + 1, read + 1));
        values.push((31, point(0xa2, &names), depth + 1, read + 1));
        values.push((30, subtrees(0xa0, name), depth, read));
        values.push((30, subtrees(0xa1, name), depth, read));
    }
    let one_name = tlv(0xa4, &tlv(0x30, &many(&rdn)));
    values.push((17, one_name.clone(), 2, N + 1));
    values.push((31, full_name(&one_name), 3, N + 2));
    values.push((31, many(&full_name(&[0x86, 0])), 2, 2 * N));
    values.push((31, many(&point(0xa2, &[0x86, 0])), 2, 2 * N));
    values.push((31, many(&point(0xa0, &tlv(0xa1, &[]))), 1, N));
    for (id, content, depth, read) in values {
        let cert = holding(id, &tlv(0x30, &content));
        elements::take();
        assert_eq!(
            certificate_defect(&cert),
            None,
            "{id} {:02x?}",
            &content[..16]
        );
        assert_eq!(
            elements::take(),
            (depth, read),
            "{id} {:02x?}",
            &content[..16]
        );
    }
    // PATH-038's refusal reads every point too.
    let cert = holding(31, &tlv(0x30, &many(&[0x30, 0])));
    let nameless = Some((cert_oid(31).into(), NAMELESS_DISTRIBUTION_POINT));
    elements::take();
    assert_eq!(malformed_extension(&cert), nameless);
    assert_eq!(elements::take(), (1, N));
}

fn cert_oid(id: u8) -> ::der::asn1::ObjectIdentifier {
    ::der::asn1::ObjectIdentifier::from_bytes(&[0x55, 0x1d, id]).unwrap()
}

/// LIMIT-T061: a policyMappings is judged by reading each mapping, and none is
/// put in the map that policy processing reads them into.
#[test]
fn judging_policy_mappings_makes_no_map() {
    use crate::trust::{counts::mapping_work, path_forge::tlv};
    const N: usize = 1_000;
    let mappings: Vec<u8> = (0..N)
        .flat_map(|n| {
            [
                0x30,
                8,
                6,
                3,
                0x2a,
                (n / 128) as u8,
                (n % 128) as u8,
                6,
                1,
                1,
            ]
        })
        .collect();
    let cert = holding(33, &tlv(0x30, &mappings));
    mapping_work();
    assert_eq!(certificate_defect(&cert), None);
    assert_eq!(mapping_work(), [N, 0]);
}

/// LIMIT-T061: judging a value one element at a time answers as decoding it
/// whole does ([`check_judged`]), and so does a configured root that carries
/// it, for each change of one octet of small values of each extension, and for
/// each value of the committed certificates.
#[test]
fn a_value_judged_one_element_at_a_time_is_judged_as_when_decoded_whole() {
    use crate::trust::path_forge::{name, tlv};
    let text = |tag: u8| tlv(tag, b"a");
    let directory = tlv(0xa4, &name("a"));
    let two = tlv(
        0xa4,
        &tlv(0x30, &[&name("a")[2..], &name("b")[2..]].concat()),
    );
    let other = tlv(
        0xa0,
        &[&[6, 3, 0x2a, 3, 4][..], &tlv(0xa0, &text(0x0c))].concat(),
    );
    let party = tlv(
        0xa5,
        &[tlv(0xa0, &text(0x0c)), tlv(0xa1, &text(0x13))].concat(),
    );
    let names = [
        text(0x81),
        text(0x82),
        directory.clone(),
        text(0x86),
        text(0x87),
        tlv(0x88, &[0x2a, 3, 4]),
    ]
    .concat();
    let subtree = |rest: &[u8]| tlv(0x30, &[&text(0x82), rest].concat());
    let full_name = |names: &[u8]| tlv(0xa0, &tlv(0xa0, names));
    let relative = tlv(
        0xa0,
        &tlv(0xa1, &tlv(0x30, &[6, 3, 0x55, 4, 3, 0x0c, 1, b'a'])),
    );
    let point = |fields: &[&[u8]]| tlv(0x30, &fields.concat());
    let reasons = tlv(0x81, &[6, 0x40]);
    let values: Vec<(u8, Vec<u8>)> = vec![
        (17, names.clone()),
        (17, [two.clone(), other, party].concat()),
        (
            35,
            [tlv(0x80, &[7]), tlv(0xa1, &names), tlv(0x82, &[1])].concat(),
        ),
        (
            30,
            [
                tlv(
                    0xa0,
                    &[subtree(&[0x80, 1, 1, 0x81, 1, 2]), subtree(&[])].concat(),
                ),
                tlv(0xa1, &tlv(0x30, &two)),
            ]
            .concat(),
        ),
        (
            31,
            [
                point(&[&full_name(&[text(0x86), directory].concat()), &reasons]),
                point(&[&relative, &tlv(0xa2, &two)]),
            ]
            .concat(),
        ),
        // A point that names no CRL first, in the middle and last.
        (31, [point(&[]), point(&[&full_name(&text(0x86))])].concat()),
        (
            31,
            [
                point(&[&full_name(&text(0x86))]),
                point(&[&tlv(0xa2, &[])]),
                point(&[&reasons, &tlv(0xa2, &text(0x86))]),
                point(&[&reasons]),
            ]
            .concat(),
        ),
        (
            33,
            [
                0x30, 6, 6, 1, 0x2a, 6, 1, 0x2b, 0x30, 7, 6, 2, 0x2a, 3, 6, 1, 1,
            ]
            .to_vec(),
        ),
        // Of no mapping, which is refused.
        (33, vec![]),
    ];
    // How often each answer was given: holds, does not decode, names no CRL.
    let mut answers = [0; 3];
    let mut judged = |id: u8, value: &[u8]| {
        let answer = check_judged(id, value).expect("one of the five");
        answers[match answer {
            None => 0,
            Some(policy::DOES_NOT_DECODE) => 1,
            Some(_) => 2,
        }] += 1;
        // A root fails for what does not decode alone, and for no policy
        // extension.
        let root = undecodable_extension(&holding(id, value));
        let expected = id != 33 && answer == Some(policy::DOES_NOT_DECODE);
        assert_eq!(root.is_some(), expected, "{id} {value:02x?}");
    };
    for (id, content) in &values {
        let value = tlv(0x30, content);
        judged(*id, &value);
        for at in 0..value.len() {
            for change in 1..=255 {
                let mut changed = value.clone();
                changed[at] ^= change;
                judged(*id, &changed);
            }
        }
    }
    for entry in
        std::fs::read_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/../tests/fixtures")).unwrap()
    {
        let path = entry.unwrap().path();
        if path.extension().is_none_or(|kind| kind != "der") {
            continue;
        }
        let Ok(cert) = crate::oid::certificate_from_der(&std::fs::read(&path).unwrap()) else {
            continue;
        };
        for held in cert.tbs_certificate.extensions.iter().flatten() {
            if let [0x55, 0x1d, id @ (17 | 30 | 31 | 33 | 35)] = held.extn_id.as_bytes() {
                judged(*id, held.extn_value.as_bytes());
            }
        }
    }
    assert!(answers.iter().all(|given| *given > 500), "{answers:?}");
}

/// LIMIT-013 (ALG-T009): the id of 64 octets is written dotted, one octet past
/// it by its length and SHA-256, in `details` and in the message.
#[test]
fn a_long_extension_id_is_reported_by_its_length_and_digest() {
    let leaf =
        DecodedCertificate::decode(include_bytes!("../../../../tests/fixtures/path-leaf.der"))
            .unwrap();
    for octets in [crate::quoted::SHORT, crate::quoted::SHORT + 1] {
        let content = vec![0x2a; octets];
        let defect = CertificateDefect::UnknownCritical(Oid::unchecked(&content));
        let error = certificate_defect_error(&leaf, &defect);
        let sha256 = crate::domain::hex(&crate::crypto::Hash::Sha256.digest(&content));
        let (member, words) = if octets == crate::quoted::SHORT {
            let dotted = format!("1.2{}", ".42".repeat(octets - 1));
            (serde_json::json!(dotted), dotted)
        } else {
            (
                serde_json::json!({"length": octets, "sha256": sha256}),
                format!("({octets} octets of SHA-256 {sha256})"),
            )
        };
        assert_eq!(error.details()["extension"], member);
        let message =
            format!("certificate extension {words} is critical and rssig does not process it");
        assert_eq!(error.message, message);
    }
}
