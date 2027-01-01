//! PATH-027 and PATH-029: how a path's certificates are handed to policy
//! processing, and what one search's paths spend of its step cap.
use crate::trust::path_check::*;
use crate::trust::*;

/// A certificate is self-issued only when both names encode and are the
/// same name as OpenSSL compares names (PATH-037): ASCII case, white
/// space and the string type do not tell two names apart, a non-ASCII
/// letter's case does.
#[test]
fn names_that_do_not_encode_are_not_the_same() {
    let ok = |v: &[u8]| Ok::<_, ()>(v.to_vec());
    let cn = |tag: u8, text: &str| {
        let value = [&[tag, text.len() as u8][..], text.as_bytes()].concat();
        let attribute = [&[0x06, 0x03, 0x55, 0x04, 0x03][..], &value].concat();
        let attribute = [&[0x30, attribute.len() as u8][..], &attribute].concat();
        let rdn = [&[0x31, attribute.len() as u8][..], &attribute].concat();
        [&[0x30, rdn.len() as u8][..], &rdn].concat()
    };
    assert!(same_name(ok(&[1]), ok(&[1])));
    assert!(!same_name(ok(&[1]), ok(&[2])));
    assert!(!same_name(Err(()), Err(())));
    assert!(!same_name(ok(&[1]), Err(())));
    let utf8 = cn(0x0c, "rssig CA");
    assert!(same_name(ok(&utf8), ok(&cn(0x13, "RSSIG  ca "))));
    assert!(!same_name(ok(&utf8), ok(&cn(0x0c, "rssig CB"))));
    assert!(!same_name(ok(&cn(0x0c, "zoë")), ok(&cn(0x0c, "ZOË"))));
}

/// CRL-T035: CRL-008 takes two certificates' issuers as one name
/// whenever CRL-041 could match one CRL to both, which includes every
/// pair the path builder links (PATH-037): ASCII case and white space; a
/// non-ASCII letter's case (CRL-T127) or another text is another name.
#[test]
fn crl_008_compares_issuer_names_as_crl_041_matches_them() {
    let cn = |text: &str| {
        let value = [&[0x0c, text.len() as u8][..], text.as_bytes()].concat();
        let attribute = [&[0x06, 0x03, 0x55, 0x04, 0x03][..], &value].concat();
        let attribute = [&[0x30, attribute.len() as u8][..], &attribute].concat();
        let rdn = [&[0x31, attribute.len() as u8][..], &attribute].concat();
        [&[0x30, rdn.len() as u8][..], &rdn].concat()
    };
    let chosen = |key: u8, issuer: &str| ChosenCrl {
        index: usize::from(key),
        by_another: false,
        names_issuer: false,
        #[cfg(all(feature = "revocation-crosscheck", debug_assertions))]
        by_another_key: Vec::new(),
        issuer_spki: alloc::vec![key].into(),
        issuer_name: CanonicalName::new(cn(issuer)),
    };
    for (first, second, one_name) in [
        ("Zoë CA", "Zoë CA", true),
        ("rssig CA", "RSSIG  ca", true),
        // A non-ASCII letter's case is another name (CRL-T127).
        ("Zoë CA", "ZOË CA", false),
        ("Zoë CA", "ZOë ca", true),
        ("rssig CA", "rssig CB", false),
    ] {
        let path = [chosen(1, first), chosen(2, second)];
        assert_eq!(ambiguous_issuer_keys(&path), one_name, "{first} {second}");
    }
}

/// PATH-037: `policy_cert` takes a certificate whose subject and issuer
/// differ only in ASCII case as self-issued (as OpenSSL sets
/// `EXFLAG_SI`), and one that differs in its text as not, so a self-issued
/// CA spelled so keeps RFC 5280 section 6.1.4 (h)'s exemption.
#[test]
fn a_certificate_whose_names_differ_only_in_ascii_case_is_self_issued() {
    use core::str::FromStr;
    let der = std::fs::read(alloc::format!(
        "{}/../tests/fixtures/root.der",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap();
    let mut cert = crate::oid::certificate_from_der(&der).unwrap();
    let self_issued_as = |cert: &Certificate| {
        policy_cert(&DecodedCertificate::from_certificate(cert.clone())).self_issued
    };
    assert!(self_issued_as(&cert));
    let subject = cert.tbs_certificate.subject.to_string();
    for (issuer, self_issued) in [
        (subject.to_uppercase(), true),
        (alloc::format!("{subject}x"), false),
    ] {
        cert.tbs_certificate.issuer = crate::x509_model::Name::from_str(&issuer).unwrap();
        assert_ne!(cert.tbs_certificate.issuer, cert.tbs_certificate.subject);
        assert_eq!(self_issued_as(&cert), self_issued, "{issuer}");
    }
}

/// PATH-028 (PATH-T042): a policy extension the tree finds malformed,
/// here a certificatePolicies that names a policy twice, always names
/// its certificate, so the path's rejection is that certificate's
/// extension defect and its message names the rule broken; the
/// `Malformed` arm of `policy_error`, which has no extension value to
/// judge, is reached by no path while this holds.
#[test]
fn a_malformed_policy_extension_is_rejected_as_its_certificates_defect() {
    let der = |name: &str| {
        let path = alloc::format!("{}/../tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
        DecodedCertificate::decode(&std::fs::read(&path).unwrap()).unwrap()
    };
    for (path, at) in [
        (vec![der("path-policy-leaf-repeated-policy.der")], 0),
        (
            vec![
                der("path-policy-leaf-two-policies.der"),
                der("path-policy-repeated-policy-ca.der"),
            ],
            1,
        ),
    ] {
        let (failure, named) =
            path_policy_failure(&path, &PolicyInputs::RSSIG, &core::cell::Cell::new(0)).unwrap();
        assert!(matches!(failure, PolicyFailure::Malformed { .. }));
        assert_eq!(named, Some(at));
        let PathRejection::CertificateDefect(cert, defect) =
            policy_rejection(&path, failure, named)
        else {
            panic!("a malformed policy extension is not an extension defect");
        };
        let error = certificate_defect_error(&cert, &defect);
        assert_eq!(
            error.message,
            "certificate extension 2.5.29.32 names a policy twice"
        );
        assert_eq!(error.details()["reason"], "malformed_extension");
    }
}

/// PATH-028: the words of the tree's Malformed failure are those of the
/// extension it names, whatever defect another policy extension before
/// it in the certificate has: here an empty policyConstraints written
/// before a certificatePolicies that names a policy twice, which the
/// tree reads first.
#[test]
fn a_malformed_policy_failure_is_worded_by_the_extension_it_names() {
    let path = alloc::format!(
        "{}/../tests/fixtures/path-policy-repeated-policy-ca.der",
        env!("CARGO_MANIFEST_DIR")
    );
    let mut cert: Certificate =
        (*DecodedCertificate::decode(&std::fs::read(&path).unwrap()).unwrap()).clone();
    cert.tbs_certificate.extensions.as_mut().unwrap().insert(
        0,
        crate::x509_model::Extension {
            extn_id: "2.5.29.36".parse().unwrap(),
            critical: false,
            extn_value: ::der::asn1::OctetString::new([0x30, 0x00]).unwrap(),
        },
    );
    let path = [DecodedCertificate::from_certificate(cert)];
    let failure = PolicyFailure::Malformed {
        index: 0,
        extension: policy::PolicyExtension::CertificatePolicies,
    };
    let PathRejection::CertificateDefect(cert, defect) = policy_rejection(&path, failure, Some(0))
    else {
        panic!("a malformed policy extension is not an extension defect");
    };
    assert_eq!(
        certificate_defect_error(&cert, &defect).message,
        "certificate extension 2.5.29.32 names a policy twice"
    );
}

/// PATH-029: the policy steps of every candidate path one search checks
/// add up in the search's count, which `PathEvaluator::check` hands each
/// path; once they would pass `MAX_POLICY_VISITS`, a path that passes on
/// its own fails `TreeTooLarge`, so the work a search can make rssig do
/// is bounded whatever the number of candidates it offers.
#[test]
fn the_paths_of_one_search_share_the_policy_step_cap() {
    let der = |name: &str| {
        let path = alloc::format!("{}/../tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
        DecodedCertificate::decode(&std::fs::read(&path).unwrap()).unwrap()
    };
    // 998 mappings: the largest tree the node cap admits.
    let path = [
        der("path-policy-node-cap-leaf.der"),
        der("path-policy-node-cap-ca.der"),
    ];
    let check = |steps: &core::cell::Cell<usize>| {
        path_check_failure(&path, None, None, &PolicyInputs::RSSIG, steps).unwrap()
    };
    let steps = core::cell::Cell::new(0);
    assert!(check(&steps).is_none());
    let one = steps.get();
    assert!(one > 0);
    let fit = policy::MAX_POLICY_VISITS / one;
    for _ in 1..fit {
        assert!(check(&steps).is_none());
    }
    assert_eq!(steps.get(), fit * one);
    assert!(matches!(
        check(&steps),
        Some(PathCheckFailure::Policy(PolicyFailure::TreeTooLarge, None))
    ));
    // A fresh search starts again from nothing.
    assert!(check(&core::cell::Cell::new(0)).is_none());
}
