//! PATH-037 fixtures: chains whose issuer names are spelled otherwise than
//! the subject of the certificate that issued them, in ways RFC 5280 section
//! 7.1 compares equal (PATH-T040), and a SET OF written out of DER order
//! (PATH-T048).
//!
//! Each is `good-intermediate.exe`'s chain (root, intermediate, signer) with
//! one name rewritten, the certificates and the SignerInfo's
//! issuerAndSerialNumber written to match, and every certificate signed again
//! over the bytes written (`universal_names::chain`), so a verdict that moves
//! is the spelling's.
use super::universal_names::{chain, common_name, names_of, text_of, ucs4};
use super::*;

/// The attribute type organizationName.
const ORGANIZATION: &[u8] = &[0x55, 0x04, 0x0a];
/// The attribute type commonName.
const COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];

/// A Name of one RDN holding `attributes` in the order given, not sorted.
fn one_rdn(attributes: &[Vec<u8>]) -> Vec<u8> {
    seq(&[tlv(0x31, &attributes.concat())])
}

/// Whether `first` comes before `second` in a DER SET OF: compared as octet
/// strings, the shorter padded with zeros at its end (X.690 section 11.6).
fn der_before(first: &[u8], second: &[u8]) -> bool {
    let length = first.len().max(second.len());
    let padded = |value: &[u8]| {
        let mut value = value.to_vec();
        value.resize(length, 0);
        value
    };
    padded(first) <= padded(second)
}

pub(super) fn write(out: &mut Generated) {
    let root = out.read("root.der");
    let (_, root_subject) = names_of(&root);
    let embedded = {
        let pe = out.read("good-intermediate.exe");
        let parsed = pe::Pe::parse(&pe).unwrap();
        let sd = cms::SignedData::parse(parsed.certificates().unwrap()[0]).unwrap();
        sd.certs
            .iter()
            .map(|certificate| certificate.der().to_vec())
            .collect::<Vec<_>>()
    };
    let (_, intermediate) = names_of(&embedded[1]);
    let text = text_of(&intermediate);
    assert_eq!(text, "rssig intermediate");
    assert_eq!(text_of(&root_subject), "rssig test root");
    let utf8 = |text: &str| common_name(0x0c, text.as_bytes());

    // The signer's issuer spelled otherwise than the intermediate's subject.
    for (name, issuer) in [
        // Case (PKITS 4.3.5, 4.3.11).
        ("good-issuer-name-case.exe", utf8("RSSIG Intermediate")),
        // White space: leading, trailing and repeated (PKITS 4.3.3, 4.3.4).
        (
            "good-issuer-name-spaces.exe",
            utf8("  rssig   intermediate "),
        ),
        // PrintableString against UTF8String (PKITS 4.3.10).
        (
            "good-issuer-name-printable.exe",
            common_name(0x13, text.as_bytes()),
        ),
        // Other text: still no issuer.
        ("bad-issuer-name-other-text.exe", utf8("rssig intermediatf")),
    ] {
        out.put(name, chain(out, &root_subject, &intermediate, &issuer));
    }

    // The intermediate's issuer spelled otherwise than the configured root's
    // subject: the anchor is found by the same comparison.
    out.put(
        "good-root-name-case.exe",
        chain(out, &utf8("RSSIG TEST ROOT"), &intermediate, &intermediate),
    );

    // A non-ASCII letter in another case: OpenSSL folds ASCII case only, so
    // the path finds no issuer (where CRL-041, for a CRL, folds Unicode).
    out.put(
        "bad-issuer-name-unicode-case.exe",
        chain(
            out,
            &root_subject,
            &utf8("Zoë intermediate"),
            &utf8("ZOË INTERMEDIATE"),
        ),
    );

    // PATH-037, CRL-041 (review of PR #277): the intermediate's subject a
    // UniversalString "Zoë intermediate", the signer's issuer the UTF8String
    // of the same text (one name to the path, ASCII-folded). Two CRLs of the
    // intermediate's key: a newer one naming its issuer "ZOË INTERMEDIATE",
    // which CRL-041 matches to the signer's issuer (Unicode case), revoking
    // the signer; and an older clean one naming "Zoë intermediate". The
    // revoking CRL must reach CRL-041's choice: a prefilter that compared a
    // CRL's issuer only with the certificates' subjects (ASCII-folded against
    // the UniversalString) would drop it, and the clean one would decide.
    let signer_serial = {
        let signer = crate::oid::certificate_from_der(&embedded[0]).unwrap();
        signer.tbs_certificate.serial_number.clone()
    };
    out.put(
        "good-issuer-name-universal-subject.exe",
        chain(
            out,
            &root_subject,
            &common_name(0x1c, &ucs4("Zoë intermediate")),
            &utf8("Zoë intermediate"),
        ),
    );
    let intermediate_key = SigningKey::from_bytes((&[15u8; 32]).into()).unwrap();
    let name_of = |der: &[u8]| <x509_cert::name::Name as ::der::Decode>::from_der(der).unwrap();
    const AT: u64 = 1_800_000_000;
    out.put(
        "crl-issuer-name-case-revoking.crl",
        super::crl_applicability::crl_full_named(
            name_of(&utf8("ZOË INTERMEDIATE")),
            &intermediate_key,
            AT - 100,
            Some(AT + 10_000),
            None,
            vec![],
            Some(vec![x509_cert::crl::RevokedCert {
                serial_number: signer_serial,
                revocation_date: tm(AT - 200),
                crl_entry_extensions: None,
            }]),
        ),
    );
    out.put(
        "crl-issuer-name-case-clean.crl",
        super::crl_applicability::crl_full_named(
            name_of(&utf8("Zoë intermediate")),
            &intermediate_key,
            AT - 1_000,
            Some(AT + 10_000),
            None,
            vec![],
            None,
        ),
    );

    // PATH-T048: the intermediate's subject, one RDN of two attributes,
    // written out of DER order (the root signs those bytes), and the signer's
    // issuer, the same name, written in DER order.
    let attributes = {
        let organization = seq(&[oid(ORGANIZATION), tlv(0x0c, b"rssig")]);
        let common = seq(&[oid(COMMON_NAME), tlv(0x0c, text.as_bytes())]);
        if der_before(&organization, &common) {
            [organization, common]
        } else {
            [common, organization]
        }
    };
    let sorted = one_rdn(&attributes);
    let unsorted = one_rdn(&[attributes[1].clone(), attributes[0].clone()]);
    assert_ne!(sorted, unsorted);
    out.put(
        "good-issuer-name-set-order.exe",
        chain(out, &root_subject, &unsorted, &sorted),
    );
}

#[test]
#[ignore = "regenerates the PATH-037 issuer name fixtures; review binaries and update manifest"]
fn regenerate_issuer_names_fixtures() {
    regenerate("issuer_names::write");
}

/// PATH-T048: the subject of the intermediate in
/// `good-issuer-name-set-order.exe` is written out of DER order and re-encodes
/// sorted, to the bytes of the signer's issuer, so the fixture tests what it
/// says: the two names differ as written and agree as x509-cert writes them.
#[test]
fn the_set_order_fixture_writes_one_name_two_ways() {
    use ::der::{Decode, Encode};
    let dir = generated_fixtures::fixtures_dir();
    let pe = std::fs::read(dir.join("good-issuer-name-set-order.exe")).unwrap();
    let parsed = pe::Pe::parse(&pe).unwrap();
    let signed = cms::SignedData::parse(parsed.certificates().unwrap()[0]).unwrap();
    let (signer_issuer, _) = names_of(signed.certs[0].der());
    let (_, intermediate_subject) = names_of(signed.certs[1].der());
    assert_ne!(signer_issuer, intermediate_subject);
    let decoded = x509_cert::name::Name::from_der(&intermediate_subject).unwrap();
    assert_eq!(decoded.to_der().unwrap(), signer_issuer);
}

/// PATH-037: what each fixture's names are, so that a verdict that moves is
/// the comparison's and not a generator fault. In each file the signer's
/// issuer and the intermediate's subject differ in bytes; OpenSSL's
/// comparison (`CanonicalName`) links them in the `good-` files and not in
/// the `bad-` ones, while CRL-041's (`ComparableName`) also links the
/// non-ASCII case of `bad-issuer-name-unicode-case.exe`, and neither links
/// other text. `good-root-name-case.exe` spells the intermediate's issuer
/// otherwise than the root's subject.
#[test]
fn each_issuer_name_fixture_spells_the_names_it_says() {
    use crate::trust::{CanonicalName, ComparableName};
    let dir = generated_fixtures::fixtures_dir();
    let names = |file: &str| {
        let pe = std::fs::read(dir.join(file)).unwrap();
        let parsed = pe::Pe::parse(&pe).unwrap();
        let signed = cms::SignedData::parse(parsed.certificates().unwrap()[0]).unwrap();
        let (signer_issuer, _) = names_of(signed.certs[0].der());
        let (intermediate_issuer, intermediate_subject) = names_of(signed.certs[1].der());
        (signer_issuer, intermediate_issuer, intermediate_subject)
    };
    let linked = |a: &[u8], b: &[u8]| {
        assert_ne!(a, b);
        (
            CanonicalName::new(a.to_vec()).matches(&CanonicalName::new(b.to_vec())),
            ComparableName::new(a.to_vec()).matches(&ComparableName::new(b.to_vec())),
        )
    };
    for (file, path, crl) in [
        ("good-issuer-name-case.exe", true, true),
        ("good-issuer-name-spaces.exe", true, true),
        ("good-issuer-name-printable.exe", true, true),
        ("good-issuer-name-set-order.exe", true, true),
        ("good-issuer-name-universal-subject.exe", true, true),
        ("bad-issuer-name-unicode-case.exe", false, true),
        ("bad-issuer-name-other-text.exe", false, false),
    ] {
        let (signer_issuer, _, intermediate_subject) = names(file);
        assert_eq!(
            linked(&signer_issuer, &intermediate_subject),
            (path, crl),
            "{file}"
        );
    }
    let root = std::fs::read(dir.join("root.der")).unwrap();
    let (_, root_subject) = names_of(&root);
    let (signer_issuer, intermediate_issuer, intermediate_subject) =
        names("good-root-name-case.exe");
    assert_eq!(signer_issuer, intermediate_subject);
    assert_eq!(linked(&intermediate_issuer, &root_subject), (true, true));

    // The CRL prefilter's case (`crl-041-a-crl-matching-the-certificates-
    // issuer-is-chosen-whatever-its-issuers-subject`) guards the prefilter
    // only while the revoking CRL's issuer matches the signer's issuer field
    // under CRL-041 and no subject on the chain (the intermediate's
    // UniversalString subject, the root's), and the clean CRL's matches the
    // intermediate's subject.
    let crl_issuer = |file: &str| {
        let der = std::fs::read(dir.join(file)).unwrap();
        crate::universal_string::name_der(
            &crate::oid::crl_from_der(&der).unwrap().tbs_cert_list.issuer,
        )
        .unwrap()
    };
    let crl = |a: &[u8], b: &[u8]| {
        ComparableName::new(a.to_vec()).matches(&ComparableName::new(b.to_vec()))
    };
    let (signer_issuer, _, intermediate_subject) = names("good-issuer-name-universal-subject.exe");
    let revoking = crl_issuer("crl-issuer-name-case-revoking.crl");
    let clean = crl_issuer("crl-issuer-name-case-clean.crl");
    assert!(crl(&revoking, &signer_issuer));
    assert!(!crl(&revoking, &intermediate_subject));
    assert!(!crl(&revoking, &root_subject));
    assert!(crl(&clean, &intermediate_subject));
    assert!(crl(&clean, &signer_issuer));
}
