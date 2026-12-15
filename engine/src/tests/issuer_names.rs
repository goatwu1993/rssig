//! PATH-037 and CRL-041 fixtures: chains whose issuer names are spelled
//! otherwise than the subject of the certificate that issued them, in ways
//! OpenSSL's name comparison compares equal (PATH-T040) or, in the `bad-`
//! files, apart; CRLs of an intermediate's key naming it otherwise or byte
//! for byte, beside chains that spell its name either way (PATH-T040,
//! CRL-T127); and a SET OF written out of DER order (PATH-T048).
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
    // the path finds no issuer.
    out.put(
        "bad-issuer-name-unicode-case.exe",
        chain(
            out,
            &root_subject,
            &utf8("Zoë intermediate"),
            &utf8("ZOË INTERMEDIATE"),
        ),
    );

    // PATH-037, CRL-041: the intermediate's subject a UniversalString "Zoë
    // intermediate", the signer's issuer the UTF8String of the same text (one
    // name, ASCII-folded). Two CRLs of the intermediate's key: a newer one
    // naming its issuer "ZOË INTERMEDIATE", another issuer's name to rssig,
    // OpenSSL and Bouncy Castle (CRL-T127), revoking the signer; and an older
    // clean one naming "Zoë intermediate", which decides.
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
                serial_number: signer_serial.clone(),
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

    // CRL-041 (CRL-T127): a chain whose intermediate is the UTF8String
    // "Zoë intermediate", spelled so in the signer's issuer too, and two
    // clean CRLs of the intermediate's key whose issuer differs from that
    // name only where OpenSSL and Bouncy Castle keep names apart: a
    // non-ASCII letter's case, and a no-break space (U+00A0) for a space.
    // `crl-issuer-name-case-clean.crl` names it byte for byte.
    out.put(
        "good-issuer-name-unicode.exe",
        chain(
            out,
            &root_subject,
            &utf8("Zoë intermediate"),
            &utf8("Zoë intermediate"),
        ),
    );
    for (file, issuer) in [
        ("crl-issuer-name-unicode-case-clean.crl", "ZOË INTERMEDIATE"),
        (
            "crl-issuer-name-unicode-space-clean.crl",
            "Zoë\u{a0}intermediate",
        ),
    ] {
        out.put(
            file,
            super::crl_applicability::crl_full_named(
                name_of(&utf8(issuer)),
                &intermediate_key,
                AT - 1_000,
                Some(AT + 10_000),
                None,
                vec![],
                None,
            ),
        );
    }

    // CRL-041 (CRL-T127): a chain whose intermediate's name holds a BMPString
    // that is no Unicode text (a lone surrogate unit), the signer's issuer
    // written in the same bytes; a newer CRL of the intermediate's key naming
    // it with the commonName in another ASCII case, revoking the signer, and
    // an older clean one naming it byte for byte. OpenSSL refuses to read such
    // a name, and rssig compares it by its bytes only, so the revoking CRL
    // names another issuer and the clean one decides.
    let malformed = |common_name: &str| {
        seq(&[
            tlv(0x31, &seq(&[oid(ORGANIZATION), tlv(0x1e, &[0xd8, 0x00])])),
            tlv(
                0x31,
                &seq(&[oid(COMMON_NAME), tlv(0x0c, common_name.as_bytes())]),
            ),
        ])
    };
    out.put(
        "good-issuer-name-malformed-bmp.exe",
        chain(
            out,
            &root_subject,
            &malformed("rssig intermediate"),
            &malformed("rssig intermediate"),
        ),
    );
    for (file, common_name, this_update, revoked) in [
        (
            "crl-issuer-name-malformed-bmp-case-revoking.crl",
            "RSSIG INTERMEDIATE",
            AT - 100,
            true,
        ),
        (
            "crl-issuer-name-malformed-bmp-clean.crl",
            "rssig intermediate",
            AT - 1_000,
            false,
        ),
    ] {
        out.put(
            file,
            super::crl_applicability::crl_full_named(
                name_of(&malformed(common_name)),
                &intermediate_key,
                this_update,
                Some(AT + 10_000),
                None,
                vec![],
                revoked.then(|| {
                    vec![x509_cert::crl::RevokedCert {
                        serial_number: signer_serial.clone(),
                        revocation_date: tm(AT - 200),
                        crl_entry_extensions: None,
                    }]
                }),
            ),
        );
    }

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

/// PATH-037, CRL-041: what each fixture's names are, so that a verdict that
/// moves is the comparison's and not a generator fault. In each file the
/// signer's issuer and the intermediate's subject differ in bytes; the
/// comparison (`CanonicalName`, OpenSSL's) links them in the `good-` files and
/// not in the `bad-` ones. `good-root-name-case.exe` spells the
/// intermediate's issuer otherwise than the root's subject.
#[test]
fn each_issuer_name_fixture_spells_the_names_it_says() {
    use crate::trust::CanonicalName;
    let dir = generated_fixtures::fixtures_dir();
    let names = |file: &str| {
        let pe = std::fs::read(dir.join(file)).unwrap();
        let parsed = pe::Pe::parse(&pe).unwrap();
        let signed = cms::SignedData::parse(parsed.certificates().unwrap()[0]).unwrap();
        let (signer_issuer, _) = names_of(signed.certs[0].der());
        let (intermediate_issuer, intermediate_subject) = names_of(signed.certs[1].der());
        (signer_issuer, intermediate_issuer, intermediate_subject)
    };
    let matched = |a: &[u8], b: &[u8]| {
        CanonicalName::new(a.to_vec()).matches(&CanonicalName::new(b.to_vec()))
    };
    let linked = |a: &[u8], b: &[u8]| {
        assert_ne!(a, b);
        matched(a, b)
    };
    for (file, path) in [
        ("good-issuer-name-case.exe", true),
        ("good-issuer-name-spaces.exe", true),
        ("good-issuer-name-printable.exe", true),
        ("good-issuer-name-set-order.exe", true),
        ("good-issuer-name-universal-subject.exe", true),
        ("bad-issuer-name-unicode-case.exe", false),
        ("bad-issuer-name-other-text.exe", false),
    ] {
        let (signer_issuer, _, intermediate_subject) = names(file);
        assert_eq!(
            linked(&signer_issuer, &intermediate_subject),
            path,
            "{file}"
        );
    }
    let root = std::fs::read(dir.join("root.der")).unwrap();
    let (_, root_subject) = names_of(&root);
    let (signer_issuer, intermediate_issuer, intermediate_subject) =
        names("good-root-name-case.exe");
    assert_eq!(signer_issuer, intermediate_subject);
    assert!(linked(&intermediate_issuer, &root_subject));

    // CRL-T127: each CRL whose case says it names another issuer differs
    // from the name it is set beside only where OpenSSL and Bouncy Castle
    // keep names apart (a non-ASCII letter's case, a no-break space), so it
    // would match under a Unicode fold and its case measures that alone; the
    // clean CRLs it is set against name the signer's issuer as the
    // comparison matches it.
    let crl_issuer = |file: &str| {
        let der = std::fs::read(dir.join(file)).unwrap();
        crate::universal_string::name_der(
            &crate::oid::crl_from_der(&der).unwrap().tbs_cert_list.issuer,
        )
        .unwrap()
    };
    let unicode_folded = |name: &[u8]| text_of(name).to_lowercase().replace('\u{a0}', " ");
    let differs_beyond_ascii = |a: &[u8], b: &[u8]| {
        assert!(!linked(a, b));
        assert_eq!(unicode_folded(a), unicode_folded(b));
    };
    let clean = crl_issuer("crl-issuer-name-case-clean.crl");
    // `crl-041-a-revoking-crl-naming-the-issuer-in-another-non-ascii-case-is-
    // another-issuers`: the revoking CRL names neither the signer's issuer
    // nor any subject on the chain; the clean one names the signer's issuer.
    let (signer_issuer, _, intermediate_subject) = names("good-issuer-name-universal-subject.exe");
    let revoking = crl_issuer("crl-issuer-name-case-revoking.crl");
    differs_beyond_ascii(&revoking, &signer_issuer);
    assert!(!matched(&revoking, &intermediate_subject));
    assert!(!matched(&revoking, &root_subject));
    assert!(matched(&clean, &intermediate_subject));
    assert!(matched(&clean, &signer_issuer));

    // In `good-issuer-name-unicode.exe` the signer's issuer is the
    // intermediate's subject byte for byte, and `crl-issuer-name-case-clean`
    // names it so.
    let (signer_issuer, _, intermediate_subject) = names("good-issuer-name-unicode.exe");
    assert_eq!(signer_issuer, intermediate_subject);
    assert_eq!(clean, signer_issuer);
    for file in [
        "crl-issuer-name-unicode-case-clean.crl",
        "crl-issuer-name-unicode-space-clean.crl",
    ] {
        differs_beyond_ascii(&crl_issuer(file), &signer_issuer);
    }
}
