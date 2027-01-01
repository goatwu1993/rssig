//! PATH-037 and CRL-041 fixtures: chains whose issuer names are spelled
//! otherwise than the subject of the certificate that issued them, in ways
//! OpenSSL's name comparison compares equal (PATH-T040) or, in the `bad-`
//! files, apart; CRLs of an intermediate's key naming it otherwise or byte
//! for byte, beside chains that spell its name either way (PATH-T040,
//! CRL-T127); a SET OF written out of DER order (PATH-T048); and a
//! self-issued rollover whose two issuers differ only in that order
//! (CRL-T129).
//!
//! Each is `good-intermediate.exe`'s chain (root, intermediate, signer) with
//! one name, or for the rollover every issuer name and the intermediate's
//! subject, rewritten, the certificates and the SignerInfo's
//! issuerAndSerialNumber written to match, and every certificate signed again
//! over the bytes written (`universal_names::chain`), so a verdict that moves
//! is the spelling's.
use super::universal_names::{chain, common_name, names_of, renamed, text_of, ucs4};
use super::*;

/// The attribute type organizationName.
const ORGANIZATION: &[u8] = &[0x55, 0x04, 0x0a];
/// The attribute type commonName.
const COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];

/// A Name of one RDN holding `attributes` in the order given, not sorted.
fn one_rdn(attributes: &[Vec<u8>]) -> Vec<u8> {
    seq(&[tlv(0x31, &attributes.concat())])
}

/// `crl` with its issuer replaced, signed again by `key` over the bytes
/// written: ECDSA P-256 with SHA-256, as `crl_full_named` signs.
fn crl_issued_as(crl: &[u8], issuer: &[u8], key: &SigningKey) -> Vec<u8> {
    let outer = der::one(crl, 0x30).unwrap().children().unwrap();
    let mut tbs: Vec<Vec<u8>> = der::one(outer[0].full, 0x30)
        .unwrap()
        .children()
        .unwrap()
        .iter()
        .map(|field| field.full.to_vec())
        .collect();
    // version, signature, issuer.
    assert_eq!(tbs[0][0], 0x02, "a CRL with a version");
    tbs[2] = issuer.to_vec();
    let tbs = seq(&tbs);
    let signature: Signature = p256::ecdsa::signature::Signer::sign(key, &tbs);
    let mut bits = vec![0];
    bits.extend_from_slice(signature.to_der().as_bytes());
    seq(&[tbs, outer[1].full.to_vec(), tlv(0x03, &bits)])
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
        let sd = cms::SignedData::parse(parsed.certificate().unwrap()).unwrap();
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
    let name_of = |der: &[u8]| <crate::x509_model::Name as ::der::Decode>::from_der(der).unwrap();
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
            Some(vec![crate::x509_model::RevokedCert {
                serial_number: crate::x509_model::tests::listed(signer_serial.clone()),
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

    // PATH-040 (PATH-T057): a chain whose intermediate's subject and signer's
    // issuer, byte for byte the same, hold an organizationName that is no
    // Unicode text: a BMPString with a lone surrogate unit, a BMPString of odd
    // length, a UTF8String that is not UTF-8. The names link by their bytes,
    // so only the refusal of such a value (OpenSSL's) rejects the file. A CRL
    // of the intermediate's key naming such an issuer, and a root whose names
    // hold such a value, are refused as inputs.
    let malformed = |value: &[u8]| {
        seq(&[
            tlv(0x31, &seq(&[oid(ORGANIZATION), value.to_vec()])),
            tlv(0x31, &seq(&[oid(COMMON_NAME), tlv(0x0c, text.as_bytes())])),
        ])
    };
    let surrogate = tlv(0x1e, &[0xd8, 0x00]);
    for (file, value) in [
        ("bad-name-bmp-surrogate.exe", surrogate.clone()),
        (
            "bad-name-bmp-odd-length.exe",
            tlv(0x1e, &[0x00, 0x61, 0x00]),
        ),
        ("bad-name-utf8-not-utf8.exe", tlv(0x0c, &[0x61, 0xff])),
        // PATH-051: whole text, in a type OpenSSL reads in no name.
        ("bad-name-visible-string.exe", tlv(0x1a, b"rssig")),
    ] {
        let name = malformed(&value);
        out.put(file, chain(out, &root_subject, &name, &name));
    }
    for (file, value) in [
        ("crl-name-bmp-surrogate.crl", surrogate.clone()),
        (
            "crl-name-bmp-odd-length.crl",
            tlv(0x1e, &[0x00, 0x61, 0x00]),
        ),
        ("crl-name-utf8-not-utf8.crl", tlv(0x0c, &[0x61, 0xff])),
    ] {
        out.put(
            file,
            super::crl_applicability::crl_full_named(
                name_of(&malformed(&value)),
                &intermediate_key,
                AT - 1_000,
                Some(AT + 10_000),
                None,
                vec![],
                None,
            ),
        );
    }
    // tsa-good.exe with the last byte of its TSA certificate's subject (the
    // commonName "rssig test TSA", a UTF8String) written 0xFF, which is not
    // UTF-8, in the copy the timestamp token's own set holds only: the
    // signature's set holds another copy, left as it is, which the signature's
    // parse reads first. Same length, so nothing else moves; the copy is
    // outside the Authenticode digest and the token's signature, and is
    // refused before its signature is read.
    let tsa_good = out.read("tsa-good.exe");
    let (token, tsa_certificate) = {
        let parsed = pe::Pe::parse(&tsa_good).unwrap();
        let sd = cms::SignedData::parse(parsed.certificate().unwrap()).unwrap();
        let fields = sd.signers[0].children().unwrap();
        let mut found = Vec::new();
        for attribute in fields[6].children().unwrap() {
            let attribute = attribute.children().unwrap();
            if attribute[0].body == cms::COUNTERSIGN {
                continue;
            }
            for value in attribute[1].children().unwrap() {
                let token = cms::SignedData::parse_timestamp_token(value.full).unwrap();
                for certificate in &token.certs {
                    if names_of(certificate.der()).1.ends_with(b"rssig test TSA") {
                        found.push((value.full.to_vec(), certificate.der().to_vec()));
                    }
                }
            }
        }
        assert_eq!(found.len(), 1, "one TSA certificate named rssig test TSA");
        found.remove(0)
    };
    let find = |within: &[u8], part: &[u8]| {
        let mut at = within
            .windows(part.len())
            .enumerate()
            .filter(|(_, w)| *w == part);
        let (first, _) = at.next().unwrap();
        assert!(at.next().is_none(), "found once");
        first
    };
    let subject = names_of(&tsa_certificate).1;
    let at = find(&tsa_good, &token)
        + find(&token, &tsa_certificate)
        + find(&tsa_certificate, &subject)
        + subject.len()
        - 1;
    let mut patched = tsa_good.clone();
    assert_eq!(patched[at], b'A');
    patched[at] = 0xff;
    // The signature's set still holds the certificate as it was.
    assert_eq!(
        patched
            .windows(tsa_certificate.len())
            .filter(|w| *w == tsa_certificate)
            .count(),
        1
    );
    out.put("bad-name-tsa-certificate-utf8-not-utf8.exe", patched);
    let root_name = seq(&[tlv(
        0x31,
        &seq(&[oid(COMMON_NAME), tlv(0x0c, b"rssig test root\xff")]),
    )]);
    // PATH-051: the root's own name, in a VisibleString.
    let visible_name = seq(&[tlv(
        0x31,
        &seq(&[oid(COMMON_NAME), tlv(0x1a, b"rssig test root")]),
    )]);
    for (file, name) in [
        ("root-name-utf8-not-utf8.der", &root_name),
        ("root-name-visible-string.der", &visible_name),
    ] {
        out.put(
            file,
            super::universal_names::renamed(&root, Some(name), Some(name), &identity().root_key),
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

    // CRL-008 (CRL-T129): a self-issued key rollover under a name of those
    // two attributes. The root writes it out of DER order; the rollover
    // certificate (the intermediate's key), issued under it byte for byte,
    // writes its own subject in order, as the signer's issuer does. Each key's CRL
    // names no key and spells its issuer as that key's certificates do.
    out.put(
        "issuer-name-set-order-rollover-root.der",
        renamed(
            &root,
            Some(&unsorted),
            Some(&unsorted),
            &identity().root_key,
        ),
    );
    out.put(
        "good-issuer-name-set-order-rollover.exe",
        chain(out, &unsorted, &sorted, &sorted),
    );
    let clean = |key: &SigningKey| {
        super::crl_applicability::crl_full_named(
            name_of(&sorted),
            key,
            AT - 1_000,
            Some(AT + 10_000),
            None,
            vec![],
            None,
        )
    };
    out.put(
        "crl-issuer-name-set-order-rollover-root.crl",
        crl_issued_as(
            &clean(&identity().root_key),
            &unsorted,
            &identity().root_key,
        ),
    );
    out.put(
        "crl-issuer-name-set-order-rollover.crl",
        clean(&intermediate_key),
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
    let signed = cms::SignedData::parse(parsed.certificate().unwrap()).unwrap();
    let (signer_issuer, _) = names_of(signed.certs[0].der());
    let (_, intermediate_subject) = names_of(signed.certs[1].der());
    assert_ne!(signer_issuer, intermediate_subject);
    let decoded = crate::x509_model::Name::from_der(&intermediate_subject).unwrap();
    assert_eq!(decoded.to_der().unwrap(), signer_issuer);
}

/// CRL-008, CRL-T129: the rollover's two issuers are one name written two
/// ways, the root's out of DER order and the rollover certificate's in it,
/// and each CRL spells its issuer as its certificate does, so the revocation
/// cross-check's webpki, which pairs them by bytes, has no failure to show.
#[test]
fn the_set_order_rollover_fixture_writes_one_name_two_ways() {
    use ::der::{Decode, Encode};
    let dir = generated_fixtures::fixtures_dir();
    let read = |file: &str| std::fs::read(dir.join(file)).unwrap();
    let pe = read("good-issuer-name-set-order-rollover.exe");
    let parsed = pe::Pe::parse(&pe).unwrap();
    let signed = cms::SignedData::parse(parsed.certificate().unwrap()).unwrap();
    let (signer_issuer, _) = names_of(signed.certs[0].der());
    let (rollover_issuer, rollover_subject) = names_of(signed.certs[1].der());
    let (_, root_subject) = names_of(&read("issuer-name-set-order-rollover-root.der"));
    assert_eq!(signer_issuer, rollover_subject);
    assert_eq!(rollover_issuer, root_subject);
    assert_ne!(signer_issuer, rollover_issuer);
    let decoded = crate::x509_model::Name::from_der(&rollover_issuer).unwrap();
    assert_eq!(decoded.to_der().unwrap(), signer_issuer);
    // A CRL's issuer as written: the third field of its tbsCertList.
    let crl_issuer = |file: &str| {
        let der = read(file);
        let outer = der::one(&der, 0x30).unwrap().children().unwrap();
        let tbs = der::one(outer[0].full, 0x30).unwrap().children().unwrap();
        tbs[2].full.to_vec()
    };
    assert_eq!(
        crl_issuer("crl-issuer-name-set-order-rollover.crl"),
        signer_issuer
    );
    assert_eq!(
        crl_issuer("crl-issuer-name-set-order-rollover-root.crl"),
        rollover_issuer
    );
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
        let signed = cms::SignedData::parse(parsed.certificate().unwrap()).unwrap();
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

/// PATH-T058, guarded (PATH-040): policy processing decides self-issued on a
/// certificate's names re-encoded (`policy_cert`), the path builder on the
/// names as the file writes them (PATH-037). The two agree only while every
/// name of a certificate that decodes compares by its prepared form (never by
/// its whole bytes), whatever order its SET OF is written in: so each name of every certificate fixture, and of the
/// chain whose intermediate's subject writes its SET OF out of DER order, has
/// prepared keys and the same key as written and re-encoded. A name that
/// compared by its bytes (as one holding a value that is no Unicode text did
/// before PATH-040) fails here.
#[test]
fn every_certificate_name_compares_alike_as_written_and_re_encoded() {
    use crate::trust::{CanonicalName, NameKey};
    let dir = generated_fixtures::fixtures_dir();
    let mut certificates: Vec<Vec<u8>> = std::fs::read_dir(&dir)
        .unwrap()
        .map(Result::unwrap)
        .filter(|entry| entry.file_name().to_str().unwrap().ends_with(".der"))
        .map(|entry| std::fs::read(entry.path()).unwrap())
        .collect();
    let pe = std::fs::read(dir.join("good-issuer-name-set-order.exe")).unwrap();
    let parsed = pe::Pe::parse(&pe).unwrap();
    let signed = cms::SignedData::parse(parsed.certificate().unwrap()).unwrap();
    certificates.extend(signed.certs.iter().map(|c| c.der().to_vec()));
    // The shape PATH-T058 named: the intermediate with a subject holding a
    // BMPString of odd length in an RDN whose SET OF is written out of DER
    // order. PATH-040 refuses it, and the assertion below is what guards that:
    // were it read, `CanonicalName` (which no longer has a bytes-only branch
    // for such a value) would key the value by its exact encoding, and the
    // checks in the loop would pass, so they do not guard this shape.
    let malformed = {
        let bad = seq(&[oid(COMMON_NAME), tlv(0x1e, &[0, b'A', 0])]);
        let other = seq(&[oid(ORGANIZATION), tlv(0x0c, b"b")]);
        if der_before(&bad, &other) {
            one_rdn(&[other, bad])
        } else {
            one_rdn(&[bad, other])
        }
    };
    let refused = super::universal_names::renamed(
        signed.certs[1].der(),
        None,
        Some(&malformed),
        &identity().root_key,
    );
    assert!(
        crate::oid::certificate_from_der(&refused).is_err(),
        "PATH-040 refuses a name holding a value that is no Unicode text (PATH-T058)"
    );
    certificates.push(refused);
    let mut checked = 0;
    let mut written_otherwise = 0;
    for der in &certificates {
        let Ok(certificate) = crate::oid::certificate_from_der(der) else {
            continue;
        };
        let (issuer, subject) = names_of(der);
        let tbs = &certificate.tbs_certificate;
        for (written, decoded) in [(issuer, &tbs.issuer), (subject, &tbs.subject)] {
            let reencoded = crate::universal_string::name_der(decoded).unwrap();
            written_otherwise += usize::from(written != reencoded);
            let (as_written, as_reencoded) = (
                CanonicalName::new(written).key(),
                CanonicalName::new(reencoded).key(),
            );
            assert!(matches!(as_written, NameKey::Prepared(_)), "{as_written:?}");
            assert_eq!(as_written, as_reencoded);
            checked += 1;
        }
    }
    assert!(checked > 100, "{checked} names");
    // The out-of-order subject is among them.
    assert!(written_otherwise >= 1, "{written_otherwise}");
}
