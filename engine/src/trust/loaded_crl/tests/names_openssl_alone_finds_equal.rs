//! CRL-010, CRL-041 (CRL-T147): a CRL that names the certificate's point or
//! issuer only as OpenSSL 3a3f1356 compares names counts what it lists and
//! decides nothing, and no file verifies by it.
use super::crl_scopes_read_once::{chain_under, crl_under, full_name, point, uri};
use super::crls_read_whole_once::{self, extension, store};
use super::fresh_crl_scope as fresh;
use crate::trust::counts;
use crate::trust::listed_points::{Coverage, Coverages};
use crate::trust::loaded_crl::*;
use crate::trust::revocation::tests::{at, reason};
use crate::trust::rssig_path::tests::forge::{self, tlv};
use crate::trust::*;
use crate::x509_model::Extension;
use crate::x509_model::{CertificateList, RevokedCert, TbsCertList};
use ::der::asn1::ObjectIdentifier;
use alloc::boxed::Box;

const AT: u64 = 1_800_000_000;
const UTF8: u8 = 0x0c;
const PRINTABLE: u8 = 0x13;

/// The search as the verification made last makes it, and the one without the
/// bodies after it (`verify::judged_last`).
fn searched(
    store: &TrustStore,
    leaf: &DecodedCertificate,
    certificates: &[DecodedCertificate],
    signed_at: Option<u64>,
    budget: &Budget,
) -> Result<crate::CertificatePath, VerificationError> {
    budget.trust.judge_last();
    let last = crls_read_whole_once::searched(store, leaf, certificates, signed_at, budget)?;
    if !budget.trust.beside_a_body() {
        return Ok(last);
    }
    let budget = budget.for_the_last();
    budget.trust.without_bodies();
    crls_read_whole_once::searched(store, leaf, certificates, signed_at, &budget)
}

fn attribute(tag: u8, value: &[u8]) -> Vec<u8> {
    tlv(0x30, &[tlv(6, &[0x55, 4, 3]), tlv(tag, value)].concat())
}

/// A Name of an RDN for each of `rdns`, its attributes in that order.
fn name(rdns: &[&[(u8, &[u8])]]) -> Vec<u8> {
    let attributes = |rdn: &&[(u8, &[u8])]| {
        let written = rdn.iter().flat_map(|(tag, value)| attribute(*tag, value));
        tlv(0x31, &written.collect::<Vec<_>>())
    };
    tlv(0x30, &rdns.iter().flat_map(attributes).collect::<Vec<_>>())
}

/// `Acme_CA`, which is no PrintableString's text to rssig.
fn acme(tag: u8) -> Vec<u8> {
    name(&[&[(tag, b"Acme_CA")]])
}

fn directory(name: &[u8]) -> Vec<u8> {
    tlv(0xa4, name)
}

fn listing(cert: &DecodedCertificate, revoked_at: u64, code: u8) -> impl FnOnce(&mut TbsCertList) {
    let entry = RevokedCert {
        serial_number: crate::x509_model::tests::listed(cert.tbs_certificate.serial_number.clone()),
        revocation_date: at(revoked_at),
        crl_entry_extensions: Some(vec![reason(code)]),
    };
    |crl| crl.revoked_certificates = Some(vec![entry])
}

/// The authorityKeyIdentifier of a CRL signed by `key`.
fn names_key(key: u8) -> Extension {
    let written = forge::Cert::ca("X", key, "X", key).der();
    let cert = DecodedCertificate::decode(&written).unwrap();
    let extensions = cert.tbs_certificate.extensions.iter().flatten();
    let named = extensions
        .clone()
        .find(|e| crate::oid::dotted(&e.extn_id) == "2.5.29.35");
    named.unwrap().clone()
}

/// Each pair as `X509_NAME_cmp` and `GENERAL_NAME_cmp` compared it; the last
/// ones with what `DIST_POINT_set_dpname` made of a name relative to a CRL's
/// issuer, but those that hold a value whose name rssig refuses to read.
#[test]
fn names_are_equal_where_openssl_finds_them_equal() {
    const IA5: u8 = 0x16;
    let one = |tag: u8, value: &[u8]| name(&[&[(tag, value)]]);
    let equal = |a: &[u8], b: &[u8]| {
        let [a, b] = [a, b].map(|der| CanonicalName::new(der.to_vec()));
        let found = a.openssl_matches(&b);
        assert_eq!(found, b.openssl_matches(&a));
        assert_eq!(found, a.openssl_digest() == b.openssl_digest());
        assert_eq!(a.matches(&b), a.digest() == b.digest());
        assert!(found || !a.matches(&b));
        found
    };
    for (what, a, b, expected) in [
        ("underscore", acme(PRINTABLE), acme(UTF8), true),
        (
            "case, space",
            one(0x13, b" ACME_ca  x"),
            one(0x0c, b"acme_CA X"),
            true,
        ),
        ("other text", acme(PRINTABLE), one(0x0c, b"Acme CA"), false),
        ("two types", one(0x13, b"a_b"), one(IA5, b"a_b"), true),
        (
            "Latin-1, UTF-8",
            one(IA5, &[0xe9]),
            one(0x0c, "\u{e9}".as_bytes()),
            true,
        ),
        (
            "Latin-1, Teletex",
            one(IA5, &[0xe9]),
            one(0x14, &[0xe9]),
            true,
        ),
        (
            "no Latin-1 case",
            one(0x13, &[0xe9]),
            one(0x13, &[0xc9]),
            false,
        ),
        ("a NUL", one(0x13, b"a\0b"), one(0x0c, b"a\0b"), true),
        (
            "no Latin-1 space",
            one(0x13, b"a\xa0b"),
            one(0x0c, b"a b"),
            false,
        ),
        ("BMPString", one(0x13, b"a_"), one(0x1e, b"\0a\0_"), true),
        (
            "UniversalString",
            one(0x13, b"a_"),
            one(0x1c, b"\0\0\0a\0\0\0_"),
            true,
        ),
        ("unused bits", one(3, &[3, 0xf8]), one(3, &[0, 0xf8]), false),
        ("bits cleared", one(3, &[3, 0xff]), one(3, &[3, 0xf8]), true),
        ("no octets", one(3, &[1]), one(3, &[0]), true),
        (
            "SEQUENCE",
            one(0x30, &[2, 1, 0]),
            one(0x30, &[3, 1, 0]),
            false,
        ),
        ("NumericString", one(0x12, b"12"), one(0x0c, b"12"), false),
        (
            "order in an RDN",
            name(&[&[(0x13, b"a_"), (0x0c, b"b")]]),
            name(&[&[(0x0c, b"b"), (0x0c, b"a_")]]),
            true,
        ),
        (
            "two RDNs",
            name(&[&[(0x13, b"a_"), (0x0c, b"b")]]),
            name(&[&[(0x0c, b"a_")], &[(0x0c, b"b")]]),
            false,
        ),
        (
            "case in both RDNs",
            name(&[&[(0x0c, b"x")], &[(0x13, b"a_")]]),
            name(&[&[(0x13, b"X")], &[(0x0c, b"A_")]]),
            true,
        ),
        (
            "an empty RDN first",
            name(&[&[], &[(0x0c, b"a")]]),
            one(0x0c, b"a"),
            true,
        ),
        (
            "last, and other text",
            name(&[&[(0x13, b"a_")], &[]]),
            one(0x0c, b"a_"),
            true,
        ),
        (
            "between, and not one RDN",
            name(&[&[(0x0c, b"a")], &[], &[(0x0c, b"b")]]),
            name(&[&[(0x0c, b"a"), (0x0c, b"b")]]),
            false,
        ),
        (
            "between two",
            name(&[&[(0x0c, b"a")], &[], &[(0x0c, b"b")]]),
            name(&[&[(0x0c, b"a")], &[(0x0c, b"b")]]),
            true,
        ),
        ("alone", name(&[&[]]), name(&[]), true),
        ("none beside one", name(&[&[]]), one(0x0c, b"a"), false),
    ] {
        assert_eq!(equal(&a, &b), expected, "{what}");
    }
    let other = |id: u8, value: &[u8]| tlv(0xa0, &[tlv(6, &[id]), tlv(0xa0, value)].concat());
    for (what, a, b, expected) in [
        (
            "unused bits",
            other(42, &[3, 2, 3, 0xf8]),
            other(42, &[3, 2, 0, 0xf8]),
            true,
        ),
        (
            "other bits",
            other(42, &[3, 2, 3, 0xf8]),
            other(42, &[3, 2, 0, 0xf0]),
            false,
        ),
        (
            "other id",
            other(43, &[3, 2, 3, 0xf8]),
            other(42, &[3, 2, 0, 0xf8]),
            false,
        ),
        (
            "text",
            other(42, &tlv(0x13, b"a_")),
            other(42, &tlv(0x0c, b"a_")),
            false,
        ),
        (
            "SEQUENCE",
            other(42, &tlv(0x30, &[2, 1, 0])),
            other(42, &tlv(0x30, &[3, 1, 0])),
            false,
        ),
    ] {
        let [a, b] = [a, b].map(PointName::Other);
        assert_eq!(a.openssl_matches(&b), expected, "{what}");
        let forms = (a.openssl(), b.openssl());
        assert_eq!(forms.0.is_some() && forms.0 == forms.1, expected, "{what}");
    }
    // OpenSSL drops the tags in an EXTERNAL, EMBEDDED PDV or CHARACTER STRING
    // too: no name that holds one decodes, so a CRL's is not plain.
    for tag in [0x28, 0x2b, 0x3d] {
        let named = one(tag, &[2, 1, 0]);
        assert!(crate::universal_string::name_from_der(&named).is_err());
        assert!(!CanonicalName::new(named).plain());
        let named = other(42, &tlv(tag, &[2, 1, 0]));
        assert!(crate::universal_string::judge_general_name(&named).is_err());
        assert!(!PointName::Other(named).plain());
    }
    // Each count of the prepared form, seven bits an octet: one attribute, and
    // the octets of its type and of its value.
    for (length, count) in [
        (0x7e, &[0x7f][..]),
        (199, &[0xc8, 1]),
        (16_383, &[0x80, 0x80, 1]),
    ] {
        let long = CanonicalName::new(one(PRINTABLE, &vec![b'_'; length]));
        let form = [&[1, 3, 0x55, 4, 3], count, &[0], &vec![b'_'; length]].concat();
        assert_eq!(long.openssl(), Some(&form[..]), "{length}");
    }
    let ca = one(0x0c, b"CA");
    let [a, b] = [&b"a"[..], b"b"].map(|text| attribute(0x0c, text));
    let c = (0x0c, &b"CA"[..]);
    for (what, base, rdn, whole, expected) in [
        (
            "one",
            &ca,
            attribute(0x13, b"a_"),
            name(&[&[c], &[(0x0c, b"a_")]]),
            true,
        ),
        (
            "as written",
            &ca,
            [&b[..], &a].concat(),
            name(&[&[c], &[(0x0c, b"b")], &[(0x0c, b"a")]]),
            true,
        ),
        (
            "in order",
            &ca,
            [&b[..], &a].concat(),
            name(&[&[c], &[(0x0c, b"a")], &[(0x0c, b"b")]]),
            false,
        ),
        (
            "one RDN",
            &ca,
            [&a[..], &b].concat(),
            name(&[&[c], &[(0x0c, b"a"), (0x0c, b"b")]]),
            false,
        ),
        (
            "its base",
            &one(0x13, b"C_"),
            a.clone(),
            name(&[&[(0x0c, b"c_")], &[(0x0c, b"a")]]),
            true,
        ),
        (
            "an empty RDN in its base",
            &name(&[&[], &[c]]),
            a.clone(),
            name(&[&[c], &[(0x0c, b"a")]]),
            true,
        ),
        ("an empty one", &ca, vec![], ca.clone(), true),
    ] {
        let joined = [crate::der::one(base, 0x30).unwrap().body, &tlv(0x31, &rdn)].concat();
        let base = CanonicalName::new(base.clone());
        let relative = CanonicalName::new(tlv(0x30, &joined)).relative_to(&base, &rdn);
        let whole = CanonicalName::new(whole);
        assert_eq!(
            relative.openssl_form() == whole.openssl_form(),
            expected,
            "{what}"
        );
    }
}

/// What a partition says of a certificate by each reading, for each name of the
/// certificate it is compared with, with points and without.
#[test]
fn a_partition_named_as_openssl_alone_compares_counts_and_does_not_decide() {
    let (loose, exact) = (acme(PRINTABLE), acme(UTF8));
    let x = forge::name("X");
    let points = |points: &[Vec<u8>]| {
        let points: Vec<_> = points.iter().flat_map(|fields| tlv(0x30, fields)).collect();
        extension("2.5.29.31", &tlv(0x30, &points))
    };
    let elsewhere = || full_name(&[uri("http://b/")]);
    let alternative = |name: &[u8]| extension("2.5.29.18", &tlv(0x30, &directory(name)));
    let relative = |rdn: &[u8]| tlv(0xa0, &tlv(0xa1, rdn));
    let some = &[0x81, 2, 6, 0x40][..];
    let both = [attribute(UTF8, b"b"), attribute(UTF8, b"a_")].concat();
    let apart = name(&[&[(UTF8, b"X")], &[(UTF8, b"b")], &[(UTF8, b"a_")]]);
    let under_x = |tag: u8| name(&[&[(UTF8, b"X")], &[(tag, b"a_")]]);
    let together = |tag: u8| name(&[&[(UTF8, b"X")], &[(tag, b"a_"), (UTF8, b"b")]]);
    let said = |covers: bool, decides: bool| (covers, Some(decides));
    let neither = said(false, false);
    for (what, issuer, extensions, scope, own, openssl) in [
        (
            "the issuer",
            &loose,
            vec![],
            full_name(&[directory(&exact)]),
            neither,
            said(true, false),
        ),
        (
            "the issuer, beside a point",
            &loose,
            vec![points(&[elsewhere()])],
            full_name(&[directory(&exact)]),
            neither,
            said(true, false),
        ),
        (
            "an issuerAltName",
            &x,
            vec![alternative(&loose)],
            full_name(&[directory(&exact)]),
            neither,
            said(true, false),
        ),
        (
            "an issuerAltName, beside a point",
            &x,
            vec![alternative(&exact), points(&[elsewhere()])],
            full_name(&[directory(&loose)]),
            neither,
            said(true, false),
        ),
        (
            "a point",
            &x,
            vec![points(&[full_name(&[directory(&loose)])])],
            full_name(&[directory(&exact)]),
            neither,
            said(true, false),
        ),
        (
            "a point byte for byte",
            &x,
            vec![points(&[full_name(&[directory(&loose)])])],
            full_name(&[directory(&loose)]),
            said(true, true),
            said(true, true),
        ),
        (
            "a point of some reasons before the issuer",
            &x,
            vec![points(&[
                [&full_name(&[directory(&loose)])[..], some].concat()
            ])],
            full_name(&[directory(&exact), directory(&x)]),
            said(true, true),
            said(true, false),
        ),
        (
            "a point matched by both, beside one of some reasons",
            &x,
            vec![points(&[
                [&full_name(&[directory(&loose)])[..], some].concat(),
                elsewhere(),
            ])],
            full_name(&[directory(&exact), uri("http://b/")]),
            said(true, true),
            said(true, true),
        ),
        (
            "a cRLIssuer",
            &x,
            vec![points(&[
                [elsewhere(), tlv(0xa2, &directory(&loose))].concat()
            ])],
            elsewhere(),
            neither,
            // The CRL's issuer is X here: another name to both.
            neither,
        ),
        (
            "a cRLIssuer that is the CRL's issuer",
            &loose,
            vec![points(&[
                [elsewhere(), tlv(0xa2, &directory(&exact))].concat()
            ])],
            elsewhere(),
            neither,
            said(true, false),
        ),
        (
            "a relative point of two attributes",
            &x,
            vec![points(&[relative(&both)])],
            full_name(&[directory(&apart)]),
            neither,
            said(true, false),
        ),
        (
            "the same relative point on both sides",
            &x,
            vec![points(&[relative(&both)])],
            relative(&both),
            said(true, true),
            said(true, true),
        ),
        (
            "a point, by a relative name of one attribute",
            &x,
            vec![points(&[full_name(&[directory(&under_x(PRINTABLE))])])],
            relative(&attribute(UTF8, b"a_")),
            neither,
            said(true, false),
        ),
        (
            "a relative point of one attribute, by another such",
            &x,
            vec![points(&[relative(&attribute(PRINTABLE, b"a_"))])],
            relative(&attribute(UTF8, b"a_")),
            neither,
            said(true, false),
        ),
        (
            "an issuerAltName of one RDN, by a relative name of its attributes",
            &x,
            vec![alternative(&together(UTF8))],
            relative(&both),
            said(true, true),
            said(true, true),
        ),
        (
            "a point of one RDN, by a relative name OpenSSL reads as two",
            &x,
            vec![points(&[full_name(&[directory(&together(PRINTABLE))])])],
            relative(&both),
            neither,
            neither,
        ),
    ] {
        let (_, cert, _) = chain_under(issuer, 1, &extensions);
        let crl = crl_under(issuer, 2, vec![point(&tlv(0x30, &scope))], |_| {});
        let crl = LoadedCrl::load(&crl).unwrap();
        let of = |(covers, authority)| Coverage {
            authority,
            covers,
            too_many: false,
        };
        let expected = Coverages {
            own: of(own),
            openssl: of(openssl),
        };
        assert_eq!(cert.scope().coverage(&cert, &crl, true), expected, "{what}");
    }
    // Too many relative points, for this CRL only as OpenSSL compares names.
    let of_exact = [relative(&both), tlv(0xa2, &directory(&exact))].concat();
    let (_, cert, _) = chain_under(&loose, 1, &[points(&vec![of_exact; 17])]);
    let crl = crl_under(&loose, 2, vec![point(&tlv(0x30, &relative(&both)))], |_| {});
    let crl = LoadedCrl::load(&crl).unwrap();
    let coverages = cert.scope().coverage(&cert, &crl, true);
    let too_many = (coverages.own.too_many, coverages.openssl.too_many);
    assert_eq!(too_many, (false, true));
    // Names both read alike are judged by one reading alone.
    let listed = || vec![points(&[elsewhere()])];
    for (issuer, extensions, scope, readings) in [
        (&exact, listed(), elsewhere(), 1),
        (
            &exact,
            vec![alternative(&x)],
            full_name(&[directory(&x)]),
            1,
        ),
        (&loose, listed(), elsewhere(), 2),
        (&x, listed(), full_name(&[directory(&loose)]), 2),
        (&x, vec![alternative(&loose)], elsewhere(), 2),
    ] {
        let (_, cert, _) = chain_under(issuer, 1, &extensions);
        let crl = crl_under(issuer, 2, vec![point(&tlv(0x30, &scope))], |_| {});
        let crl = LoadedCrl::load(&crl).unwrap();
        counts::COVERAGES.with(core::cell::Cell::take);
        cert.scope().coverage(&cert, &crl, true);
        assert_eq!(counts::COVERAGES.with(core::cell::Cell::take), readings);
    }
}

/// Each way to write a point, whole or relative to the issuer, of the
/// certificate and of a partition, under each spelling of the issuer: as a
/// comparison of every name with every other says.
#[test]
fn a_point_is_named_alike_however_either_side_writes_it() {
    let attributes = |of: &[(u8, &[u8])]| {
        let written = of.iter().flat_map(|(tag, value)| attribute(*tag, value));
        written.collect::<Vec<_>>()
    };
    let rdns: [&[(u8, &[u8])]; 6] = [
        &[(UTF8, b"p")],
        &[(PRINTABLE, b"p")],
        &[(UTF8, b"a_")],
        &[(PRINTABLE, b"a_")],
        &[(UTF8, b"b"), (UTF8, b"a_")],
        &[(PRINTABLE, b"a_"), (UTF8, b"b")],
    ];
    let bases = [UTF8, PRINTABLE].map(|tag| (tag, &b"Acme_CA"[..]));
    let whole = bases.iter().flat_map(|base| {
        let apart = name(&[&[*base], &rdns[4][..1], &rdns[4][1..]]);
        let together = rdns.map(|rdn| name(&[&[*base], rdn]));
        let empty = name(&[&[*base], &[], rdns[0]]);
        together.into_iter().chain([apart, empty])
    });
    let written: Vec<Vec<u8>> = whole
        .map(|name| full_name(&[directory(&name)]))
        .chain(rdns.map(|rdn| tlv(0xa0, &tlv(0xa1, &attributes(rdn)))))
        .collect();
    let issuers = [acme(UTF8), acme(PRINTABLE)];
    let mut crls = Vec::new();
    let mut certificates = Vec::new();
    for issuer in &issuers {
        for point_name in &written {
            let scope = point(&tlv(0x30, point_name));
            let crl = crl_under(issuer, 2, vec![scope], |_| {});
            crls.push(LoadedCrl::load(&crl).unwrap());
            let listed = tlv(0x30, &tlv(0x30, point_name));
            certificates.push(chain_under(issuer, 1, &[extension("2.5.29.31", &listed)]).1);
        }
    }
    let mut otherwise = 0;
    for (c, crl) in crls.iter().enumerate() {
        for (at, cert) in certificates.iter().enumerate() {
            let coverages = cert.scope().coverage(cert, crl, true);
            let expected = fresh::coverages(&crl.tbs, cert, true);
            assert_eq!(coverages, expected, "CRL {c}, certificate {at}");
            otherwise += usize::from(coverages.own != coverages.openssl);
        }
    }
    assert!(otherwise > 0);
}

/// An authorityKeyIdentifier names a certificate by its issuer and serial
/// number as OpenSSL compares the issuer too (`X509_check_akid`): what a CRL
/// that so names its signer lists counts, and one that so claims this issuer
/// keeps TIME-015 from discounting a listing.
#[test]
fn a_certificate_named_by_an_issuer_openssl_alone_finds_equal_is_the_one() {
    let (exact, loose) = (acme(UTF8), acme(PRINTABLE));
    let [ca_name, ca_loose] = [UTF8, PRINTABLE].map(|tag| name(&[&[(tag, b"B_")]]));
    let certified = |key: u8| {
        let cert = forge::Cert {
            subject: ca_name.clone(),
            issuer: exact.clone(),
            serial: tlv(2, &[1, key]),
            ..forge::Cert::ca("X", key, "R", 3)
        };
        DecodedCertificate::decode(&cert.der()).unwrap()
    };
    let root = forge::Cert {
        subject: exact.clone(),
        issuer: exact.clone(),
        ..forge::Cert::ca("R", 3, "R", 3)
    };
    let (_, leaf, _) = chain_under(&ca_name, 1, &[]);
    let certificates = [certified(2), certified(5)];
    let said = |crls: &[&Vec<u8>], signed: Option<u64>| {
        let of_root = crl_under(&exact, 3, vec![], |_| {});
        let crls: Vec<&[u8]> = [&of_root].iter().chain(crls).map(|crl| &crl[..]).collect();
        let store = store(&root.der(), &crls);
        let result = searched(&store, &leaf, &certificates, signed, &Budget::default());
        result.map(|_| ()).map_err(|error| error.code)
    };
    let names = |issuer: &[u8], key: u8| {
        let value = [tlv(0xa1, &directory(issuer)), tlv(0x82, &[1, key])].concat();
        vec![extension("2.5.29.35", &tlv(0x30, &value))]
    };
    let revoked = Err(ErrorCode::CertificateRevoked);
    let clean = crl_under(&ca_name, 2, vec![], |_| {});
    let (signed, after) = (AT - 200, 4);
    let discounted = crl_under(&ca_name, 2, vec![], listing(&leaf, AT - 60, after));
    assert_eq!(said(&[&discounted], Some(signed)), Ok(()));
    for (issuer, clears) in [
        (&exact, Ok(())),
        (&loose, Err(ErrorCode::RevocationUnknown)),
    ] {
        let lists = crl_under(&ca_name, 5, names(issuer, 5), listing(&leaf, AT - 60, 1));
        assert_eq!(said(&[&clean, &lists], None), revoked);
        let alone = crl_under(&ca_name, 5, names(issuer, 5), |_| {});
        assert_eq!(said(&[&alone], None), clears);
        // Signed by neither, under another spelling of its issuer.
        for (key, expected) in [(2, revoked), (9, Ok(()))] {
            let listed = listing(&leaf, AT - 60, after);
            let forged = crl_under(&ca_loose, 7, names(issuer, key), listed);
            assert_eq!(said(&[&discounted, &forged], Some(signed)), expected);
            assert_eq!(said(&[&clean, &forged], None), Ok(()));
        }
    }
    // Only the last judgement finds the signer so: a second path, to a root
    // the signer is not under, does not verify the file.
    let other = forge::Cert {
        subject: ca_name.clone(),
        ..forge::Cert::ca("X", 2, "S", 4)
    };
    let other = DecodedCertificate::decode(&other.der()).unwrap();
    let crls = [
        crl_under(&exact, 3, vec![], |_| {}),
        crl_under(&forge::name("S"), 4, vec![], |_| {}),
        clean,
        crl_under(&ca_name, 5, names(&loose, 5), listing(&leaf, AT - 60, 1)),
    ];
    let crls: Vec<&[u8]> = crls.iter().map(|crl| &crl[..]).collect();
    let mut both = store(&root.der(), &crls);
    both.add_roots(&forge::Cert::ca("S", 4, "S", 4).der())
        .unwrap();
    let [first, signer] = certificates;
    for (certificates, expected) in [
        ([first.clone(), other.clone(), signer.clone()], revoked),
        ([other, first, signer], Ok(())),
    ] {
        let result = searched(&both, &leaf, &certificates, None, &Budget::default());
        assert_eq!(result.map(|_| ()).map_err(|error| error.code), expected);
    }
}

/// What a CRL whose issuer only OpenSSL finds equal lists revokes, whatever
/// other defect the CRL has, and TIME-015 discounts nothing beside it. It
/// never makes a status known, and one that cannot be authenticated fails
/// nothing.
#[test]
fn a_crl_whose_issuer_openssl_alone_finds_equal_only_counts_its_listing() {
    let (root, leaf, issuers) = chain_under(&acme(UTF8), 1, &[]);
    let of_root = crl_under(&forge::name("R"), 3, vec![], |_| {});
    let clean = crl_under(&acme(UTF8), 2, vec![], |_| {});
    let loose = |key: u8, extensions: &[Extension], edit: Box<dyn FnOnce(&mut TbsCertList)>| {
        crl_under(&acme(PRINTABLE), key, extensions.to_vec(), edit)
    };
    let lists = |date: u64, code: u8| Box::new(listing(&leaf, date, code));
    let said = |crls: &[&Vec<u8>], signed: Option<u64>| {
        let crls: Vec<&[u8]> = [&of_root].iter().chain(crls).map(|crl| &crl[..]).collect();
        let store = store(&root, &crls);
        let result = searched(&store, &leaf, &issuers, signed, &Budget::default());
        result.map(|_| ()).map_err(|error| error.code)
    };
    let (revoked, unknown) = (
        Err(ErrorCode::CertificateRevoked),
        Err(ErrorCode::RevocationUnknown),
    );
    assert_eq!(said(&[&clean], None), Ok(()));
    let revoking = loose(2, &[], lists(AT - 60, 1));
    assert_eq!(said(&[&clean, &revoking], None), revoked);
    assert_eq!(said(&[&revoking, &clean], None), revoked);
    // An RDN without attributes, which OpenSSL drops.
    for rdns in [
        [&[][..], &[(UTF8, &b"Acme_CA"[..])]],
        [&[(UTF8, b"Acme_CA")], &[]],
    ] {
        let lists = listing(&leaf, AT - 60, 1);
        let revoking = crl_under(&name(&rdns), 2, vec![], lists);
        assert_eq!(said(&[&clean, &revoking], None), revoked);
        assert_eq!(said(&[&revoking], None), unknown);
    }
    // Alone it decides nothing, clean or not.
    assert_eq!(said(&[&revoking], None), unknown);
    assert_eq!(said(&[&loose(2, &[], Box::new(|_| {}))], None), unknown);
    // Nor does its own defect, of its age or an extension, fail anything.
    let critical = Extension {
        critical: true,
        ..extension("1.2.3.4", &[5, 0])
    };
    assert_eq!(
        said(
            &[
                &clean,
                &loose(2, core::slice::from_ref(&critical), Box::new(|_| {}))
            ],
            None
        ),
        Ok(())
    );
    assert_eq!(
        said(&[&clean, &loose(2, &[critical], lists(AT - 60, 1))], None),
        revoked
    );
    // Expired from its nextUpdate on.
    let expired = |crl: &mut TbsCertList| crl.next_update = Some(at(AT));
    let old = |cert| {
        let list = listing(cert, AT - 60, 1);
        move |crl: &mut TbsCertList| {
            list(crl);
            expired(crl);
        }
    };
    assert_eq!(
        said(&[&clean, &loose(2, &[], Box::new(old(&leaf)))], None),
        Ok(())
    );
    // One older than the CRL that decides is superseded, as any other.
    let older = {
        let list = listing(&leaf, AT - 80, 1);
        loose(
            2,
            &[],
            Box::new(move |crl| {
                list(crl);
                crl.this_update = at(AT - 70);
            }),
        )
    };
    assert_eq!(said(&[&clean, &older], None), Ok(()));
    // A CRL that decides by removeFromCRL releases the certificate as it does
    // alone, whatever clean CRL of such a name is beside it.
    let released = crl_under(&acme(UTF8), 2, vec![], listing(&leaf, AT - 60, 8));
    assert_eq!(said(&[&released], None), Ok(()));
    let clean_too = loose(2, &[], Box::new(|_| {}));
    assert_eq!(said(&[&released, &clean_too], None), Ok(()));
    // Another key's, whether it claims this issuer's or not.
    for extensions in [vec![], vec![names_key(2)], vec![names_key(5)]] {
        let forged = loose(5, &extensions, lists(AT - 60, 1));
        assert_eq!(said(&[&clean, &forged], None), Ok(()), "{extensions:?}");
        assert_eq!(said(&[&forged], None), unknown, "{extensions:?}");
    }
    // Dated after the signing time, for a reason that states no compromise.
    let (signed, after) = (AT - 200, 4);
    let discounted = crl_under(&acme(UTF8), 2, vec![], listing(&leaf, AT - 60, after));
    assert_eq!(said(&[&discounted], Some(signed)), Ok(()));
    let same = loose(2, &[], lists(AT - 60, after));
    assert_eq!(said(&[&discounted, &same], Some(signed)), revoked);
    // Beside a listing that cannot be read here, if it claims this issuer.
    let claiming = loose(5, &[names_key(2)], lists(AT - 60, after));
    assert_eq!(said(&[&discounted, &claiming], Some(signed)), revoked);
    let another = loose(5, &[names_key(5)], lists(AT - 60, after));
    assert_eq!(said(&[&discounted, &another], Some(signed)), Ok(()));
}

/// The search ends with the path rssig's own reading accepts: failed by the
/// other reading, the file is rejected though a second path would verify it,
/// and what fails a path after the search is reported as before. A first path
/// that PATH-023 refuses is not chosen, so the second verifies the
/// file (PATH-T077).
#[test]
fn a_path_only_openssls_reading_fails_does_not_let_another_verify() {
    let (_, leaf, _) = chain_under(&forge::name("X"), 1, &[]);
    let under = |root: Vec<u8>, key: u8, serial: u8| {
        let mut ca = forge::Cert::ca("X", 2, "R", key);
        ca.serial = tlv(2, &[1, serial]);
        ca.issuer = root.clone();
        let mut anchor = forge::Cert::ca("R", key, "R", key);
        (anchor.issuer, anchor.subject) = (root.clone(), root);
        (ca, anchor)
    };
    let decoded = |ca: &forge::Cert| DecodedCertificate::decode(&ca.der()).unwrap();
    let (first, root) = under(acme(UTF8), 3, 1);
    let (second, other_root) = under(forge::name("S"), 4, 2);
    let constrained = decoded(&first.clone().with(forge::name_constraints(None, None)));
    let (first, second) = (decoded(&first), decoded(&second));
    let crls = [
        crl_under(&forge::name("X"), 2, vec![], |_| {}),
        crl_under(&acme(UTF8), 3, vec![], |_| {}),
        crl_under(&acme(PRINTABLE), 3, vec![], listing(&first, AT - 60, 1)),
        crl_under(&forge::name("S"), 4, vec![], |_| {}),
    ];
    // An authorityKeyIdentifier that does not decode (PATH-013).
    let mut broken = under(acme(UTF8), 3, 1).1;
    broken.extensions.as_mut().unwrap().pop();
    let broken = broken.with(extension("2.5.29.35", &[5, 0]).to_der().unwrap());
    let said = |roots: &[Vec<u8>], issuers: &[&DecodedCertificate]| {
        let crls: Vec<&[u8]> = crls.iter().map(|crl| &crl[..]).collect();
        let mut store = store(&roots[0], &crls);
        for root in &roots[1..] {
            store.add_roots(root).unwrap();
        }
        let issuers: Vec<_> = issuers.iter().map(|cert| (*cert).clone()).collect();
        let result = searched(&store, &leaf, &issuers, None, &Budget::default());
        result.map(|_| ()).map_err(|error| error.code)
    };
    let (root, other_root, broken) = (root.der(), other_root.der(), broken.der());
    let both = [root.clone(), other_root.clone()];
    let revoked = Err(ErrorCode::CertificateRevoked);
    assert_eq!(said(&both, &[&first]), revoked);
    assert_eq!(said(&both, &[&second]), Ok(()));
    assert_eq!(said(&both, &[&first, &second]), revoked);
    assert_eq!(said(&both, &[&second, &first]), Ok(()));
    let chain = Err(ErrorCode::CertificateChainInvalid);
    assert_eq!(said(&both, &[&constrained]), chain);
    assert_eq!(said(&both, &[&constrained, &second]), Ok(()));
    let malformed = Err(ErrorCode::CertificateChainInvalid);
    assert_eq!(said(&[broken, other_root], &[&first, &second]), malformed);
}

/// CRL-T166, CRL-T122: nothing is accepted for a body that did not load and
/// claims an issuer on the first path, as written or only with its constructed
/// strings joined: a file rejected after the search for that path (PATH-013,
/// CRL-008) stays rejected though a second path would verify it.
#[cfg(feature = "retrieval")]
#[test]
fn a_body_that_did_not_load_does_not_let_another_path_verify() {
    let x = forge::name("X");
    let (_, leaf, _) = chain_under(&x, 1, &[]);
    let decoded = |cert: &forge::Cert| DecodedCertificate::decode(&cert.der()).unwrap();
    let good = forge::Cert::ca("R", 3, "R", 3);
    let mut broken = forge::Cert::ca("R", 3, "R", 3);
    broken.extensions.as_mut().unwrap().pop();
    let broken = broken.with(extension("2.5.29.35", &[5, 0]).to_der().unwrap());
    let other_root = forge::Cert::ca("S", 4, "S", 4).der();
    let mut first = forge::Cert::ca("X", 2, "R", 3);
    first.serial = tlv(2, &[1, 1]);
    let mut second = forge::Cert::ca("X", 2, "S", 4);
    second.serial = tlv(2, &[1, 2]);
    // X's new key, certified by its old one: no CRL names either (CRL-008).
    let rolled = decoded(&forge::Cert::ca("X", 2, "X", 5));
    let old = decoded(&forge::Cert::ca("X", 5, "R", 3));
    // A keyUsage of cRLSign alone.
    let usage = extension("2.5.29.15", &[3, 2, 1, 2]).to_der().unwrap();
    let no_cert_sign = decoded(&first.clone().with(usage));
    let (first, second) = (decoded(&first), decoded(&second));
    let crls = [
        crl_under(&x, 2, vec![], |_| {}),
        crl_under(&x, 5, vec![], |_| {}),
        crl_under(&forge::name("R"), 3, vec![], |_| {}),
        crl_under(&forge::name("S"), 4, vec![], |_| {}),
    ];
    let said = |root: &forge::Cert, issuers: &[&DecodedCertificate], claim: Option<bool>| {
        let crls: Vec<&[u8]> = crls.iter().map(|crl| &crl[..]).collect();
        let mut store = store(&root.der(), &crls);
        store.add_roots(&other_root).unwrap();
        if let Some(joined) = claim {
            store.note_refused(RefusedCrl {
                issuer: forge::name("R"),
                this_update: None,
                next_update: None,
                blocks: None,
                joined,
            });
        }
        let issuers: Vec<_> = issuers.iter().map(|cert| (*cert).clone()).collect();
        let result = searched(&store, &leaf, &issuers, None, &Budget::default());
        // A source is asked about no path in place of which another was found:
        // what it gives could verify another signature.
        if claim == Some(false) && issuers.contains(&second) {
            assert!(!result.as_ref().is_err_and(|error| error.asks()));
        }
        result.map(|_| ()).map_err(|error| error.code)
    };
    let chain = Err(ErrorCode::CertificateChainInvalid);
    let unknown = Err(ErrorCode::RevocationUnknown);
    for (root, path) in [(&broken, vec![&first]), (&good, vec![&rolled, &old])] {
        let both = [&path[..], &[&second]].concat();
        assert_eq!(said(root, &both, None), chain);
        assert_eq!(said(root, &both, Some(true)), chain);
        assert_eq!(said(root, &both, Some(false)), unknown);
    }
    // A first path accepted after the search is unknown, and final.
    let both = [&first, &second];
    assert_eq!(said(&good, &both, None), Ok(()));
    assert_eq!(said(&good, &both, Some(true)), unknown);
    assert_eq!(said(&good, &both, Some(false)), unknown);
    assert_eq!(said(&good, &[&second], Some(true)), Ok(()));
    assert_eq!(said(&good, &[&second], Some(false)), Ok(()));
    // One that another check refuses too is not in place of the second.
    assert_eq!(
        said(&good, &[&no_cert_sign], None),
        Err(ErrorCode::InvalidKeyUsage)
    );
    assert_eq!(said(&good, &[&no_cert_sign], Some(false)), unknown);
    assert_eq!(said(&good, &[&no_cert_sign, &second], Some(false)), Ok(()));
}

/// CRL-T166: nor does it let a CRL signer's second path certify it where
/// OpenSSL's reading fails the first, which is final for that signer.
#[cfg(feature = "retrieval")]
#[test]
fn a_body_does_not_let_a_crl_signers_other_path_verify() {
    let x = forge::name("X");
    let (_, leaf, _) = chain_under(&x, 1, &[]);
    let numbered = |mut cert: forge::Cert, serial| {
        cert.serial = tlv(2, &[1, serial]);
        DecodedCertificate::decode(&cert.der()).unwrap()
    };
    // The signer's issuer is certified by another CA, and by the root.
    let mut above = forge::Cert::ca("Q", 6, "N", 8);
    above.issuer = acme(UTF8);
    let above = numbered(above, 4);
    let mut ca = forge::Cert::ca("N", 8, "R", 3);
    ca.subject = acme(UTF8);
    let held = [
        numbered(forge::Cert::ca("X", 2, "R", 3), 1),
        numbered(forge::Cert::ca("X", 7, "Q", 6), 3),
        above.clone(),
        numbered(ca, 6),
        numbered(forge::Cert::ca("Q", 6, "R", 3), 5),
    ];
    let crls = [
        crl_under(&x, 7, vec![names_key(7)], |_| {}),
        crl_under(&forge::name("Q"), 6, vec![], |_| {}),
        crl_under(&forge::name("R"), 3, vec![], |_| {}),
        crl_under(&acme(UTF8), 8, vec![], |_| {}),
        // Which only OpenSSL finds to be of the other CA.
        crl_under(&acme(PRINTABLE), 8, vec![], listing(&above, AT - 60, 1)),
    ];
    let said = |crls: &[Vec<u8>], held: &[DecodedCertificate], body: bool| {
        let crls: Vec<&[u8]> = crls.iter().map(|crl| &crl[..]).collect();
        let mut store = store(&forge::Cert::ca("R", 3, "R", 3).der(), &crls);
        if body {
            store.note_refused(RefusedCrl {
                issuer: acme(UTF8),
                this_update: None,
                next_update: None,
                blocks: None,
                joined: false,
            });
        }
        let result = searched(&store, &leaf, held, None, &Budget::default());
        result.map(|_| ()).map_err(|error| error.code)
    };
    let revoked = Err(ErrorCode::InvalidCrl);
    assert_eq!(said(&crls, &held[..4], false), revoked);
    assert_eq!(said(&crls, &held, false), revoked);
    assert_eq!(said(&crls, &held, true), revoked);
    // Without that listing either path certifies the signer.
    assert_eq!(said(&crls[..4], &held, false), Ok(()));
    assert_eq!(said(&crls[..4], &held, true), Ok(()));
}

/// CRL-T166: a body fails nothing where revocation is not checked.
#[cfg(feature = "retrieval")]
#[test]
fn a_body_fails_no_path_whose_revocation_is_not_checked() {
    let (root, leaf, issuers) = chain_under(&forge::name("X"), 1, &[]);
    let mut store = store(&root, &[]);
    store.note_refused(RefusedCrl {
        issuer: forge::name("R"),
        this_update: None,
        next_update: None,
        blocks: None,
        joined: false,
    });
    for (revocation, verifies) in [(false, true), (true, false)] {
        let request = crate::trust::ChainRequest {
            leaf: &leaf,
            certificates: &issuers,
            eku: crate::trust::CODE_SIGNING,
            signing_time: None,
            now: AT,
            revocation,
            critical_tsa_eku: false,
            absent_eku: crate::trust::AbsentEku::Rejected,
        };
        let budget = Budget::default();
        budget.trust.judge_last();
        budget.trust.without_bodies();
        assert_eq!(store.verify(request, &budget).is_ok(), verifies);
    }
}

/// CRL-T166: nor does it hide the listing of a CRL signer whose only path it is
/// on, beside a CRL of the issuer's own that clears the certificate.
#[cfg(feature = "retrieval")]
#[test]
fn a_body_does_not_hide_a_crl_signers_listing() {
    let x = forge::name("X");
    let (root, leaf, _) = chain_under(&x, 1, &[]);
    let numbered = |mut cert: forge::Cert, serial| {
        cert.serial = tlv(2, &[1, serial]);
        DecodedCertificate::decode(&cert.der()).unwrap()
    };
    let held = [
        numbered(forge::Cert::ca("X", 2, "R", 3), 1),
        numbered(forge::Cert::ca("X", 7, "Q", 6), 3),
        numbered(forge::Cert::ca("Q", 6, "R", 3), 4),
    ];
    let said = |lists: bool, claimed: Option<&str>| {
        let listed = |crl: &mut TbsCertList| {
            if lists {
                listing(&leaf, AT - 60, 1)(crl);
            }
        };
        let crls = [
            crl_under(&x, 2, vec![names_key(2)], |_| {}),
            crl_under(&x, 7, vec![names_key(7)], listed),
            crl_under(&forge::name("Q"), 6, vec![], |_| {}),
            crl_under(&forge::name("R"), 3, vec![], |_| {}),
        ];
        let crls: Vec<&[u8]> = crls.iter().map(|crl| &crl[..]).collect();
        let mut store = store(&root, &crls);
        if let Some(issuer) = claimed {
            store.note_refused(RefusedCrl {
                issuer: forge::name(issuer),
                this_update: None,
                next_update: None,
                blocks: None,
                joined: false,
            });
        }
        let result = searched(&store, &leaf, &held, None, &Budget::default());
        result.map(|_| ()).map_err(|error| error.code)
    };
    let revoked = Err(ErrorCode::CertificateRevoked);
    assert_eq!(said(true, None), revoked);
    assert_eq!(said(true, Some("Q")), revoked);
    assert_eq!(said(false, Some("Q")), Ok(()));
}

/// CRL-T166: a path may be revoked only for a body, beside which no listing
/// dated after the signing time is discounted (TIME-015): nor does another
/// path verify in place of that one.
#[cfg(feature = "retrieval")]
#[test]
fn a_path_revoked_only_beside_a_body_lets_no_other_verify() {
    let x = forge::name("X");
    let (root, leaf, _) = chain_under(&x, 1, &[]);
    let numbered = |mut cert: forge::Cert, serial| {
        cert.serial = tlv(2, &[1, serial]);
        DecodedCertificate::decode(&cert.der()).unwrap()
    };
    // The signer of the listing is certified under the first root alone.
    let first = numbered(forge::Cert::ca("X", 2, "R", 3), 1);
    let lister = numbered(forge::Cert::ca("X", 7, "R", 3), 3);
    let second = numbered(forge::Cert::ca("X", 2, "S", 4), 2);
    let superseded = |crl: &mut TbsCertList| {
        listing(&leaf, AT - 60, 4)(crl);
        crl.this_update = at(AT - 50);
    };
    let crls = [
        crl_under(&x, 2, vec![names_key(2)], |crl| {
            crl.this_update = at(AT - 100);
        }),
        crl_under(&x, 7, vec![names_key(7)], superseded),
        crl_under(&forge::name("R"), 3, vec![], |_| {}),
        crl_under(&forge::name("S"), 4, vec![], |_| {}),
    ];
    let said = |held: &[DecodedCertificate], body: bool| {
        let crls: Vec<&[u8]> = crls.iter().map(|crl| &crl[..]).collect();
        let mut store = store(&root, &crls);
        let other_root = forge::Cert::ca("S", 4, "S", 4).der();
        store.add_roots(&other_root).unwrap();
        if body {
            store.note_refused(RefusedCrl {
                issuer: x.clone(),
                this_update: Some(AT - 150),
                next_update: None,
                blocks: None,
                joined: false,
            });
        }
        let result = searched(&store, &leaf, held, Some(AT - 200), &Budget::default());
        result.map(|_| ()).map_err(|error| error.code)
    };
    let revoked = Err(ErrorCode::CertificateRevoked);
    let one = [first.clone(), lister.clone()];
    let both = [first, second.clone(), lister.clone()];
    assert_eq!(said(&one, false), Ok(()));
    assert_eq!(said(&one, true), revoked);
    assert_eq!(said(&both, false), Ok(()));
    assert_eq!(said(&both, true), revoked);
    assert_eq!(said(&[second, lister], true), Ok(()));
}

/// CRL-T166: nor where OpenSSL's reading alone finds the listing, whether the
/// body claims the signer's issuer as written or only joined (CRL-T122), which
/// counts by that reading alone.
#[cfg(feature = "retrieval")]
#[test]
fn a_body_does_not_hide_a_listing_openssl_alone_finds() {
    let x = acme(UTF8);
    let (root, leaf, _) = chain_under(&x, 1, &[]);
    let numbered = |mut cert: forge::Cert, serial| {
        cert.serial = tlv(2, &[1, serial]);
        DecodedCertificate::decode(&cert.der()).unwrap()
    };
    let named = |key, issuer, by| forge::Cert {
        subject: acme(UTF8),
        ..forge::Cert::ca("X", key, issuer, by)
    };
    let held = [
        numbered(named(2, "R", 3), 1),
        numbered(named(7, "Q", 6), 3),
        numbered(forge::Cert::ca("Q", 6, "R", 3), 4),
    ];
    let lists = [
        crl_under(&x, 2, vec![names_key(2)], |_| {}),
        crl_under(&forge::name("Q"), 6, vec![], |_| {}),
        crl_under(&forge::name("R"), 3, vec![], |_| {}),
        crl_under(
            &acme(PRINTABLE),
            7,
            vec![names_key(7)],
            listing(&leaf, AT - 60, 1),
        ),
    ];
    let said = |lists: &[Vec<u8>], claim: Option<bool>| {
        let crls: Vec<&[u8]> = lists.iter().map(|crl| &crl[..]).collect();
        let mut store = store(&root, &crls);
        if let Some(joined) = claim {
            store.note_refused(RefusedCrl {
                issuer: forge::name("Q"),
                this_update: None,
                next_update: None,
                blocks: None,
                joined,
            });
        }
        let result = searched(&store, &leaf, &held, None, &Budget::default());
        result.map(|_| ()).map_err(|error| error.code)
    };
    for claim in [None, Some(false), Some(true)] {
        let revoked = Err(ErrorCode::CertificateRevoked);
        assert_eq!(said(&lists, claim), revoked, "{claim:?}");
        assert_eq!(said(&lists[..3], claim), Ok(()), "{claim:?}");
    }
}

/// CRL-T166, LIMIT-011: the signer a body is on the path of is tried again, as
/// one more of the eight, and no other is.
#[cfg(feature = "retrieval")]
#[test]
fn a_crl_signer_tried_again_without_a_body_counts_once_more() {
    let x = forge::name("X");
    let (root, leaf, _) = chain_under(&x, 1, &[]);
    // The one of key 7 listed the certificate before the one of key 9, which
    // is asked about after it, cleared it.
    let older = |crl: &mut TbsCertList| {
        listing(&leaf, AT - 300, 1)(crl);
        crl.this_update = at(AT - 250);
    };
    let crls = [
        crl_under(&x, 7, vec![names_key(7)], older),
        crl_under(&x, 9, vec![names_key(9)], |_| {}),
        crl_under(&forge::name("Q"), 6, vec![], |_| {}),
        crl_under(&forge::name("R"), 3, vec![], |_| {}),
    ];
    let said = |others: u8, body: bool| {
        let mut held = vec![
            forge::Cert::ca("X", 2, "R", 3),
            forge::Cert::ca("X", 7, "Q", 6),
            forge::Cert::ca("Q", 6, "R", 3),
            forge::Cert::ca("X", 9, "R", 3),
        ];
        held.extend((0..others).map(|n| {
            let mut other = forge::Cert::ca("X", 100 + n, "R", 3);
            other.extensions.as_mut().unwrap()[1] = forge::subject_key_identifier(9);
            other
        }));
        // Before the signer they are named as, so that each is tried.
        held[3..].reverse();
        let numbered = held.into_iter().zip(1..).map(|(mut cert, serial)| {
            cert.serial = tlv(2, &[1, serial]);
            DecodedCertificate::decode(&cert.der()).unwrap()
        });
        let held: Vec<_> = numbered.collect();
        let crls: Vec<&[u8]> = crls.iter().map(|crl| &crl[..]).collect();
        let mut store = store(&root, &crls);
        if body {
            store.note_refused(RefusedCrl {
                issuer: forge::name("Q"),
                this_update: None,
                next_update: None,
                blocks: None,
                joined: false,
            });
        }
        let result = searched(&store, &leaf, &held, None, &Budget::default());
        result.map(|_| ()).map_err(|error| error.code)
    };
    assert_eq!(said(5, true), Ok(()));
    assert_eq!(said(6, false), Ok(()));
    assert_eq!(said(6, true), Err(ErrorCode::ResourceLimitExceeded));
}

/// CRL-T166: a CRL signer whose path the body is on is tried again where the
/// first path is judged without it, and, certified through the key of the
/// certificate it would clear, once more apart from that key. Each counts, and
/// the limit on them ends the verification (LIMIT-011).
#[cfg(feature = "retrieval")]
#[test]
fn a_limit_met_where_a_path_is_judged_without_a_body_ends_the_verification() {
    let x = forge::name("X");
    let (_, leaf, _) = chain_under(&x, 1, &[]);
    let crls = [
        crl_under(&x, 2, vec![names_key(2)], |_| {}),
        crl_under(&x, 7, vec![names_key(7)], listing(&leaf, AT - 60, 1)),
        crl_under(&forge::name("Q"), 1, vec![], |_| {}),
        crl_under(&forge::name("R"), 3, vec![], |_| {}),
        crl_under(&forge::name("S"), 4, vec![], |_| {}),
    ];
    let said = |others: u8| {
        // The signer's issuer has the leaf's key. Others are named as it is.
        let mut held = vec![
            forge::Cert::ca("X", 2, "R", 3),
            forge::Cert::ca("X", 2, "S", 4),
            forge::Cert::ca("X", 7, "Q", 1),
            forge::Cert::ca("Q", 1, "R", 3),
        ];
        held.extend((0..others).map(|n| {
            let mut other = forge::Cert::ca("X", 100 + n, "R", 3);
            other.extensions.as_mut().unwrap()[1] = forge::subject_key_identifier(7);
            other
        }));
        let numbered = held.into_iter().zip(1..).map(|(mut cert, serial)| {
            cert.serial = tlv(2, &[1, serial]);
            DecodedCertificate::decode(&cert.der()).unwrap()
        });
        let issuers: Vec<_> = numbered.collect();
        let crls: Vec<&[u8]> = crls.iter().map(|crl| &crl[..]).collect();
        let mut store = store(&forge::Cert::ca("R", 3, "R", 3).der(), &crls);
        let other_root = forge::Cert::ca("S", 4, "S", 4).der();
        store.add_roots(&other_root).unwrap();
        store.note_refused(RefusedCrl {
            issuer: forge::name("R"),
            this_update: None,
            next_update: None,
            blocks: None,
            joined: false,
        });
        searched(&store, &leaf, &issuers, None, &Budget::default()).unwrap_err()
    };
    assert_eq!(said(2).code, ErrorCode::RevocationUnknown);
    // Each is tried for both roots, which makes eight with the signer before
    // it is tried again.
    let limited = said(3);
    assert_eq!(limited.code, ErrorCode::ResourceLimitExceeded);
    assert_eq!(limited.details()["resource"], "crl_signers");
}

/// CRL-T166: nor is it for a body that claims the issuer of a certificate on
/// the own path of a CRL signer the first path relies on (CRL-007). Below the
/// second root that signer has a certificate of its own.
#[cfg(feature = "retrieval")]
#[test]
fn a_body_on_a_crl_signers_path_does_not_let_another_path_verify() {
    let x = forge::name("X");
    let (_, leaf, _) = chain_under(&x, 1, &[]);
    let numbered = |mut cert: forge::Cert, serial| {
        cert.serial = tlv(2, &[1, serial]);
        DecodedCertificate::decode(&cert.der()).unwrap()
    };
    let good = forge::Cert::ca("R", 3, "R", 3);
    let mut broken = forge::Cert::ca("R", 3, "R", 3);
    broken.extensions.as_mut().unwrap().pop();
    let broken = broken.with(extension("2.5.29.35", &[5, 0]).to_der().unwrap());
    let first = [
        numbered(forge::Cert::ca("X", 2, "R", 3), 1),
        numbered(forge::Cert::ca("X", 7, "Q", 6), 3),
        numbered(forge::Cert::ca("Q", 6, "R", 3), 4),
    ];
    let second = [
        numbered(forge::Cert::ca("X", 2, "S", 4), 2),
        numbered(forge::Cert::ca("X", 7, "S", 4), 5),
    ];
    let crls = [
        crl_under(&x, 7, vec![names_key(7)], |_| {}),
        crl_under(&forge::name("Q"), 6, vec![], |_| {}),
        crl_under(&forge::name("R"), 3, vec![], |_| {}),
        crl_under(&forge::name("S"), 4, vec![], |_| {}),
    ];
    let said = |root: &forge::Cert, issuers: &[DecodedCertificate], claimed: Option<&str>| {
        let crls: Vec<&[u8]> = crls.iter().map(|crl| &crl[..]).collect();
        let mut store = store(&root.der(), &crls);
        let other_root = forge::Cert::ca("S", 4, "S", 4).der();
        store.add_roots(&other_root).unwrap();
        if let Some(issuer) = claimed {
            store.note_refused(RefusedCrl {
                issuer: forge::name(issuer),
                this_update: None,
                next_update: None,
                blocks: None,
                joined: false,
            });
        }
        let result = searched(&store, &leaf, issuers, None, &Budget::default());
        result.map(|_| ()).map_err(|error| error.code)
    };
    let both = [&first[..], &second[..]].concat();
    let chain = Err(ErrorCode::CertificateChainInvalid);
    assert_eq!(said(&broken, &both, None), chain);
    let unknown = Err(ErrorCode::RevocationUnknown);
    assert_eq!(said(&broken, &both, Some("Q")), unknown);
    assert_eq!(said(&good, &both, None), Ok(()));
    assert_eq!(said(&good, &both, Some("Q")), unknown);
    assert_eq!(said(&good, &second, Some("Q")), Ok(()));
    // Of no certificate the first path or its signer's rests on.
    assert_eq!(said(&good, &both, Some("S")), Ok(()));
}

/// The warning about a listing that does not count is written once by each
/// verification: by the first though the root then fails the file, and by the
/// last after its judgement, or not at all where that fails the file.
#[test]
fn a_listing_released_is_warned_of_once_by_each_verification() {
    #[derive(Default)]
    struct Released(core::sync::atomic::AtomicUsize);
    impl crate::log::Logger for Released {
        fn log(&self, record: &crate::log::Record<'_>) {
            let released = alloc::format!("{}", record.message).contains("removeFromCRL");
            let released = usize::from(released);
            self.0
                .fetch_add(released, core::sync::atomic::Ordering::Relaxed);
        }
    }
    let (_, leaf, mut issuers) = chain_under(&acme(UTF8), 1, &[]);
    issuers.truncate(1);
    let own = crl_under(&acme(UTF8), 2, vec![], listing(&leaf, AT - 60, 8));
    let of_root = crl_under(&forge::name("R"), 3, vec![], |_| {});
    let clean = crl_under(&acme(PRINTABLE), 2, vec![], |_| {});
    let revoking = crl_under(&acme(PRINTABLE), 2, vec![], listing(&leaf, AT - 60, 1));
    let good = forge::Cert::ca("R", 3, "R", 3);
    // An authorityKeyIdentifier that does not decode (PATH-013).
    let mut broken = forge::Cert::ca("R", 3, "R", 3);
    broken.extensions.as_mut().unwrap().pop();
    let broken = broken.with(extension("2.5.29.35", &[5, 0]).to_der().unwrap());
    let said = |root: &forge::Cert, other: &[u8], last: bool| {
        let store = store(&root.der(), &[&of_root, &own, other]);
        let log = Released::default();
        let budget = Budget::with_logger(Some(&log));
        let search = if last {
            searched
        } else {
            crls_read_whole_once::searched
        };
        let result = search(&store, &leaf, &issuers, None, &budget);
        let result = result.map(|_| ()).map_err(|error| error.code);
        (result, log.0.into_inner())
    };
    let malformed = Err(ErrorCode::CertificateChainInvalid);
    let revoked = Err(ErrorCode::CertificateRevoked);
    assert_eq!(said(&good, &clean, false), (Ok(()), 1));
    assert_eq!(said(&good, &clean, true), (Ok(()), 1));
    assert_eq!(said(&good, &revoking, false), (Ok(()), 1));
    assert_eq!(said(&good, &revoking, true), (revoked, 0));
    assert_eq!(said(&broken, &clean, false), (malformed, 1));
}

/// The verification made last starts from what the first waited for, each part
/// of it by itself: the certificates no source was asked about yet, and the
/// CRLs of other keys set aside. What the first read is let go.
#[cfg(feature = "retrieval")]
#[test]
fn the_last_verification_waits_for_what_the_first_did() {
    let (root, leaf, issuers) = chain_under(&forge::name("X"), 1, &[]);
    let clean = |issuer, key| crl_under(&forge::name(issuer), key, vec![], |_| {});
    let store = store(&root, &[&clean("R", 3), &clean("X", 2)]);
    let budget = Budget::default();
    crls_read_whole_once::searched(&store, &leaf, &issuers, None, &budget).unwrap();
    let first = &budget.trust;
    assert_eq!(first.holds(), [true, true]);
    let waits = || {
        let last = first.for_the_last();
        assert!(last.judges_last());
        assert_eq!(first.holds(), [false, false]);
        let awaited = [&leaf, &issuers[0]].map(|cert| last.awaits_own_crl(cert));
        (awaited, last.sets_other_keys_aside(|| true))
    };
    assert_eq!(waits(), ([false, false], false));
    first.own_crls_first();
    first.asked_about(leaf.scope().sha256(&leaf));
    assert_eq!(waits(), ([false, true], true));
    first.other_keys_count();
    assert_eq!(waits(), ([false, true], false));
    first.every_crl_counts();
    assert_eq!(waits(), ([false, false], false));
}

/// The harness judges a chain as a file's is (TEST-T028), the last judgement
/// included.
#[cfg(feature = "chain-harness")]
#[test]
fn the_harness_makes_the_last_judgement_too() {
    use crate::harness::{Usage, verify_chain};
    let (root, leaf, issuers) = chain_under(&acme(UTF8), 1, &[]);
    let said = |listed: &[u8]| {
        let own = crl_under(&acme(UTF8), 2, vec![], |_| {});
        let of_root = crl_under(&forge::name("R"), 3, vec![], |_| {});
        let store = store(&root, &[&of_root, &own, listed]);
        let ca = issuers[0].der();
        let result = verify_chain(&store, leaf.der(), &[ca], Usage::CodeSigning, AT, true);
        result.map(|_| ()).map_err(|error| error.code)
    };
    assert_eq!(
        said(&crl_under(&acme(PRINTABLE), 2, vec![], |_| {})),
        Ok(())
    );
    let revoking = crl_under(&acme(PRINTABLE), 2, vec![], listing(&leaf, AT - 60, 1));
    assert_eq!(said(&revoking), Err(ErrorCode::CertificateRevoked));
}

/// CRL-008 is asked of the CRL each reading chooses: where the one that decides
/// by both is not the one rssig's own reading chose, it must name its issuer's
/// key too.
#[test]
fn issuers_of_one_name_are_told_apart_by_the_crls_each_reading_chooses() {
    let x = forge::name("X");
    let (loose, exact) = (acme(PRINTABLE), acme(UTF8));
    let some = [&full_name(&[directory(&loose)])[..], &[0x81, 2, 6, 0x40]].concat();
    let points = extension("2.5.29.31", &tlv(0x30, &tlv(0x30, &some)));
    let (root, leaf, _) = chain_under(&x, 1, &[points]);
    // X's new key, certified by its old one.
    let rolled = DecodedCertificate::decode(&forge::Cert::ca("X", 2, "X", 5).der()).unwrap();
    let old = DecodedCertificate::decode(&forge::Cert::ca("X", 5, "R", 3).der()).unwrap();
    let scope = full_name(&[directory(&exact), directory(&x)]);
    let partition = |named: Extension| {
        crl_under(&x, 2, vec![named, point(&tlv(0x30, &scope))], |crl| {
            crl.this_update = at(AT - 40);
        })
    };
    let said = |full: Vec<Extension>, partition: &Vec<u8>| {
        let crls = [
            crl_under(&forge::name("R"), 3, vec![], |_| {}),
            crl_under(&x, 5, vec![names_key(5)], |_| {}),
            crl_under(&x, 2, full, |_| {}),
            partition.clone(),
        ];
        let crls: Vec<&[u8]> = crls.iter().map(|crl| &crl[..]).collect();
        let issuers = [rolled.clone(), old.clone()];
        let store = store(&root, &crls);
        let result = searched(&store, &leaf, &issuers, None, &Budget::default());
        result.map(|_| ()).map_err(|error| {
            let reason = error
                .details()
                .get("reason")
                .and_then(|reason| reason.as_str());
            reason.map(String::from)
        })
    };
    let ambiguous = Err(Some(String::from("ambiguous_issuer_keys")));
    assert_eq!(said(vec![names_key(2)], &partition(names_key(2))), Ok(()));
    // The full CRL decides by both readings, and names no key.
    assert_eq!(said(vec![], &partition(names_key(2))), ambiguous);
    // The partition decides by rssig's own reading alone, and names no key.
    let unnamed = partition(extension("1.2.3.4", &[5, 0]));
    assert_eq!(said(vec![names_key(2)], &unnamed), ambiguous);
}

/// A CRL another certified key of the issuer signed (CRL-007) counts what it
/// lists likewise, whichever of the three names, the certificate's issuer, the
/// CRL's and its signer's, is another to rssig; and such a signer signs only
/// while the path that certifies it holds by OpenSSL's reading too.
#[test]
fn another_key_of_an_issuer_openssl_alone_finds_equal_signs_as_the_issuer() {
    const SIGNER: u8 = 5;
    let (exact, loose) = (acme(UTF8), acme(PRINTABLE));
    let (root, leaf, issuers) = chain_under(&exact, 1, &[]);
    let signer_of = |key: u8, subject: &[u8]| {
        let cert = forge::Cert {
            subject: subject.to_vec(),
            serial: tlv(2, &[1, key]),
            ..forge::Cert::ca("X", key, "R", 3)
        };
        DecodedCertificate::decode(&cert.der()).unwrap()
    };
    let signer = |subject: &[u8]| signer_of(SIGNER, subject);
    let clean = || crl_under(&exact, 2, vec![names_key(2)], |_| {});
    let of_root = || crl_under(&forge::name("R"), 3, vec![], |_| {});
    let searches = core::cell::Cell::new(0);
    let said = |signers: &[&DecodedCertificate], crls: &[Vec<u8>]| {
        let crls: Vec<&[u8]> = crls.iter().map(|crl| &crl[..]).collect();
        let certificates = [&issuers[0]].into_iter().chain(signers.iter().copied());
        let certificates: Vec<_> = certificates.cloned().collect();
        let budget = Budget::default();
        let result = searched(&store(&root, &crls), &leaf, &certificates, None, &budget);
        searches.set(budget.tally.searches.get());
        result.map(|_| ()).map_err(|error| error.code)
    };
    let revoked = Err(ErrorCode::CertificateRevoked);
    let named = || vec![names_key(SIGNER)];
    for (of_signer, of_crl) in [
        (&exact, &exact),
        (&exact, &loose),
        (&loose, &exact),
        (&loose, &loose),
    ] {
        let signer = signer(of_signer);
        let lists = crl_under(of_crl, SIGNER, named(), listing(&leaf, AT - 60, 1));
        let crls = [of_root(), clean(), lists];
        assert_eq!(said(&[&signer], &crls), revoked);
        // The signer may be searched for by that reading first.
        assert_eq!(searches.get(), 2);
        // A clean one says the certificate is good only by rssig's own.
        let clears = crl_under(of_crl, SIGNER, named(), |_| {});
        let expected = match (of_signer, of_crl) {
            (a, b) if a == &exact && b == &exact => Ok(()),
            _ => Err(ErrorCode::RevocationUnknown),
        };
        assert_eq!(said(&[&signer], &[of_root(), clears]), expected);
    }
    // Nor does a newer clean one, whose signer's name alone is another to
    // rssig, stand for the CRL that decides, and hide what a third lists.
    let dated = |issuer: &[u8], key: u8, before: u64, lists: bool| {
        crl_under(issuer, key, vec![names_key(key)], |crl| {
            crl.this_update = at(AT - before);
            if lists {
                listing(&leaf, AT - 5000, 1)(crl);
            }
        })
    };
    let signers = [signer(&exact), signer_of(6, &loose)];
    let crls = [
        of_root(),
        dated(&exact, SIGNER, 900, false),
        dated(&loose, SIGNER, 500, true),
        dated(&exact, 6, 100, false),
    ];
    let signers = [&signers[0], &signers[1]];
    assert_eq!(said(&signers, &crls[..2]), Ok(()));
    assert_eq!(said(&signers, &crls[..3]), revoked);
    assert_eq!(said(&signers, &crls), revoked);
    // But it counts what it lists.
    let crls = [
        of_root(),
        dated(&exact, SIGNER, 900, false),
        dated(&exact, 6, 100, true),
    ];
    assert_eq!(said(&signers, &crls), revoked);
    // Nor beside a CRL of the issuer's own key so named that lists the
    // certificate and is not read here, for its age or its algorithm.
    let other = signer(&exact);
    let clears = || crl_under(&exact, SIGNER, named(), |_| {});
    let own = |named: Vec<Extension>, listed: bool, next_update: u64| {
        crl_under(&loose, 2, named, |crl| {
            if listed {
                listing(&leaf, AT - 60, 1)(crl);
            }
            crl.next_update = Some(at(next_update));
        })
    };
    let unsupported = |der: Vec<u8>| {
        let mut crl = CertificateList::from_der(&der).unwrap();
        // ecdsa-with-SHA1.
        let odd = ObjectIdentifier::new_unwrap("1.2.840.10045.4.1");
        crl.tbs_cert_list.signature.oid = odd.into();
        crl.signature_algorithm.oid = odd.into();
        crl.to_der().unwrap()
    };
    for listed in [false, true] {
        let expected = match listed {
            true => Err(ErrorCode::RevocationUnknown),
            false => Ok(()),
        };
        // Nor is its algorithm reported, though it names the issuer's key.
        for unread in [
            own(vec![], listed, AT - 1),
            unsupported(own(vec![], listed, AT + 60)),
            unsupported(own(vec![names_key(2)], listed, AT + 60)),
        ] {
            let crls = [of_root(), clears(), unread];
            assert_eq!(said(&[&other], &crls), expected);
        }
    }
    // Nor is it reported that the signer of one so named is revoked.
    let withdrawn = signer_of(6, &exact);
    let crls = [
        crl_under(
            &forge::name("R"),
            3,
            vec![],
            listing(&withdrawn, AT - 60, 1),
        ),
        clears(),
        own(vec![], true, AT - 1),
        crl_under(&loose, 6, vec![names_key(6)], |_| {}),
    ];
    let unknown = Err(ErrorCode::RevocationUnknown);
    assert_eq!(said(&[&other, &withdrawn], &crls), unknown);
    // Nor where that signer alone is so named, by a CRL of the exact name.
    let withdrawn = signer_of(6, &loose);
    let [of_root, clears, unread, _] = crls;
    let signed = crl_under(&exact, 6, vec![names_key(6)], |_| {});
    let crls = [of_root, clears, unread, signed];
    assert_eq!(said(&[&other, &withdrawn], &crls), unknown);
    // The signer's own path: a CRL of its issuer that names the root so.
    let certified = |lists_signer: bool| {
        let signatures = |store: &TrustStore, leaf: &DecodedCertificate, issuers: &[_]| {
            let budget = Budget::default();
            crls_read_whole_once::searched(store, leaf, issuers, None, &budget).unwrap();
            budget.tally.checks.get()
        };
        let rooted = |cert: forge::Cert| forge::Cert {
            issuer: exact.clone(),
            ..cert
        };
        let root = forge::Cert {
            subject: exact.clone(),
            ..rooted(forge::Cert::ca("R", 3, "R", 3))
        };
        let [ca, signer] = [2, SIGNER].map(|key| {
            let cert = rooted(forge::Cert::ca("X", key, "R", 3));
            DecodedCertificate::decode(&cert.der()).unwrap()
        });
        let (_, leaf, _) = chain_under(&forge::name("X"), 1, &[]);
        let revokes = crl_under(&loose, 3, vec![], |crl| {
            if lists_signer {
                listing(&signer, AT - 60, 1)(crl);
            }
        });
        let crls = [
            crl_under(&exact, 3, vec![], |_| {}),
            revokes,
            crl_under(&forge::name("X"), SIGNER, named(), |_| {}),
        ];
        let crls: Vec<&[u8]> = crls.iter().map(|crl| &crl[..]).collect();
        let without = store(&root.der(), &[crls[0], crls[2]]);
        let store = store(&root.der(), &crls);
        let issuers = [ca, signer];
        // The first verification does nothing for such a name: what it spent
        // could end it at a limit.
        let spent = signatures(&store, &leaf, &issuers);
        assert_eq!(spent, signatures(&without, &leaf, &issuers));
        let result = searched(&store, &leaf, &issuers, None, &Budget::default());
        result.map(|_| ()).map_err(|error| {
            let reason = error.details().get("reason").and_then(|r| r.as_str());
            (error.code, reason.map(String::from))
        })
    };
    assert_eq!(certified(false), Ok(()));
    let reason = Some(String::from("crl_signer_revoked"));
    assert_eq!(certified(true), Err((ErrorCode::InvalidCrl, reason)));
}

/// What a signer's path fails by OpenSSL's reading alone fails the file: the
/// search ended with the path rssig's own reading accepts, and another that
/// would verify the file is not looked for. A signer whose status only that
/// reading does not know may have signed a listing, so that no other key's CRL
/// clears the certificate beside it.
#[test]
fn a_signer_openssls_reading_alone_rejects_fails_the_file() {
    let (exact, loose) = (acme(UTF8), acme(PRINTABLE));
    let (_, leaf, _) = chain_under(&exact, 1, &[]);
    // The certificate of `key` that the root of the key `root` gives the CA.
    let certified = |key: u8, root: u8, issuer: &[u8], extensions: &[Extension]| {
        let cert = forge::Cert {
            subject: exact.clone(),
            issuer: issuer.to_vec(),
            serial: tlv(2, &[1, 16 * root + key]),
            ..forge::Cert::ca("X", key, "R", root)
        };
        let cert = extensions.iter().fold(cert, |cert, extension| {
            cert.with(extension.to_der().unwrap())
        });
        DecodedCertificate::decode(&cert.der()).unwrap()
    };
    let rooted = |name: &[u8], key: u8| {
        let root = forge::Cert {
            subject: name.to_vec(),
            issuer: name.to_vec(),
            ..forge::Cert::ca("R", key, "R", key)
        };
        root.der()
    };
    let said = |roots: &[Vec<u8>], certificates: &[DecodedCertificate], crls: &[Vec<u8>]| {
        let crls: Vec<&[u8]> = crls.iter().map(|crl| &crl[..]).collect();
        let mut store = store(&roots[0], &crls);
        for root in &roots[1..] {
            store.add_roots(root).unwrap();
        }
        let result = searched(&store, &leaf, certificates, None, &Budget::default());
        result.map(|_| ()).map_err(|error| error.code)
    };
    let clean = |key: u8| crl_under(&exact, key, vec![names_key(key)], |_| {});
    let (b, b_loose, s) = (
        name(&[&[(UTF8, b"B_")]]),
        name(&[&[(PRINTABLE, b"B_")]]),
        forge::name("S"),
    );
    let roots = [rooted(&b, 3), rooted(&s, 4)];
    let [first, revoked] = [2, 5].map(|key| certified(key, 3, &b, &[]));
    let [second, signer] = [2, 5].map(|key| certified(key, 4, &s, &[]));
    let crls = [
        crl_under(&b, 3, vec![], |_| {}),
        crl_under(&b_loose, 3, vec![], listing(&revoked, AT - 60, 1)),
        crl_under(&s, 4, vec![], |_| {}),
        clean(5),
    ];
    let certificates = [first, second, revoked, signer];
    let failed = Err(ErrorCode::InvalidCrl);
    assert_eq!(said(&roots, &certificates, &crls), failed);
    let certificates = [1, 0, 2, 3].map(|at| certificates[at].clone());
    assert_eq!(said(&roots, &certificates, &crls), Ok(()));
    let r = forge::name("R");
    let scope = full_name(&[directory(&b), directory(&r)]);
    let some = [&full_name(&[directory(&b_loose)])[..], &[0x81, 2, 6, 0x40]].concat();
    let points = extension("2.5.29.31", &tlv(0x30, &tlv(0x30, &some)));
    for listed in [false, true] {
        let certificates = [
            certified(2, 3, &r, &[]),
            certified(5, 3, &r, core::slice::from_ref(&points)),
            certified(6, 3, &r, &[]),
        ];
        let crls = [
            crl_under(&r, 3, vec![point(&tlv(0x30, &scope))], |_| {}),
            crl_under(&loose, 5, vec![names_key(5)], |crl| {
                if listed {
                    listing(&leaf, AT - 60, 1)(crl);
                }
            }),
            clean(6),
        ];
        let expected = match listed {
            true => Err(ErrorCode::RevocationUnknown),
            false => Ok(()),
        };
        assert_eq!(said(&[rooted(&r, 3)], &certificates, &crls), expected);
    }
}

/// CRL-069: what a CRL signer's own path relied on is reported by the reading
/// that judged it last, as that of the file's path is: a superseded listing of
/// the signer, in a CRL that only OpenSSL finds to be its issuer's.
#[test]
fn a_crl_signers_path_is_reported_by_the_reading_that_judged_it_last() {
    struct Ignored(std::sync::Mutex<Vec<String>>);
    impl crate::log::Logger for Ignored {
        fn log(&self, record: &crate::log::Record<'_>) {
            let message = alloc::format!("{}", record.message);
            if message.contains("not counted") {
                self.0.lock().unwrap().push(message);
            }
        }
    }
    let exact = acme(UTF8);
    let (_, leaf, _) = chain_under(&exact, 1, &[]);
    let [b, b_loose] = [UTF8, PRINTABLE].map(|tag| name(&[&[(tag, b"B_")]]));
    let root = forge::Cert {
        subject: b.clone(),
        issuer: b.clone(),
        ..forge::Cert::ca("R", 3, "R", 3)
    };
    let certificates = [2, 5].map(|key| {
        let cert = forge::Cert {
            subject: exact.clone(),
            issuer: b.clone(),
            ..forge::Cert::ca("X", key, "R", 3)
        };
        DecodedCertificate::decode(&cert.der()).unwrap()
    });
    let signer = certificates[1].scope().sha256(&certificates[1]);
    let superseded = crl_under(&b_loose, 3, vec![], |crl| {
        crl.this_update = at(AT - 70);
        listing(&certificates[1], AT - 80, 1)(crl);
    });
    let crls = [
        crl_under(&b, 3, vec![], |_| {}),
        superseded,
        crl_under(&exact, 5, vec![names_key(5)], |_| {}),
    ];
    let store = store(&root.der(), &[&crls[0], &crls[1], &crls[2]]);
    let on =
        alloc::format!("certificate {signer} on the path of CRL signer {signer} is listed by 1");
    for last in [false, true] {
        let log = Ignored(std::sync::Mutex::default());
        let budget = Budget::with_logger(Some(&log));
        if last {
            budget.trust.judge_last();
        }
        crls_read_whole_once::searched(&store, &leaf, &certificates, None, &budget).unwrap();
        let logged = log.0.into_inner().unwrap();
        assert_eq!(logged.len(), usize::from(last), "{logged:?}");
        assert!(
            logged.iter().all(|said| said.starts_with(&on)),
            "{logged:?}"
        );
    }
}

/// So does the key of a certificate above the issuer on the path, or of its
/// root, that has the issuer's name only so: no path is searched for it.
#[test]
fn a_key_above_an_issuer_openssl_alone_finds_equal_signs_as_the_issuer() {
    let (exact, loose, r) = (acme(UTF8), acme(PRINTABLE), forge::name("R"));
    let (_, leaf, _) = chain_under(&exact, 1, &[]);
    let certified = |subject: &[u8], key: u8, issuer: &[u8], by: u8| forge::Cert {
        subject: subject.to_vec(),
        issuer: issuer.to_vec(),
        serial: tlv(2, &[1, key]),
        ..forge::Cert::ca("X", key, "X", by)
    };
    let decoded = |cert: forge::Cert| DecodedCertificate::decode(&cert.der()).unwrap();
    let (issuer, above) = (
        decoded(certified(&exact, 2, &loose, 5)),
        decoded(certified(&loose, 5, &r, 3)),
    );
    let root = certified(&r, 3, &r, 3).der();
    let loose_root = certified(&loose, 5, &loose, 5).der();
    for (root, certificates) in [
        (loose_root, vec![issuer.clone()]),
        (root, vec![issuer, above]),
    ] {
        for listed in [false, true] {
            let crls = [
                crl_under(&r, 3, vec![], |_| {}),
                crl_under(&loose, 5, vec![names_key(5)], |_| {}),
                crl_under(&exact, 2, vec![names_key(2)], |_| {}),
                crl_under(&exact, 5, vec![names_key(5)], |crl| {
                    if listed {
                        listing(&leaf, AT - 60, 1)(crl);
                    }
                }),
            ];
            let crls: Vec<&[u8]> = crls.iter().map(|crl| &crl[..]).collect();
            let budget = Budget::default();
            let result = searched(&store(&root, &crls), &leaf, &certificates, None, &budget);
            let expected = match listed {
                true => Err(ErrorCode::CertificateRevoked),
                false => Ok(()),
            };
            assert_eq!(result.map(|_| ()).map_err(|error| error.code), expected);
            assert_eq!(budget.tally.searches.get(), 1);
        }
    }
}

/// A signer looked for by OpenSSL's reading alone, and not found for a limit,
/// may have signed a CRL that lists the certificate: the verification ends with
/// that limit, as where rssig's own reading looks for it (LIMIT-011).
#[test]
fn a_limit_met_in_the_last_judgement_ends_the_verification() {
    const SIGNER: u8 = 5;
    let (root, leaf, issuers) = chain_under(&acme(UTF8), 1, &[]);
    let judged = |decoys: u8, deep: bool| {
        let mut signer = forge::Cert::ca("X", SIGNER, "P", 7);
        signer.subject = acme(UTF8);
        let above = (0..decoys).map(|number| {
            let mut decoy = forge::Cert::ca("P", 100 + number, "R", 3);
            decoy.extensions.as_mut().unwrap()[1] = forge::subject_key_identifier(7);
            decoy
        });
        // Expired where the signer has another path too, one issuer too deep.
        let mut last = forge::Cert::ca("P", 7, "R", 3);
        if deep {
            last.validity = forge::validity(AT - 200, AT - 100);
        }
        let deeper = (0..7u8).filter(|_| deep).map(|n| match n {
            0 => forge::Cert::ca("P", 7, "P1", 11),
            6 => forge::Cert::ca("P6", 16, "R", 3),
            _ => forge::Cert::ca(&format!("P{n}"), 10 + n, &format!("P{}", n + 1), 11 + n),
        });
        let mut certificates = vec![issuers[0].clone()];
        certificates.extend(
            above
                .chain([signer, last])
                .chain(deeper)
                .map(|cert| DecodedCertificate::decode(&cert.der()).unwrap()),
        );
        let crls = [
            crl_under(&forge::name("R"), 3, vec![], |_| {}),
            crl_under(&acme(UTF8), 2, vec![names_key(2)], |_| {}),
            crl_under(
                &acme(PRINTABLE),
                SIGNER,
                vec![names_key(SIGNER)],
                listing(&leaf, AT - 60, 1),
            ),
            crl_under(&forge::name("P"), 7, vec![], |_| {}),
        ];
        let crls: Vec<&[u8]> = crls.iter().map(|crl| &crl[..]).collect();
        let result = searched(
            &store(&root, &crls),
            &leaf,
            &certificates,
            None,
            &Budget::default(),
        );
        result.map(|_| ())
    };
    let revoked = judged(0, false).unwrap_err();
    assert_eq!(revoked.code, ErrorCode::CertificateRevoked);
    let unfinished = judged(110, false).unwrap_err();
    assert_eq!(unfinished.code, ErrorCode::CertificateChainInvalid);
    assert_eq!(unfinished.details()["failure"], "signature_check_limit");
    let too_deep = judged(0, true).unwrap_err();
    assert_eq!(too_deep.code, ErrorCode::CertificateChainInvalid);
    assert_eq!(too_deep.details()["failure"], "path_depth_limit");
    // Or one more signature than a search checks (LIMIT-012), the root's CRL's
    // and those of 1,023 of the issuer's own made in the first.
    let ended = |own: u64| {
        let mut crls = vec![crl_under(&forge::name("R"), 3, vec![], |_| {})];
        crls.extend((0..own).map(|age| {
            crl_under(&acme(UTF8), 2, vec![], |crl| {
                crl.this_update = at(AT - 200 - age);
            })
        }));
        crls.push(crl_under(
            &acme(PRINTABLE),
            2,
            vec![],
            listing(&leaf, AT - 60, 1),
        ));
        let crls: Vec<&[u8]> = crls.iter().map(|crl| &crl[..]).collect();
        let budget = Budget::default();
        searched(&store(&root, &crls), &leaf, &issuers, None, &budget).unwrap_err()
    };
    assert_eq!(ended(1_022).code, ErrorCode::CertificateRevoked);
    let limited = ended(1_023);
    assert_eq!(limited.code, ErrorCode::ResourceLimitExceeded);
    assert_eq!(limited.details()["resource"], "crl_signature_checks");
}

/// A limit of the whole input's met there is reported over the depth limit of a
/// signer that the search itself looked for, which is one signature's, or one
/// usage's of an RDP file: the next would be tried, and the file verify. That
/// depth limit alone asks for the last judgement and fails nothing before it.
#[test]
fn a_crl_signers_depth_limit_does_not_hide_a_limit_of_the_last_judgement() {
    let (root, leaf, issuers) = chain_under(&acme(UTF8), 1, &[]);
    let signer = |key: u8, issuer: &str, by: u8| forge::Cert {
        subject: acme(UTF8),
        ..forge::Cert::ca("X", key, issuer, by)
    };
    // Expired on one path, one issuer too deep on the other.
    let expired = forge::Cert {
        validity: forge::validity(AT - 200, AT - 100),
        ..forge::Cert::ca("P0", 10, "R", 3)
    };
    let mut held = vec![signer(5, "P0", 10), expired];
    held.extend((0..7u8).map(|n| match n {
        6 => forge::Cert::ca("P6", 16, "R", 3),
        _ => forge::Cert::ca(&format!("P{n}"), 10 + n, &format!("P{}", n + 1), 11 + n),
    }));
    // Nine that a CRL of the name only OpenSSL finds equal names.
    held.extend((0..9u8).map(|n| {
        let mut other = signer(100 + n, "R", 3);
        other.extensions.as_mut().unwrap()[1] = forge::subject_key_identifier(6);
        other
    }));
    let mut certificates = vec![issuers[0].clone()];
    certificates.extend(
        held.iter()
            .map(|cert| DecodedCertificate::decode(&cert.der()).unwrap()),
    );
    let crls = [
        crl_under(&forge::name("R"), 3, vec![], |_| {}),
        crl_under(&acme(UTF8), 2, vec![names_key(2)], |_| {}),
        crl_under(&acme(UTF8), 5, vec![names_key(5)], |crl| {
            listing(&leaf, AT - 60, 1)(crl);
            crl.this_update = at(AT - 10);
        }),
        crl_under(
            &acme(PRINTABLE),
            6,
            vec![names_key(6)],
            listing(&leaf, AT - 60, 1),
        ),
    ];
    let crls: Vec<&[u8]> = crls.iter().map(|crl| &crl[..]).collect();
    let store = store(&root, &crls);
    let budget = Budget::default();
    let first = crls_read_whole_once::searched(&store, &leaf, &certificates, None, &budget);
    assert!(first.is_ok());
    assert!(budget.trust.reads_otherwise());
    let last = searched(&store, &leaf, &certificates, None, &Budget::default()).unwrap_err();
    assert_eq!(last.code, ErrorCode::ResourceLimitExceeded);
    assert_eq!(last.details()["resource"], "crl_signers");
}
