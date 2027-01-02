//! CRL-T130: the names of a scope read from their DER.
use super::*;
use crate::trust::rssig_path::tests::forge::{self, tlv};
use alloc::borrow::ToOwned;

const CN: [u8; 5] = [6, 3, 0x55, 4, 3];

fn ucs4(text: &str) -> Vec<u8> {
    text.chars()
        .flat_map(|c| u32::from(c).to_be_bytes())
        .collect()
}

fn attribute(tag: u8, value: &[u8]) -> Vec<u8> {
    tlv(0x30, &[&CN[..], &tlv(tag, value)].concat())
}

/// A directoryName of one RDN of these attributes.
fn directory(attributes: &[Vec<u8>]) -> Vec<u8> {
    tlv(0xa4, &tlv(0x30, &tlv(0x31, &attributes.concat())))
}

fn other_name(value: &[u8]) -> Vec<u8> {
    tlv(0xa0, &[&CN[..], &tlv(0xa0, value)].concat())
}

fn edi(assigner: Option<Vec<u8>>, party: &[u8]) -> Vec<u8> {
    let assigner = assigner.map(|name| tlv(0xa0, &name)).unwrap_or_default();
    tlv(0xa5, &[assigner, tlv(0xa1, party)].concat())
}

/// A value of this tag with so many SEQUENCEs in one another in it.
fn nested(tag: u8, levels: usize) -> Vec<u8> {
    let contents = (0..levels).fold(tlv(2, &[1]), |inner, _| tlv(0x30, &inner));
    tlv(tag, &contents)
}

fn x400() -> Vec<u8> {
    tlv(0xa3, &tlv(0x30, &[]))
}

/// An issuingDistributionPoint of `[0] { inner }` and `rest`.
fn point(inner: &[u8], rest: &[u8]) -> Vec<u8> {
    tlv(0x30, &[&tlv(0xa0, inner)[..], rest].concat())
}

fn read(names: &[Vec<u8>]) -> Option<Vec<PointName>> {
    general_names(&tlv(0x30, &names.concat()))
}

fn one_name(name: &[u8]) -> Option<PointName> {
    let mut names = read(&[name.to_owned()])?;
    assert_eq!(names.len(), 1);
    names.pop()
}

/// Names both read, one of each form x509-cert has.
fn forms() -> Vec<Vec<u8>> {
    vec![
        other_name(&tlv(0x0c, b"value")),
        other_name(&tlv(0x30, &[2, 1, 2])),
        other_name(&tlv(0x81, &[7])),
        tlv(0x81, b"a@example.invalid"),
        tlv(0x82, b"example.invalid"),
        directory(&[attribute(0x0c, b"Name")]),
        directory(&[attribute(0x13, b"b"), attribute(0x13, b"a")]),
        directory(&[attribute(0x1e, &[0, b'a'])]),
        directory(&[attribute(0x03, &[0, 1])]),
        directory(&[attribute(0x30, &[])]),
        tlv(0xa4, &tlv(0x30, &[])),
        edi(None, &tlv(0x0c, "é".as_bytes())),
        edi(Some(tlv(0x13, b"assigner")), &tlv(0x14, b"party")),
        tlv(0x86, b"http://example.invalid/a.crl"),
        tlv(0x87, &[127, 0, 0, 1]),
        tlv(0x88, &[0x2a, 0x86, 0x48]),
    ]
}

/// Each form is read as the extension's decoder reads it, in a fullName, relative to the
/// issuer, beside each flag and in an issuerAltName, and every committed
/// certificate and CRL that has such an extension.
#[test]
fn a_value_both_read_has_the_names_the_decoder_gives() {
    for name in forms() {
        for flags in [
            &[][..],
            &[0x81, 1, 0xff],
            &[0x82, 1, 0xff],
            &[0x83, 2, 6, 0x40, 0x84, 1, 0xff],
        ] {
            assert_eq!(check(&point(&tlv(0xa0, &name), flags)), 1, "{name:02x?}");
        }
        assert_eq!(check(&tlv(0x30, &name)), 1, "{name:02x?}");
    }
    assert_eq!(check(&tlv(0x30, &forms().concat())), 1);
    let relative = attribute(0x0c, b"point");
    assert_eq!(check(&point(&tlv(0xa1, &relative), &[])), 1);
    let two = [attribute(0x0c, b"a"), attribute(0x0c, b"b")].concat();
    assert_eq!(check(&point(&tlv(0xa1, &two), &[])), 1);
    let fixtures = concat!(env!("CARGO_MANIFEST_DIR"), "/../tests/fixtures");
    let read: usize = std::fs::read_dir(fixtures)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|e| e == "der" || e == "crl"))
        .map(|path| check(&std::fs::read(path).unwrap()))
        .sum();
    assert!(read > 30, "{read}");
}

/// What x509-cert does not decode and OpenSSL reads, each alone and beside a
/// name x509-cert does decode, and what it compares equal to (CRL-010).
#[test]
fn a_name_x509_cert_does_not_decode_is_read_as_openssl_compares_it() {
    let uri = tlv(0x86, b"http://a/");
    let named = directory(&[attribute(0x0c, b"point a")]);
    let several =
        |tag: u8, value: &[u8]| directory(&[attribute(0x0c, b"other"), attribute(tag, value)]);
    let long_oid = [&[0x2a][..], &[0x81; 60], &[1]].concat();
    let long = tlv(0x30, &[tlv(6, &long_oid), tlv(0x0c, b"v")].concat());
    for (name, equal, different) in [
        (x400(), x400(), tlv(0xa3, &tlv(0x30, &[0x61, 0]))),
        // CRL-041: folded and compressed as text, whatever the string type.
        (
            directory(&[attribute(0x1c, &ucs4(" Point  A"))]),
            named.clone(),
            directory(&[attribute(0x1c, &ucs4("point b"))]),
        ),
        // In an RDN of several attributes, in any order, and repeated.
        (
            several(0x1c, &ucs4("point a")),
            directory(&[attribute(0x13, b"point a"), attribute(0x13, b"other")]),
            several(0x1c, &ucs4("point b")),
        ),
        (
            directory(&[attribute(0x0c, b"a"), attribute(0x0c, b"a")]),
            directory(&[attribute(0x0c, b"A"), attribute(0x0c, b"a")]),
            directory(&[attribute(0x0c, b"a")]),
        ),
        // An attribute type and a registeredID longer than x509-cert holds.
        (
            directory(core::slice::from_ref(&long)),
            directory(&[long]),
            named.clone(),
        ),
        (
            tlv(0x88, &long_oid),
            tlv(0x88, &long_oid),
            tlv(0x88, &long_oid[1..]),
        ),
        // Compared by its DER, its string type with it.
        (
            other_name(&tlv(0x1c, &ucs4("a"))),
            other_name(&tlv(0x1c, &ucs4("a"))),
            other_name(&tlv(0x0c, b"a")),
        ),
        (
            edi(None, &tlv(0x1e, &[0, b'a'])),
            edi(None, &tlv(0x1e, &[0, b'a'])),
            edi(None, &tlv(0x0c, b"a")),
        ),
        (
            edi(Some(tlv(0x1c, &ucs4("a"))), &tlv(0x0c, b"a")),
            edi(Some(tlv(0x1c, &ucs4("a"))), &tlv(0x0c, b"a")),
            edi(None, &tlv(0x0c, b"a")),
        ),
    ] {
        let whole = tlv(0x30, &name);
        let decoded = extension_value::<crate::x509_model::extensions::IssuerAltName>(&whole);
        assert!(decoded.is_err(), "{name:02x?}");
        let of = one_name(&name).unwrap();
        assert!(of.matches(&one_name(&equal).unwrap()), "{name:02x?}");
        assert!(!of.matches(&one_name(&different).unwrap()), "{name:02x?}");
        let beside = read(&[uri.clone(), name.clone()]).unwrap();
        assert!(beside[0].matches(&PointName::Other(uri.clone())));
        assert!(beside[1].matches(&of));
        let scope = point(&tlv(0xa0, &name), &[0x81, 1, 0xff]);
        let (rest, names): (_, Vec<PointName>) = issuing_point(&scope, &forge::name("X")).unwrap();
        assert!(rest.only_contains_user_certs && !rest.only_contains_ca_certs);
        assert!(names.len() == 1 && names[0].matches(&of), "{name:02x?}");
    }
    // Relative to the CRL's issuer.
    let scope = point(&tlv(0xa1, &attribute(0x1c, &ucs4("point"))), &[]);
    let (_, names): (_, Vec<PointName>) = issuing_point(&scope, &forge::name("X")).unwrap();
    let rdn = |tag: u8, value: &[u8]| tlv(0x31, &attribute(tag, value));
    let expanded = [rdn(0x0c, b"X"), rdn(0x0c, b"point")].concat();
    let expanded = one_name(&tlv(0xa4, &tlv(0x30, &expanded))).unwrap();
    assert!(names.len() == 1 && names[0].matches(&expanded));
    // Several attributes are one RDN.
    let two = [attribute(0x0c, b"a"), attribute(0x1c, &ucs4("b"))].concat();
    let scope = point(&tlv(0xa1, &two), &[]);
    let (_, names): (_, Vec<PointName>) = issuing_point(&scope, &forge::name("X")).unwrap();
    let one = tlv(
        0x31,
        &[attribute(0x0c, b"a"), attribute(0x0c, b"b")].concat(),
    );
    let apart = [rdn(0x0c, b"a"), rdn(0x0c, b"b")].concat();
    for (rest, equal) in [(one, true), (apart, false)] {
        let name = tlv(0xa4, &tlv(0x30, &[rdn(0x0c, b"X"), rest].concat()));
        assert_eq!(names[0].matches(&one_name(&name).unwrap()), equal);
    }
}

/// CRL-010: a value that is no text compares by its whole DER. OpenSSL 3a3f1356
/// calls each pair equal (`GENERAL_NAME_cmp`): it drops the tags in an EXTERNAL
/// (`asn1_collect`), and an otherName's BIT STRING compares without its count
/// of unused bits (`ASN1_STRING_cmp`).
#[test]
fn names_that_differ_in_der_alone_do_not_match() {
    let named = |value: &[u8]| directory(&[tlv(0x30, &[&CN[..], value].concat())]);
    let (integer, bits) = (tlv(0x28, &[2, 1, 0]), tlv(0x28, &[3, 1, 0]));
    for (one, other) in [
        (other_name(&integer), other_name(&bits)),
        (named(&integer), named(&bits)),
        (
            other_name(&tlv(0x03, &[3, 0xf8])),
            other_name(&tlv(0x03, &[0, 0xf8])),
        ),
    ] {
        let (one, other) = (one_name(&one).unwrap(), one_name(&other).unwrap());
        assert!(one.matches(&one) && !one.matches(&other));
    }
}

/// CRL-010: every form that is DER of its type is read beside a name x509-cert
/// does not decode: refused, its CRL's revocations would not count. OpenSSL
/// 3a3f1356 reads each (`asn1parse -item GENERAL_NAMES`).
#[test]
fn a_well_formed_name_is_read_beside_one_x509_cert_does_not_decode() {
    let number = tlv(0x02, &[1]);
    // As an attribute's value and as an otherName's.
    let named = [
        tlv(0x03, &[0]),
        tlv(0x03, &[3, 0xf8]),
        tlv(0x03, &[7, 0x80]),
        tlv(0x07, b"a"),
        tlv(0x09, &[]),
        tlv(0x0c, "é".as_bytes()),
        tlv(0x0d, &[1]),
        tlv(0x0e, b"2027"),
        tlv(0x0f, &[1]),
        tlv(0x12, b"1"),
        tlv(0x13, b"a"),
        tlv(0x14, &[0xe9]),
        tlv(0x16, b"a@b"),
        tlv(0x1c, &ucs4("é")),
        tlv(0x1e, &[0, 0xe9]),
        tlv(0x28, &number),
        tlv(0x2b, &number),
        tlv(0x3d, &number),
        nested(0x28, 5),
        nested(0x2b, 5),
        nested(0x3d, 5),
        // Kept as it is written, at any depth.
        nested(0x30, 7),
        tlv(0x30, &nested(0x28, 6)),
        tlv(0x30, &[]),
        tlv(0x30, &tlv(0x31, &tlv(0xa1, &number))),
    ];
    // As an otherName's alone.
    let any = [
        tlv(0x01, &[0]),
        tlv(0x01, &[0xff]),
        tlv(0x02, &[0]),
        tlv(0x02, &[0, 0x80]),
        tlv(0x02, &[0xff, 0x7f]),
        tlv(0x02, &[1, 0]),
        tlv(0x0a, &[1]),
        tlv(0x04, &[0xff]),
        tlv(0x05, &[]),
        tlv(0x06, &[0x2a, 0x81, 1]),
        tlv(0x15, &[0xff]),
        tlv(0x17, b"270101000000Z"),
        tlv(0x18, b"20270101000000Z"),
        tlv(0x19, b"a"),
        tlv(0x1a, b"a"),
        tlv(0x1b, b"a"),
        tlv(0x31, &number),
        tlv(0x80, &[0xff]),
        tlv(0xa1, &number),
        vec![0x1f, 31, 1, 1],
        vec![0x9f, 31, 1, 1],
        vec![0x5f, 0x81, 1, 1, 0xaa],
        vec![0x9f, 0x87, 0xff, 0xff, 0xff, 0x7f, 0],
        vec![0xbf, 31, 2, 5, 0],
    ];
    let mut names: Vec<Vec<u8>> = [0, 4, 8, 16, 32]
        .map(|octets| tlv(0x87, &vec![0xff; octets]))
        .into();
    names.push(tlv(
        0xa3,
        &[tlv(0x30, &tlv(0x61, &tlv(0x13, b"XX"))), tlv(0x31, &[])].concat(),
    ));
    names.push(tlv(0xa3, &nested(0x30, 7)));
    // An octet 0x80 inside an arc, 16385, is no leading zero.
    let arc = [0x2a, 0x81, 0x80, 1];
    names.push(tlv(0x88, &arc));
    names.push(directory(&[tlv(
        0x30,
        &[tlv(6, &arc), vec![0x0c, 0]].concat(),
    )]));
    names.extend(named.iter().chain(&any).map(|value| other_name(value)));
    names.extend(
        named
            .iter()
            .map(|value| directory(&[tlv(0x30, &[&CN[..], value].concat())])),
    );
    for name in names {
        let read = read(&[x400(), name.clone()]);
        assert!(read.is_some_and(|names| names.len() == 2), "{name:02x?}");
    }
}

/// CRL-085: a malformed name is not read, nor any beside it; whether OpenSSL
/// refuses it or reads what its type forbids.
#[test]
fn a_malformed_name_leaves_the_value_unread() {
    let surrogate = [0, 0, 0xd8, 0];
    let mut names = vec![
        // An otherName without its value, with two, of a malformed type-id, and
        // of values that are not of their type.
        tlv(0xa0, &CN),
        tlv(0xa0, &tlv(0xa0, &tlv(5, &[]))),
        other_name(&[]),
        other_name(&[5, 0, 5, 0]),
        tlv(
            0xa0,
            &[&tlv(6, &[0x80, 1])[..], &tlv(0xa0, &[5, 0])].concat(),
        ),
        tlv(0xa0, &[&CN[..], &tlv(0xa0, &[5, 0]), &[5, 0]].concat()),
        tlv(0xa0, &[&[2, 1, 1][..], &tlv(0xa0, &[5, 0])].concat()),
        other_name(&tlv(0x01, &[])),
        other_name(&tlv(0x01, &[1])),
        other_name(&tlv(0x03, &[2, 0xfe])),
        other_name(&tlv(0x02, &[])),
        other_name(&tlv(0x02, &[0, 1])),
        other_name(&tlv(0x0a, &[0xff, 0x80])),
        other_name(&tlv(0x03, &[])),
        other_name(&tlv(0x03, &[8, 0])),
        other_name(&tlv(0x05, &[0])),
        other_name(&tlv(0x06, &[])),
        other_name(&tlv(0x17, b"270101000000")),
        other_name(&tlv(0x18, b"20270101000000")),
        other_name(&tlv(0x10, &[])),
        other_name(&tlv(0x11, &[])),
        other_name(&tlv(0x2c, &tlv(0x0c, b"a"))),
        other_name(&tlv(0x1c, &[0, 0, 0])),
        // The types defined as a SEQUENCE, as primitives, and what is no DER in
        // one, at any depth, and under a tag of no universal type.
        other_name(&tlv(0x08, &[2, 1, 2])),
        other_name(&tlv(0x0b, &[2, 1, 2])),
        other_name(&tlv(0x1d, &[2, 1, 2])),
        other_name(&tlv(0x28, &[2, 5, 2])),
        other_name(&tlv(0x30, &[0xff; 2])),
        other_name(&tlv(0x30, &tlv(0x31, &tlv(0xa1, &[2, 2, 0, 1])))),
        other_name(&tlv(0xa1, &[0xff; 3])),
        directory(&[attribute(0x30, &[0xff; 2])]),
        // One OpenSSL collects the contents of, too deep for it.
        other_name(&nested(0x28, 6)),
        other_name(&nested(0x2b, 6)),
        other_name(&nested(0x3d, 6)),
        directory(&[tlv(0x30, &[&CN[..], &nested(0x28, 6)].concat())]),
        // Universal tag 0, reserved for BER's end-of-contents.
        other_name(&tlv(0x00, &[])),
        other_name(&tlv(0x20, &[])),
        // Tag numbers not in their shortest form, too long, and unfinished.
        other_name(&[0x9f, 30, 1, 1]),
        other_name(&[0x9f, 0x80, 31, 1, 1]),
        other_name(&[0x9f, 0x88, 0x80, 0x80, 0x80, 0, 1, 1]),
        other_name(&[0x9f, 0x81]),
        other_name(&[0x9f, 0x81, 1]),
        // An x400Address of no field, not whole, and not DER inside.
        tlv(0xa3, &[]),
        tlv(0xa3, &[0xff; 3]),
        tlv(0xa3, &[0x30, 5]),
        tlv(0xa3, &[0x30, 0x80, 0, 0]),
        tlv(0xa3, &tlv(0x30, &tlv(0x61, &[0x13, 2, b'X']))),
        // An IA5String with an octet over 0x7f (PATH-013).
        tlv(0x81, &[0x80]),
        tlv(0x82, &[0x80]),
        tlv(0x86, &[0x80]),
        // No Name, two, an RDN of no attribute, an attribute of no value, of
        // two and of no OBJECT IDENTIFIER.
        tlv(0xa4, &[]),
        tlv(0xa4, &tlv(0x31, &[])),
        tlv(0xa4, &[tlv(0x30, &[]), tlv(0x30, &[])].concat()),
        directory(&[]),
        directory(&[tlv(0x30, &CN)]),
        directory(&[tlv(0x30, &[&CN[..], &[0x0c, 0], &[0x0c, 0]].concat())]),
        directory(&[tlv(0x30, &[2, 1, 1, 0x0c, 0])]),
        directory(&[tlv(0x30, &[6, 0, 0x0c, 0])]),
        directory(&[tlv(0x30, &[6, 2, 0x55, 0x84, 0x0c, 0])]),
        // An ediPartyName without its partyName, out of order, and with a
        // string that is none of a DirectoryString.
        tlv(0xa5, &[]),
        tlv(0xa5, &tlv(0xa0, &tlv(0x0c, b"a"))),
        tlv(
            0xa5,
            &[tlv(0xa1, &tlv(0x0c, b"a")), vec![0xa0, 2, 0x0c, 0]].concat(),
        ),
        edi(None, &tlv(0x16, b"a")),
        edi(None, &tlv(0x13, b"a@b")),
        edi(None, &[]),
        // A registeredID of no whole arc, and of one with a leading zero.
        tlv(0x88, &[]),
        tlv(0x88, &[0x2a, 0x80, 1]),
        tlv(0x88, &[0x2a, 1, 0x80, 1]),
        tlv(0x88, &[0x2a, 0x86]),
        // No tag of a GeneralName: primitive and constructed exchanged, or of a
        // number it does not have.
        tlv(0x83, &[]),
        tlv(0x84, &tlv(0x30, &[])),
        tlv(0xa6, b"http://a/"),
        tlv(0xa7, &[]),
        tlv(0x89, &[]),
        tlv(0x30, &[]),
        // Not whole, and lengths that are not DER.
        vec![0xa3, 5, 0x30, 0],
        vec![0xa3, 0x81, 0],
        vec![0xa3, 0x80, 0, 0],
    ];
    // PATH-040: strings that are no Unicode text, wherever they stand.
    for text in [
        tlv(0x0c, &[0xff]),
        tlv(0x1e, &[0]),
        tlv(0x1e, &[0xd8, 0]),
        tlv(0x1c, &[0, 0, 0, b'a', 0]),
        tlv(0x1c, &surrogate),
        tlv(0x1c, &[0, 0x11, 0, 0]),
    ] {
        names.push(other_name(&text));
        names.push(directory(&[tlv(0x30, &[&CN[..], &text].concat())]));
        names.push(edi(None, &text));
        names.push(edi(Some(text), &tlv(0x0c, b"a")));
    }
    // Types OpenSSL reads no name's value of.
    for tag in [
        0x01, 0x02, 0x04, 0x05, 0x06, 0x08, 0x0a, 0x0b, 0x10, 0x1d, 0x15, 0x17, 0x18, 0x19, 0x1a,
        0x1b, 0x2c, 0x31, 0x80, 0xdc,
    ] {
        let value: &[u8] = if tag == 0x05 { &[] } else { &[0x2a; 20] };
        names.push(directory(&[attribute(tag, value)]));
    }
    let good = tlv(0x86, b"http://a/");
    for name in names {
        assert!(read(core::slice::from_ref(&name)).is_none(), "{name:02x?}");
        assert!(read(&[good.clone(), name.clone()]).is_none(), "{name:02x?}");
        let scope = point(&tlv(0xa0, &[name.clone(), good.clone()].concat()), &[]);
        assert!(
            issuing_point::<Vec<_>>(&scope, &forge::name("X")).is_none(),
            "{name:02x?}"
        );
    }
    // One longer than OpenSSL reads a Name (X509_NAME_MAX).
    let of = |octets: usize| {
        let head = [&CN[..], &[0x0c, 0x83], &(octets as u32).to_be_bytes()[1..]].concat();
        let mut long = [head, vec![b'a'; octets]].concat();
        for tag in [0x30, 0x31, 0x30, 0xa4] {
            let length = (long.len() as u32).to_be_bytes();
            long = [&[tag, 0x83][..], &length[1..], &long].concat();
        }
        long
    };
    let most = CertificateLimit::NAME_OCTETS - 25;
    let whole = |name: &[u8]| general_name(take(&mut { name }).unwrap()).is_some();
    assert_eq!(of(most).len() - 5, CertificateLimit::NAME_OCTETS);
    assert!(whole(&of(most)) && !whole(&of(most + 1)));
}

/// CRL-085, CRL-067: what is malformed around the names.
#[test]
fn a_malformed_point_is_not_read() {
    let issuer = forge::name("X");
    let named = tlv(0xa0, &x400());
    let read = |value: &[u8]| issuing_point::<Vec<_>>(value, &issuer).is_some();
    let user = [0x81, 1, 0xff];
    let both = |first: &[u8], second: &[u8]| tlv(0x30, &[first, second].concat());
    let field = tlv(0xa0, &named);
    assert!(read(&point(&named, &[])) && read(&point(&named, &user)));
    let relative = attribute(0x1c, &ucs4("a"));
    assert!(read(&point(&tlv(0xa1, &relative), &user)));
    // Not checked: a FALSE written out, and unused bits that are not zeros.
    assert!(read(&point(&named, &[0x81, 1, 0])));
    assert!(read(&point(&named, &[0x83, 2, 2, 0x43])));
    for value in [
        vec![],
        tlv(0x31, &field),
        both(&[], &[]),
        both(&user, &[]),
        // Fields out of order, repeated, unknown and malformed.
        both(&user, &field),
        both(&field, &field),
        both(&field, &[user, user].concat()),
        both(&field, &[0x82, 1, 0xff, 0x81, 1, 0xff]),
        both(&field, &[0x86, 1, 0xff]),
        both(&field, &[0x81, 1, 1]),
        both(&field, &[5, 0]),
        // More reasons than x509-cert holds, 17 bits.
        both(&field, &[0x83, 4, 7, 0x40, 0, 0x80]),
        [&point(&named, &[])[..], &[0]].concat(),
        // A distributionPoint of no name, of two, and of another form.
        point(&[], &[]),
        point(&[&named[..], &named].concat(), &[]),
        point(&tlv(0xa2, &x400()), &[]),
        point(&tlv(0x80, &x400()), &[]),
        point(&tlv(0xa1, &[]), &[]),
        point(&tlv(0xa1, &tlv(0x31, &relative)), &[]),
        point(&tlv(0xa1, &attribute(0x1c, &[0])), &[]),
    ] {
        assert!(!read(&value), "{value:02x?}");
    }
    // An issuer that is no Name expands nothing.
    let relative = point(&tlv(0xa1, &relative), &[]);
    assert!(issuing_point::<Vec<_>>(&relative, &[]).is_none());
    assert!(general_names::<Vec<_>>(&[]).is_none());
    assert!(general_names::<Vec<_>>(&tlv(0x31, &x400())).is_none());
}
