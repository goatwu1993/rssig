//! LIMIT-T018: a certificate's own points are read once for a verification,
//! however many CRLs, paths and searches ask; what is kept answers as a fresh
//! reading does; and more than 16 issuer-relative points are not matched with
//! a CRL's (CRL-010).
use crate::asked::Gap;
use crate::trust::counts;
use crate::trust::listed_points::*;
use crate::trust::loaded_crl::tests::crl_scopes_read_once::{
    PATHS, SEARCHES, chain_under, crl_under, directory, full_name, point, points, uri,
};
use crate::trust::loaded_crl::tests::crls_read_whole_once::{extension, fixture, searched, store};
use crate::trust::loaded_crl::tests::fresh_crl_scope as fresh;
use crate::trust::revocation::tests::{at, reason};
use crate::trust::rssig_path::tests::forge::{self, tlv};
use crate::trust::*;
use crate::x509_model::Extension;
use crate::x509_model::RevokedCert;
use ::der::{Decode, Encode};
use alloc::format;
use listed_points::MAX_RELATIVE_POINTS;

const AT: u64 = 1_800_000_000;
/// The most octets a certificate may be, header included
/// (`rssig_path::reader::SIZE_LIMIT`).
const MAX_CERTIFICATE: usize = 65_534 + 4;

/// A DistributionPoint of `fields`, each whole.
fn listed(fields: &[Vec<u8>]) -> Vec<u8> {
    tlv(0x30, &fields.concat())
}

fn point_of(name: Vec<u8>) -> Vec<u8> {
    listed(&[full_name(&[name])])
}

/// A distributionPoint field naming `CN=<common_name>` relative to the
/// CRL issuer.
fn relative(common_name: &str) -> Vec<u8> {
    tlv(0xa0, &tlv(0xa1, &forge::name(common_name)[4..]))
}

fn relatives(count: usize) -> Vec<Vec<u8>> {
    (0..count)
        .map(|n| listed(&[relative(&n.to_string())]))
        .collect()
}

/// The cRLDistributionPoints extension of `points`.
fn listing(points: &[Vec<u8>]) -> Extension {
    extension("2.5.29.31", &tlv(0x30, &points.concat()))
}

/// A name of `rdns` RDNs, each `CN=` an empty UTF8String: 11 octets.
fn long_name(rdns: usize) -> Vec<u8> {
    let rdn = [0x31, 9, 0x30, 7, 6, 3, 0x55, 4, 3, 0x0c, 0];
    tlv(0x30, &rdn.repeat(rdns))
}

/// `make` of the most points that a signer `issuer` issued can list in
/// [`MAX_CERTIFICATE`] octets.
fn filling(issuer: &[u8], make: impl Fn(usize) -> Vec<Vec<u8>>) -> Vec<Vec<u8>> {
    let one = make(1).concat().len();
    // The rest of the certificate is under 400 octets; what is left of the
    // room is under ten more.
    let mut count = (MAX_CERTIFICATE - issuer.len()) / (one + 8);
    loop {
        let points = make(count + 1);
        let (_, leaf, _) = chain_under(issuer, 1, &[listing(&points)]);
        if leaf.der().len() > MAX_CERTIFICATE {
            return make(count);
        }
        count += 1 + (MAX_CERTIFICATE - leaf.der().len()) / (one + 8);
    }
}

/// The most RDNs of [`long_name`] a signer's issuer has room for beside
/// 16 issuer-relative points.
const LONGEST: usize = 5_880;

/// A CRL of `issuer`, signed by its key `key`, that revokes each of the
/// `count` certificates [`chain_under`] numbers but the last, so that a
/// search offers every path through them and the last is good.
fn revoking(issuer: &[u8], key: u8, count: u8) -> Vec<u8> {
    let revoked = (1..count).map(|serial| RevokedCert {
        serial_number: crate::x509_model::tests::listed(
            x509_cert::serial_number::SerialNumber::new(&[1, serial]).unwrap(),
        ),
        revocation_date: at(AT - 60),
        crl_entry_extensions: None,
    });
    crl_under(issuer, key, vec![], |tbs| {
        tbs.revoked_certificates = Some(revoked.collect());
    })
}

/// `count` CRLs of `issuer`, each its own point, one of whose names is
/// `CN=shared`'s, and a full one, all current.
fn partitions(issuer: &[u8], count: usize) -> Vec<Vec<u8>> {
    partitions_of(issuer, 2, count)
}

/// [`partitions`] of the issuer whose key is `key`.
fn partitions_of(issuer: &[u8], key: u8, count: usize) -> Vec<Vec<u8>> {
    let scoped = (0..count).map(|n| {
        let names = [uri(&format!("http://a/{n}")), directory("shared")];
        let scope = tlv(0x30, &full_name(&names));
        crl_under(issuer, key, vec![point(&scope)], |_| {})
    });
    let full = crl_under(issuer, key, vec![], |_| {});
    let root = crl_under(&forge::name("R"), 3, vec![], |_| {});
    scoped.chain([full, root]).collect()
}

/// A form of signer: what it is, its issuer's name as DER and its points.
type Worst = (&'static str, Vec<u8>, Vec<Vec<u8>>);

/// The costliest certificates found: the most points of one URI each, one
/// point of the most names, and the most issuer-relative points that are
/// matched under the longest issuer they leave room for.
fn worst_accepted() -> Vec<Worst> {
    let x = forge::name("X");
    let uris = filling(&x, |count| {
        (0..count)
            .map(|n| point_of(uri(&format!("{n:04x}"))))
            .collect()
    });
    let names = filling(&x, |count| {
        vec![listed(&[full_name(
            &(0..count)
                .map(|n| uri(&format!("{n:04x}")))
                .collect::<Vec<_>>(),
        )])]
    });
    let long = long_name(LONGEST);
    vec![
        ("URI points", x.clone(), uris),
        ("one point's names", x, names),
        ("relative points", long, relatives(MAX_RELATIVE_POINTS)),
    ]
}

/// Every CRL of the signer's issuer is judged for it on every path of
/// every search, and the first judgement alone reads its points, which the
/// check of the path's extensions has decoded once before (PATH-013,
/// PATH-038), and makes their names ready.
#[test]
fn a_certificates_points_are_read_once_for_every_crl_path_and_search() {
    const CRLS: usize = 20;
    for (form, issuer, points) in worst_accepted() {
        let (root, leaf, issuers) = chain_under(&issuer, PATHS, &[listing(&points)]);
        assert!(leaf.der().len() <= MAX_CERTIFICATE);
        assert!(
            leaf.der().len() > MAX_CERTIFICATE - 700,
            "{form}: {}",
            leaf.der().len()
        );
        // Each path but the last is refused, its issuer's certificate
        // revoked, so every path is offered.
        let mut crls = partitions(&issuer, CRLS);
        *crls.last_mut().unwrap() = revoking(&forge::name("R"), 3, PATHS);
        let crls: Vec<&[u8]> = crls.iter().map(Vec::as_slice).collect();
        let store = store(&root, &crls);
        let budget = Budget::default();
        let names = match form {
            "one point's names" => (points[0].len() - 12) / 6,
            _ => points.len(),
        };
        counts::certificate_scope_work();
        counts::CRL_NAMES_COMPARED.with(core::cell::Cell::take);
        for search in 0..SEARCHES {
            searched(&store, &leaf, &issuers, None, &budget).unwrap();
            let once = if search == 0 { (2, names) } else { (0, 0) };
            assert_eq!(counts::certificate_scope_work(), once, "{form}: {search}");
            // Each CRL's few names are looked up among the certificate's
            // once: in each point's, or in the one point's by halves.
            let compared = counts::CRL_NAMES_COMPARED.with(core::cell::Cell::take);
            if search == 0 {
                assert!(
                    (1..=CRLS * (4 * names + 40)).contains(&compared),
                    "{form}: {compared}"
                );
            } else {
                assert_eq!(compared, 0, "{form}: {search}");
            }
        }
    }
}

/// A certificate full of issuer-relative points under a long issuer, more
/// than are matched, is refused without making the name of one ready.
#[test]
fn no_name_of_too_many_relative_points_is_expanded() {
    let issuer = long_name(2_500);
    let points = filling(&issuer, relatives);
    assert!(points.len() > 1_500);
    let (root, leaf, issuers) = chain_under(&issuer, PATHS, &[listing(&points)]);
    let crls = partitions(&issuer, 20);
    let crls: Vec<&[u8]> = crls.iter().map(Vec::as_slice).collect();
    let store = store(&root, &crls);
    let budget = Budget::default();
    counts::certificate_scope_work();
    for search in 0..SEARCHES {
        let error = searched(&store, &leaf, &issuers, None, &budget).unwrap_err();
        assert_eq!(error.code, ErrorCode::InvalidCrl);
        assert_eq!(error.details()["reason"], "certificate_distribution_points");
        assert_eq!(error.details()["relative_points"], points.len());
        let once = if search == 0 { (2, 0) } else { (0, 0) };
        assert_eq!(counts::certificate_scope_work(), once, "{search}");
    }
}

/// `crls`, each in a store's Arc of its own, as `cache` loads and numbers them.
fn loaded_by(cache: &TrustCache, crls: &[Vec<u8>]) -> Result<Vec<LoadedCrl>> {
    let crls: Vec<Arc<[u8]>> = crls.iter().map(|crl| crl[..].into()).collect();
    cache.applicable_crls(&crls, |_| true)
}

/// The CRL `der`, as the first of a cache of its own.
fn numbered(der: &[u8]) -> Result<LoadedCrl> {
    Ok(loaded_by(&TrustCache::default(), &[der.to_vec()])?.remove(0))
}

/// What a certificate and a CRL say of each other, asked twice, as a
/// fresh reading of both says it.
fn assert_as_fresh(crl: &LoadedCrl, cert: &DecodedCertificate, named: &str) -> Coverage {
    let mut said = None;
    for _ in 0..2 {
        for end_entity in [true, false] {
            let kept = cert.scope().coverage(cert, crl, end_entity);
            let fresh = fresh::coverages(&crl.tbs, cert, end_entity);
            assert_eq!(kept, fresh, "{named} {end_entity}");
            if end_entity {
                said = Some(kept.own);
            }
        }
    }
    said.unwrap()
}

/// An RDN of a commonName that is no Unicode text, a BMPString of three
/// octets.
const UNREAD: [u8; 14] = [0x31, 12, 0x30, 10, 6, 3, 0x55, 4, 3, 0x1e, 3, 0, 0x61, 0];

/// An RDN x509-cert decodes and no name that is compared by its text has: its
/// value has the identifier octet that stands for a UniversalString (PATH-034),
/// so its name compares by its octets.
const OCTETS: [u8; 12] = [0x31, 10, 0x30, 8, 6, 3, 0x55, 4, 3, 0xdc, 1, 0x61];

/// A commonName `x` in UCS-4 under `tag`.
fn universal_attribute(tag: u8) -> Vec<u8> {
    let value = tlv(tag, &[0, 0, 0, b'x']);
    tlv(0x30, &[&[6, 3, 0x55, 4, 3][..], &value].concat())
}

/// `directory("x")`, its commonName [`universal_attribute`].
fn universal(tag: u8) -> Vec<u8> {
    tlv(0xa4, &tlv(0x30, &tlv(0x31, &universal_attribute(tag))))
}

fn unread_name() -> Vec<u8> {
    tlv(0xa4, &tlv(0x30, &UNREAD))
}

fn unread_relative() -> Vec<u8> {
    tlv(0xa0, &tlv(0xa1, &UNREAD[2..]))
}

/// The points a certificate may list, one list for each form CRL-010
/// tells apart, and with a name that is no Unicode text, which leaves the list
/// unread (PATH-013).
fn lists() -> Vec<Vec<Extension>> {
    let b = || full_name(&[uri("http://b/")]);
    let reasons = || vec![0x81, 2, 6, 0x40];
    let issued_by = |names: &[Vec<u8>]| tlv(0xa2, &names.concat());
    let x = || issued_by(&[directory("x")]);
    let other = || issued_by(&[directory("other")]);
    let mut forms = vec![
        listed(&[b()]),
        listed(&[full_name(&[uri("http://c/"), uri("http://a/2")])]),
        listed(&[full_name(&[tlv(0x82, b"b.example")])]),
        listed(&[full_name(&[directory("OTHER")])]),
        listed(&[full_name(&[directory("x"), uri("http://c/")])]),
        // A directoryName and a URI of one another's octets.
        listed(&[full_name(&[tlv(0x86, &forge::name("X"))])]),
        listed(&[full_name(&[])]),
        listed(&[relative("sub")]),
        listed(&[relative("SUB"), reasons()]),
        listed(&[relative("sub"), x()]),
        listed(&[relative("sub"), other()]),
        // Expanded under the first of two, whichever is the CRL's issuer.
        listed(&[
            relative("sub"),
            issued_by(&[directory("other"), directory("X")]),
        ]),
        listed(&[
            relative("sub"),
            issued_by(&[directory("X"), directory("other")]),
        ]),
        listed(&[b(), reasons()]),
        listed(&[b(), x()]),
        listed(&[b(), other()]),
        listed(&[b(), issued_by(&[directory("other"), directory("X")])]),
        listed(&[b(), issued_by(&[uri("http://b/")])]),
        listed(&[b(), reasons(), x()]),
        listed(&[x()]),
        listed(&[other()]),
        // Names that are no Unicode text, which are not read: the RDN, the name
        // it is relative to, and both.
        listed(&[unread_relative()]),
        listed(&[relative("sub"), issued_by(&[unread_name(), directory("X")])]),
        listed(&[
            unread_relative(),
            issued_by(&[unread_name(), directory("X")]),
        ]),
        listed(&[full_name(&[unread_name()])]),
        listed(&[tlv(0xa0, &tlv(0xa1, &OCTETS[2..]))]),
        listed(&[
            relative("sub"),
            issued_by(&[tlv(0xa4, &tlv(0x30, &OCTETS)), directory("X")]),
        ]),
        listed(&[
            tlv(0xa0, &tlv(0xa1, &OCTETS[2..])),
            issued_by(&[tlv(0xa4, &tlv(0x30, &OCTETS)), directory("X")]),
        ]),
        // A UniversalString, which is read (PATH-034), in each of the three, and
        // one of those octets under the tag that stands for it, which is not.
        listed(&[full_name(&[universal(0x1c)])]),
        listed(&[full_name(&[universal(0xdc)])]),
        listed(&[relative("sub"), issued_by(&[universal(0x1c)])]),
        listed(&[tlv(0xa0, &tlv(0xa1, &universal_attribute(0x1c)))]),
        // Neither a name nor a cRLIssuer (PATH-038).
        listed(&[reasons()]),
        listed(&[]),
    ];
    let alone = forms.len();
    for first in 0..alone {
        for second in 0..alone {
            forms.push([forms[first].clone(), forms[second].clone()].concat());
        }
    }
    forms.push(relatives(MAX_RELATIVE_POINTS).concat());
    let mut at_most = relatives(MAX_RELATIVE_POINTS - 1);
    at_most.push(listed(&[relative("sub")]));
    forms.push(at_most.concat());
    let mut lists: Vec<Vec<Extension>> = forms
        .iter()
        .map(|form| vec![listing(core::slice::from_ref(form))])
        .collect();
    let alternative = tlv(0x30, &[uri("http://a/1"), directory("alt")].concat());
    for value in [&alternative[..], &[4, 0]] {
        lists.push(vec![extension("2.5.29.18", value)]);
        lists.push(vec![
            extension("2.5.29.18", value),
            listing(&[listed(&[b()])]),
        ]);
        lists.push(vec![
            extension("2.5.29.18", value),
            listing(&[listed(&[relative("no")])]),
        ]);
    }
    lists.extend([vec![], vec![listing(&[])]]);
    // An x400Address beside a URI.
    let x400 = tlv(0xa3, &tlv(0x30, &[]));
    lists.push(vec![listing(&[listed(&[full_name(&[
        x400.clone(),
        uri("http://b/"),
    ])])])]);
    // And one beside a registeredID of an OID const-oid refuses, 1.2.3 (ALG-T018).
    lists.push(vec![listing(&[listed(&[full_name(&[
        tlv(0x88, &[0x2a, 3]),
        x400,
        uri("http://b/"),
    ])])])]);
    // Unreadable: no SEQUENCE, a name that is malformed, twice.
    let unread = listed(&[full_name(&[tlv(0xa3, &[]), uri("http://b/")])]);
    lists.extend([
        vec![extension("2.5.29.31", &[4, 0])],
        vec![listing(&[unread])],
        vec![listing(&[listed(&[b()])]), listing(&[listed(&[b()])])],
    ]);
    lists
}

/// The CRLs of `X` with each form of issuingDistributionPoint and none,
/// and one named as each relative name above expands.
fn scoped() -> Vec<LoadedCrl> {
    let expanded = |issuer: &str, last: &str| {
        let name = [&forge::name(issuer)[2..], &forge::name(last)[2..]].concat();
        tlv(0x30, &full_name(&[tlv(0xa4, &tlv(0x30, &name))]))
    };
    let x = &forge::name("X")[2..];
    let sub = &forge::name("sub")[2..];
    let of = |rdns: &[&[u8]]| tlv(0x30, &full_name(&[tlv(0xa4, &tlv(0x30, &rdns.concat()))]));
    points()
        .into_iter()
        .chain([
            of(&[x, &UNREAD]),
            of(&[&forge::name("x")[2..], &UNREAD]),
            of(&[&UNREAD, sub]),
            of(&[&UNREAD, &UNREAD]),
            of(&[&UNREAD]),
            of(&[x, &OCTETS]),
            of(&[&forge::name("x")[2..], &OCTETS]),
            of(&[&OCTETS, sub]),
            of(&[&OCTETS, &OCTETS]),
            of(&[sub]),
            of(&[x, x, sub]),
            of(&[x, &forge::name("x")[2..]]),
            expanded("X", "sub"),
            expanded("x", " Sub"),
            expanded("other", "sub"),
        ])
        .map(|value| vec![point(&value)])
        .chain([vec![]])
        .map(|extensions| crl_under(&forge::name("X"), 2, extensions, |_| {}))
        .map(|der| numbered(&der).unwrap())
        .collect()
}

/// What is kept of a certificate's points answers as the rules did when
/// each judgement read them again (`fresh_crl_scope`): for every list of
/// one and two points of each form, and what else says who covers it (CRL-010).
#[test]
fn what_is_kept_of_a_certificates_points_answers_as_a_fresh_reading_does() {
    let crls = scoped();
    let mut said = alloc::collections::BTreeMap::<_, usize>::new();
    for extensions in lists() {
        let (_, cert, _) = chain_under(&forge::name("X"), 1, &extensions);
        for crl in &crls {
            let named = format!("{extensions:02x?} {:02x?}", crl.tbs.crl_extensions);
            let coverage = assert_as_fresh(crl, &cert, &named);
            *said
                .entry((coverage.authority, coverage.covers))
                .or_default() += 1;
        }
    }
    for answer in [
        (Some(true), true),
        (Some(false), true),
        (Some(false), false),
        (None, true),
        (None, false),
    ] {
        assert!(
            said.get(&answer).is_some_and(|n| *n >= 10),
            "{answer:?}: {said:?}"
        );
    }
}

/// PATH-034: a name relative to the CRL's issuer that is a UniversalString is
/// matched by its text, and one of those octets under the stand-in tag is not.
#[test]
fn a_relative_name_of_a_universal_string_is_matched_by_its_text() {
    let names = [&forge::name("X")[2..], &forge::name("x")[2..]].concat();
    let scope = tlv(0x30, &full_name(&[tlv(0xa4, &tlv(0x30, &names))]));
    let crl = crl_under(&forge::name("X"), 2, vec![point(&scope)], |_| {});
    let crl = numbered(&crl).unwrap();
    for (tag, covers) in [(0x1c, true), (0xdc, false)] {
        let name = tlv(0xa0, &tlv(0xa1, &universal_attribute(tag)));
        let listed = [listing(&[listed(&[name])])];
        let (_, cert, _) = chain_under(&forge::name("X"), 1, &listed);
        let coverage = assert_as_fresh(&crl, &cert, "a relative name");
        let said = (coverage.authority, coverage.covers);
        assert_eq!(said, (Some(covers), covers), "{tag:#x}");
    }
}

/// The same of the signer of every committed PE and every committed CRL
/// with an issuingDistributionPoint, but for the one signer of more
/// issuer-relative points than are matched (CRL-010).
#[test]
fn every_committed_signer_is_judged_as_a_fresh_reading_judges_it() {
    let (mut signers, mut crls) = (alloc::collections::BTreeMap::new(), Vec::new());
    let fixtures = concat!(env!("CARGO_MANIFEST_DIR"), "/../tests/fixtures");
    for entry in std::fs::read_dir(fixtures).unwrap() {
        let name = entry.unwrap().file_name().into_string().unwrap();
        if name.ends_with(".exe") {
            let Some(certificates) = crate::parse::Pe::parse(&fixture(&name))
                .ok()
                .and_then(|pe| crate::parse::SignedData::parse(pe.signature().ok()?).ok())
                .map(|sd| {
                    let held = sd.certificate_choices().iter();
                    held.filter_map(|choice| choice.x509().cloned())
                        .collect::<Vec<_>>()
                })
            else {
                continue;
            };
            for certificate in certificates {
                if let Ok(der) = crate::universal_string::certificate_der(&certificate) {
                    signers.insert(der, (name.clone(), certificate));
                }
            }
        } else if name.ends_with(".crl")
            && let Ok(crl) = numbered(&fixture(&name))
            && !matches!(crl.scope().point, IssuingPoint::Absent)
        {
            crls.push((name, crl));
        }
    }
    assert!(
        signers.len() > 100 && crls.len() > 20,
        "{} {}",
        signers.len(),
        crls.len()
    );
    let mut over = Vec::new();
    for (name, certificate) in signers.into_values() {
        let cert = DecodedCertificate::from_certificate(certificate);
        if cert.scope().relative_points(&cert) > MAX_RELATIVE_POINTS {
            over.push(name);
            continue;
        }
        for (crl_name, crl) in &crls {
            assert_as_fresh(crl, &cert, &format!("{name} {crl_name}"));
        }
    }
    let expected = [
        "crl-leaf-crl-dp-relative-17.exe",
        "crl-underscore-issuer-leaf-relative-17.exe",
    ];
    assert_eq!(over, expected);
}

/// CRL-010 (owner, LIMIT-T018): which certificates of 17 issuer-relative
/// points are refused for a partition, as OpenSSL's `crl_crldp_check`
/// refuses them: by the points in order, up to the first that matches, for
/// a CRL with an issuingDistributionPoint, named or not, that admits the
/// role. OpenSSL 3a3f1356 (`openssl verify`) refused each of these that is
/// refused here with "Too many relative dist points in certificate", and
/// no other.
#[test]
fn a_name_of_too_many_relative_points_is_asked_for_as_openssl_asks() {
    let b = || full_name(&[uri("http://b/")]);
    let (plain, reasons) = (listed(&[b()]), listed(&[b(), vec![0x81, 2, 6, 0x40]]));
    let other = tlv(0xa2, &directory("other"));
    let elsewhere = |count: usize| -> Vec<Vec<u8>> {
        (0..count)
            .map(|n| listed(&[relative(&n.to_string()), other.clone()]))
            .collect()
    };
    let seventeen = || relatives(MAX_RELATIVE_POINTS + 1);
    let one = || relatives(1);
    let named = tlv(0x30, &b());
    let user = tlv(0x30, &[&b()[..], &[0x81, 1, 0xff]].concat());
    let ca = tlv(0x30, &[&b()[..], &[0x82, 1, 0xff]].concat());
    let unnamed = tlv(0x30, &[0x81, 1, 0xff]);
    let neither = tlv(0x30, &[&b()[..], &[0x81, 1, 0xff, 0x82, 1, 0xff]].concat());
    let issuers = tlv(0x30, &full_name(&[directory("X")]));
    let unreadable = tlv(0x30, &tlv(0xa0, &[5, 0]));
    let x = forge::name("X");
    // Whether a CRL of `scope` asks `cert` for a name it does not match.
    let assert_asks = |what: &str,
                       cert: &DecodedCertificate,
                       scope: Option<&Vec<u8>>,
                       end_entity: bool,
                       refused: bool| {
        let extensions = scope.iter().map(|value| point(value)).collect();
        let der = crl_under(&x, 2, extensions, |_| {});
        let crl = numbered(&der).unwrap();
        for _ in 0..2 {
            let coverage = cert.scope().coverage(cert, &crl, end_entity).own;
            assert_eq!(coverage.too_many, refused, "{what}");
            if refused {
                assert_eq!(
                    (coverage.authority, coverage.covers),
                    (None, false),
                    "{what}"
                );
            }
        }
        if !refused {
            let coverages = cert.scope().coverage(cert, &crl, end_entity);
            assert_eq!(
                coverages,
                fresh::coverages(&crl.tbs, cert, end_entity),
                "{what}"
            );
        }
    };
    for (what, points, scope, refused) in [
        (
            "sixteen",
            relatives(MAX_RELATIVE_POINTS),
            Some(&named),
            false,
        ),
        ("seventeen", seventeen(), Some(&named), true),
        ("the issuer's name", seventeen(), Some(&issuers), true),
        ("a role that admits it", seventeen(), Some(&user), true),
        ("a role that excludes it", seventeen(), Some(&ca), false),
        ("roles that exclude all", seventeen(), Some(&neither), false),
        ("a point without a name", seventeen(), Some(&unnamed), true),
        (
            "a point that is unreadable",
            seventeen(),
            Some(&unreadable),
            false,
        ),
        ("no point", seventeen(), None, false),
        (
            "a match first",
            [vec![plain.clone()], seventeen()].concat(),
            Some(&named),
            false,
        ),
        (
            "a match last",
            [seventeen(), vec![plain.clone()]].concat(),
            Some(&named),
            true,
        ),
        (
            "a mismatch first",
            [vec![point_of(uri("http://c/"))], seventeen()].concat(),
            Some(&named),
            true,
        ),
        (
            "any point first",
            [vec![point_of(uri("http://c/"))], seventeen()].concat(),
            Some(&unnamed),
            false,
        ),
        (
            "a match of some reasons first",
            [vec![reasons], seventeen()].concat(),
            Some(&named),
            false,
        ),
        ("another issuer's", elsewhere(17), Some(&named), false),
        (
            "sixteen of another issuer's",
            [elsewhere(16), one()].concat(),
            Some(&named),
            true,
        ),
        (
            "a match before those",
            [elsewhere(16), vec![plain], one()].concat(),
            Some(&named),
            false,
        ),
    ] {
        let (_, cert, _) = chain_under(&x, 1, &[listing(&points)]);
        assert_asks(what, &cert, scope, true, refused);
    }
    // A CA certificate of the same points, whose role the flags admit the
    // other way round.
    let ca_cert = forge::Cert::ca("Y", 4, "X", 2).with(listing(&seventeen()).to_der().unwrap());
    let ca_cert = DecodedCertificate::decode(&ca_cert.der()).unwrap();
    for (what, scope, refused) in [
        ("a CA's: any role", &named, true),
        ("a CA's: a role that admits it", &ca, true),
        ("a CA's: a role that excludes it", &user, false),
        ("a CA's: excluded without a name", &unnamed, false),
    ] {
        assert_asks(what, &ca_cert, Some(scope), false, refused);
    }
}

/// CRL-010: past a match with a point of some reasons, one of too many
/// issuer-relative points that a partition names does not make it decide,
/// as it would of sixteen; its listings count. Nor does it make a CRL scoped by
/// its role alone decide (CRL-006).
#[test]
fn one_of_too_many_relative_points_never_decides() {
    let x = forge::name("X");
    let expanded = [&x[2..], &forge::name("sub")[2..]].concat();
    let sub = full_name(&[tlv(0xa4, &tlv(0x30, &expanded))]);
    let der = crl_under(&x, 2, vec![point(&tlv(0x30, &sub))], |_| {});
    let by_role = tlv(0x30, &[0x81, 1, 0xff]);
    let by_role = crl_under(&x, 2, vec![point(&by_role)], |_| {});
    let crls = [der, by_role].map(|der| numbered(&der).unwrap());
    for (count, decides) in [(15, true), (16, false)] {
        let mut points = vec![listed(&[sub.clone(), vec![0x81, 2, 6, 0x40]])];
        points.push(listed(&[relative("sub")]));
        points.extend(relatives(count));
        let (_, cert, _) = chain_under(&x, 1, &[listing(&points)]);
        let coverage = Coverage {
            authority: Some(decides),
            covers: true,
            too_many: false,
        };
        for (crl, scoped_by) in crls.iter().zip(["a point", "its role"]) {
            assert_eq!(
                cert.scope().coverage(&cert, crl, true).own,
                coverage,
                "{count}, by {scoped_by}"
            );
        }
    }
}

/// CRL-010: what a certificate of too many issuer-relative points fails
/// with beside other CRLs: a revocation is still one, and names the CRL
/// that lists it; a forged CRL is the failure when none is usable; of two
/// partitions the smaller is named, in either order; nothing is asked of a
/// source. It is the certificate's failure, an issuer's too, in each of a
/// verification's searches.
#[test]
fn too_many_relative_points_fail_a_certificate_beside_other_crls() {
    let x = forge::name("X");
    let points = listing(&relatives(MAX_RELATIVE_POINTS + 1));
    let (root, leaf, issuers) = chain_under(&x, 1, core::slice::from_ref(&points));
    let root_crl = crl_under(&forge::name("R"), 3, vec![], |_| {});
    let partition = |uris: &[&str]| {
        let names: Vec<_> = uris.iter().map(|text| uri(text)).collect();
        crl_under(&x, 2, vec![point(&tlv(0x30, &full_name(&names)))], |_| {})
    };
    let listing_signer = |scope: Vec<Extension>, code: u8| {
        crl_under(&x, 2, scope, |tbs| {
            tbs.revoked_certificates = Some(vec![RevokedCert {
                serial_number: crate::x509_model::tests::listed(
                    leaf.tbs_certificate.serial_number.clone(),
                ),
                revocation_date: at(AT - 60),
                crl_entry_extensions: Some(vec![reason(code)]),
            }]);
        })
    };
    let small = partition(&["http://a/"]);
    let large = partition(&["http://a/", "http://b/"]);
    let full = crl_under(&x, 2, vec![], |_| {});
    let revoking = listing_signer(vec![], 1);
    let releasing = listing_signer(vec![], 8);
    let unscoped = listing_signer(vec![point(&tlv(0x30, &full_name(&[uri("http://a/")])))], 1);
    let forged = crl_under(&x, 5, vec![], |_| {});
    let expired = crl_under(&x, 2, vec![], |tbs| tbs.next_update = Some(at(AT - 1)));
    let dated = |this: u64, next: u64| {
        let scope = tlv(0x30, &full_name(&[uri("http://a/")]));
        crl_under(&x, 2, vec![point(&scope)], |tbs| {
            (tbs.this_update, tbs.next_update) = (at(this), Some(at(next)));
        })
    };
    // A partition that is out of date, or not yet in it, asks for a name
    // all the same.
    let old_partition = dated(AT - 50, AT - 1);
    let new_partition = dated(AT + 50, AT + 1000);
    // As stuck a failure as the cap's own, which is the one reported.
    let unsupported = {
        let mut crl = crate::x509_model::CertificateList::from_der(&full).unwrap();
        let sha1 = ::der::asn1::ObjectIdentifier::new_unwrap("1.2.840.10045.4.1");
        crl.signature_algorithm.oid = sha1.into();
        crl.tbs_cert_list.signature.oid = sha1.into();
        crl.to_der().unwrap()
    };
    let capped = "certificate_distribution_points";
    for (crls, code, reason, named) in [
        (
            vec![&old_partition, &full],
            ErrorCode::InvalidCrl,
            capped,
            &old_partition,
        ),
        (
            vec![&new_partition, &full],
            ErrorCode::InvalidCrl,
            capped,
            &new_partition,
        ),
        (
            vec![&unsupported],
            ErrorCode::InvalidCrl,
            "unsupported_signature_algorithm",
            &unsupported,
        ),
        (
            vec![&small, &unsupported],
            ErrorCode::InvalidCrl,
            capped,
            &small,
        ),
        (vec![&small], ErrorCode::InvalidCrl, capped, &small),
        (vec![&small, &full], ErrorCode::InvalidCrl, capped, &small),
        (vec![&small, &large], ErrorCode::InvalidCrl, capped, &small),
        (
            vec![&small, &expired],
            ErrorCode::InvalidCrl,
            capped,
            &small,
        ),
        (
            vec![&small, &releasing],
            ErrorCode::InvalidCrl,
            capped,
            &small,
        ),
        (
            vec![&unscoped, &full],
            ErrorCode::InvalidCrl,
            capped,
            &unscoped,
        ),
        (
            vec![&small, &revoking],
            ErrorCode::CertificateRevoked,
            "",
            &revoking,
        ),
        (
            vec![&small, &forged],
            ErrorCode::InvalidCrlSignature,
            "",
            &forged,
        ),
        (
            vec![&small, &forged, &full],
            ErrorCode::InvalidCrl,
            capped,
            &small,
        ),
    ] {
        for backwards in [false, true] {
            let mut der: Vec<&[u8]> = crls.iter().map(|crl| crl.as_slice()).collect();
            if backwards {
                der.reverse();
            }
            der.push(&root_crl);
            let store = store(&root, &der);
            let budget = Budget::default();
            let json = |budget: &Budget| {
                let error = searched(&store, &leaf, &issuers, None, budget).unwrap_err();
                serde_json::to_value(error).unwrap()
            };
            let first = json(&budget);
            assert_eq!(json(&budget), first);
            assert_eq!(json(&Budget::default()), first);
            assert_eq!(first["code"], serde_json::to_value(code).unwrap());
            let details = &first["details"];
            assert_eq!(details["reason"].as_str().unwrap_or_default(), reason);
            assert_eq!(
                details["crl"]["sha256"],
                crate::domain::hex(&crate::crypto::Hash::Sha256.digest(named))
            );
            for asked in [Gap::WithoutCrl, Gap::Replaceable].map(Gap::key) {
                assert!(details.get(asked).is_none(), "{asked}");
            }
        }
    }
    // The issuer's own certificate, under a partition of the root's.
    let (root, leaf, _) = chain_under(&x, 1, &[]);
    let ca = forge::Cert::ca("X", 2, "R", 3).with(points.to_der().unwrap());
    let ca = DecodedCertificate::decode(&ca.der()).unwrap();
    let scope = point(&tlv(0x30, &full_name(&[uri("http://a/")])));
    let of_root = crl_under(&forge::name("R"), 3, vec![scope], |_| {});
    let store = store(&root, &[&full, &root_crl, &of_root]);
    let certificates = core::slice::from_ref(&ca);
    let error = searched(&store, &leaf, certificates, None, &Budget::default()).unwrap_err();
    assert_eq!(error.details()["reason"], capped);
    assert_eq!(
        error.details()["affected_certificate"]["sha256"],
        crate::domain::hex(&crate::crypto::Hash::Sha256.digest(ca.der()))
    );
    // An issuer that signs no CRL is reported before the cap; a CA beside
    // a partition of its issuer's for signers alone is not asked for one.
    let ca = |extensions: &[Extension]| {
        let ca = extensions
            .iter()
            .fold(forge::Cert::ca("X", 2, "R", 3), |ca, extension| {
                ca.with(extension.to_der().unwrap())
            });
        DecodedCertificate::decode(&ca.der()).unwrap()
    };
    let (_, leaf, _) = chain_under(&x, 1, core::slice::from_ref(&points));
    let key_usage = extension("2.5.29.15", &[3, 2, 2, 4]);
    let of_x = self::store(&root, &[&small, &root_crl]);
    let budget = Budget::default();
    let error = searched(&of_x, &leaf, &[ca(&[key_usage])], None, &budget).unwrap_err();
    assert_eq!(error.code, ErrorCode::InvalidKeyUsage);
    let (_, leaf, _) = chain_under(&x, 1, &[]);
    for (flag, refused) in [(0x81, false), (0x82, true)] {
        let scope = [&full_name(&[uri("http://a/")])[..], &[flag, 1, 0xff]].concat();
        let of_root = crl_under(
            &forge::name("R"),
            3,
            vec![point(&tlv(0x30, &scope))],
            |_| {},
        );
        let store = self::store(&root, &[&full, &root_crl, &of_root]);
        let found = searched(
            &store,
            &leaf,
            &[ca(core::slice::from_ref(&points))],
            None,
            &budget,
        );
        assert_eq!(found.is_err(), refused, "{flag:#x} {found:?}");
    }
}

/// CRL-081: a CRL of the issuer that OpenSSL 3a3f1356 drops, or does
/// not load, before it looks at a certificate's points asks for a name
/// here, as rssig counts what each lists: it fails a signer of too many
/// issuer-relative points beside a usable full CRL, and revokes the signer
/// of a point it names that it lists. The first are in the order of
/// `get_crl_score` and `crl_crldp_check` (`x509_vfy.c`), whose rows
/// `openssl verify` accepts; the rest are those `crl_cb` and
/// `crl_set_issuers` (`x_crl.c`) refuse to load.
#[test]
fn a_partition_openssl_does_not_match_still_asks_for_a_name() {
    let x = forge::name("X");
    let a = || full_name(&[uri("http://a/")]);
    let scope = |rest: &[u8]| point(&tlv(0x30, &[&a()[..], rest].concat()));
    let named = || scope(&[]);
    let identifier = |value: &[u8]| extension("2.5.29.35", &tlv(0x30, value));
    let of_another = [tlv(0xa1, &directory("R")), tlv(0x82, &[99])].concat();
    let entry_with = |oid: &str, value: &[u8]| Some(extension(oid, value));
    let no_time = tlv(0x17, b"270115080000Z");
    for (what, extensions, of_entry) in [
        (
            "roles that exclude each other",
            vec![scope(&[0x81, 1, 0xff, 0x85, 1, 0xff])],
            None,
        ),
        ("an empty point", vec![point(&[0x30, 0])], None),
        (
            "a delta",
            vec![named(), extension("2.5.29.27", &[2, 1, 1])],
            None,
        ),
        ("indirect", vec![scope(&[0x84, 1, 0xff])], None),
        ("some reasons", vec![scope(&[0x83, 2, 6, 0x40])], None),
        (
            "another key's identifier",
            vec![named(), identifier(&tlv(0x80, &[9; 4]))],
            None,
        ),
        (
            "another certificate's name",
            vec![named(), identifier(&of_another)],
            None,
        ),
        ("attributes alone", vec![scope(&[0x85, 1, 0xff])], None),
        ("two points", vec![named(), named()], None),
        (
            "no number",
            vec![named(), extension("2.5.29.20", &[5, 0])],
            None,
        ),
        (
            "two numbers",
            vec![named(), extension("2.5.29.20", &[2, 1, 1])],
            None,
        ),
        (
            "a delta of no number",
            vec![named(), extension("2.5.29.27", &[5, 0])],
            None,
        ),
        (
            "two deltas",
            vec![
                named(),
                extension("2.5.29.27", &[2, 1, 1]),
                extension("2.5.29.27", &[2, 1, 1]),
            ],
            None,
        ),
        (
            "an entry of another issuer",
            vec![named()],
            entry_with("2.5.29.29", &tlv(0x30, &directory("R"))),
        ),
        (
            "an entry of no invalidityDate",
            vec![named()],
            entry_with("2.5.29.24", &no_time),
        ),
    ] {
        for (listed_points, serial, code) in [
            (
                relatives(MAX_RELATIVE_POINTS + 1),
                &[99][..],
                ErrorCode::InvalidCrl,
            ),
            (
                vec![listed(&[a()])],
                &[1][..],
                ErrorCode::CertificateRevoked,
            ),
        ] {
            let (root, leaf, issuers) = chain_under(&x, 1, &[listing(&listed_points)]);
            let entry = RevokedCert {
                serial_number: crate::x509_model::tests::listed(
                    x509_cert::serial_number::SerialNumber::new(serial).unwrap(),
                ),
                revocation_date: at(AT - 60),
                crl_entry_extensions: of_entry.clone().map(|extension| vec![extension]),
            };
            let asking = crl_under(&x, 2, extensions.clone(), |tbs| {
                tbs.revoked_certificates = Some(vec![entry]);
            });
            let full = crl_under(&x, 2, vec![], |_| {});
            let root_crl = crl_under(&forge::name("R"), 3, vec![], |_| {});
            let store = store(&root, &[&asking, &full, &root_crl]);
            let error = searched(&store, &leaf, &issuers, None, &Budget::default());
            let error = error.unwrap_err();
            assert_eq!(error.code, code, "{what}: {error:?}");
            if code == ErrorCode::InvalidCrl {
                assert_eq!(
                    error.details()["reason"],
                    "certificate_distribution_points",
                    "{what}"
                );
            }
        }
    }
}

/// CRL-010: a partition whose name x509-cert does not decode, here an
/// x400Address, asks for a name as any other does (CRL-T130); one whose
/// issuingDistributionPoint is malformed does not, as what it lists does not
/// count (CRL-013).
#[test]
fn a_partition_whose_point_is_malformed_asks_for_no_name() {
    let x = forge::name("X");
    let full = crl_under(&x, 2, vec![], |_| {});
    let root_crl = crl_under(&forge::name("R"), 3, vec![], |_| {});
    let points = listing(&relatives(MAX_RELATIVE_POINTS + 1));
    let (root, leaf, issuers) = chain_under(&x, 1, &[points]);
    let x400 = tlv(0xa3, &[0x30, 0]);
    for (names, asks) in [
        (vec![x400.clone()], true),
        (vec![x400, tlv(0x89, &[])], false),
    ] {
        let scope = tlv(0x30, &full_name(&names));
        let partition = crl_under(&x, 2, vec![point(&scope)], |_| {});
        let store = store(&root, &[&partition, &full, &root_crl]);
        let result = searched(&store, &leaf, &issuers, None, &Budget::default());
        let reason = result
            .err()
            .map(|error| (error.code, error.details()["reason"].clone()));
        let refused = (
            ErrorCode::InvalidCrl,
            "certificate_distribution_points".into(),
        );
        assert_eq!(reason, asks.then_some(refused));
    }
}

/// A name a CRL's point shares with a certificate's points, or with its
/// issuerAltName, is found wherever it stands in either list, whichever
/// is the longer, and of either kind of name; without it nothing matches (CRL-010).
#[test]
fn a_shared_name_is_found_at_every_place_of_both_lists() {
    let x = forge::name("X");
    // `count` names in their sorted order, the one at `shared` common to
    // both sides, the others of `side` alone.
    let names = |side: &str, count: usize, shared: usize, kind: fn(&str) -> Vec<u8>| {
        (0..count)
            .map(|n| match n.cmp(&shared) {
                core::cmp::Ordering::Less => kind(&format!("a{n}{side}")),
                core::cmp::Ordering::Equal => kind("m00"),
                core::cmp::Ordering::Greater => kind(&format!("z{n}{side}")),
            })
            .collect::<Vec<_>>()
    };
    for (kind, count, scoped) in [directory as fn(&str) -> Vec<u8>, uri]
        .into_iter()
        .flat_map(|kind| (1..=4).map(move |count| (kind, count)))
        .flat_map(|(kind, count)| (1..=4).map(move |scoped| (kind, count, scoped)))
    {
        for (at, scoped_at) in (0..=count).flat_map(|at| (0..=scoped).map(move |by| (at, by))) {
            let held = names("l", count, at, kind);
            let point_names = names("s", scoped, scoped_at, kind);
            let scope = point(&tlv(0x30, &full_name(&point_names)));
            let crl = numbered(&crl_under(&x, 2, vec![scope], |_| {})).unwrap();
            let shares = at < count && scoped_at < scoped;
            for (what, extension) in [
                ("one point", listing(&[listed(&[full_name(&held)])])),
                (
                    "a point each",
                    listing(&held.iter().cloned().map(point_of).collect::<Vec<_>>()),
                ),
                (
                    "issuerAltName",
                    extension("2.5.29.18", &tlv(0x30, &held.concat())),
                ),
            ] {
                let (_, cert, _) = chain_under(&x, 1, &[extension]);
                let coverage = cert.scope().coverage(&cert, &crl, true).own;
                assert_eq!(
                    (coverage.authority, coverage.covers),
                    (Some(shares), shares),
                    "{what}: {at} of {count}, {scoped_at} of {scoped}"
                );
            }
        }
    }
}

/// What a verification keeps of a certificate, but for its decoded form
/// and its report, is bounded by it: at most eight times its octets,
/// whatever its names, those the path builder keeps of it (`TrustCache`)
/// included; and four octets for each CRL with an issuingDistributionPoint it was
/// judged by, however often. Each input is the most of one kind of name found, on a
/// certificate as long as one can be, but for the relative ones (CRL-010).
#[test]
fn no_certificate_keeps_more_than_eight_times_its_octets() {
    const CRLS: usize = 7;
    // A name of one TeletexString as long as `octets`, which prepares to
    // two octets for each of its own.
    let named = |tag: u8, value: &[u8]| {
        let attribute = [&[6, 3, 0x55, 4, 3][..], &tlv(tag, value)].concat();
        tlv(0x30, &tlv(0x31, &tlv(0x30, &attribute)))
    };
    let latin = |octets: usize| named(0x14, &vec![0xe9; octets]);
    // One of a PrintableString no such string may hold, which is kept as it is
    // and as OpenSSL reads it (CRL-T147).
    let broken = |octets: usize| named(0x13, &vec![0xe9; octets]);
    let short_broken = |n: usize| tlv(0xa4, &named(0x13, &[0xe9, (n >> 8) as u8, n as u8]));
    let short = |n: usize| tlv(0x86, &[(n >> 7) as u8 & 0x7f, n as u8 & 0x7f]);
    let relative_to =
        |n: usize, base: Vec<u8>| listed(&[relative(&n.to_string()), tlv(0xa2, &tlv(0xa4, &base))]);
    // What the checks of a path ask of it besides, twice.
    let read_whole = |cert: &DecodedCertificate, crls: &[LoadedCrl]| {
        for _ in 0..2 {
            let scope = cert.scope();
            scope.issuer(cert).key();
            scope.subject(cert).key();
            scope.self_issued(cert);
            scope.sha256(cert);
            scope.identity(cert).unwrap();
            scope.reencoded(cert).unwrap();
            scope.subject_digest(cert).unwrap();
            for crl in crls {
                scope.issuer_names(cert, crl);
            }
        }
    };
    let x = forge::name("X");
    let mut inputs = worst_accepted();
    inputs.extend([
        (
            "short names",
            x.clone(),
            vec![listed(&[full_name(
                &(0..16_000).map(short).collect::<Vec<_>>(),
            )])],
        ),
        // Every name of three octets or fewer that reads, in each point:
        // the most a name keeps beyond its own octets.
        ("the shortest names", x.clone(), {
            let ascii = [0x81, 0x82, 0x86].map(|tag| (tag, 0..0x80));
            let names: Vec<_> = (ascii.into_iter().chain([(0x87, 0..0x100)]))
                .flat_map(|(tag, values)| {
                    core::iter::once(tlv(tag, &[]))
                        .chain(values.map(move |value| tlv(tag, &[value as u8])))
                })
                .collect();
            filling(&x, |count| vec![listed(&[full_name(&names)]); count])
        }),
        ("points of one empty name", x.clone(), {
            filling(&x, |count| vec![point_of(tlv(0x86, &[])); count])
        }),
        ("points of an empty cRLIssuer", x.clone(), {
            let empty = listed(&[tlv(0xa2, &tlv(0xa4, &[0x30, 0]))]);
            filling(&x, |count| vec![empty.clone(); count])
        }),
        (
            "relative points under their own cRLIssuers",
            x.clone(),
            (0..16).map(|n| relative_to(n, latin(3_950))).collect(),
        ),
        (
            "an issuer that prepares longer",
            latin(64_000),
            relatives(16),
        ),
        (
            "an issuer OpenSSL reads otherwise",
            broken(64_000),
            relatives(16),
        ),
        (
            "relative points under cRLIssuers it reads otherwise",
            x.clone(),
            (0..16).map(|n| relative_to(n, broken(3_950))).collect(),
        ),
        (
            "short names it reads otherwise",
            x.clone(),
            vec![listed(&[full_name(
                &(0..3_540).map(short_broken).collect::<Vec<_>>(),
            )])],
        ),
        (
            "short cRLIssuers it reads otherwise",
            x.clone(),
            (0..2_880)
                .map(|n| listed(&[tlv(0xa2, &short_broken(n))]))
                .collect(),
        ),
    ]);
    for (form, issuer, points) in inputs {
        let alternatives = tlv(0x30, &[uri("http://a/"), directory("alt")].concat());
        let extensions = [listing(&points), extension("2.5.29.18", &alternatives)];
        let (_, cert, _) = chain_under(&issuer, 1, &extensions);
        let octets = cert.der().len();
        assert!(
            (60_000..=MAX_CERTIFICATE + 64).contains(&octets),
            "{form}: {octets}"
        );
        assert!(!cert.scope().points_unreadable(&cert), "{form}");
        let crls = loaded_by(&TrustCache::default(), &partitions(&issuer, CRLS)).unwrap();
        for _ in 0..3 {
            for crl in &crls {
                cert.scope().coverage(&cert, crl, true);
            }
        }
        read_whole(&cert, &crls);
        let (scope, met) = cert.scope().kept();
        let names = rssig_path::Names::kept_for(cert.der());
        let kept = scope + names;
        std::println!("{form}: {kept} octets kept of {octets}, {names} by the path builder");
        assert!(kept <= 8 * octets, "{form}: {kept} of {octets}");
        assert!(kept > octets / 4, "{form}: {kept} of {octets}");
        // Of the partitions alone, in room that doubles.
        assert_eq!(cert.scope().answered().len(), CRLS, "{form}");
        assert_eq!(met, CRLS.next_power_of_two(), "{form}");
    }
    // Two names as long as they can be, on one that does not encode to its
    // bytes, as it writes `critical FALSE` out.
    let mut cert = forge::Cert::leaf("signer", 1, "X", 2);
    let written = [&[6, 3, 0x55, 0x1d, 0x23, 1, 1, 0][..], &tlv(4, &[0x30, 0])];
    cert.extensions.as_mut().unwrap()[1] = tlv(0x30, &written.concat());
    for (what, subject, issuer, most) in [
        ("two long names", latin(31_999), latin(32_001), 6),
        (
            "two OpenSSL reads otherwise",
            broken(31_999),
            broken(32_001),
            8,
        ),
    ] {
        (cert.subject, cert.issuer) = (subject, issuer);
        let cert = DecodedCertificate::decode(&cert.der()).unwrap();
        read_whole(&cert, &[]);
        let octets = cert.der().len();
        let names = rssig_path::Names::kept_for(cert.der());
        let kept = cert.scope().kept().0 + names;
        std::println!("{what}: {kept} octets kept of {octets}, {names} by the path builder");
        assert!(names > 2 * octets || most > 6, "{names} of {octets}");
        assert!(kept <= most * octets + 1_024, "{what}: {kept} of {octets}");
    }
    // A TSA's subjectAltNames (LIMIT-T068): directoryNames that differ, of 14
    // octets, one over the shortest, each kept as a digest, then as many empty ones,
    // which are kept once.
    let short = |n: u16| {
        let [a, b] = [(n >> 7) as u8 & 0x7f, n as u8 & 0x7f];
        let rdn = tlv(0x31, &tlv(0x30, &[6, 1, a, 4, 1, b]));
        tlv(0xa4, &tlv(0x30, &rdn))
    };
    let distinct: Vec<u8> = (0..3_000).flat_map(short).collect();
    let empty = [0xa4, 2, 0x30, 0].repeat(4_000);
    // The names that can differ are all there is room for while they are read, the
    // 7,000 of the first too.
    for (names, kept) in [
        ([distinct.clone(), empty].concat(), 3_001),
        ([distinct.clone(), distinct].concat(), 3_000),
    ] {
        let names = tlv(0x30, &names);
        let room = names.len() / 13;
        let names = extension("2.5.29.17", &names);
        let (_, cert, _) = chain_under(&x, 1, &[names]);
        let before = cert.scope().kept().0;
        assert_eq!(AlternativeNames::room(&cert), room);
        let held = cert.scope().alternative_names(&cert).kept();
        assert_eq!(cert.scope().kept().0, before + held);
        assert_eq!(held, kept * 32);
        assert!(held <= 4 * cert.der().len());
    }
    const { assert!(CertificateScope::PER_CRL == 4) };
}

/// Runs each of `rows` in a process of its own, this test run again for it
/// alone, so that the peak memory each prints is its own.
pub(crate) fn each_in_its_own_process(test: &str, rows: &[&dyn Fn()]) {
    const ROW: &str = "RSSIG_FIGURE_ROW";
    if let Ok(row) = std::env::var(ROW) {
        return rows[row.parse::<usize>().unwrap()]();
    }
    for row in 0..rows.len() {
        let run = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--ignored", "--nocapture", "--exact", test])
            .env(ROW, row.to_string())
            .output()
            .unwrap();
        let printed = String::from_utf8_lossy(&run.stdout);
        assert!(run.status.success(), "{printed}");
        for line in printed
            .lines()
            .filter(|line| line.contains(" searches in "))
        {
            std::println!("{line}");
        }
    }
}

/// One search for each of `signers`, `rounds` times over, under one
/// budget as a file's are: what they took, the peak memory of the process
/// before them (the input, built and loaded) and after, and what the last
/// said.
#[cfg(feature = "path-differential")]
fn print_figure(
    what: &str,
    store: &TrustStore,
    signers: &[DecodedCertificate],
    issuers: &[DecodedCertificate],
    rounds: usize,
) {
    let peak = || {
        let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
        let line = status.lines().find(|line| line.starts_with("VmHWM"));
        let peak = line.and_then(|line| line.split_whitespace().nth(1)?.parse::<usize>().ok());
        peak.map_or("unknown".into(), |peak| format!("{} MB", peak / 1024))
    };
    let budget = Budget::default();
    let before = peak();
    let start = std::time::Instant::now();
    let (mut searches, mut last) = (0, String::from("good"));
    for leaf in (0..rounds).flat_map(|_| signers) {
        searches += 1;
        if let Err(error) = searched(store, leaf, issuers, None, &budget) {
            last = format!("{:?}", error.code);
            if error.code == ErrorCode::ResourceLimitExceeded {
                break;
            }
        }
    }
    std::println!(
        "{what}: {searches} searches in {:.2?}, {:.2?} of it the differential's, peak {} \
         ({before} before), {last}",
        start.elapsed(),
        differential::SPENT.with(core::cell::Cell::take),
        peak(),
    );
}

/// `issuers` as [`chain_under`] makes them, but each issued by a CA named
/// `long` that the root issued, with `extension`; that CA last.
fn issuers_under(long: &[u8], count: u8, extension: &Extension) -> Vec<DecodedCertificate> {
    let decode = |cert: forge::Cert| DecodedCertificate::decode(&cert.der()).unwrap();
    let mut middle = forge::Cert::ca("L", 4, "R", 3);
    middle.subject = long.to_vec();
    (1..=count)
        .map(|serial| {
            let mut ca = forge::Cert::ca("X", 2, "L", 4).with(extension.to_der().unwrap());
            ca.serial = tlv(2, &[1, serial]);
            ca.issuer = long.to_vec();
            decode(ca)
        })
        .chain([decode(middle)])
        .collect()
}

/// Prints, and compares with no figure, what the searches cost for
/// the most points, beside the same certificates with as many octets and
/// no point: 64 searches for one
/// signer; one search of 30 CA certificates that list them; and one for
/// each of 64 signers that do. Each line is of a process of its own; its
/// peak is that process's, the input included.
///
/// The bounds a run is judged by (LIMIT-T018, PR #345): the points of one
/// signer add at most 5 s and 50 MB; those on many
/// certificates at most 3 s and 8 times
/// the octets of the certificates that list them (16 MB for the 30, 34 MB for
/// 64 signers). The most measured, on 2026-12-22: 2.6 s and 1 MB, and 0.8 s
/// and 1 MB.
///
/// `cargo test --release --locked -p rssig-engine --lib certificate_point_figures -- --ignored --nocapture`
#[cfg(feature = "path-differential")]
#[test]
#[ignore = "measures; run by hand in a release build"]
fn certificate_point_figures() {
    let x = || forge::name("X");
    let uris = |count| {
        let one = |n| point_of(uri(&format!("http://b/{n:09}")));
        (0..count).map(one).collect::<Vec<_>>()
    };
    /// `points` on a certificate, or as many octets that are none.
    fn listed_or_not(points: &[Vec<u8>], with: bool) -> (Extension, &'static str) {
        let listed = listing(points);
        if with {
            (listed, "with their points")
        } else {
            let filler = extension("1.2.3.4", listed.extn_value.as_bytes());
            (filler, "without")
        }
    }
    let one_signer = |form: usize, with: bool| {
        let long = long_name(2_500);
        let (what, issuer, points, paths, count) = match form {
            0 => ("2,000 URI points, 1 CRL", x(), uris(2_000), 20, 1),
            1 => ("2,000 URI points, 10 CRLs", x(), uris(2_000), 20, 10),
            2 => ("2,450 URI points", x(), uris(2_450), 49, 62),
            3 => {
                let over = filling(&long, relatives);
                ("too many relative points", long, over, 49, 62)
            }
            form => {
                let (what, issuer, points) = worst_accepted().swap_remove(form - 4);
                (what, issuer, points, 49, 62)
            }
        };
        let (extension, said) = listed_or_not(&points, with);
        let (root, leaf, issuers) = chain_under(&issuer, paths, &[extension]);
        let mut crls = partitions(&issuer, count);
        *crls.last_mut().unwrap() = revoking(&forge::name("R"), 3, paths);
        let crls: Vec<&[u8]> = crls.iter().map(Vec::as_slice).collect();
        let store = store(&root, &crls);
        let what = format!("one signer, {what}, {said}");
        print_figure(&what, &store, &[leaf], &issuers, 64);
    };
    let many_issuers = |count: usize, with: bool| {
        const ISSUERS: u8 = 30;
        let long = long_name(LONGEST);
        let (extension, said) = listed_or_not(&relatives(MAX_RELATIVE_POINTS), with);
        let issuers = issuers_under(&long, ISSUERS, &extension);
        let (root, leaf, _) = chain_under(&x(), 1, &[]);
        // The CRLs of the CA that issued the 30, which its full one
        // revokes but for the last, and of theirs and the root.
        let mut crls = partitions_of(&long, 4, count);
        crls.truncate(count);
        crls.extend([
            revoking(&long, 4, ISSUERS),
            crl_under(&x(), 2, vec![], |_| {}),
            crl_under(&forge::name("R"), 3, vec![], |_| {}),
        ]);
        let crls: Vec<&[u8]> = crls.iter().map(Vec::as_slice).collect();
        let store = store(&root, &crls);
        let what = format!("{ISSUERS} CA certificates, {count} CRLs, {said}");
        print_figure(&what, &store, &[leaf], &issuers, 1);
    };
    let many_signers = |signers: u32, count: usize, with: bool| {
        let long = long_name(LONGEST);
        let (extension, said) = listed_or_not(&relatives(MAX_RELATIVE_POINTS), with);
        let (root, _, issuers) = chain_under(&long, 1, &[]);
        let leaves: Vec<_> = (0..signers)
            .map(|n| {
                let mut leaf = forge::Cert::leaf("signer", 1, "X", 2);
                leaf.serial = tlv(2, &[&[2][..], &n.to_be_bytes()].concat());
                leaf.issuer = long.clone();
                let leaf = leaf.with(extension.to_der().unwrap());
                DecodedCertificate::decode(&leaf.der()).unwrap()
            })
            .collect();
        let crls = partitions(&long, count);
        let crls: Vec<&[u8]> = crls.iter().map(Vec::as_slice).collect();
        let store = store(&root, &crls);
        let what = format!("{signers} signers, {count} CRLs, {said}");
        print_figure(&what, &store, &leaves, &issuers, 1);
    };
    let mut rows: Vec<alloc::boxed::Box<dyn Fn() + '_>> = Vec::new();
    for (count, with) in [(1, false), (1, true), (62, false), (62, true)] {
        rows.push(alloc::boxed::Box::new(move || many_issuers(count, with)));
        rows.push(alloc::boxed::Box::new(move || {
            many_signers(64, count, with)
        }));
    }
    for with in [false, true] {
        rows.push(alloc::boxed::Box::new(move || many_signers(192, 62, with)));
    }
    for form in 0..7 {
        for with in [false, true] {
            rows.push(alloc::boxed::Box::new(move || one_signer(form, with)));
        }
    }
    let rows: Vec<&dyn Fn()> = rows.iter().map(|row| &**row).collect();
    each_in_its_own_process(
        "trust::listed_points::tests::certificate_point_figures",
        &rows,
    );
}

/// A store of `root`, `crls` with the last replaced by a CRL of the root
/// that revokes each of the `paths` issuers of [`chain_under`] but the
/// last ([`revoking`]).
fn all_paths_offered(root: &[u8], paths: u8, mut crls: Vec<Vec<u8>>) -> TrustStore {
    *crls.last_mut().unwrap() = revoking(&forge::name("R"), 3, paths);
    let crls: Vec<&[u8]> = crls.iter().map(Vec::as_slice).collect();
    store(root, &crls)
}

/// The name of `count` RDNs of [`long_name`] in another string type, which
/// is the same name (CRL-041).
fn long_name_otherwise(rdns: usize) -> Vec<u8> {
    let rdn = [0x31, 9, 0x30, 7, 6, 3, 0x55, 4, 3, 0x13, 0];
    tlv(0x30, &rdn.repeat(rdns))
}

/// Every search of a verification, and every path it offers, asks the
/// same of the certificates on it: only the first encodes their names
/// again, hashes them and digests them for a CRL's issuer, and prepares a
/// name, the path builder's included (`Names`).
#[test]
fn a_path_certificates_names_are_read_once_for_every_path_and_search() {
    const CRLS: usize = 5;
    let issuer = long_name(LONGEST);
    for of_crls in [&issuer, &long_name_otherwise(LONGEST)] {
        let (root, leaf, issuers) = chain_under(&issuer, PATHS, &[]);
        let store = all_paths_offered(&root, PATHS, partitions(of_crls, CRLS));
        let budget = Budget::default();
        let prepared = names_prepared;
        counts::certificate_work();
        prepared();
        for search in 0..SEARCHES {
            searched(&store, &leaf, &issuers, None, &budget).unwrap();
            let paths = usize::from(PATHS);
            // The signer's issuer, and it and its subject to tell whether
            // it is self-issued; the same and its subject, for the CRLs
            // that may apply, of each issuer; the root's two. Each is
            // hashed, the root for the object the accepted path gives of
            // it; each issuer encoded whole; the key of each
            // and of the root read; the issuer digested of each but the
            // root, and of every CRL, the partitions, the full one and the
            // root's, which are then compared by those digests.
            let once = if search == 0 {
                [
                    3 + 4 * paths + 2,
                    2 + paths,
                    paths,
                    paths + 1,
                    1 + paths + CRLS + 2,
                ]
            } else {
                [0; 5]
            };
            assert_eq!(counts::certificate_work(), once, "{search}");
            // None but those of this build's own checks: three by the path
            // differential (`spells_a_name_otherwise`), and two by the
            // revocation cross-check of a CRL that spells it otherwise.
            let prepared = prepared();
            assert!(search == 0 || prepared <= 5, "{search}: {prepared}");
        }
    }
}

/// What a verification keeps of the names its path searches compare is
/// bounded by them, each once: their octets, and their prepared forms,
/// which take twice those of a TeletexString, the most found.
#[test]
fn the_names_kept_for_every_search_take_three_times_their_octets() {
    let latin = |n: u8, octets: usize| {
        let text = tlv(0x14, &[&[0xe0 + n][..], &vec![0xe9; octets]].concat());
        let attribute = [&[6, 3, 0x55, 4, 3][..], &text].concat();
        tlv(0x30, &tlv(0x31, &tlv(0x30, &attribute)))
    };
    let (root, leaf, mut issuers) = chain_under(&latin(0, 30_000), 1, &[]);
    issuers.extend((1..9).map(|n| {
        let mut ca = forge::Cert::ca("X", 2, "R", 3);
        (ca.subject, ca.issuer) = (latin(n, 30_000), latin(n + 9, 30_000));
        DecodedCertificate::decode(&ca.der()).unwrap()
    }));
    let budget = Budget::default();
    let store = store(&root, &[]);
    let request = || ChainRequest {
        leaf: &leaf,
        certificates: &issuers,
        eku: CODE_SIGNING,
        signing_time: None,
        now: AT,
        revocation: false,
        critical_tsa_eku: false,
        absent_eku: AbsentEku::Rejected,
    };
    store.verify(request(), &budget).unwrap();
    let first = budget.trust.names().borrow().kept();
    let (kept, octets) = first;
    assert!(octets > 17 * 30_000, "{octets}");
    assert!((2 * octets..=3 * octets).contains(&kept), "{kept} {octets}");
    store.verify(request(), &budget).unwrap();
    assert_eq!(budget.trust.names().borrow().kept(), first);
}

/// Whether a CRL may apply to a search is asked once for the CRL, however
/// many candidates the search has, and the candidates' names are encoded
/// for the first search alone. Every path is offered, and its issuer found
/// among the candidates without comparing it with each; only the accepted
/// path's is, once.
#[test]
fn a_crl_or_a_path_certificate_is_not_compared_with_every_candidate() {
    const CRLS: usize = 7;
    for candidates in [1, 40] {
        let (root, leaf, issuers) = chain_under(&forge::name("X"), candidates, &[]);
        let others = (0..CRLS).map(|n| {
            let other = forge::name(&format!("other {n}"));
            crl_under(&other, 5, vec![], |_| {})
        });
        let crls = others.chain(partitions(&forge::name("X"), 0)).collect();
        let store = all_paths_offered(&root, candidates, crls);
        let budget = Budget::default();
        for search in 0..SEARCHES {
            counts::CRLS_LOOKED_UP.with(core::cell::Cell::take);
            counts::CERTIFICATES_COMPARED.with(core::cell::Cell::take);
            counts::certificate_work();
            searched(&store, &leaf, &issuers, None, &budget).unwrap();
            let compared = counts::CERTIFICATES_COMPARED.with(core::cell::Cell::take);
            assert_eq!(compared, usize::from(candidates), "{search}");
            let looked_up = counts::CRLS_LOOKED_UP.with(core::cell::Cell::take);
            assert_eq!(looked_up, CRLS + 2, "{candidates} {search}");
            let encoded = counts::certificate_work()[0];
            assert!(search == 0 || encoded == 0, "{candidates} {search}");
        }
    }
}

/// What is kept of a certificate is what a fresh reading of it gives,
/// asked twice: for the signer and the certificates of every committed PE,
/// and for ones whose subject and issuer are spelled alike, otherwise and
/// apart; and of each beside every committed CRL.
#[test]
fn what_is_kept_of_a_path_certificate_is_what_a_fresh_reading_gives() {
    let mut certificates = Vec::new();
    for (subject, issuer) in [
        (forge::name("X"), forge::name("X")),
        (forge::name("X"), forge::name(" x")),
        (forge::name("X"), forge::name("Y")),
        (long_name(300), long_name_otherwise(300)),
        (long_name(300), long_name(301)),
    ] {
        let mut cert = forge::Cert::ca("X", 2, "X", 2);
        (cert.subject, cert.issuer) = (subject, issuer);
        certificates.push(cert.der());
    }
    // One that does not encode to its bytes: `critical FALSE` written out.
    let written = tlv(
        0x30,
        &[
            &[6, 3, 0x55, 0x1d, 0x23, 1, 1, 0][..],
            &tlv(4, &tlv(0x30, &tlv(0x80, &[2]))),
        ]
        .concat(),
    );
    let mut cert = forge::Cert::leaf("signer", 1, "X", 2);
    cert.extensions.as_mut().unwrap()[1] = written;
    certificates.push(cert.der());
    let mut crls = vec![
        crl_under(&forge::name("x "), 2, vec![], |_| {}),
        crl_under(&long_name(300), 2, vec![], |_| {}),
    ];
    let fixtures = concat!(env!("CARGO_MANIFEST_DIR"), "/../tests/fixtures");
    for entry in std::fs::read_dir(fixtures).unwrap() {
        let name = entry.unwrap().file_name().into_string().unwrap();
        if name.ends_with(".exe") {
            let bytes = fixture(&name);
            let read = crate::parse::Pe::parse(&bytes)
                .ok()
                .and_then(|pe| crate::parse::SignedData::parse(pe.signature().ok()?).ok());
            for choice in read.iter().flat_map(|read| read.certificate_choices()) {
                if let Some(certificate) = choice.x509() {
                    certificates.extend(crate::universal_string::certificate_der(certificate).ok());
                }
            }
        } else if name.ends_with(".crl") {
            crls.push(fixture(&name));
        }
    }
    certificates.sort_unstable();
    certificates.dedup();
    let crls: Vec<LoadedCrl> = crls
        .iter()
        .filter_map(|crl| LoadedCrl::load(crl).ok())
        .collect();
    assert!(certificates.len() > 100 && crls.len() > 100);
    let (mut self_issued, mut reencoded, mut otherwise) = (0, 0, 0);
    for der in &certificates {
        let cert = DecodedCertificate::decode(der).unwrap();
        let (kept, tbs) = (cert.scope(), &cert.tbs_certificate);
        let subject = crate::universal_string::name_der(&tbs.subject).unwrap();
        let issuer = crate::universal_string::name_der(&tbs.issuer).unwrap();
        let same = CanonicalName::new(subject.clone()).matches(&CanonicalName::new(issuer.clone()));
        let identity = issuer_identity(&cert).unwrap();
        for _ in 0..2 {
            assert_eq!(kept.subject(&cert).der(), subject);
            assert_eq!(kept.issuer(&cert).der(), issuer);
            assert_eq!(kept.self_issued(&cert), same);
            assert_eq!(
                kept.sha256(&cert),
                crate::domain::hex(&crate::crypto::Hash::Sha256.digest(der))
            );
            let of_key = kept.identity(&cert).unwrap();
            assert_eq!(of_key.key_id, identity.key_id);
            assert_eq!(of_key.spki, identity.spki);
            assert_eq!(
                kept.reencoded(&cert).unwrap(),
                crate::crypto::Hash::Sha256
                    .digest(&crate::universal_string::certificate_der(&cert).unwrap())
            );
            for crl in &crls {
                let names = kept.issuer_names(&cert, crl);
                let fresh = CanonicalName::new(crl.issuer.der().to_vec());
                assert_eq!(
                    names.same,
                    fresh.matches(&CanonicalName::new(issuer.clone()))
                );
                assert_eq!(names.alike, crl.issuer.der() == issuer);
                otherwise += usize::from(names.same && !names.alike);
            }
        }
        self_issued += usize::from(same);
        reencoded +=
            usize::from(kept.reencoded(&cert).unwrap() != crate::crypto::Hash::Sha256.digest(der));
    }
    assert!(
        self_issued > 3 && reencoded > 0 && otherwise > 3,
        "{self_issued} {reencoded} {otherwise}"
    );
}

/// Prints, and compares with no figure, what 64 searches of 49
/// paths cost for the costliest signers found: under the longest issuer
/// name, of CRLs that spell it so and otherwise, and that name the
/// issuer's certificate under another key; and, as the rest of the cost,
/// under a short name, alone and with the longest certificatePolicies.
/// Then those of 500 candidates of two long names each, beside CRLs of
/// short names and of names as long; those beside bodies that did not load
/// and claim other names as long; those beside 400 roots of
/// long names; 192 searches of the most candidates an RDP file holds; and one search for each of 64 and of 192
/// signers under issuers of their own, which stand among the candidates of
/// each.
///
/// The bounds a run is judged by (LIMIT-T048, PR #346), each
/// with the most measured on a shared machine on 2026-12-23. "Own" leaves out
/// the differential's time, which each line prints, as it prepares every name
/// again itself:
///
/// - the costliest signers: 30 s and 512 MB; 10.0 s and 252 MB;
/// - 500 candidates: 30 s own and 1,250 MB; 4.0 s and 992 MB; and beside CRLs
///   of names as long at most 1.5 times what they take without; 1.1 times;
/// - bodies that did not load: 30 s and 512 MB; 17.4 s and 135 MB;
/// - 400 roots: 30 s own; 5.3 s, and 790 MB;
/// - 192 searches of 12 MB: 30 s own; 12.3 s;
/// - 64 and 192 signers: 10 s and 30 s own; 3.9 s and 14.6 s.
///
/// `cargo test --release --locked -p rssig-engine --lib path_name_figures -- --ignored --nocapture`
#[cfg(feature = "path-differential")]
#[test]
#[ignore = "measures; run by hand in a release build"]
fn path_name_figures() {
    const ISSUERS: u8 = 49;
    const CRLS: usize = 62;
    let short = forge::name("X");
    let long = long_name(LONGEST);
    let otherwise = long_name_otherwise(LONGEST);
    // One policy and a CPS URI in as many qualifiers as fit.
    let qualifier = tlv(
        0x30,
        &[&[6, 8, 0x2b, 6, 1, 5, 5, 7, 2, 1][..], &[0x16, 1, b'a']].concat(),
    );
    let policy = [
        &[6, 3, 0x2a, 3, 4][..],
        &tlv(0x30, &qualifier.repeat(4_300)),
    ]
    .concat();
    let policies = extension("2.5.29.32", &tlv(0x30, &tlv(0x30, &policy)));
    let filler = extension("1.2.3.4", policies.extn_value.as_bytes());
    let relative = listing(&relatives(MAX_RELATIVE_POINTS));
    let unlisted = extension("1.2.3.4", relative.extn_value.as_bytes());
    let of_one_issuer = |what: &str| {
        let (issuer, of_crls, extension) = match what {
            "a short issuer name" => (&short, &short, &filler),
            "the longest certificatePolicies" => (&short, &short, &policies),
            "the longest issuer name" => (&long, &long, &unlisted),
            "the longest, with points" => (&long, &long, &relative),
            "the CRLs' spelled otherwise" => (&long, &otherwise, &unlisted),
            "spelled otherwise, with points" => (&long, &otherwise, &relative),
            _ => unreachable!("{what}"),
        };
        let (root, leaf, issuers) = chain_under(issuer, ISSUERS, core::slice::from_ref(extension));
        let store = all_paths_offered(&root, ISSUERS, partitions(of_crls, CRLS));
        print_figure(what, &store, &[leaf], &issuers, 64);
    };
    // CRLs no key on the path signed, that name the issuer's last
    // certificate by its issuer and serial.
    let another_key = || {
        let points = core::slice::from_ref(&relative);
        let (root, leaf, issuers) = chain_under(&long, ISSUERS, points);
        let named = [tlv(0xa1, &directory("R")), tlv(0x82, &[1, ISSUERS])].concat();
        let named = extension("2.5.29.35", &tlv(0x30, &named));
        let mut crls: Vec<_> = (0..CRLS)
            .map(|n| {
                let number = extension("1.2.3.4", &[2, 1, n as u8]);
                crl_under(&long, 5, vec![named.clone(), number], |_| {})
            })
            .collect();
        crls.extend([crl_under(&long, 2, vec![], |_| {}), Vec::new()]);
        let store = all_paths_offered(&root, ISSUERS, crls);
        let what = "CRLs of another key";
        print_figure(what, &store, &[leaf], &issuers, 64);
    };
    // `rdns` RDNs that other names share, then one of its own.
    let ending_in = |rdns: usize, own: &str| {
        let own = forge::name(own);
        tlv(0x30, &[&long_name(rdns)[4..], &own[2..]].concat())
    };
    // The bodies a source returned that did not load, none of which claims
    // the signer's issuer.
    let refused_bodies = || {
        let issuer = ending_in(LONGEST, "issuer");
        let (root, leaf, issuers) = chain_under(&issuer, ISSUERS, core::slice::from_ref(&unlisted));
        let mut store = all_paths_offered(&root, ISSUERS, partitions(&issuer, 1));
        store.refused = (0..CRLS)
            .map(|n| RefusedCrl {
                issuer: ending_in(LONGEST, &format!("body{n:02}")),
                this_update: None,
                next_update: None,
                blocks: None,
                joined: false,
            })
            .collect();
        let what = "bodies that did not load";
        print_figure(what, &store, &[leaf], &issuers, 64);
    };
    // Signers each under an issuer of its own, beside a CRL of each of
    // the first.
    let own_issuers = |signers: u32| {
        let name = |n: u32| ending_in(LONGEST, &format!("{n:04}"));
        let decode = |cert: forge::Cert| DecodedCertificate::decode(&cert.der()).unwrap();
        let (leaves, issuers): (Vec<_>, Vec<_>) = (0..signers)
            .map(|n| {
                let mut leaf = forge::Cert::leaf("signer", 1, "X", 2);
                leaf.issuer = name(n);
                let mut ca = forge::Cert::ca("X", 2, "R", 3);
                ca.subject = name(n);
                (decode(leaf), decode(ca))
            })
            .unzip();
        let (root, _, _) = chain_under(&short, 1, &[]);
        let mut crls: Vec<_> = (0..60)
            .map(|n| crl_under(&name(n), 2, vec![], |_| {}))
            .collect();
        crls.push(crl_under(&forge::name("R"), 3, vec![], |_| {}));
        let crls: Vec<&[u8]> = crls.iter().map(Vec::as_slice).collect();
        let store = store(&root, &crls);
        let what = format!("{signers} signers of as many issuers");
        print_figure(&what, &store, &leaves, &issuers, 1);
    };
    // As many octets of candidates as an RDP file holds (12 MB in 16 MiB
    // of base64), read by the 192 searches its 64 signers may make: of
    // long names, and of as many extensions as fit.
    let read_again = |extensions: bool| {
        let (root, leaf, mut issuers) = chain_under(&short, 1, &[]);
        issuers.extend((0..185u8).map(|n| {
            let mut ca = forge::Cert::ca("X", 5, "R", 3);
            ca.serial = tlv(2, &[1, n]);
            if extensions {
                let one = vec![0x30, 7, 6, 3, 0x2a, 3, 4, 4, 0];
                ca.extensions.as_mut().unwrap().extend(vec![one; 7_200]);
            } else {
                ca.subject = ending_in(LONGEST, &format!("{n}"));
            }
            DecodedCertificate::decode(&ca.der()).unwrap()
        }));
        let store = all_paths_offered(&root, 1, partitions(&short, 1));
        let what = if extensions {
            "12 MB of candidates' extensions"
        } else {
            "12 MB of candidates' names"
        };
        print_figure(what, &store, &[leaf], &issuers, 192);
    };
    // Roots no path ends at, before the one it does.
    let long_roots = || {
        let (root, leaf, issuers) = chain_under(&short, 1, &[]);
        let mut store = store(&root, &[]);
        let more = (0..400).map(|n| {
            let mut other = forge::Cert::ca("X", 4, "X", 4);
            other.subject = ending_in(2_800, &format!("root{n:03}"));
            other.issuer = other.subject.clone();
            CertificateDer::from(other.der())
        });
        store.roots = Arc::new(more.chain([CertificateDer::from(root)]).collect());
        for crl in partitions(&short, 1) {
            store.add_crl(&crl).unwrap();
        }
        let what = "400 roots of long names";
        print_figure(what, &store, &[leaf], &issuers, 64);
    };
    // Candidates no path goes through, beside CRLs of the signer's issuer
    // or of other names as long.
    let long_candidates = |of_crls: bool| {
        let (root, leaf, mut issuers) = chain_under(&short, 1, &[]);
        issuers.extend((0..500u16).map(|n| {
            let name = |role: &str| ending_in(2_800, &format!("{role}{n}"));
            let mut ca = forge::Cert::ca("X", 2, "R", 3);
            (ca.subject, ca.issuer) = (name("s"), name("i"));
            DecodedCertificate::decode(&ca.der()).unwrap()
        }));
        let others = (0..if of_crls { CRLS } else { 0 })
            .map(|n| crl_under(&ending_in(2_800, &format!("c{n}")), 5, vec![], |_| {}));
        let crls = others.chain(partitions(&short, 1)).collect();
        let store = all_paths_offered(&root, 1, crls);
        let what = if of_crls {
            "500 candidates beside as long CRLs"
        } else {
            "500 candidates of long names"
        };
        print_figure(what, &store, &[leaf], &issuers, 64);
    };
    let of_one_issuer = &of_one_issuer;
    let mut rows: Vec<alloc::boxed::Box<dyn Fn() + '_>> = Vec::new();
    for what in [
        "a short issuer name",
        "the longest certificatePolicies",
        "the longest issuer name",
        "the longest, with points",
        "the CRLs' spelled otherwise",
        "spelled otherwise, with points",
    ] {
        rows.push(alloc::boxed::Box::new(move || of_one_issuer(what)));
    }
    let (another_key, long_candidates) = (&another_key, &long_candidates);
    rows.push(alloc::boxed::Box::new(another_key));
    for of_crls in [false, true] {
        rows.push(alloc::boxed::Box::new(move || long_candidates(of_crls)));
    }
    let (refused_bodies, own_issuers) = (&refused_bodies, &own_issuers);
    let (long_roots, read_again) = (&long_roots, &read_again);
    for extensions in [false, true] {
        rows.push(alloc::boxed::Box::new(move || read_again(extensions)));
    }
    rows.push(alloc::boxed::Box::new(long_roots));
    rows.push(alloc::boxed::Box::new(refused_bodies));
    for signers in [64, 192] {
        rows.push(alloc::boxed::Box::new(move || own_issuers(signers)));
    }
    let rows: Vec<&dyn Fn()> = rows.iter().map(|row| &**row).collect();
    each_in_its_own_process("trust::listed_points::tests::path_name_figures", &rows);
}

/// LIMIT-T078: what a certificate keeps of its issuer's CRLs is 4 KB at most,
/// beside a store of any number of them, as of those one search checks the first
/// 1,024 alone (LIMIT-012): over several searches, under two keys of the
/// issuer's name, and on the path of another certificate's CRL signer.
#[test]
fn a_certificate_keeps_at_most_1024_answers() {
    const FIRST: u8 = 2;
    const SECOND: u8 = 4;
    const OTHER: u8 = 5;
    const SIGNER: u8 = 6;
    let decoded = |cert: forge::Cert| DecodedCertificate::decode(&cert.der()).unwrap();
    let x = forge::name("X");
    let partitions = |key: fn(usize) -> u8| -> Vec<Vec<u8>> {
        let scope = |n: usize| point(&tlv(0x30, &full_name(&[uri(&format!("http://a/{n}"))])));
        (0..1_100)
            .map(|n| crl_under(&x, key(n), vec![scope(n)], |_| {}))
            .collect()
    };
    // `Y`'s CRL is signed by another key of its name, whose certificate `X`
    // issued: that one is judged on a CRL signer's path, and is a signer of the
    // file's too.
    let naming = extension("2.5.29.35", &tlv(0x30, &tlv(0x80, &[SIGNER; 4])));
    let of_y = crl_under(&forge::name("Y"), SIGNER, vec![naming], |_| {});
    let of_r = crl_under(&forge::name("R"), 3, vec![], |_| {});
    let signers = [
        decoded(forge::Cert::leaf("first", 1, "X", FIRST)),
        decoded(forge::Cert::leaf("second", 1, "X", SECOND)),
        decoded(forge::Cert::leaf("third", 1, "Y", OTHER)),
        decoded(
            forge::Cert::leaf("Y", SIGNER, "X", FIRST).with(forge::subject_key_identifier(SIGNER)),
        ),
    ];
    let mut held: Vec<_> = [("X", FIRST), ("X", SECOND), ("Y", OTHER)]
        .map(|(name, key)| decoded(forge::Cert::ca(name, key, "R", 3)))
        .into();
    held.push(signers[3].clone());
    // The CRLs of the first key alone, and of the two in turn.
    let one: fn(usize) -> u8 = |_| FIRST;
    let two: fn(usize) -> u8 = |n| [FIRST, SECOND][n % 2];
    for (key, most) in [(one, 1_024), (two, 512)] {
        // Certificates that no other store's CRLs judged.
        let signers = signers
            .each_ref()
            .map(|cert| DecodedCertificate::decode(cert.der()).unwrap());
        let mut held = held.clone();
        held[3] = signers[3].clone();
        let mut crls = partitions(key);
        crls.extend([of_y.clone(), of_r.clone()]);
        let crls: Vec<&[u8]> = crls.iter().map(Vec::as_slice).collect();
        let store = store(&forge::Cert::ca("R", 3, "R", 3).der(), &crls);
        let budget = Budget::default();
        // Each order, so that each is judged with every count of checks left.
        for at in [2, 0, 1, 3, 3, 1, 0, 2] {
            let error = searched(&store, &signers[at], &held, None, &budget).unwrap_err();
            let resource = error.details().get("resource");
            assert_eq!(
                resource,
                Some(&"crl_signature_checks".into()),
                "{at}: {error:?}"
            );
            for (at, cert) in signers.iter().enumerate() {
                let (_, room) = cert.scope().kept();
                let kept = room * CertificateScope::PER_CRL;
                assert!(kept <= 4_096, "{at}: {kept} octets");
                let answered = cert.scope().answered();
                assert!(answered.iter().all(|number| *number < 1_024), "{at}");
            }
        }
        // The one of `X`'s first key, and the CRL signer.
        for at in [0, 3] {
            assert_eq!(signers[at].scope().answered().len(), most, "{at}");
        }
    }
}

/// LIMIT-T078: of a CRL without an issuingDistributionPoint a certificate
/// keeps nothing: neither what it says, nor that its issuer is another.
#[test]
fn a_certificate_keeps_nothing_of_a_crl_without_a_point() {
    let (root, leaf, issuers) = chain_under(&forge::name("X"), PATHS, &[]);
    let whole = |issuer: &str, key: u8| {
        let marked = move |n: u16| extension("1.2.3.4", &tlv(4, &n.to_be_bytes()));
        let issuer = forge::name(issuer);
        (0..150).map(move |n| crl_under(&issuer, key, vec![marked(n)], |_| {}))
    };
    let crls = whole("X", 2).chain(whole("R", 3)).collect();
    let store = all_paths_offered(&root, PATHS, crls);
    searched(&store, &leaf, &issuers, None, &Budget::default()).unwrap();
    for cert in issuers.iter().chain([&leaf]) {
        assert_eq!(cert.scope().kept().1, 0);
    }
}

/// LIMIT-T078: a cache gives no number twice, whatever a store holds from one
/// search to the next, and also where a CRL does not load; it gives a CRL its
/// number once.
#[test]
fn a_number_is_never_used_again() {
    let cache = TrustCache::default();
    let der = |n: u8| crl_under(&forge::name("X"), n, vec![], |_| {});
    let held: Vec<Arc<[u8]>> = (1..5).map(|n| der(n)[..].into()).collect();
    let copy: Arc<[u8]> = held[0].to_vec().into();
    let garbage: Arc<[u8]> = [0x30, 0][..].into();
    let numbers = |crls: &[&Arc<[u8]>]| -> Result<Vec<u32>> {
        let crls: Vec<Arc<[u8]>> = crls.iter().map(|crl| Arc::clone(crl)).collect();
        let loaded = cache.applicable_crls(&crls, |_| true)?;
        Ok(loaded
            .iter()
            .map(|crl| crl.number.as_ref().unwrap().at)
            .collect())
    };
    let first = numbers(&[&held[0], &held[1]]).unwrap();
    // One that grew before what it held, one that lost a CRL and one that
    // cannot be read.
    let grown = numbers(&[&held[2], &held[0], &held[1]]).unwrap();
    assert!(numbers(&[&garbage]).is_err());
    let last = numbers(&[&held[3], &copy, &held[1]]).unwrap();
    assert_eq!(grown[1..], first);
    assert_eq!(last[2], first[1]);
    let all = BTreeSet::from([first[0], first[1], grown[0], last[0], last[1]]);
    assert_eq!(all.len(), 5, "{first:?} {grown:?} {last:?}");
}

/// LIMIT-T078: an answer is of the CRL a cache numbered so, and is read for
/// none of another cache, nor for one without a number.
#[test]
fn an_answer_of_another_cache_is_not_read() {
    let x = forge::name("X");
    let named = |name: &str| {
        let scope = point(&tlv(0x30, &full_name(&[uri(name)])));
        crl_under(&x, 2, vec![scope], |_| {})
    };
    let (_, cert, _) = chain_under(&x, 1, &[listing(&[point_of(uri("http://a/"))])]);
    let (own, other) = (named("http://a/"), named("http://b/"));
    let (first, second) = (numbered(&own).unwrap(), numbered(&other).unwrap());
    let at = |crl: &LoadedCrl| crl.number.as_ref().map(|number| number.at);
    assert_eq!((at(&first), at(&second)), (Some(0), Some(0)));
    let (alone, other_alone) = (
        LoadedCrl::load(&own).unwrap(),
        LoadedCrl::load(&other).unwrap(),
    );
    assert_eq!(at(&alone), None);
    for _ in 0..2 {
        for (crl, says) in [
            (&first, true),
            (&second, false),
            (&alone, true),
            (&other_alone, false),
            (&first, true),
            (&other_alone, false),
        ] {
            let coverage = cert.scope().coverage(&cert, crl, true);
            assert_eq!(
                (coverage.own.authority, coverage.own.covers),
                (Some(says), says)
            );
        }
    }
    assert_eq!(cert.scope().answered(), [0]);
}

/// LIMIT-T078: every answer reads back as it was kept, in either role and in
/// both, at the first number and the last that has room. The CRL after that
/// has none, and is matched each time.
#[test]
fn a_kept_answer_reads_back() {
    let all: Vec<Coverages> = (1..=36).filter_map(Coverages::of_code).collect();
    let distinct: BTreeSet<String> = all.iter().map(|says| format!("{says:?}")).collect();
    assert_eq!(distinct.len(), 36);
    for (says, code) in all.iter().zip(1..) {
        assert_eq!(says.code(), code);
        // As `Coverages::of` makes them.
        let Coverages { own, openssl } = says;
        assert!(openssl.covers >= own.covers && openssl.too_many >= own.too_many);
        assert_eq!(own.authority.is_none(), openssl.authority.is_none());
        assert!(own.authority >= openssl.authority);
    }
    assert_eq!(Coverages::of_code(0), None);
    let numbers = Numbers::default();
    let first = numbers.next().unwrap();
    numbers.0.set((1 << 20) - 1);
    let last = numbers.next().unwrap();
    assert_eq!((first.at, last.at), (0, 0xf_ffff));
    assert!(numbers.next().is_none() && numbers.next().is_none());
    for signer in &all {
        for ca in &all {
            let mut answers = Answers::default();
            // The later number first: the list is sorted.
            for (number, signer, ca) in [(&last, signer, ca), (&first, ca, signer)] {
                assert_eq!(answers.find(number, true), None);
                answers.keep(number, true, *signer);
                assert_eq!(answers.find(number, false), None);
                answers.keep(number, false, *ca);
            }
            assert_eq!(answers.kept.len(), 2);
            for (number, signer, ca) in [(&last, signer, ca), (&first, ca, signer)] {
                assert_eq!(answers.find(number, true), Some(*signer));
                assert_eq!(answers.find(number, false), Some(*ca));
            }
        }
    }
}
