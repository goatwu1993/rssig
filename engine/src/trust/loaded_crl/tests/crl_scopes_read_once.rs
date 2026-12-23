//! LIMIT-T046: the extensions that say which certificates a CRL covers are
//! read once for a verification, and two CRLs' bytes compared once, however
//! many paths and searches judge them; what is kept answers as a fresh
//! reading does.
use super::crls_read_whole_once::{extension, fixture, searched, store};
use super::fresh_crl_scope as fresh;
use crate::trust::counts;
use crate::trust::loaded_crl::*;
use crate::trust::revocation::tests::{at, reason, signer};
use crate::trust::rssig_path::tests::forge::{self, tlv};
use crate::trust::*;
use ::der::asn1::{BitString, ObjectIdentifier};
use alloc::format;
use core::cell::Cell;
use x509_cert::crl::{CertificateList, TbsCertList};
use x509_cert::ext::Extension;

const AT: u64 = 1_800_000_000;
/// The paths each search is offered: one through each certificate of the
/// signer's one issuer key.
pub(in crate::trust) const PATHS: u8 = 4;
pub(in crate::trust) const SEARCHES: usize = 3;

/// A CRL of the CA `issuer` signed by its key `key`, current at [`AT`],
/// with a cRLNumber and `extensions`, after `edit`.
fn crl(
    issuer: &str,
    key: u8,
    extensions: Vec<Extension>,
    edit: impl FnOnce(&mut TbsCertList),
) -> Vec<u8> {
    crl_under(&forge::name(issuer), key, extensions, edit)
}

/// [`crl`] of the CA whose name, as DER, is `issuer`.
pub(crate) fn crl_under(
    issuer: &[u8],
    key: u8,
    extensions: Vec<Extension>,
    edit: impl FnOnce(&mut TbsCertList),
) -> Vec<u8> {
    use p256::ecdsa::{Signature, signature::Signer};
    let algorithm = x509_cert::spki::AlgorithmIdentifierOwned {
        oid: ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2"),
        parameters: None,
    };
    let mut tbs = TbsCertList {
        version: x509_cert::Version::V2,
        signature: algorithm.clone(),
        issuer: x509_cert::name::Name::from_der(issuer).unwrap(),
        this_update: at(AT - 50),
        next_update: Some(at(AT + 1000)),
        revoked_certificates: None,
        crl_extensions: Some([vec![extension("2.5.29.20", &[2, 1, 1])], extensions].concat()),
    };
    edit(&mut tbs);
    let signature: Signature = forge::key(key).sign(&tbs.to_der().unwrap());
    CertificateList {
        tbs_cert_list: tbs,
        signature_algorithm: algorithm,
        signature: BitString::from_bytes(signature.to_der().as_bytes()).unwrap(),
    }
    .to_der()
    .unwrap()
}

/// An issuingDistributionPoint extension of these octets.
pub(in crate::trust) fn point(value: &[u8]) -> Extension {
    Extension {
        critical: true,
        ..extension("2.5.29.28", value)
    }
}

/// A distributionPoint field whose fullName is `names`, each whole.
pub(in crate::trust) fn full_name(names: &[Vec<u8>]) -> Vec<u8> {
    tlv(0xa0, &tlv(0xa0, &names.concat()))
}

pub(in crate::trust) fn uri(text: &str) -> Vec<u8> {
    tlv(0x86, text.as_bytes())
}

fn uris(count: usize) -> Vec<Vec<u8>> {
    (0..count).map(|n| uri(&format!("http://a/{n}"))).collect()
}

pub(in crate::trust) fn directory(common_name: &str) -> Vec<u8> {
    tlv(0xa4, &forge::name(common_name))
}

/// The root `R`; the signer, issued by `X`, with `extensions` too; and the
/// [`PATHS`] certificates of `X`.
fn chain(extensions: &[Extension]) -> (Vec<u8>, DecodedCertificate, Vec<DecodedCertificate>) {
    chain_under(&forge::name("X"), PATHS, extensions)
}

/// [`chain`] with the signer's issuer named `issuer`, as DER, of `paths`
/// certificates.
pub(in crate::trust) fn chain_under(
    issuer: &[u8],
    paths: u8,
    extensions: &[Extension],
) -> (Vec<u8>, DecodedCertificate, Vec<DecodedCertificate>) {
    let mut leaf = forge::Cert::leaf("signer", 1, "X", 2);
    leaf.issuer = issuer.to_vec();
    for extension in extensions {
        leaf = leaf.with(extension.to_der().unwrap());
    }
    let issuers = (1..=paths).map(|serial| {
        let mut ca = forge::Cert::ca("X", 2, "R", 3);
        ca.serial = tlv(2, &[1, serial]);
        ca.subject = issuer.to_vec();
        DecodedCertificate::decode(&ca.der()).unwrap()
    });
    (
        forge::Cert::ca("R", 3, "R", 3).der(),
        DecodedCertificate::decode(&leaf.der()).unwrap(),
        issuers.collect(),
    )
}

/// Every path of every search judges the CRL of the signer's issuer, and
/// the first alone reads its extensions, decodes its
/// issuingDistributionPoint and makes its names ready; so for the root's
/// CRL, which has no point.
#[test]
fn a_crls_scope_is_read_once_for_every_path_and_search() {
    let (root, leaf, issuers) = chain(&[]);
    let others = (0..50).map(|n| extension(&format!("1.2.3.{n}"), &[5, 0]));
    let extensions = others.chain([point(&tlv(0x30, &full_name(&uris(200))))]);
    let scoped = crl("X", 2, extensions.collect(), |_| {});
    let store = store(&root, &[&scoped, &crl("R", 3, vec![], |_| {})]);
    let budget = Budget::default();
    counts::crl_scope_work();
    for search in 0..SEARCHES {
        let error = searched(&store, &leaf, &issuers, None, &budget).unwrap_err();
        assert_eq!(error.code, ErrorCode::InvalidCrl);
        assert_eq!(error.details["reason"], "distribution_point_scope");
        let once = if search == 0 {
            (52 + 1, 1, 200)
        } else {
            (0, 0, 0)
        };
        assert_eq!(counts::crl_scope_work(), once, "search {search}");
    }
}

/// A certificate's names are found among a point's as entries are found by
/// serial, not compared with each: here each judgement asks for the name
/// of the certificate's one point and for its issuer's, for whether the
/// CRL decides and for whether its listings count.
#[test]
fn a_certificates_name_is_not_compared_with_each_name_of_a_point() {
    const NAMES: usize = 1_000;
    let listed = tlv(0x30, &tlv(0x30, &full_name(&[uri("http://b/")])));
    let (root, leaf, issuers) = chain(&[extension("2.5.29.31", &listed)]);
    for name in [
        |n: usize| uri(&format!("http://a/{n}")),
        |n: usize| directory(&format!("{n}")),
    ] {
        let names: Vec<_> = (0..NAMES).map(name).collect();
        let scoped = crl("X", 2, vec![point(&tlv(0x30, &full_name(&names)))], |_| {});
        let store = store(&root, &[&scoped, &crl("R", 3, vec![], |_| {})]);
        counts::CRL_NAMES_COMPARED.with(Cell::take);
        let error = searched(&store, &leaf, &issuers, None, &Budget::default()).unwrap_err();
        // Set aside, as of another point: the signer has no CRL.
        assert_eq!(error.code, ErrorCode::RevocationUnknown);
        assert!(!error.details.contains_key("unusable_crl"));
        let compared = counts::CRL_NAMES_COMPARED.with(Cell::take);
        // Six questions at most, each a binary search's 10 and one more.
        assert!(
            compared <= usize::from(PATHS) * 6 * 11,
            "{compared} names compared"
        );
    }
}

/// Nor is the certificate an issuer has compared with each directoryName
/// of an authorityKeyIdentifier, asked of a CRL its key did not sign: one
/// that names the issuer's certificate is forged, one that names another
/// is another's (CRL-043), and is then asked whether it names an embedded
/// certificate of its serial number (CRL-007): here the issuer's, the only
/// one.
#[test]
fn an_issuer_is_not_compared_with_each_name_of_an_authority_key_identifier() {
    const NAMES: usize = 1_000;
    let (root, leaf, issuers) = chain(&[]);
    for (last, code, asked) in [
        ("r", ErrorCode::InvalidCrlSignature, 1),
        ("other", ErrorCode::RevocationUnknown, 2),
    ] {
        let mut names: Vec<_> = (0..NAMES - 1).map(|n| directory(&format!("{n}"))).collect();
        names.push(directory(last));
        // The serial of the last of the issuer's certificates.
        let value = [tlv(0xa1, &names.concat()), tlv(0x82, &[1, PATHS])].concat();
        let named = extension("2.5.29.35", &tlv(0x30, &value));
        let foreign = crl("X", 5, vec![named], |_| {});
        let store = store(&root, &[&foreign, &crl("R", 3, vec![], |_| {})]);
        counts::CRL_NAMES_COMPARED.with(Cell::take);
        let issuers = &issuers[usize::from(PATHS) - 1..];
        let error = searched(&store, &leaf, issuers, None, &Budget::default()).unwrap_err();
        assert_eq!(error.code, code);
        let compared = counts::CRL_NAMES_COMPARED.with(Cell::take);
        assert!(
            (1..=asked * 11).contains(&compared),
            "{compared} names compared"
        );
    }
}

/// Two CRLs that only their bytes tell apart are compared once, whatever
/// asks: which of two failures, of two usable CRLs, of two listings that
/// revoke and of two TIME-016 names is named, and whether one is the
/// other's copy. The smaller is named each time (CRL-058, CRL-059).
#[test]
fn two_crls_are_compared_once_for_every_path_and_search() {
    let (root, leaf, issuers) = chain(&[]);
    let serial = &leaf.tbs_certificate.serial_number;
    let listed = |code: Option<u8>| {
        code.map(|code| {
            vec![RevokedCert {
                serial_number: serial.clone(),
                revocation_date: at(AT - 60),
                crl_entry_extensions: Some(vec![reason(code)]),
            }]
        })
    };
    for (code, next_update, signed_at, failure) in [
        (None, Some(AT - 1), None, Some(ErrorCode::CrlExpired)),
        (None, None, None, None),
        (
            Some(4),
            Some(AT + 1),
            None,
            Some(ErrorCode::CertificateRevoked),
        ),
        (
            Some(8),
            Some(AT + 1),
            None,
            Some(ErrorCode::CertificateRevoked),
        ),
        (Some(4), Some(AT + 1), Some(AT - 61), None),
    ] {
        // They differ in their last extension alone.
        let twin = |last: u8| {
            let last = extension("1.2.3.4", &[2, 1, last]);
            crl("X", 2, vec![last], |tbs| {
                tbs.next_update = next_update.map(at);
                tbs.revoked_certificates = listed(code);
            })
        };
        let (first, second) = (twin(1), twin(2));
        let smaller =
            crate::domain::hex(&crate::crypto::Hash::Sha256.digest(first.as_slice().min(&second)));
        let root_crl = crl("R", 3, vec![], |_| {});
        for order in [[&first, &second], [&second, &first]] {
            let store = store(&root, &[order[0], order[1], &root_crl]);
            let budget = Budget::default();
            counts::CRL_COMPARISONS.with(Cell::take);
            for search in 0..SEARCHES {
                let result = searched(&store, &leaf, &issuers, signed_at, &budget);
                let named = match &result {
                    Ok(report) => {
                        assert!(failure.is_none());
                        let revocation = &report.revocation;
                        let without = &revocation.decided_without_next_update;
                        let after = &revocation.revoked_after_signing;
                        assert_eq!(without.len() + after.len(), 1);
                        let without = without.iter().map(|decided| &decided.crl_sha256);
                        let after = after.iter().map(|listed| &listed.crl_sha256);
                        without.chain(after).next().unwrap().as_str()
                    }
                    Err(error) => {
                        assert_eq!(Some(error.code), failure);
                        error.details["crl"]["sha256"].as_str().unwrap()
                    }
                };
                assert_eq!(named, smaller, "{code:?} {signed_at:?}");
                let compared = counts::CRL_COMPARISONS.with(Cell::take);
                assert_eq!(
                    compared,
                    usize::from(search == 0),
                    "{code:?} {signed_at:?}: search {search}"
                );
            }
        }
    }
}

/// The octets of issuingDistributionPoints of every form the rules tell
/// apart, with whether the CRL reader admits one: malformed at once or
/// after a point, without a point, issuer-relative, with each role, with
/// a flag that is unsupported, with other names.
pub(in crate::trust) fn points() -> Vec<Vec<u8>> {
    let relative = |common_name: &str| {
        let name = forge::name(common_name);
        // The name's one RDN, a SET, as [1] of a distributionPoint.
        tlv(0xa0, &tlv(0xa1, &name[4..]))
    };
    let user = [0x81, 1, 0xff];
    let ca = [0x82, 1, 0xff];
    let some_reasons = [0x83, 2, 6, 0x40];
    let indirect = [0x84, 1, 0xff];
    let attributes = [0x85, 1, 0xff];
    let listed = full_name(&[uri("http://b/")]);
    let beside_x400 = full_name(&[tlv(0xa3, &tlv(0x30, &[])), uri("http://b/")]);
    let bodies: Vec<Vec<u8>> = vec![
        vec![],
        listed.clone(),
        full_name(&uris(3)),
        full_name(&[uris(3), vec![uri("http://b/")]].concat()),
        full_name(&[directory("X")]),
        full_name(&[directory("x"), uri("http://a/")]),
        full_name(&[directory("other"), directory("  X ")]),
        full_name(&[directory("alt")]),
        full_name(&[tlv(0x82, b"b.example")]),
        // A directoryName and a URI of one another's octets.
        full_name(&[tlv(0x86, &forge::name("X"))]),
        full_name(&[]),
        relative("sub"),
        relative("other"),
        // A relative name that is no RelativeDistinguishedName.
        tlv(0xa0, &tlv(0xa1, &[5, 0])),
        user.to_vec(),
        ca.to_vec(),
        [&listed[..], &user].concat(),
        [&listed[..], &ca].concat(),
        [&full_name(&[directory("X")])[..], &ca].concat(),
        [&listed[..], &some_reasons].concat(),
        [&listed[..], &indirect].concat(),
        [&listed[..], &attributes].concat(),
        // A form x509-cert does not decode (an x400Address), alone and with a
        // role, and octets that are no name.
        beside_x400.clone(),
        [&beside_x400[..], &user].concat(),
        [&beside_x400[..], &ca].concat(),
        tlv(0xa0, &[5, 0]),
        [&listed[..], &[0x86, 1, 0xff]].concat(),
        [&user[..], &listed].concat(),
    ];
    let mut points: Vec<Vec<u8>> = bodies.iter().map(|body| tlv(0x30, body)).collect();
    points.extend([
        vec![5, 0],
        vec![],
        vec![0x30, 5, 0xa0],
        [tlv(0x30, &listed), vec![0]].concat(),
    ]);
    points
}

/// A CRL whose issuingDistributionPoint cannot be read, or is of a form
/// not supported, fails alike each time it is asked about: in the
/// verification's first search, in a later one that meets what the first
/// kept, and alone.
#[test]
fn a_point_that_cannot_be_read_is_reported_alike_every_time() {
    let listed = tlv(0x30, &tlv(0x30, &full_name(&[uri("http://b/")])));
    let mut reasons = alloc::collections::BTreeMap::<String, usize>::new();
    for points_listed in [vec![], vec![extension("2.5.29.31", &listed)]] {
        let (root, leaf, issuers) = chain(&points_listed);
        for value in points() {
            let scoped = crl("X", 2, vec![point(&value)], |_| {});
            let store = store(&root, &[&scoped, &crl("R", 3, vec![], |_| {})]);
            let json = |budget: &Budget| {
                searched(&store, &leaf, &issuers, None, budget)
                    .map(|report| serde_json::to_value(report).unwrap())
                    .map_err(|error| serde_json::to_value(error).unwrap())
            };
            let budget = Budget::default();
            let first = json(&budget);
            assert_eq!(json(&budget), first, "{value:02x?}");
            assert_eq!(json(&Budget::default()), first, "{value:02x?}");
            let said = match &first {
                Ok(_) => "good".into(),
                Err(error) => format!(
                    "{} {} {}",
                    error["code"].as_str().unwrap(),
                    error["details"]["reason"].as_str().unwrap_or("-"),
                    error["details"]["failure"].as_str().unwrap_or("-"),
                ),
            };
            *reasons.entry(said).or_default() += 1;
        }
    }
    let reasons: Vec<(&str, usize)> = reasons.iter().map(|(k, n)| (k.as_str(), *n)).collect();
    assert_eq!(
        reasons,
        [
            ("good", 11),
            ("invalid_crl distribution_point_scope -", 25),
            ("invalid_crl indirect_crl -", 1),
            ("invalid_crl issuing_distribution_point -", 8),
            ("invalid_crl malformed_extensions -", 4),
            ("invalid_crl revocation_reasons_partitioning -", 1),
            ("invalid_crl unsupported_or_malformed bad_der", 1),
            ("invalid_crl unsupported_or_malformed trailing_data", 3),
            ("revocation_unknown - -", 10),
        ]
    );
}

/// What a CRL keeps of its scope answers each rule as a fresh reading of
/// its extensions does, asked twice: for each form of
/// issuingDistributionPoint, alone and beside a second one, and every
/// committed CRL; for signers and CAs with points of each form, one that
/// cannot be read among them, and the committed certificates that list
/// points.
#[test]
fn what_is_kept_of_a_crls_scope_answers_every_rule_as_a_fresh_reading_does() {
    let plain = |names: &[Vec<u8>]| tlv(0x30, &full_name(names));
    let relative = tlv(0x30, &tlv(0xa0, &tlv(0xa1, &forge::name("sub")[4..])));
    let crl_issuer = |name: &str| {
        let fields = [full_name(&[uri("http://b/")]), tlv(0xa2, &directory(name))];
        tlv(0x30, &fields.concat())
    };
    let reasons = [full_name(&[uri("http://b/")]), vec![0x81, 2, 6, 0x40]].concat();
    let listed = |points: &[Vec<u8>]| extension("2.5.29.31", &tlv(0x30, &points.concat()));
    let alternative = extension(
        "2.5.29.18",
        &tlv(0x30, &[uri("http://a/1"), directory("alt")].concat()),
    );
    let mut certificates: Vec<(String, DecodedCertificate)> = [
        vec![],
        vec![listed(&[plain(&[uri("http://b/")])])],
        vec![listed(&[
            plain(&[uri("http://c/")]),
            plain(&[directory("OTHER")]),
        ])],
        vec![listed(&[relative])],
        vec![listed(&[crl_issuer("x")])],
        vec![listed(&[crl_issuer("other")])],
        vec![listed(&[tlv(0x30, &reasons)])],
        vec![listed(&[tlv(0x30, &tlv(0xa2, &directory("X")))])],
        vec![alternative],
        // CRL-T130: an issuerAltName x509-cert does not decode, that names
        // points it does and does not, and two malformed ones.
        vec![extension(
            "2.5.29.18",
            &tlv(
                0x30,
                &[tlv(0xa3, &tlv(0x30, &[])), uri("http://a/1")].concat(),
            ),
        )],
        vec![extension(
            "2.5.29.18",
            &tlv(0x30, &[uri("http://a/1"), tlv(0x89, &[])].concat()),
        )],
        vec![extension("2.5.29.18", &[4, 0])],
        vec![extension("2.5.29.31", &[4, 0])],
    ]
    .into_iter()
    .map(|extensions| {
        let (_, leaf, _) = chain(&extensions);
        (format!("{extensions:?}"), leaf)
    })
    .collect();
    for name in [
        "crl-leaf-crl-dp.exe",
        "crl-leaf-crl-dp-crl-issuer-self.exe",
        "crl-leaf-crl-dp-dirname.exe",
        "crl-leaf-crl-dp-dns.exe",
        "crl-leaf-crl-dp-relative.exe",
        "crl-leaf-issuer-alt.exe",
        "good-path-basic.exe",
        "good-universal-names.exe",
    ] {
        let signer = DecodedCertificate::from_certificate(signer(&fixture(name)));
        certificates.push((name.into(), signer));
    }
    let mut crls: Vec<(String, Vec<u8>)> = Vec::new();
    for value in points() {
        let named = format!("{value:02x?}");
        crls.push((named.clone(), crl("X", 2, vec![point(&value)], |_| {})));
        // The first of two is the one judged, whichever names a point.
        for second in [vec![5, 0], tlv(0x30, &[]), plain(&[directory("X")])] {
            let two = vec![point(&value), point(&second)];
            crls.push((format!("{named} {second:02x?}"), crl("X", 2, two, |_| {})));
        }
    }
    crls.push((
        "a critical cRLNumber".into(),
        crl("X", 2, vec![], mark_crl_number_critical),
    ));
    crls.push((
        "no extension".into(),
        crl("X", 2, vec![], |tbs| tbs.crl_extensions = None),
    ));
    let fixtures = concat!(env!("CARGO_MANIFEST_DIR"), "/../tests/fixtures");
    for entry in std::fs::read_dir(fixtures).unwrap() {
        let name = entry.unwrap().file_name().into_string().unwrap();
        if name.ends_with(".crl") {
            crls.push((name.clone(), fixture(&name)));
        }
    }
    // How often each answer was given: every one was met.
    let mut said = alloc::collections::BTreeMap::<_, usize>::new();
    for (name, der) in &crls {
        let Ok(crl) = LoadedCrl::load(der) else {
            continue;
        };
        for _ in 0..2 {
            let kept = (crl.scope().names_point, crl.scope().critical_number);
            assert_eq!(kept.0, fresh::names_distribution_point(&crl.tbs), "{name}");
            assert_eq!(kept.1, fresh::marks_crl_number_critical(&crl.tbs), "{name}");
            for (holder, cert) in &certificates {
                for end_entity in [true, false] {
                    let coverage = cert.scope().coverage(cert, &crl, end_entity);
                    assert!(!coverage.too_many, "{name}: {holder}");
                    let (authority, covers) = (coverage.authority, coverage.covers);
                    assert_eq!(
                        (authority, covers),
                        (
                            fresh::authority_for(&crl.tbs, cert, end_entity),
                            fresh::listing_in_scope(&crl.tbs, cert, end_entity)
                        ),
                        "{name}: {holder} {end_entity}"
                    );
                    *said.entry((kept, authority, covers)).or_default() += 1;
                }
            }
        }
    }
    for answer in [
        ((false, false), Some(true), true),
        ((false, true), Some(true), true),
        ((false, false), Some(false), false),
        ((false, false), None, true),
        ((true, false), Some(true), true),
        ((true, false), Some(false), true),
        ((true, false), Some(false), false),
        ((true, false), None, true),
        ((true, false), None, false),
    ] {
        assert!(
            said.get(&answer).is_some_and(|n| *n >= 10),
            "{answer:?}: {said:?}"
        );
    }
}

/// Two CRLs are ordered as their bytes are, whichever asks and however
/// often, a CRL that is the start of another and a byte-identical copy
/// included; and what one keeps of another never stands for a third,
/// though that be loaded where the other was.
#[test]
fn the_order_kept_of_two_crls_is_that_of_their_bytes() {
    let numbered = |number: u8, age: u64| {
        crl("X", 2, vec![extension("1.2.3.4", &[2, 1, number])], |tbs| {
            tbs.this_update = at(AT - age);
        })
    };
    let load = |bytes: &[u8]| LoadedCrl::load(bytes).unwrap();
    let mut crls: Vec<LoadedCrl> = [(1, 50), (2, 50), (2, 51), (1, 50)]
        .map(|(number, age)| load(&numbered(number, age)))
        .into();
    let mut longer = load(&numbered(1, 50));
    longer.bytes.push(0);
    crls.push(longer);
    for _ in 0..2 {
        for a in &crls {
            for b in &crls {
                assert_eq!(a.order(b), a.bytes.cmp(&b.bytes));
                assert_eq!(a.same_bytes(b), a.bytes == b.bytes);
            }
        }
    }
    assert!(crls[0].same_bytes(&crls[3]) && !crls[0].same_bytes(&crls[4]));
    let held = load(&numbered(100, 50));
    let mut before = 0;
    for number in 0..200 {
        let other = load(&numbered(number, 50));
        let order = held.bytes.cmp(&other.bytes);
        assert_eq!(held.order(&other), order, "{number}");
        before += usize::from(order.is_lt());
    }
    assert!((10..190).contains(&before), "{before}");
}
