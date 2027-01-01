//! Security catalogs (`CAT-`): the trust list a signer signs, and what a
//! catalog's result says.
use super::catalog_fixtures::{
    List, digest_attribute, legacy, member, members, signed, signed_by, unsigned,
};
use super::*;
use crate::{domain::*, parse::catalog::CTL, verify};

fn options() -> verify::VerifyOptions<'static> {
    verify::VerifyOptions::integrity_only(NOW)
}

fn refused(list: Vec<u8>, what: &str) -> String {
    let failure = verify::verify(&signed(list), &options()).unwrap_err();
    let error = failure.error();
    assert_eq!(error.code, ErrorCode::MalformedCms, "{what}");
    assert_eq!(error.stage, Stage::Cms, "{what}");
    error.causes.join(": ")
}

/// A DER Extension, with `critical` as it is given.
fn extension(critical: &[u8]) -> Vec<u8> {
    tlv(
        0xa0,
        &seq(&[seq(&[oid(&[42, 3]), critical.to_vec(), tlv(4, &[5, 0])])]),
    )
}

/// CAT-003: each rule of the trust list's profile, by the one change that
/// breaks it in a list that verifies.
#[test]
fn a_list_outside_the_profile_is_refused() {
    let list = || List::new(2, members(b"listed"));
    verify::verify(&signed(list().encode()), &options()).unwrap();
    let version = vec![2, 1, 0];
    let time = || tlv(0x17, b"270115080000Z");
    let catalog_usage = || oid(crate::parse::catalog::CATALOG_LIST);
    type Change<'a> = (&'a str, &'a dyn Fn(&mut List));
    let changes: [Change<'_>; 19] = [
        ("has a version", &|l| {
            l.usage = [version.clone(), l.usage.clone()].concat()
        }),
        ("subjectUsage", &|l| {
            l.usage = seq(&[catalog_usage(), catalog_usage()])
        }),
        ("listIdentifier", &|l| l.identifier = vec![]),
        ("has a sequenceNumber", &|l| {
            l.identifier.extend(&version);
        }),
        ("thisUpdate", &|l| {
            l.this_update = tlv(0x17, b"271315080000Z")
        }),
        ("has a nextUpdate", &|l| l.this_update.extend(time())),
        ("has a nextUpdate", &|l| {
            l.this_update.extend(tlv(0x18, b"20270115080000Z"))
        }),
        ("unsupported catalog member type", &|l| {
            l.algorithm = List::new(3, vec![]).algorithm
        }),
        ("unsupported parameters", &|l| {
            l.algorithm = seq(&[oid(&[43, 6, 1, 4, 1, 130, 55, 12, 1, 3]), vec![4, 1, 0]])
        }),
        ("lists no member", &|l| l.members = None),
        ("lists no member", &|l| l.members = Some(vec![])),
        ("critical", &|l| l.rest = extension(&[1, 1, 255])),
        ("critical", &|l| l.rest = extension(&[1, 1, 0])),
        ("trailing trust list fields", &|l| {
            l.rest = [extension(&[]), vec![5, 0]].concat()
        }),
        ("0xa0", &|l| l.rest = vec![5, 0]),
        ("member 1", &|l| {
            l.members = Some(vec![member(b"tag", &[]), seq(&[tlv(4, b"tag")])])
        }),
        ("member 0", &|l| {
            l.members = Some(vec![seq(&[tlv(12, b"tag"), tlv(0x31, &[])])])
        }),
        ("member 0", &|l| {
            l.members = Some(vec![seq(&[tlv(4, b"tag"), seq(&[])])])
        }),
        ("usage", &|l| l.usage = seq(&[catalog_usage(), vec![5, 0]])),
    ];
    for (said, change) in changes {
        let mut changed = list();
        change(&mut changed);
        let causes = refused(changed.encode(), said).to_lowercase();
        assert!(causes.contains(&said.to_lowercase()), "{said}: {causes}");
    }
    // An extension that is not critical is accepted, and so is no parameter.
    let mut accepted = list();
    accepted.rest = extension(&[]);
    accepted.algorithm = seq(&[oid(&[43, 6, 1, 4, 1, 130, 55, 12, 1, 3])]);
    verify::verify(&signed(accepted.encode()), &options()).unwrap();
}

/// CAT-003: a member has at most one digest, of a known algorithm and its
/// length; its other attributes are only framed.
#[test]
fn a_member_digest_outside_the_profile_is_refused() {
    use crypto::Hash::*;
    let of = |attributes: &[Vec<u8>]| List::new(2, vec![member(b"tag", attributes)]).encode();
    let other = attr(&[43, 6, 1, 4, 1, 130, 55, 12, 2, 1], tlv(4, b"name"));
    for (hash, octets) in [(Sha1, 20), (Sha256, 32), (Sha384, 48), (Sha512, 64)] {
        let digest = digest_attribute(hash, &vec![7; octets]);
        verify::verify(&signed(of(&[other.clone(), digest])), &options()).unwrap();
        for wrong in [octets - 1, octets + 1] {
            let causes = refused(of(&[digest_attribute(hash, &vec![7; wrong])]), "length");
            assert!(causes.contains("its algorithm's length"), "{causes}");
        }
    }
    let digest = digest_attribute(Sha256, &[7; 32]);
    let value = || der::one(&digest, 0x30).unwrap().children().unwrap()[1].body;
    let md5 = seq(&[
        seq(&[oid(&[43, 6, 1, 4, 1, 130, 55, 2, 1, 15])]),
        seq(&[
            seq(&[oid(&[42, 134, 72, 134, 247, 13, 2, 5]), vec![5, 0]]),
            tlv(4, &[7; 16]),
        ]),
    ]);
    let no_type = seq(&[seq(&[]), seq(&[sha256_alg(), tlv(4, &[7; 32])])]);
    for (said, attributes) in [
        ("more than one digest", vec![digest.clone(), digest.clone()]),
        (
            "trailing",
            vec![attr(cms::INDIRECT, [value(), value()].concat())],
        ),
        ("has no value", vec![attr(cms::INDIRECT, vec![])]),
        ("has no value", vec![attr(&[42, 3], vec![])]),
        ("member 0", vec![attr(&[42, 3], vec![4, 9])]),
        (
            "unsupported digest algorithm",
            vec![attr(cms::INDIRECT, md5)],
        ),
        (
            "SpcAttributeTypeAndOptionalValue",
            vec![attr(cms::INDIRECT, no_type)],
        ),
    ] {
        let causes = refused(of(&attributes), said);
        assert!(causes.contains(said), "{said}: {causes}");
    }
}

/// CAT-003: a list in an OCTET STRING, as CMS holds another content, is not
/// read, though its digest would be that of the same octets.
#[test]
fn a_list_in_an_octet_string_is_refused() {
    let list = List::new(2, members(b"listed")).encode();
    let si = signer_info(identity(), &list, Some(CTL), vec![], vec![]);
    let wrapped = signed_data(identity(), tlv(4, &list), CTL, si);
    let failure = verify::verify(&wrapped, &options()).unwrap_err();
    assert_eq!(failure.error().code, ErrorCode::MalformedCms);
}

/// CAT-003: no number of members is refused, past the most children rssig
/// reads of another structure.
#[test]
fn a_list_of_many_members_verifies() {
    let many = vec![member(b"tag", &[]); der::MAX_CHILDREN + 1];
    verify::verify(&signed(List::new(2, many).encode()), &options()).unwrap();
}

/// CAT-002: a nested signature is over a trust list of its own, which is read
/// as the primary's is, and no other content is a catalog's.
#[test]
fn the_list_of_a_nested_signature_is_read() {
    let list = List::new(2, members(b"listed")).encode();
    let mut broken = List::new(2, vec![]);
    broken.members = None;
    let content = image_content(&base_pe(true), true, None);
    let si = signer_info(
        identity(),
        der::one(&content, 0x30).unwrap().body,
        Some(cms::INDIRECT),
        vec![],
        vec![],
    );
    for (said, nested) in [
        ("lists no member", signed(broken.encode())),
        (
            "not a security catalog signature",
            signed_data(identity(), content, cms::INDIRECT, si),
        ),
    ] {
        let bytes = signed_by(identity(), list.clone(), vec![nested]);
        let failure = verify::verify(&bytes, &options()).unwrap_err();
        let error = failure.error();
        assert_eq!(error.code, ErrorCode::MalformedCms);
        assert!(error.causes.join(": ").contains(said), "{:?}", error.causes);
    }
}

/// CAT-001: `no_file_checked` is the warning of a catalog, and of nothing
/// else; a catalog has no content digest.
#[test]
fn a_catalog_alone_warns_that_no_file_was_checked() {
    let catalog = signed(List::new(2, members(b"listed")).encode());
    let verified = verify::verify(&catalog, &options()).unwrap();
    assert_eq!(verified.format, VerifiedFormat::CatalogAuthenticode);
    assert!(verified.warnings().contains(&Warning::NoFileChecked));
    let signature = verified.signatures()[0].result().unwrap();
    assert_eq!(*signature.digests(), Digests::default());
    let cab = include_bytes!("../../../tests/fixtures/good.cab");
    let verified = verify::verify(cab, &options()).unwrap();
    assert!(!verified.warnings().contains(&Warning::NoFileChecked));
}

/// CAT-001: the digests of a list are compared with nothing, so a list of
/// SHA-1 members is judged by its signature's own algorithm.
#[test]
fn sha1_members_need_no_allowance_of_their_own() {
    verify::verify(&legacy(crypto::Hash::Sha256), &options()).unwrap();
    let failure = verify::verify(&legacy(crypto::Hash::Sha1), &options()).unwrap_err();
    let error = failure.error();
    assert_eq!(error.code, ErrorCode::WeakAlgorithm);
    assert!(error.message.contains("catalog"), "{}", error.message);
}

/// Where each DER header of `bytes` starts, those inside a constructed value
/// included, but for what is inside `opaque`.
fn headers(bytes: &[u8], at: usize, opaque: &[u8], found: &mut Vec<usize>) {
    let mut rest = bytes;
    while !rest.is_empty() {
        let start = at + bytes.len() - rest.len();
        let node = der::take(&mut rest).unwrap();
        if node.full == opaque {
            continue;
        }
        found.push(start);
        if node.tag & 0x20 != 0 {
            let header = node.full.len() - node.body.len();
            headers(node.body, start + header, opaque, found);
        }
    }
}

/// CAT-003: each field of the list, of its members and of its extensions has
/// its own tag, but the optional value beside a digest's type, which is only
/// framed.
#[test]
fn another_tag_anywhere_in_the_list_is_refused() {
    let as_catalog = |list: Vec<u8>| {
        let bytes = signed(list);
        verify::verify_as(&bytes, crate::format::Format::Catalog, &options())
    };
    let mut list = List::new(2, members(b"listed"));
    list.rest = extension(&[]);
    let list = list.encode();
    as_catalog(list.clone()).unwrap();
    let mut found = vec![];
    headers(&list, 0, &seq(&[vec![3, 1, 0]]), &mut found);
    assert!(found.len() > 25, "{}", found.len());
    // The list's own tag is `SignedData::parse`'s.
    for at in found.into_iter().skip(1) {
        let mut changed = list.clone();
        changed[at] ^= 0x40;
        let failure = as_catalog(changed).unwrap_err();
        assert_eq!(failure.error().code, ErrorCode::MalformedCms, "octet {at}");
    }
}

/// CAT-003: the reader itself refuses a list of another usage, whoever chose
/// the format.
#[test]
fn a_list_of_another_usage_is_refused_as_a_catalog() {
    let list = include_bytes!("../../../tests/fixtures/unsupported-format-root-list.stl");
    let failure = verify::verify_as(list, crate::format::Format::Catalog, &options()).unwrap_err();
    let error = failure.error();
    assert_eq!(error.code, ErrorCode::MalformedCms);
    assert!(error.causes.join(": ").contains("not a catalog's"));
}

/// CLI-005: detection reads each header up to the usage, and takes no other
/// tag there, nor a second content.
#[test]
fn another_tag_before_the_usage_makes_no_catalog() {
    use crate::parse::catalog::{CATALOG_LIST, is_catalog};
    let list = List::new(2, members(b"listed")).encode();
    let bytes = unsigned(&list);
    assert!(is_catalog(&bytes));
    let usage = oid(CATALOG_LIST);
    let end = bytes
        .windows(usage.len())
        .position(|window| window == usage)
        .unwrap();
    let mut found = vec![];
    headers(&bytes, 0, &[], &mut found);
    found.retain(|at| *at <= end);
    assert_eq!(found.len(), 12);
    for at in found {
        let mut changed = bytes.clone();
        changed[at] ^= 0x40;
        assert!(!is_catalog(&changed), "octet {at}");
    }
    assert!(!is_catalog(&unsigned(&[list, vec![5, 0]].concat())));
}

/// CAT-001: a catalog holds one SignerInfo (CMS-017) and names its signer's
/// digest algorithm alone (CMS-018).
#[test]
fn a_catalog_is_held_to_one_signer_and_one_digest_algorithm() {
    let list = List::new(2, members(b"listed")).encode();
    let signer = || {
        let body = der::one(&list, 0x30).unwrap().body;
        signer_info(identity(), body, Some(CTL), vec![], vec![])
    };
    let with = |algorithms: &[Vec<u8>], signers: Vec<u8>| {
        let content = seq(&[oid(CTL), tlv(0xa0, &list)]);
        let held = identity().cert.to_der().unwrap();
        let bytes = signed_data_parts(algorithms, content, held, signers);
        verify::verify(&bytes, &options()).map_err(|failure| failure.error().code)
    };
    with(&[sha256_alg()], signer()).unwrap();
    let two = [signer(), signer()].concat();
    assert_eq!(
        with(&[sha256_alg()], two).unwrap_err(),
        ErrorCode::MalformedCms
    );
    let algorithms = [sha256_alg(), hash_alg(crypto::Hash::Sha384)];
    assert_eq!(
        with(&algorithms, signer()).unwrap_err(),
        ErrorCode::InvalidSignature
    );
}

/// CAT-001: `--signatures` decides what a nested signature that fails does
/// (POLICY-001). One with no signer is malformed (CAT-004).
#[test]
fn a_failing_nested_signature_of_a_catalog_follows_the_policy() {
    let list = List::new(2, members(b"listed")).encode();
    let bytes = signed_by(identity(), list.clone(), vec![unsigned(&list)]);
    let failure = verify::verify(&bytes, &options()).unwrap_err();
    assert_eq!(failure.error().code, ErrorCode::MalformedCms);
    let any = verify::VerifyOptions {
        signatures: SignaturePolicy::Any,
        ..options()
    };
    let verified = verify::verify(&bytes, &any).unwrap();
    assert_eq!(verified.signatures().len(), 2);
    assert!(verified.warnings().contains(&Warning::NoFileChecked));
}

/// CAT-001: a catalog's timestamp is read and bound to its signature.
#[test]
fn a_timestamp_of_a_catalog_is_checked() {
    let list = List::new(2, members(b"listed")).encode();
    let body = der::one(&list, 0x30).unwrap().body;
    // RFC 6979 signing is deterministic, so this is the signature stamped.
    let plain = signer_info(identity(), body, Some(CTL), vec![], vec![]);
    let value = der::one(&plain, 0x30).unwrap().children().unwrap()[5].body;
    let id = tsa_identity();
    let held = vec![id.cert.to_der().unwrap(), id.root.to_der().unwrap()];
    let tsa = failure_certificates::Party { id, held };
    let stamped = |value: &[u8]| {
        let token = failure_certificates::token(&tsa, value, tm(NOW).to_der().unwrap());
        let signer = signer_info(identity(), body, Some(CTL), vec![], vec![token]);
        let bytes = signed_data(identity(), list.clone(), CTL, signer);
        verify::verify(&bytes, &options()).map_err(|failure| failure.error().code)
    };
    let verified = stamped(value).unwrap();
    let signature = verified.signatures()[0].result().unwrap();
    assert_eq!(signature.timestamp().unwrap().signing_time(), NOW);
    assert_eq!(
        stamped(b"another").unwrap_err(),
        ErrorCode::TimestampImprintMismatch
    );
}

/// CAT-004: only an empty signerInfos is no signer; another empty field at
/// the end is malformed.
#[test]
fn only_an_empty_signer_infos_is_no_signer() {
    let bytes = unsigned(&List::new(2, members(b"listed")).encode());
    let code = |bytes: &[u8]| verify::verify(bytes, &options()).unwrap_err().error().code;
    assert_eq!(code(&bytes), ErrorCode::Unsigned);
    let mut other = bytes;
    let at = other.len() - 2;
    assert_eq!(other[at..], [0x31, 0]);
    other[at] = 0xa1;
    assert_eq!(code(&other), ErrorCode::MalformedCms);
}
